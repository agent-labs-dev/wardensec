import { gzipSync } from "node:zlib";
import { type DescribeAlarmHistoryCommand, GetMetricDataCommand } from "@aws-sdk/client-cloudwatch";
import { type ListSubscriptionsByTopicCommand, PublishCommand } from "@aws-sdk/client-sns";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { makeCtx } from "../collectors/aws/__fixtures__/context.js";
import { collectLaneObjects, LANE_OBJECT_MAX_BYTES, LaneObjectTooLarge } from "../collectors/aws/trail-stream.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { Region } from "../model/index.js";
import { alertPublishes } from "../notify/alert-publishes.js";
import * as firstNotices from "../notify/first-notices.js";
import { BUCKET, fakeBucket, fakeLogGroup, INSTANCE, RUN_B, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import * as hubPorts from "./agents/ports.js";
import * as self from "./self.js";
import { TICK_PERIOD_MS } from "./tick.js";
import { cadenceStoreOf, estateRecon, laneReader, productionTick } from "./tick-build.js";
import type { TickScope } from "./tick-work.js";
import * as tickWork from "./tick-work.js";

afterEach(() => vi.restoreAllMocks());

// The deployed tick's reads of the state bucket: the lane's objects under the instance prefix, read through the same
// StateStore the sweep uses, and the cadence state beside the run objects.

const A = "111122223333";
const REGION = "eu-west-1";
const KEY = "events/2026/10/20/08/20261020T080000Z-0a0b0c0d-0000.ndjson.gz";

function object(deployRole?: string): Uint8Array {
  const deployArn = `arn:aws:iam::${A}:role/${deployRole}`;
  const p = parseLaneMessage(
    JSON.stringify({
      version: "0",
      id: "a1b2c3d4-0000-4000-8000-000000000001",
      "detail-type": "AWS API Call via CloudTrail",
      source: "aws.cloudtrail",
      account: A,
      time: "2026-10-20T08:10:00Z",
      region: REGION,
      resources: [],
      detail: {
        eventVersion: "1.09",
        eventID: "00000000-0000-4000-8000-000000000001",
        eventTime: "2026-10-20T08:10:00Z",
        eventName: "StopLogging",
        eventSource: "cloudtrail.amazonaws.com",
        awsRegion: REGION,
        readOnly: false,
        recipientAccountId: A,
        ...(deployRole === undefined
          ? { userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${A}:assumed-role/ops/alice` } }
          : {
              eventName: "DeleteAlarms",
              eventSource: "monitoring.amazonaws.com",
              requestParameters: { alarmNames: ["wardensec-deadman"] },
              userIdentity: {
                type: "AssumedRole",
                arn: `arn:aws:sts::${A}:assumed-role/${deployRole}/AWSCloudFormation`,
                invokedBy: "cloudformation.amazonaws.com",
                sessionContext: { sessionIssuer: { type: "Role", arn: deployArn } },
              },
            }),
      },
    }),
    { accounts: new Set([A]), regions: new Set([REGION]) },
  );
  if (!p.ok) throw new Error("fixture rejected");
  return gzipSync(Buffer.from(objectLine(p.event, { queue: "lane", messageId: "m-1" }), "utf8"));
}

function store() {
  const bucket = fakeBucket();
  const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  return { bucket, state };
}

describe("the tick's reads of the state bucket", () => {
  it("reads the lane's objects through the state store, keys relative to the instance prefix", async () => {
    const { bucket, state } = store();
    bucket.objects.set(`${state.prefix}/${KEY}`, object());
    const lane = laneReader(state);
    expect(await lane.list("events/2026/10/20/08/")).toEqual([KEY]);
    expect(await lane.list("events/2026/10/20/09/")).toEqual([]);
    expect((await lane.get(KEY)).length).toBeGreaterThan(0);
    await expect(lane.get("events/2026/10/20/08/absent.ndjson.gz")).rejects.toThrow();
  });

  it("hands an object over the lane's bound to the reader as refused, never as unreadable", async () => {
    const { bucket, state } = store();
    bucket.objects.set(`${state.prefix}/${KEY}`, new Uint8Array(LANE_OBJECT_MAX_BYTES + 1));
    await expect(laneReader(state).get(KEY)).rejects.toBeInstanceOf(LaneObjectTooLarge);
  });

  it("is the reader the lane collector reads a window through, end to end", async () => {
    const { bucket, state } = store();
    bucket.objects.set(`${state.prefix}/${KEY}`, object());
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane: laneReader(state) }, sink, {
      now: "2026-10-20T09:00:00.000Z",
      window_hours: 2,
      families: ["tamper"],
    });
    expect(r.complete).toBe(true);
    expect(r.objects).toBe(1);
    expect(r.lane_ids).toEqual([`${A}:00000000-0000-4000-8000-000000000001`]);
  });

  it("keeps the cadence state in the bucket, and repairs a damaged record under its observed ETag", async () => {
    const { bucket, state } = store();
    const cadence = cadenceStoreOf(() => Promise.resolve(state));
    expect(await cadence.read()).toBeNull();
    const mark = Date.parse("2026-10-20T09:00:00Z");
    await cadence.write({ v: 1, last_tick_mark: mark, overrun_streak: 2, overrun_s: 40 });
    expect(await cadence.read()).toEqual({ v: 1, last_tick_mark: mark, overrun_streak: 2, overrun_s: 40 });
    expect([...bucket.objects.keys()]).toEqual([`${state.prefix}/cadence/state.json`]);
    bucket.objects.set(`${state.prefix}/cadence/state.json`, Buffer.from("{not json"));
    await expect(cadence.read()).rejects.toMatchObject({ reason: "invalid fields" });
    await cadence.write({ v: 1, last_tick_mark: mark, overrun_streak: 0 });
    expect(await cadence.read()).toMatchObject({ last_tick_mark: mark });
    // A mark that is not on the 15-minute grid is not a mark.
    bucket.objects.set(
      `${state.prefix}/cadence/state.json`,
      Buffer.from(JSON.stringify({ v: 1, last_tick_mark: mark + TICK_PERIOD_MS / 2, overrun_streak: 0 })),
    );
    await expect(cadence.read()).rejects.toMatchObject({ reason: "invalid fields" });
  });

  it("keeps the newer cadence record when a second pod read the same old version", async () => {
    const { state } = store();
    const first = cadenceStoreOf(() => Promise.resolve(state));
    const second = cadenceStoreOf(() => Promise.resolve(state));
    await first.read();
    await second.read();
    await first.write({ v: 1, last_tick_mark: null, overrun_streak: 1 });
    await expect(second.write({ v: 1, last_tick_mark: null, overrun_streak: 0 })).rejects.toMatchObject({
      code: "STATE_PRECONDITION_FAILED",
    });
    expect(await first.read()).toMatchObject({ overrun_streak: 1 });
  });

  it("keeps the visible cadence record when its merge read fails transiently", async () => {
    const { bucket, state } = store();
    const key = `${state.prefix}/cadence/state.json`;
    const prior = Buffer.from(JSON.stringify({ v: 1, last_tick_mark: null, overrun_streak: 1 }));
    bucket.objects.set(key, prior);
    bucket.failGet = (candidate) => (candidate === key ? new Error("read unavailable") : null);
    const cadence = cadenceStoreOf(() => Promise.resolve(state));
    await expect(cadence.read()).rejects.toThrow("read unavailable");
    await expect(cadence.write({ v: 1, last_tick_mark: null, overrun_streak: 0 })).rejects.toMatchObject({
      reason: "read failed",
    });
    expect(bucket.objects.get(key)).toEqual(prior);
  });
});

it.each<[string, Record<string, string> | null, string | null]>([
  ["legacy", {}, "Wardensec-Deploy"],
  ["v2", { DeployRoleSuffix: "V2" }, "Wardensec-DeployV2"],
  ["unread", null, null],
  ["unrecognized", { DeployRoleSuffix: "V3" }, null],
] as const)("trusts only the installed deployment role in the %s hourly tick", async (_, parameters, installed) => {
  const paths = makeEstate({ modelsLock: null });
  const loaded = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const region = Region.parse(REGION);
  const config = { ...loaded, config: { ...loaded.config, regions: [region] } };
  const bucket = fakeBucket();
  const logs = fakeLogGroup();
  vi.spyOn(ClientFactory.prototype, "client").mockImplementation((service) => {
    if (service === "s3") return bucket.client;
    if (service === "logs") return logs.client;
    if (service === "sts")
      return { send: async () => ({ Arn: `arn:aws:sts::${A}:assumed-role/Wardensec-Hub-ReadOnly/run` }) } as never;
    if (service === "iam") return {} as never;
    throw new Error(`Unexpected client: ${service}`);
  });
  vi.spyOn(hubPorts, "hubStackIn").mockImplementation(() =>
    parameters === null ? Promise.reject(new Error("read refused")) : Promise.resolve({ parameters, outputs: {} }),
  );
  const realTick = tickWork.runTickWork;
  const tick = vi
    .spyOn(tickWork, "runTickWork")
    .mockImplementation(({ health: _health, ...deps }, call) => realTick({ ...deps, recon: false }, call));
  const own = vi.spyOn(self, "keyedOwnRoles");
  const mark = Date.parse("2026-10-20T09:00:00Z");
  const production = productionTick({
    config,
    env: {},
    paths,
    run_id: RUN_B,
    home_region: region,
    log: silentLog,
    clock: { now: () => mark, sleep: () => Promise.resolve() },
  });
  try {
    for (const name of ["Wardensec-Deploy", "Wardensec-DeployV2"]) {
      const state = new StateStore({
        s3: bucket.client,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log: silentLog,
      });
      bucket.objects.set(`${state.prefix}/${KEY}`, object(name));
      const run = await production.run({
        mark,
        window: { from: mark - 60 * 60_000, to: mark },
        in_process: false,
        signal: new AbortController().signal,
      });
      const check = run.rules?.summary
        ?.find((r) => r.rule === "V-024")
        ?.checks.find((c) => c.id === "SELF_ALARM_PATH_CUT");
      expect(check?.findings_new, name).toBe(name === installed ? 0 : 1);
      const eventContext = tick.mock.lastCall?.[0].eventContext;
      if (!eventContext) throw new Error("the tick never received its event context");
      const arn = `arn:aws:iam::${A}:role/${name}`;
      expect(eventContext.installDeploy === arn, name).toBe(name === installed);
      expect(eventContext.installDeployers?.includes(arn), name).toBe(name === installed);
      expect(own.mock.results.at(-1)?.value.self_setup_h.includes(eventContext.keyed(arn)), name).toBe(
        name === installed,
      );
    }
  } finally {
    production.close();
  }
});

describe("whether the estate's member stacks ask for the recon rule", () => {
  const B = "444455556666";
  const scope = (places: Record<string, string[]>): TickScope =>
    ({ regions_by_account: places, clusters: [], held: null }) as unknown as TickScope;
  const ESTATE = scope({ [A]: [REGION, "us-east-1"], [B]: [REGION] });

  it("is true as soon as one account-region says yes, false only when every one says no, null otherwise", async () => {
    const answers = (m: Record<string, boolean | null>) =>
      estateRecon(
        (account, region) =>
          Promise.resolve(
            Object.hasOwn(m, `${account}|${region}`) ? (m[`${account}|${region}`] as boolean | null) : false,
          ),
        () => "g",
      );
    expect(await answers({ [`${B}|${REGION}`]: true })(ESTATE)).toBe(true);
    expect(await answers({})(ESTATE)).toBe(false);
    expect(await answers({ [`${A}|us-east-1`]: null })(ESTATE)).toBeNull();
    // A yes outweighs a read that failed elsewhere: the lane carries the names.
    expect(await answers({ [`${A}|us-east-1`]: null, [`${B}|${REGION}`]: true })(ESTATE)).toBe(true);
    expect(await answers({})(scope({}))).toBe(false);
  });

  it("treats a read that throws as one that was not read", async () => {
    const read = estateRecon(
      () => Promise.reject(new Error("denied")),
      () => "g",
    );
    expect(await read(ESTATE)).toBeNull();
  });

  it("asks once per sweep for a definite answer, and again for one it could not give", async () => {
    let asked = 0;
    let answer: boolean | null = false;
    let sweep = "s1";
    const read = estateRecon(
      () => {
        asked += 1;
        return Promise.resolve(answer);
      },
      () => sweep,
    );
    await read(ESTATE);
    expect(asked).toBe(3);
    await read(ESTATE);
    expect(asked).toBe(3);
    sweep = "s2";
    answer = null;
    expect(await read(ESTATE)).toBeNull();
    expect(asked).toBe(6);
    expect(await read(ESTATE)).toBeNull();
    expect(asked).toBe(9);
  });
});

it.each([false, true])(
  "awaits alert history and records first Notice replay without failing the scan on a collector error (%s)",
  async (fail) => {
    const paths = makeEstate({ modelsLock: null });
    const loaded = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const config = {
      ...loaded,
      config: { ...loaded.config, network: { ...loaded.config.network, egress_regions: [REGION] } },
    };
    if (!config.secrets) throw new Error("fixture secrets missing");
    const bucket = fakeBucket();
    const noticeBucket = fakeBucket([], `wardensec-advisories-${A}-${config.config.instance_id}-n`);
    const queue = firstNotices.firstNoticeStore(noticeBucket.client, A, config.config.instance_id, config.secrets);
    const mark = Date.parse("2026-10-20T09:00:00Z");
    await firstNotices.holdFirstNotice(queue, { subject: "Scan finished", message: "Run warden status." }, mark);
    vi.spyOn(firstNotices, "firstNoticeStore").mockReturnValue(queue);
    const logs = fakeLogGroup();
    const topic = `arn:aws:sns:${REGION}:${A}:wardensec-notice`;
    const snsSend = vi.fn(async (cmd: ListSubscriptionsByTopicCommand | PublishCommand) =>
      cmd instanceof PublishCommand
        ? { MessageId: "replayed" }
        : {
            Subscriptions: [
              {
                TopicArn: topic,
                Protocol: "email",
                Endpoint: "customer@example.test",
                SubscriptionArn: `${topic}:11111111-1111-4111-8111-111111111111`,
              },
            ],
          },
    );
    const regions = new Set<string>();
    const cwSend = vi.fn(async (cmd: GetMetricDataCommand | DescribeAlarmHistoryCommand) => {
      if (cmd instanceof GetMetricDataCommand) {
        await new Promise((resolve) => setTimeout(resolve, 50));
        if (fail) throw new Error("metrics unavailable");
        return {
          MetricDataResults: cmd.input.MetricDataQueries?.map((q) => ({
            Id: q.Id,
            StatusCode: "Complete",
            Timestamps: [new Date(mark - 60000)],
            Values: [1],
          })),
        };
      }
      return { AlarmHistoryItems: [] };
    });
    vi.spyOn(ClientFactory.prototype, "client").mockImplementation((service, scope) => {
      if (service === "s3") return bucket.client;
      if (service === "sts")
        return { send: async () => ({ Arn: `arn:aws:sts::${A}:assumed-role/Wardensec-Hub-ReadOnly/run` }) } as never;
      if (service === "logs") return logs.client;
      if (service === "iam") return {} as never;
      if (service === "sns") return { send: snsSend } as never;
      if (service === "cloudwatch") {
        regions.add(scope.region);
        return { send: cwSend } as never;
      }
      throw new Error("unexpected client");
    });
    vi.spyOn(hubPorts, "hubStackIn").mockResolvedValue(null);
    const outcome: tickWork.TickWorkResult = {
      outcome: "ok",
      reasons: [],
      lane: null,
      refresh: null,
      records: null,
      rules: null,
      receipt: null,
      signals: [],
    };
    vi.spyOn(tickWork, "runTickWork").mockResolvedValue(outcome);
    const tick = productionTick({
      config,
      env: {},
      paths,
      run_id: RUN_B,
      home_region: REGION,
      log: silentLog,
      clock: { now: () => mark, sleep: async () => undefined },
    });
    try {
      expect(
        await tick.run({
          mark,
          window: { from: mark - TICK_PERIOD_MS, to: mark },
          in_process: false,
          signal: new AbortController().signal,
        }),
      ).toEqual(outcome);
      expect(cwSend).toHaveBeenCalled();
      expect(regions).toEqual(new Set([REGION]));
      const state = new StateStore({
        s3: bucket.client,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log: silentLog,
      });
      expect(bucket.getJson(`${state.prefix}/notify/alert-publishes.json`)).toMatchObject({
        rows: expect.arrayContaining([expect.objectContaining({ watcher: "first-notice" })]),
      });
      if (fail) await expect(alertPublishes(state, mark)).rejects.toThrow("UNREAD");
      else expect((await alertPublishes(state, mark)).some((r) => r.route === "pager")).toBe(true);
    } finally {
      tick.close();
    }
  },
);

it("a tick's record that a stop overtakes ends only when its write has", async () => {
  const paths = makeEstate({ modelsLock: null });
  const bucket = fakeBucket();
  vi.spyOn(ClientFactory.prototype, "client").mockImplementation((service) => {
    if (service === "s3") return bucket.client;
    if (service === "sts")
      return { send: async () => ({ Arn: `arn:aws:sts::${A}:assumed-role/Wardensec-Hub-ReadOnly/run` }) } as never;
    return {} as never;
  });
  const mark = Date.parse("2026-10-20T09:00:00Z");
  const tick = productionTick({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    env: {},
    paths,
    run_id: RUN_B,
    home_region: REGION,
    log: silentLog,
    clock: { now: () => mark, sleep: async () => undefined },
  });
  let land: () => void = () => undefined;
  const landed = new Promise<void>((resolve) => {
    land = resolve;
  });
  const write = vi.spyOn(StateStore.prototype, "putJsonOnce").mockImplementation(() => landed as never);
  const stop = new AbortController();
  let ended = false;
  try {
    const recorded = tick
      .record({ mark, started: mark, ended: mark, late_ms: 0, in_process: false, outcome: "ok" }, null, stop.signal)
      .then(() => {
        ended = true;
      });
    await vi.waitFor(() => expect(write).toHaveBeenCalledTimes(1));
    stop.abort();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(ended).toBe(false);
    land();
    await recorded;
  } finally {
    tick.close();
  }
});
