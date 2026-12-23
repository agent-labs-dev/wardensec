import { describe, expect, it } from "vitest";
import { laneEventContext, laneStore } from "../cli/lane.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { readSnapshot } from "../console/model/cases.js";
import { type LaneQueueClient, runCycle, SeenIds } from "../lane/drain.js";
import { priorityNames } from "../lane/noise.js";
import { cycleId } from "../lane/receipt.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import { type Finding, type Region, type RunId, stateKeys, tidFor } from "../model/index.js";
import { StateStore } from "../state/s3.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
  TRAIL_ARN,
} from "./__fixtures__/estate.js";
import { laneReader } from "./lane-store.js";
import { type RunResult, runLifecycle, tickAsks, tickFields } from "./lifecycle.js";
import { triggerGapOpen } from "./schedule.js";
import { buildStages } from "./stages.js";
import { TICK_PERIOD_MS, type TickCall, type TriggerCall } from "./tick.js";
import { hourlyRules, runTickWork, type TickWorkResult } from "./tick-work.js";

// A trail tamper call, end to end: the envelope EventBridge delivers for it, received by the lane's drain from both
// queues, persisted to the lane's objects, read by the tick, counted fresh against both boards, and filed by the
// change check the tick started, citing that call. Only AWS's wire and the gate's answer are stood in for.

const log = createObsLogger({ level: "silent" });
const LOG_YAML = `${ESTATE_CONFIG_YAML}scan:\n  profile: log\n`;
const TIMEOUT = 240_000;
// An administrator's console session: not an install principal, not a deployer.
const ADMIN_ROLE = `arn:aws:iam::${HUB}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b`;
const ADMIN = `arn:aws:sts::${HUB}:assumed-role/AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b/operator`;

const PRIORITY: ReadonlySet<string> = new Set(priorityNames());
let serial = 0;
const uuid = (n: number) => `5b0c1d2e-3f40-4a51-8b62-${n.toString(16).padStart(12, "0")}`;

interface Call {
  readonly name: string;
  readonly at: number;
  readonly params: Record<string, unknown>;
}

/** The "AWS API Call via CloudTrail" envelope EventBridge delivers for a CloudTrail call, every field as AWS sends it. */
function envelope(c: Call): { body: string; eventId: string; detail: TrailEvent } {
  serial += 1;
  const eventId = uuid(0x5000 + serial);
  const time = new Date(c.at).toISOString().replace(/\.\d{3}Z$/u, "Z");
  const detail = {
    eventVersion: "1.09",
    userIdentity: {
      type: "AssumedRole",
      principalId: "AROA3EXAMPLEADMINROLE:operator",
      arn: ADMIN,
      accountId: HUB,
      accessKeyId: "ASIA3EXAMPLEKEYID000",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROA3EXAMPLEADMINROLE",
          arn: ADMIN_ROLE,
          accountId: HUB,
          userName: "AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b",
        },
        attributes: { creationDate: time, mfaAuthenticated: "false" },
      },
    },
    eventTime: time,
    eventSource: "cloudtrail.amazonaws.com",
    eventName: c.name,
    awsRegion: HOME_REGION,
    sourceIPAddress: "198.51.100.23",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20.11 ua/2.0 os/linux#6.5 md/arch#x86_64 lang/python#3.11.9",
    requestParameters: c.params,
    responseElements: null,
    requestID: uuid(0x6000 + serial),
    eventID: eventId,
    readOnly: false,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: HUB,
    eventCategory: "Management",
    tlsDetails: {
      tlsVersion: "TLSv1.3",
      cipherSuite: "TLS_AES_128_GCM_SHA256",
      clientProvidedHostHeader: `cloudtrail.${HOME_REGION}.amazonaws.com`,
    },
  };
  const body = JSON.stringify({
    version: "0",
    id: uuid(0x7000 + serial),
    "detail-type": "AWS API Call via CloudTrail",
    source: "aws.cloudtrail",
    account: HUB,
    time,
    region: HOME_REGION,
    resources: [],
    detail,
  });
  return { body, eventId, detail: detail as TrailEvent };
}

/** Both queues, as the two rules fill them: the priority names reach the lane queue as well. */
function queues(
  bodies: readonly { body: string; sent: number; name: string }[],
  wait: (ms: number) => void,
): LaneQueueClient {
  const pending = {
    priority: bodies.filter((b) => PRIORITY.has(b.name)).map((b, i) => ({ ...b, id: `p-${serial}-${i}` })),
    lane: bodies.map((b, i) => ({ ...b, id: `l-${serial}-${i}` })),
  };
  return {
    receiveMessage(url, opts) {
      const q = url.endsWith("-priority") ? pending.priority : pending.lane;
      const out = q.splice(0, 10).map((m) => ({
        messageId: m.id,
        receiptHandle: m.id,
        body: m.body,
        md5OfBody: "",
        attributes: { SentTimestamp: String(m.sent) },
      }));
      // An empty long poll waits out its time.
      if (out.length === 0) wait((opts?.waitTimeSeconds ?? 0) * 1000);
      return Promise.resolve(out);
    },
    deleteMessageBatch(_url, entries) {
      return Promise.resolve({ deleted: entries.map((e) => e.id), failed: [] });
    },
  };
}

describe("a trail tamper call through the lane, the tick and the change check it starts", () => {
  it(
    "files V-002 citing each call: a stop the next tick reads, one restarted ninety seconds later, and one while an older stop is open",
    async () => {
      const estate = makeOfflineEstate();
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const logConfig = loadConfig({
        paths: makeEstate({ modelsLock: null, config: LOG_YAML }),
        env: {},
        needs: NEEDS_RUN,
      });
      const round = (n: number, cfg: LoadedConfig, tick?: TriggerCall): Promise<RunResult> => {
        installAwsMocks(estate.clock, estate.scenario);
        return runLifecycle({
          config: cfg,
          log,
          env: ENV,
          paths,
          clock: estate.clock,
          random: deterministicRandom(`trail-stop-${n}`),
          ...buildStages(estate.deps(n)),
          gate: () =>
            Promise.resolve(
              tick === undefined
                ? { run: true, trigger: "scheduled", sentence: "Scheduled run." }
                : { run: true, trigger: "tick", sentence: "A tick asked." },
            ),
          ...(tick === undefined ? {} : { lane: tick }),
        });
      };
      const v002 = (r: RunResult): Finding[] =>
        r.artifacts.findings.filter((f) => f.rule_id === "V-002" && f.facts.keyed_by === "event");
      const citing = (fs: readonly Finding[], eventId: string) =>
        fs.filter((f) => f.evidence.some((e) => e.ref === tidFor(eventId)));
      // The day before the install, the same administrator stopped the same trail: the first full scan reads it back
      // from CloudTrail's history and holds it as part of the baseline.
      const history: TrailEvent[] = [];
      estate.scenario.history = history;
      const before = envelope({
        name: "StopLogging",
        at: estate.clock.now() - 20 * 3_600_000,
        params: { name: TRAIL_ARN },
      });
      history.push(before.detail);
      const full = await round(1, config);
      const baselined = citing(v002(full), before.eventId);
      expect(baselined.map((f) => f.state)).toEqual(["BASELINE"]);
      expect(full.state).not.toBe("FAILED");
      estate.clock.advance(30 * 60_000);
      await round(2, logConfig);

      const state = new StateStore({
        s3: estate.bucket.client,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log,
      });
      const seen = new SeenIds();
      // The lane's drain, one cycle over what the two rules delivered.
      const drain = async (calls: readonly Call[]) => {
        const sent = calls.map((c) => ({ ...envelope(c), sent: c.at + 2_000, name: c.name }));
        // CloudTrail keeps each call in its history too, for the hourly check and the full scan to read again.
        history.push(...sent.map((s) => s.detail));
        const started = estate.clock.now();
        const r = await runCycle({
          cycleId: cycleId(started, (0x0a0b0c00 + serial).toString(16).padStart(8, "0")),
          clock: () => estate.clock.now(),
          budgetMs: 5_000,
          scope: { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
          queues: {
            priority: `https://sqs.${HOME_REGION}.amazonaws.com/${HUB}/wardensec-lane-priority`,
            lane: `https://sqs.${HOME_REGION}.amazonaws.com/${HUB}/wardensec-lane`,
          },
          sqs: queues(sent, (ms) => estate.clock.advance(ms)),
          store: laneStore(state),
          seen,
          rules: () => [],
          fetch: () => Promise.resolve("found"),
        });
        expect(r.failure).toBeNull();
        expect(r.receipt.persisted).toBe(calls.length);
        // Every call reached the priority queue and was kept from there, each named by its event id.
        const priority = sent.filter((s) => PRIORITY.has(s.name)).map((s) => s.eventId);
        expect(r.priority.filter((p) => p.kept === "new").map((p) => p.eventId)).toEqual(priority);
        return sent.map((s) => s.eventId);
      };
      // The boards the tick reads, as the production tick reads them (tick-build.ts).
      const openOn = async (store: StateStore): Promise<Set<string>> => {
        const head = await store.getLedgerHead();
        if (head === null) return new Set();
        const board = await store.getFindings(head.run_id);
        return new Set((board?.findings ?? []).filter((f) => f.state !== "RESOLVED").map((f) => f.finding_id));
      };
      const tick = async (): Promise<{ call: TickCall; work: TickWorkResult }> => {
        const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
        const call: TickCall = {
          mark,
          window: { from: mark - TICK_PERIOD_MS, to: mark },
          in_process: true,
          signal: new AbortController().signal,
        };
        const work = await runTickWork(
          {
            clock: estate.clock,
            log,
            run_id: full.run_id as RunId,
            hub: { account: HUB, region: HOME_REGION as Region },
            lane: laneReader(state),
            scope: () =>
              Promise.resolve({ regions_by_account: { [HUB]: [HOME_REGION as Region] }, clusters: [], held: null }),
            families: ["tamper", "write_sample"],
            recon: false,
            eventContext: laneEventContext(config, HUB, [HUB], "1"),
            describe: () => Promise.resolve("found"),
            rules: hourlyRules(config, "1"),
            open: async () =>
              new Set([...(await openOn(state)), ...(await openOn(state.withProfile("log")))]) as ReadonlySet<string>,
          },
          call,
        );
        return { call, work };
      };
      // The gate's own spacing between triggered checks, from the mark the last one answered.
      let lastTriggered: number | null = null;
      const triggered = async (n: number, t: { call: TickCall; work: TickWorkResult }) => {
        expect(triggerGapOpen(lastTriggered, t.call.mark, TICK_PERIOD_MS)).toBe(true);
        const r = await round(n, logConfig, {
          mark: t.call.mark,
          window: t.call.window,
          fresh: t.work.trigger?.fresh ?? 0,
          last_triggered_mark: lastTriggered,
        });
        lastTriggered = t.call.mark;
        return r;
      };
      // The tick's log line names how many of the window's events V-002 was handed.
      const handed = (w: TickWorkResult) => tickFields(w).rules_input.find((x) => x.rule === "V-002")?.events ?? 0;

      // 1. A stop, a delete, an edit and a selector change, then the stop restarted ninety seconds later.
      estate.clock.advance(5 * 60_000);
      const t0 = estate.clock.now() - 3 * 60_000;
      const [stop, del, upd, sel] = await drain([
        { name: "StopLogging", at: t0, params: { name: TRAIL_ARN } },
        {
          name: "DeleteTrail",
          at: t0 + 10_000,
          params: { name: `arn:aws:cloudtrail:${HOME_REGION}:${HUB}:trail/old` },
        },
        { name: "UpdateTrail", at: t0 + 20_000, params: { name: TRAIL_ARN, isMultiRegionTrail: false } },
        {
          name: "PutEventSelectors",
          at: t0 + 30_000,
          params: {
            trailName: TRAIL_ARN,
            eventSelectors: [{ readWriteType: "ReadOnly", includeManagementEvents: true }],
          },
        },
        { name: "StartLogging", at: t0 + 90_000, params: { name: TRAIL_ARN } },
      ]);
      estate.clock.advance(60_000);
      const first = await tick();
      expect(first.work.lane?.complete).toBe(true);
      expect(first.work.trigger?.fresh ?? 0).toBeGreaterThan(0);
      expect(handed(first.work)).toBe(4);
      const one = await triggered(3, first);
      expect(one.gate?.trigger).toBe("tick");
      const filed = v002(one).filter((f) => f.state === "NEW");
      for (const id of [stop, del, upd, sel] as string[]) expect(citing(filed, id)).toHaveLength(1);
      expect(citing(filed, stop as string)[0]?.facts.check).toBe("ev_trail_stop");
      expect(citing(filed, stop as string)[0]?.severity.assigned).toBe("critical");

      // 2. The same administrator stops the same trail again thirty-five minutes later, while the first stop is open.
      estate.clock.advance(35 * 60_000);
      const [again] = await drain([
        { name: "StopLogging", at: estate.clock.now() - 2 * 60_000, params: { name: TRAIL_ARN } },
        { name: "StartLogging", at: estate.clock.now() - 30_000, params: { name: TRAIL_ARN } },
      ]);
      estate.clock.advance(60_000);
      const second = await tick();
      expect(second.work.trigger?.fresh ?? 0).toBeGreaterThan(0);
      expect(handed(second.work)).toBe(5);
      const two = await triggered(4, second);
      const refiled = citing(
        v002(two).filter((f) => f.state === "NEW"),
        again as string,
      );
      expect(refiled).toHaveLength(1);
      expect(refiled[0]?.facts.check).toBe("ev_trail_stop");
      expect(citing(refiled, stop as string)).toEqual([]);
      // The first stop keeps its finding and its id: nothing a case or a plan bound to it moves.
      const kept = citing(v002(two), stop as string);
      expect(kept.map((f) => [f.finding_id, f.state])).toEqual([
        [citing(filed, stop as string)[0]?.finding_id, "PERSISTING"],
      ]);

      // 3. The hourly check and the next full scan read every stop again from history: none is new again.
      const ids = [before.eventId, stop, again] as string[];
      const renotified = (r: RunResult) =>
        ids.flatMap((id) => citing(v002(r), id).filter((f) => f.state === "NEW" || f.state === "REOPENED"));
      estate.clock.advance(10 * 60_000);
      const hourly = await round(5, logConfig);
      expect(renotified(hourly)).toEqual([]);
      estate.clock.advance(60 * 60_000);
      const fullAt = estate.clock.now();
      const next = await round(6, config);
      expect(next.state).not.toBe("FAILED");
      expect(renotified(next)).toEqual([]);
      // Both live stops are open on the full board, each at the time a change check first announced it.
      for (const id of [stop, again] as string[]) {
        const [held] = citing(v002(next), id);
        expect(held?.state).toBe("PERSISTING");
        expect(Date.parse(held?.first_seen ?? "")).toBeLessThan(fullAt);
      }
    },
    TIMEOUT,
  );
});

describe("a trail stop a tick reads, and its start the next tick reads", () => {
  it(
    "the tick that reads the start asks for a check, and that check ends Blinded with the span told",
    async () => {
      const estate = makeOfflineEstate();
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const logConfig = loadConfig({
        paths: makeEstate({ modelsLock: null, config: LOG_YAML }),
        env: {},
        needs: NEEDS_RUN,
      });
      const round = (n: number, cfg: LoadedConfig, tick?: TriggerCall): Promise<RunResult> => {
        installAwsMocks(estate.clock, estate.scenario);
        return runLifecycle({
          config: cfg,
          log,
          env: ENV,
          paths,
          clock: estate.clock,
          random: deterministicRandom(`trail-back-${n}`),
          ...buildStages(estate.deps(n)),
          gate: () =>
            Promise.resolve(
              tick === undefined
                ? { run: true, trigger: "scheduled", sentence: "Scheduled run." }
                : { run: true, trigger: "tick", sentence: "A tick asked." },
            ),
          ...(tick === undefined ? {} : { lane: tick }),
        });
      };
      const history: TrailEvent[] = [];
      estate.scenario.history = history;
      const full = await round(1, config);
      expect(full.state).not.toBe("FAILED");
      estate.clock.advance(30 * 60_000);
      await round(2, logConfig);
      const state = new StateStore({
        s3: estate.bucket.client,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log,
      });
      const seen = new SeenIds();
      const drain = async (calls: readonly Call[]) => {
        const sent = calls.map((c) => ({ ...envelope(c), sent: c.at + 2_000, name: c.name }));
        history.push(...sent.map((s) => s.detail));
        const r = await runCycle({
          cycleId: cycleId(estate.clock.now(), (0x0b0c0d00 + serial).toString(16).padStart(8, "0")),
          clock: () => estate.clock.now(),
          budgetMs: 5_000,
          scope: { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
          queues: {
            priority: `https://sqs.${HOME_REGION}.amazonaws.com/${HUB}/wardensec-lane-priority`,
            lane: `https://sqs.${HOME_REGION}.amazonaws.com/${HUB}/wardensec-lane`,
          },
          sqs: queues(sent, (ms) => estate.clock.advance(ms)),
          store: laneStore(state),
          seen,
          rules: () => [],
          fetch: () => Promise.resolve("found"),
        });
        expect(r.failure).toBeNull();
      };
      const openOn = async (store: StateStore): Promise<Set<string>> => {
        const head = await store.getLedgerHead();
        if (head === null) return new Set();
        const board = await store.getFindings(head.run_id);
        return new Set((board?.findings ?? []).filter((f) => f.state !== "RESOLVED").map((f) => f.finding_id));
      };
      const tick = async (): Promise<{ call: TickCall; work: TickWorkResult }> => {
        const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
        const call: TickCall = {
          mark,
          window: { from: mark - TICK_PERIOD_MS, to: mark },
          in_process: true,
          signal: new AbortController().signal,
        };
        const work = await runTickWork(
          {
            clock: estate.clock,
            log,
            run_id: full.run_id as RunId,
            hub: { account: HUB, region: HOME_REGION as Region },
            lane: laneReader(state),
            scope: () =>
              Promise.resolve({ regions_by_account: { [HUB]: [HOME_REGION as Region] }, clusters: [], held: null }),
            families: ["tamper", "write_sample"],
            recon: false,
            eventContext: laneEventContext(config, HUB, [HUB], "1"),
            describe: () => Promise.resolve("found"),
            rules: hourlyRules(config, "1"),
            open: async () =>
              new Set([...(await openOn(state)), ...(await openOn(state.withProfile("log")))]) as ReadonlySet<string>,
          },
          call,
        );
        return { call, work };
      };
      let last: number | null = null;
      const triggered = async (n: number, t: { call: TickCall; work: TickWorkResult }) => {
        const r = await round(n, logConfig, {
          mark: t.call.mark,
          window: t.call.window,
          fresh: t.work.trigger?.fresh ?? 0,
          last_triggered_mark: last,
        });
        last = t.call.mark;
        return r;
      };
      const live = () => {
        const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(config.config.instance_id)));
        if (!read.ok) throw new Error(read.path);
        return read.value;
      };

      // The administrator stops the trail; the next tick reads the stop and its check Blinds the case it opens.
      estate.clock.advance(5 * 60_000);
      const stopAt = estate.clock.now() - 3 * 60_000;
      await drain([{ name: "StopLogging", at: stopAt, params: { name: TRAIL_ARN } }]);
      estate.clock.advance(60_000);
      const first = await tick();
      expect(tickAsks(first.work)).toBe(true);
      await triggered(3, first);
      const blinded = live();
      expect(blinded.now.state).toBe("blinded");
      const blind = blinded.cases.find((c) => c.phase === "blind");
      expect(blind?.history?.changes.at(-1)).toMatchObject({
        kind: "phase",
        to: "blind",
        basis: "dark",
        event: `t/${history.find((c) => c.eventName === "StopLogging")?.eventID}`,
      });

      // Ninety seconds after the stop the trail is started again, by its bare name; the next tick reads the start alone.
      // No rule files a finding for a start, so the start itself asks for the check.
      estate.clock.advance(4 * 60_000);
      const startAt = stopAt + 90_000;
      await drain([{ name: "StartLogging", at: startAt, params: { name: TRAIL_ARN.split("/")[1] } }]);
      estate.clock.advance(60_000);
      const second = await tick();
      expect(second.work.trigger?.fresh ?? 0).toBe(0);
      expect(second.work.starts).toBe(1);
      expect(tickFields(second.work).trail_starts).toBe(1);
      expect(tickAsks(second.work)).toBe(true);
      await triggered(4, second);
      const after = live();
      expect(after.now.state).not.toBe("blinded");
      const restored = after.cases.find((c) => c.case_id === blind?.case_id);
      expect(restored?.history?.changes.filter((c) => c.kind === "phase")).toEqual([
        expect.objectContaining({ to: "blind", basis: "dark" }),
        expect.objectContaining({
          from: "blind",
          basis: "restored",
          event: `t/${history.find((c) => c.eventName === "StartLogging")?.eventID}`,
        }),
      ]);
      for (const c of after.cases.filter((x) => x.status !== "closed")) {
        expect(c.phase).not.toBe("blind");
        expect(c.dark ?? []).toEqual([]);
      }
      const told = after.cases.filter((c) => c.timeline.some((t) => t.id.startsWith("t/back-")));
      expect(told.length).toBeGreaterThan(0);
      for (const c of told)
        expect(JSON.stringify(c.could_not_check)).toContain("it is logging again, but Warden may not have every call");
    },
    TIMEOUT,
  );
});
