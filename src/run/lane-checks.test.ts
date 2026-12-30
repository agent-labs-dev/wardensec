import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { CloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { eventsClient } from "../awslite/svc/events.js";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { INTEGRITY_NAMES } from "../lane/noise.js";
import { createObsLogger } from "../log.js";
import {
  type AccountId,
  EVENT_FAMILIES,
  type EventFamily,
  type EventFamilyCoverage,
  type EventRecord,
  type Region,
  type RunId,
} from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { expectedForwarders, expectedHubGlobalRecon, expectedReconDestination } from "../selfcheck/lane.js";
import { MEMBER_STACK } from "../setup/stackset.js";
import {
  AT,
  answer,
  CREDS,
  Fake,
  jsonAnswer,
  REQUEST_ID,
  serviceOptions,
  xmlAnswer,
} from "../testing/__fixtures__/awslite-fake.js";
import { startCpuTimer } from "../testing/__fixtures__/cpu-time.js";
import type { EventScope } from "./composition.js";
import {
  awsliteForwarderStack,
  awsliteRecon,
  FORWARDER_RESOURCE,
  INTEGRITY_LOOKUP_NAMES,
  type LaneCheckInput,
  type LaneCheckPorts,
  MEMBER_STACK_NAME,
  RECON_RESOURCE,
  readLiveRule,
  readManagementTrail,
  runLaneChecks,
} from "./lane-checks.js";

// the hourly sweep's lane checks over a fixture estate. The lane's objects are made the way the drain makes them and
// read by the production collector; the sweep's events are normalised by the production normaliser; the forwarder rules
// are read through the real EventBridge client over a recording transport.

const A = "111122223333" as AccountId;
const B = "444455556666" as AccountId;
const HUB = A;
const REGION = "eu-west-1" as Region;
const NOW = Date.parse("2026-10-20T09:00:00.000Z");
// the hub account's other region, where the install makes no forwarder.
const OTHER = "us-east-2" as Region;
const SCOPE = { accounts: new Set([A, B]), regions: new Set([REGION, OTHER, "us-east-1"]) };
const WINDOW = { from: "2026-10-20T08:00:00.000Z", to: "2026-10-20T09:00:00.000Z" } as const;
const KEY = "events/2026/10/20/08/20261020T080000Z-0a0b0c0d-0000.ndjson.gz";

const ectx: EventContext = {
  keyed: keyedHasher(),
  handles: new HandleTable({ rng: seededRng(5) }),
  ipClass: IpClassifier.from([], [], [], [], []),
  orgAccounts: new Set([A, B]),
};

let n = 0;
interface Made {
  record: EventRecord;
  line: string;
}
function made(
  name: string,
  source: string,
  at: string,
  account: AccountId = A,
  region: Region = REGION,
  eventType?: string,
  readOnly = false,
  eventId?: string,
): Made {
  n += 1;
  const detail = {
    ...(eventType === undefined ? {} : { eventType }),
    eventVersion: "1.09",
    eventID: eventId ?? `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    eventTime: at,
    eventName: name,
    eventSource: source,
    awsRegion: region,
    readOnly,
    eventCategory: "Management",
    recipientAccountId: account,
    userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${account}:assumed-role/ops/alice`, accountId: account },
  };
  const r = normaliseCloudTrailRecord(detail, ectx);
  if (!r.ok) throw new Error(`fixture rejected: ${r.reason}`);
  const p = parseLaneMessage(
    JSON.stringify({
      version: "0",
      id: "a1b2c3d4-0000-4000-8000-000000000001",
      "detail-type": "AWS API Call via CloudTrail",
      source: `aws.${source.split(".")[0]}`,
      account,
      time: at,
      region,
      resources: [],
      detail,
    }),
    SCOPE,
  );
  if (!p.ok) throw new Error(`lane rejected: ${p.reason}`);
  return { record: r.record, line: objectLine(p.event, { queue: "lane", messageId: `m-${n}` }) };
}
const object = (lines: string[]) => gzipSync(Buffer.from(lines.join("\n"), "utf8"));

function drained(family: EventFamily): EventFamilyCoverage {
  return {
    family,
    status: "OK",
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
  };
}
const FULL: EventFamilyCoverage[] = [
  { family: "write_sample", status: "OK", names: [] },
  ...(["tamper", "alarm_path"] as const).map(drained),
];
const scopeOf = (account: AccountId, families: EventFamilyCoverage[] = FULL): EventScope => ({
  account,
  region: REGION,
  ...WINDOW,
  families,
});

interface Rules {
  [name: string]:
    | { pattern: string; state: string; targets: { Id: string; Arn: string; RoleArn?: string }[] }
    | undefined;
}
// The member account's forwarders as the template renders them, optionally altered.
function healthy(account: AccountId, recon = false, hubRecon = false): Rules {
  const out: Rules = {};
  for (const r of expectedForwarders({
    partition: "aws",
    account,
    region: REGION,
    hubRegion: REGION,
    hubAccount: HUB,
    recon,
    hubRecon,
  })) {
    out[r.name] = {
      pattern: r.eventPattern,
      state: r.state,
      targets: r.targets.map((t) => ({ Id: t.id, Arn: t.arn, ...(t.roleArn === null ? {} : { RoleArn: t.roleArn }) })),
    };
  }
  return out;
}

function eventsFake(rules: Rules) {
  const fake = new Fake((req) => {
    const op = (req.headers["x-amz-target"] ?? "").split(".").pop();
    const body = JSON.parse(req.body.toString("utf8")) as { Name?: string; Rule?: string; NamePrefix?: string };
    const name = body.Name ?? body.Rule;
    if (name === "wardensec-lane-recon-in" && !req.body.toString("utf8").includes('"EventBusName":"wardensec-trail"')) {
      return jsonAnswer({ __type: "ResourceNotFoundException", message: "wrong bus" }, 400);
    }
    if (op === "DescribeRule") {
      const r = rules[body.Name ?? ""];
      if (r === undefined) return jsonAnswer({ __type: "ResourceNotFoundException", message: "x" }, 400);
      return jsonAnswer({
        Name: body.Name,
        Arn: `arn:aws:events:${REGION}:${A}:rule/${body.Name}`,
        EventPattern: r.pattern,
        State: r.state,
      });
    }
    if (op === "ListTargetsByRule") return jsonAnswer({ Targets: rules[body.Rule ?? ""]?.targets ?? [] });
    if (op === "ListRules") {
      const names = Object.keys(rules).filter((k) => rules[k] !== undefined && k.startsWith(body.NamePrefix ?? ""));
      return jsonAnswer({
        Rules: names.map((Name) => ({ Name, Arn: `arn:aws:events:${REGION}:${A}:rule/${Name}`, State: "ENABLED" })),
      });
    }
    return jsonAnswer({ __type: "UnknownOperationException" }, 400);
  });
  return { fake, client: eventsClient(serviceOptions(fake.transport)) };
}

interface Estate {
  lane: Record<string, Uint8Array>;
  events: EventRecord[];
  rules: Record<string, Rules>;
  scopes?: EventScope[];
  /** Account-regions whose EventBridge client is unavailable. */
  noClient?: AccountId[];
  /** What each account's member stack says of ReconEnabled (true yes, false no, null not read); absent: no such port. */
  recon?: Partial<Record<AccountId, boolean | null>>;
  /** The live-event reader's receipt keys; null: the listing fails. Absent: the reader offers no listing of them. */
  receipts?: string[] | null;
}

function input(e: Estate): LaneCheckInput {
  const ports: LaneCheckPorts = {
    lane: {
      list: (prefix) => Promise.resolve(Object.keys(e.lane).filter((k) => k.startsWith(prefix))),
      get: (key) => Promise.resolve(e.lane[key] as Uint8Array),
      ...(e.receipts === undefined
        ? {}
        : {
            oldest: (prefix: string) =>
              e.receipts === null || e.receipts === undefined
                ? Promise.reject(new Error("listing failed"))
                : Promise.resolve(e.receipts.filter((k) => k.startsWith(prefix)).sort()),
          }),
    },
    events: (account) =>
      Promise.resolve(e.noClient?.includes(account) === true ? null : eventsFake(e.rules[account] ?? {}).client),
    trail: () =>
      Promise.resolve({
        lookupAll: () => Promise.resolve({ outcome: "read" as const, events: [] }),
      } as never),
    ...(e.recon === undefined ? {} : { recon: (account: AccountId) => Promise.resolve(e.recon?.[account] ?? null) }),
  };
  return {
    clock: new FakeClock(NOW),
    log: createObsLogger({ level: "silent" }),
    run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN" as RunId,
    signal: new AbortController().signal,
    hub: { account: HUB, region: REGION },
    partition: "aws",
    scopes: [
      { account: A, region: REGION },
      { account: B, region: REGION },
    ],
    events: e.events,
    eventScopes: e.scopes ?? [scopeOf(A), scopeOf(B)],
    ports,
  };
}

describe("selected management-read scope", () => {
  const read = made(
    "ListSecrets",
    "secretsmanager.amazonaws.com",
    "2026-10-20T08:10:00Z",
    A,
    REGION,
    "AwsApiCall",
    true,
  );
  const dest = expectedReconDestination({ partition: "aws", hubAccount: A, hubRegion: REGION });
  const trail = {
    trail_arn: `arn:aws:cloudtrail:${REGION}:${A}:trail/test`,
    home_region: REGION,
    is_multi_region: true,
    is_organization_trail: false,
    log_file_validation: true,
    log_group_arn: null,
    kms_key_id: null,
    s3_bucket: "test-trail-bucket",
    is_logging: true,
    latest_delivery_time: null,
    latest_cwlogs_delivery_time: null,
    has_event_selectors: true,
    read_management: true,
  };
  const source = (withDestination: boolean, withSource = true, oldState = false) => ({
    ...healthy(A, false, withSource),
    ...(withDestination
      ? {
          [dest.name]: {
            pattern: dest.eventPattern,
            state: oldState ? "ENABLED" : dest.state,
            targets: dest.targets.map((t) => ({ Id: t.id, Arn: t.arn })),
          },
        }
      : {}),
  });
  const check = async (options: {
    trail: boolean;
    destination: boolean;
    observed: boolean;
    source?: boolean;
    oldState?: boolean;
    partial?: boolean;
  }) => {
    const result = await runLaneChecks({
      ...input({
        lane: {
          ...(options.observed ? { [KEY]: object([read.line, read.line]) } : {}),
          ...(options.partial ? { [KEY.replace("-0000.", "-0001.")]: Buffer.from("unreadable gzip") } : {}),
        },
        events: [read.record],
        rules: { [A]: source(options.destination, options.source, options.oldState), [B]: healthy(B) },
        recon: { [A]: true, [B]: false },
      }),
      trails: options.trail ? { [A]: { [trail.trail_arn]: trail } } : {},
    });
    return result.readManagement;
  };

  it("reports one normalized receipt for the selected hub route and explicitly identifies opted-out scope", async () => {
    expect(read.record).toMatchObject({ read_only: true, event_name: "ListSecrets" });
    const rows = await check({ trail: true, destination: true, observed: true });
    expect(rows).toMatchObject([
      {
        account: A,
        region: REGION,
        selection: "selected",
        trail: "configured",
        source: "configured",
        destination: "configured",
        lane_complete: true,
        observed: [{ action: "secretsmanager.amazonaws.com:ListSecrets", count: 1 }],
      },
      { account: B, region: REGION, selection: "off", observed: [] },
    ]);
  });

  it("keeps exact action receipts from a partial lane without elevating the scope", async () => {
    const rows = await check({ trail: true, destination: true, observed: true, partial: true });
    expect(rows?.[0]).toMatchObject({
      lane_complete: false,
      observed: [{ action: "secretsmanager.amazonaws.com:ListSecrets", count: 1 }],
    });
    expect(rows?.[1]?.observed).toEqual([]);
  });

  it("uses the global source region even though the lane queue is in the hub region", async () => {
    const global = "us-east-1" as Region;
    const iam = made("ListRoles", "iam.amazonaws.com", "2026-10-20T08:10:00Z", B, global, "AwsApiCall", true);
    const result = await runLaneChecks({
      ...input({
        lane: { [KEY]: object([iam.line]) },
        events: [iam.record],
        rules: { [A]: source(true), [B]: healthy(B, true) },
        recon: { [A]: false, [B]: true },
      }),
      scopes: [{ account: B, region: global }],
      trails: { [B]: { test: { ...trail, includes_global_service_events: true } } },
    });
    expect(result.readManagement).toMatchObject([
      {
        account: B,
        region: global,
        trail: "configured",
        observed: [{ action: "iam.amazonaws.com:ListRoles", count: 1 }],
      },
    ]);
  });

  it("reads the same-account global rule and keeps STS receipts in their emitting Regions", async () => {
    const global = "us-east-1" as Region;
    const eventId = "a0000000-0000-4000-8000-000000000001";
    const regional = made(
      "GetCallerIdentity",
      "sts.amazonaws.com",
      "2026-10-20T08:10:00Z",
      A,
      REGION,
      "AwsApiCall",
      true,
      eventId,
    );
    const eastern = made(
      "GetCallerIdentity",
      "sts.amazonaws.com",
      "2026-10-20T08:11:00Z",
      A,
      global,
      "AwsApiCall",
      true,
      eventId,
    );
    const expected = expectedHubGlobalRecon({ partition: "aws", hubAccount: A, hubRegion: REGION }, global);
    const globalEvents = eventsFake({
      [expected.name]: {
        pattern: expected.eventPattern,
        state: expected.state,
        targets: expected.targets.map((t) => ({ Id: t.id, Arn: t.arn, RoleArn: t.roleArn ?? "" })),
      },
    }).client;
    const base = input({
      lane: { [KEY]: object([regional.line, eastern.line, eastern.line]) },
      events: [],
      rules: { [A]: source(true) },
      recon: { [A]: true },
    });
    const result = await runLaneChecks({
      ...base,
      scopes: [
        { account: A, region: REGION },
        { account: A, region: global },
      ],
      ports: {
        ...base.ports,
        events: (account, at) => (at === global ? Promise.resolve(globalEvents) : base.ports.events(account, at)),
      },
      trails: { [A]: { test: { ...trail, includes_global_service_events: true } } },
    });
    expect(result.readManagement).toMatchObject(
      [REGION, global].map((region) => ({
        account: A,
        region,
        selection: "selected",
        source: "configured",
        observed: [{ action: "sts.amazonaws.com:GetCallerIdentity", count: 1 }],
      })),
    );
  });

  it("holds the hub account global region until it has its own enrolled forwarder", async () => {
    const global = "us-east-1" as Region;
    const base = input({ lane: {}, events: [], rules: { [A]: source(true) } });
    const result = await runLaneChecks({
      ...base,
      scopes: [
        { account: A, region: REGION },
        { account: A, region: global },
      ],
      ports: { ...base.ports, recon: async (_account, region) => region === REGION },
      trails: { [A]: { test: trail } },
    });
    expect(result.readManagement?.find((r) => r.region === global)).toMatchObject({
      selection: "unenrolled",
      source: "missing",
      observed: [],
    });
  });

  it.each([
    [{ trail: true, destination: false, observed: false }, { destination: "missing" }],
    [{ trail: true, destination: true, observed: false, oldState: true }, { destination: "different" }],
    [{ trail: true, destination: true, observed: false, source: false }, { source: "missing" }],
    [
      { trail: false, destination: true, observed: true },
      { trail: "unknown", observed: [{ action: "secretsmanager.amazonaws.com:ListSecrets", count: 1 }] },
    ],
    [{ trail: true, destination: true, observed: false }, { observed: [] }],
  ])("keeps configuration and observed action independent (%j)", async (options, expected) => {
    expect((await check(options))?.[0]).toMatchObject(expected);
  });
});

describe("organization trail shadow readback", () => {
  const arn = `arn:aws:cloudtrail:${OTHER}:${A}:trail/org`;
  it.each(["configured", "denied", "unknown", "absent"] as const)(
    "reads the discovered ARN at its home as the member (%s)",
    async (expected) => {
      const calls: string[] = [];
      const port = {
        trail: (account: AccountId, region: Region) => {
          calls.push(`${account}|${region}`);
          return Promise.resolve({
            describeTrails: (arns: unknown, shadows: boolean) => {
              expect(arns).toBeNull();
              expect(shadows).toBe(true);
              return Promise.resolve([
                { trailArn: arn, homeRegion: OTHER, isMultiRegionTrail: true, isOrganizationTrail: true },
              ]);
            },
            getTrailStatus: (id: string) => {
              expect(id).toBe(arn);
              expect(region).toBe(OTHER);
              return Promise.resolve({ isLogging: expected !== "absent" });
            },
            getEventSelectors: (id: string) => {
              expect(id).toBe(arn);
              expect(region).toBe(OTHER);
              if (expected === "denied")
                return Promise.reject(
                  new AwsError("cloudtrail", "GetEventSelectors", "denied", 403, "AccessDeniedException", null),
                );
              return Promise.resolve({
                eventSelectors: [
                  { readWriteType: "All", includeManagementEvents: true, excludeManagementEventSources: [] },
                ],
                advancedEventSelectors: [],
              });
            },
          } as unknown as CloudTrailClient);
        },
      };
      const enrolled = new Set([`${B}|${REGION}`, ...(expected === "unknown" ? [] : [`${B}|${OTHER}`])]);
      expect(await readManagementTrail(port, { account: B, region: REGION }, enrolled, new Map())).toBe(expected);
      expect(calls).toEqual([`${B}|${REGION}`, ...(expected === "unknown" ? [] : [`${B}|${OTHER}`])]);
    },
  );
});

const codes = (r: { signals: { code: string }[] }) => r.signals.map((s) => s.code);

describe("the sweep's lane checks", () => {
  const stop = made("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z");
  const write = made("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:20:00Z", B);
  const healthyRules = { [A]: healthy(A), [B]: healthy(B) };

  it("raises nothing when every sampled and integrity event is in the lane and every forwarder is as rendered", async () => {
    const r = await runLaneChecks(
      input({
        lane: { [KEY]: object([stop.line, write.line]) },
        events: [stop.record, write.record],
        rules: healthyRules,
      }),
    );
    expect(r.signals).toEqual([]);
    expect(r.receipts.map((x) => [x.code, x.status])).toEqual([
      ["LANE_GAP", "complete"],
      ["FORWARDER_TAMPERED", "complete"],
    ]);
  });

  it("samples a burst of 100k writes in one scope in bounded time: the builder is linear", async () => {
    const burst = Array.from({ length: 100_000 }, (_, i) => ({
      ...write.record,
      tid: `${write.record.tid.slice(0, 2)}${String(i).padStart(12, "0")}`,
    }));
    const elapsedCpuMs = startCpuTimer();
    const r = await runLaneChecks(
      input({ lane: { [KEY]: object([stop.line, write.line]) }, events: [stop.record, ...burst], rules: healthyRules }),
    );
    expect(elapsedCpuMs()).toBeLessThan(5_000);
    expect(r.receipts.map((x) => x.code)).toContain("LANE_GAP");
  });

  it("a selective blind (a sampled event present in Event history, absent from the lane) raises LANE_GAP for that scope", async () => {
    const r = await runLaneChecks(
      input({ lane: { [KEY]: object([stop.line]) }, events: [stop.record, write.record], rules: healthyRules }),
    );
    expect(r.signals).toEqual([
      expect.objectContaining({
        code: "LANE_GAP",
        account: B,
        region: REGION,
        subject: "write_events_missing",
        facts: { sample_missing: 1, integrity_missing: 0 },
      }),
    ]);
  });

  it("does not clear a missed regional delivery using the same event ID from another Region", async () => {
    const otherRegion = "us-east-1" as Region;
    const otherWrite = { ...write.record, region: otherRegion };
    const result = await runLaneChecks({
      ...input({
        lane: { [KEY]: object([write.line]) },
        events: [write.record, otherWrite],
        rules: healthyRules,
      }),
      scopes: [
        { account: B, region: REGION },
        { account: B, region: otherRegion },
      ],
      eventScopes: [scopeOf(B), { ...scopeOf(B), region: otherRegion }],
    });
    expect(result.signals).toMatchObject([
      { code: "LANE_GAP", account: B, region: otherRegion, facts: { sample_missing: 1 } },
    ]);
  });

  it("leaves route delivery unknown when a persisted event has no valid emitting Region", async () => {
    const unscoped = write.line.replace(`"region":"${REGION}"`, '"region":"unread"');
    expect(unscoped).not.toBe(write.line);
    const result = await runLaneChecks(
      input({ lane: { [KEY]: object([unscoped]) }, events: [write.record], rules: healthyRules }),
    );
    expect(result.signals).toEqual([]);
    expect(result.receipts[0]).toMatchObject({ code: "LANE_GAP", status: "partial" });
  });

  it("an integrity verb in Event history that the lane never persisted is the gap that names the integrity read", async () => {
    const r = await runLaneChecks(
      input({ lane: { [KEY]: object([write.line]) }, events: [stop.record, write.record], rules: healthyRules }),
    );
    expect(r.signals).toEqual([
      expect.objectContaining({ code: "LANE_GAP", account: A, subject: "integrity_events_missing" }),
    ]);
  });

  it("claims no gap when the lane's objects could not be read whole, and says so", async () => {
    const e: Estate = {
      lane: { [KEY]: object([stop.line]) },
      events: [stop.record, write.record],
      rules: healthyRules,
    };
    const i = input(e);
    const broken = {
      ...i,
      ports: { ...i.ports, lane: { ...i.ports.lane, get: () => Promise.reject(new Error("x")) } },
    };
    const r = await runLaneChecks(broken);
    expect(codes(r)).toEqual([]);
    expect(r.receipts[0]).toMatchObject({ code: "LANE_GAP", status: "partial" });
  });

  it("does not owe the lane an event the forwarders never carry, or one newer than the delivery horizon", async () => {
    const noise = made("UpdateInstanceInformation", "ssm.amazonaws.com", "2026-10-20T08:20:00Z");
    const fresh = made("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:55:00Z");
    const r = await runLaneChecks(
      input({
        lane: { [KEY]: object([stop.line]) },
        events: [stop.record, noise.record, fresh.record],
        rules: healthyRules,
      }),
    );
    expect(r.signals).toEqual([]);
  });

  // CloudTrail's service events reach EventBridge under their own detail-type, which no forwarder matches.
  describe("owes the reader only the event types the forwarders carry", () => {
    const at = (m: number) => `2026-10-20T08:${String(m).padStart(2, "0")}:00Z`;
    const call = made("RunInstances", "ec2.amazonaws.com", at(11), A, REGION, "AwsApiCall");
    const attach = made(
      "NetworkInterfaceAttachmentCompleted",
      "ec2.amazonaws.com",
      at(12),
      A,
      REGION,
      "AwsServiceEvent",
    );
    const login = made("login_POST", "signin.amazonaws.com", at(13), A, REGION, "AwsServiceEvent");
    const token = made("Token_POST", "signin.amazonaws.com", at(14), A, REGION, "AwsServiceEvent");
    const signIn = made("ConsoleLogin", "signin.amazonaws.com", at(15), A, REGION, "AwsConsoleSignIn");
    const untyped = made("CreateTags", "ec2.amazonaws.com", at(16), A);
    const held = [stop, call, signIn, untyped, write];
    const services = [attach, login, token];
    const run = (lane: Made[]) =>
      runLaneChecks(
        input({
          lane: { [KEY]: object(lane.map((m) => m.line)) },
          events: [...held, ...services].map((m) => m.record),
          rules: healthyRules,
        }),
      );

    it("service events among the sampled writes are owed nothing: no signal, and the receipt is complete", async () => {
      const r = await run(held);
      expect(r.signals).toEqual([]);
      expect(r.receipts[0]).toEqual({ code: "LANE_GAP", status: "complete", sentence: null });
    });

    it.each([
      ["an API call", call],
      ["a console sign-in", signIn],
      ["a record that names no type", untyped],
    ])("%s the reader never kept is still a gap", async (_, missing) => {
      const r = await run(held.filter((m) => m !== missing));
      expect(r.signals).toEqual([
        expect.objectContaining({
          code: "LANE_GAP",
          account: A,
          subject: "write_events_missing",
          facts: { sample_missing: 1, integrity_missing: 0 },
        }),
      ]);
    });
  });

  describe("owes the reader only what came after its first cycle", () => {
    const receipt = (stamp: string) =>
      `lane/receipts/${stamp.slice(0, 4)}/${stamp.slice(4, 6)}/${stamp.slice(6, 8)}/${stamp.slice(9, 11)}/${stamp}-0a0b0c0d.json`;

    it("defers only the first missing cycle, with a bounded receipt that never declares a pass", async () => {
      const check = async (firstScanStarted?: number, lastReceiptEnded: number | null = null, starting = false) => {
        const r = await runLaneChecks({
          ...input({ lane: {}, events: [], rules: healthyRules, receipts: [] }),
          ...(firstScanStarted === undefined ? {} : { firstScanStarted }),
          health: async () => ({
            oldestAgeS: { lane: 2969, priority: 0 },
            receiptsRead: true,
            lastReceiptEnded,
            starting,
          }),
        });
        return {
          signal: r.signals.find((s) => s.code === "LANE_STALLED")?.subject,
          receipt: r.receipts.find((v) => v.code === "LANE_STALLED"),
        };
      };
      expect(await check(NOW - 60_000)).toMatchObject({
        signal: undefined,
        receipt: { status: "partial", sentence: expect.stringContaining("starting") },
      });
      expect(await check(undefined, NOW - 60_000, true)).toMatchObject({
        signal: undefined,
        receipt: { status: "partial" },
      });
      for (const start of [undefined, NOW - 15 * 60_000, NOW + 1])
        expect((await check(start)).signal).toBe("no_recent_receipt");
      expect((await check(NOW, NOW - 60_000)).signal).toBe("queue_backlog");
      expect((await check(NOW, NOW - 16 * 60_000)).signal).toBe("no_recent_receipt");
    });

    it("a reader that began after both events is owed neither, and the receipt names the span", async () => {
      const r = await runLaneChecks(
        input({
          lane: {},
          events: [stop.record, write.record],
          rules: healthyRules,
          receipts: [receipt("20261020T083000Z"), receipt("20261020T083100Z")],
        }),
      );
      expect(codes(r)).toEqual([]);
      expect(r.receipts[0]).toEqual({
        code: "LANE_GAP",
        status: "partial",
        sentence:
          "Live watching began at 08:30 UTC on 2026-10-20: of the events Warden checked in Event history, the 2 from before then are not counted as missing, because the live-event reader was not yet running.",
      });
    });

    it("a write after the reader began that it never kept is still a gap; the one before is not counted", async () => {
      const r = await runLaneChecks(
        input({
          lane: {},
          events: [stop.record, write.record],
          rules: healthyRules,
          // A key off the receipt grammar is not a receipt and moves nothing.
          receipts: ["lane/receipts/0000-not-a-cycle.json", receipt("20261020T081500Z")],
        }),
      );
      expect(r.signals).toEqual([
        expect.objectContaining({ code: "LANE_GAP", account: B, facts: { sample_missing: 1, integrity_missing: 0 } }),
      ]);
    });

    it("the oldest receipt sets the start: a newer one cannot move it later", async () => {
      const r = await runLaneChecks(
        input({
          lane: {},
          events: [stop.record, write.record],
          rules: healthyRules,
          receipts: [receipt("20261020T083000Z"), receipt("20261020T060000Z")],
        }),
      );
      expect(r.signals.map((s) => s.account).sort()).toEqual([A, B]);
      expect(r.receipts[0]).toEqual({ code: "LANE_GAP", status: "complete", sentence: null });
    });

    it("no receipt, a listing that failed, or a key whose hour and cycle disagree, owes the whole window", async () => {
      const misfiled = "lane/receipts/2026/10/20/00/20261020T083000Z-0a0b0c0d.json";
      // A first listing page of keys that are not receipts sets no start either.
      const foreign = Array.from(
        { length: 1000 },
        (_, i) => `lane/receipts/0000/notes-${String(i).padStart(4, "0")}.json`,
      );
      for (const receipts of [[], null, [misfiled], foreign]) {
        const r = await runLaneChecks(
          input({ lane: {}, events: [stop.record, write.record], rules: healthyRules, receipts }),
        );
        expect(r.signals.map((s) => s.account).sort()).toEqual([A, B]);
      }
    });
  });

  it("a first receipt dated after the check owes the whole window, as no receipt does", async () => {
    const r = await runLaneChecks(
      input({
        lane: {},
        events: [stop.record, write.record],
        rules: healthyRules,
        receipts: ["lane/receipts/2026/10/20/09/20261020T090500Z-0a0b0c0d.json"],
      }),
    );
    expect(r.signals.map((s) => s.account).sort()).toEqual([A, B]);
    expect(r.receipts[0]?.sentence ?? "").not.toContain("Live watching began");
  });

  it("an account-region whose sample was not read whole leaves the receipt partial", async () => {
    const r = await runLaneChecks(
      input({
        lane: { [KEY]: object([stop.line, write.line]) },
        events: [stop.record, write.record],
        rules: healthyRules,
        scopes: [scopeOf(A, FULL.slice(1)), scopeOf(B)],
      }),
    );
    expect(r.receipts[0]).toMatchObject({ code: "LANE_GAP", status: "partial" });
  });

  it("a dropped forwarder target raises FORWARDER_TAMPERED within one sweep", async () => {
    const rules = { [A]: healthy(A), [B]: healthy(B) };
    const trail = rules[B]?.["wardensec-trail"];
    if (trail !== undefined) trail.targets = [];
    const r = await runLaneChecks(
      input({ lane: { [KEY]: object([stop.line, write.line]) }, events: [stop.record, write.record], rules }),
    );
    expect(r.signals).toEqual([
      expect.objectContaining({
        code: "FORWARDER_TAMPERED",
        account: B,
        region: REGION,
        facts: expect.objectContaining({ drift_target: true, rules_drifted: 1 }),
      }),
    ]);
  });

  it("a disabled rule, an edited pattern and a rule that should not be there are tampering, a missing one too", async () => {
    const rules = { [A]: healthy(A), [B]: healthy(B) };
    const a = rules[A];
    if (a !== undefined) {
      const ecr = a["wardensec-trail-ecr"];
      if (ecr !== undefined) ecr.state = "DISABLED";
      delete a["wardensec-trail-integrity"];
      a["wardensec-trail-extra"] = { pattern: "{}", state: "ENABLED", targets: [] };
    }
    const r = await runLaneChecks(
      input({ lane: { [KEY]: object([stop.line, write.line]) }, events: [stop.record, write.record], rules }),
    );
    const tamper = r.signals.find((s) => s.code === "FORWARDER_TAMPERED");
    expect(tamper).toMatchObject({
      account: A,
      facts: expect.objectContaining({ drift_state: true, drift_missing: true, drift_unexpected: true }),
    });
  });

  it("compares the recon rule whole where the account has one, and does not owe it where it has none", async () => {
    const withRecon = { [A]: healthy(A, true), [B]: healthy(B) };
    const ok = await runLaneChecks(
      input({
        lane: { [KEY]: object([stop.line, write.line]) },
        events: [stop.record, write.record],
        rules: withRecon,
      }),
    );
    expect(ok.signals).toEqual([]);
    const recon = withRecon[A]?.["wardensec-trail-recon"];
    if (recon !== undefined) recon.pattern = "{}";
    const edited = await runLaneChecks(
      input({
        lane: { [KEY]: object([stop.line, write.line]) },
        events: [stop.record, write.record],
        rules: withRecon,
      }),
    );
    expect(edited.signals).toEqual([expect.objectContaining({ code: "FORWARDER_TAMPERED", account: A })]);
  });

  // (wiring audit 2 A14): the member stack's ReconEnabled says whether the recon rule is owed, so deleting it is seen;
  // before, a missing recon rule read as an account that never asked for one.
  describe("the recon rule is owed where the member stack says ReconEnabled yes", () => {
    const base = (rules: Record<string, Rules>, recon: Estate["recon"]) =>
      input({ lane: { [KEY]: object([stop.line, write.line]) }, events: [stop.record, write.record], rules, recon });

    it("raises FORWARDER_TAMPERED for a deleted recon rule on an account that asked for it", async () => {
      const r = await runLaneChecks(base({ [A]: healthy(A), [B]: healthy(B) }, { [A]: true, [B]: false }));
      expect(r.signals).toEqual([expect.objectContaining({ code: "FORWARDER_TAMPERED", account: A })]);
      expect(r.receipts.at(-1)).toMatchObject({ code: "FORWARDER_TAMPERED", status: "complete" });
    });

    it("stays quiet where ReconEnabled is no and there is no recon rule, and where the rule is there and as rendered", async () => {
      const none = await runLaneChecks(base({ [A]: healthy(A), [B]: healthy(B) }, { [A]: false, [B]: false }));
      expect(none.signals).toEqual([]);
      expect(none.receipts.at(-1)).toMatchObject({ code: "FORWARDER_TAMPERED", status: "complete" });
      const there = await runLaneChecks(base({ [A]: healthy(A, true), [B]: healthy(B) }, { [A]: true, [B]: false }));
      expect(there.signals).toEqual([]);
    });

    it("compares a recon rule that is there whole even when the stack says no", async () => {
      const rules = { [A]: healthy(A, true), [B]: healthy(B) };
      const recon = rules[A]?.["wardensec-trail-recon"];
      if (recon !== undefined) recon.state = "DISABLED";
      const r = await runLaneChecks(base(rules, { [A]: false, [B]: false }));
      expect(r.signals).toEqual([expect.objectContaining({ code: "FORWARDER_TAMPERED", account: A })]);
    });

    it("says partial, never clean and never tampered, when the parameter could not be read and no rule is there", async () => {
      const r = await runLaneChecks(base({ [A]: healthy(A), [B]: healthy(B) }, { [A]: null, [B]: false }));
      expect(r.signals).toEqual([]);
      const receipt = r.receipts.at(-1);
      expect(receipt).toMatchObject({ code: "FORWARDER_TAMPERED", status: "partial" });
      expect(receipt?.sentence).toContain("1 account-region");
    });

    it("keeps the earlier reading where no port is wired", async () => {
      const r = await runLaneChecks(
        input({
          lane: { [KEY]: object([stop.line, write.line]) },
          events: [stop.record, write.record],
          rules: { [A]: healthy(A), [B]: healthy(B) },
        }),
      );
      expect(r.signals).toEqual([]);
      expect(r.receipts.at(-1)).toMatchObject({ code: "FORWARDER_TAMPERED", status: "complete" });
    });
  });

  it("an account whose forwarders could not be read is partial, never tampered and never clean", async () => {
    const r = await runLaneChecks(
      input({
        lane: { [KEY]: object([stop.line, write.line]) },
        events: [stop.record, write.record],
        rules: healthyRules,
        noClient: [B],
      }),
    );
    expect(codes(r)).toEqual([]);
    expect(r.receipts.at(-1)).toMatchObject({ code: "FORWARDER_TAMPERED", status: "partial" });
  });

  it("reads a rule that does not exist as absent, and any other error as unread", async () => {
    const { client } = eventsFake({});
    expect(await readLiveRule(client, "wardensec-trail")).toBeNull();
    const denied = eventsClient(
      serviceOptions(new Fake(() => jsonAnswer({ __type: "AccessDeniedException" }, 400)).transport),
    );
    await expect(readLiveRule(denied, "wardensec-trail")).rejects.toBeDefined();
  });

  it("looks up whole only the integrity verbs no event family reads", () => {
    expect(INTEGRITY_LOOKUP_NAMES).toEqual(["PutTargets"]);
    expect(INTEGRITY_NAMES).toContain("PutTargets");
  });
});

describe("the recon port over CloudFormation", () => {
  const xml = (inner: string) =>
    `<ListStackResourcesResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><ListStackResourcesResult><StackResourceSummaries>${inner}</StackResourceSummaries></ListStackResourcesResult><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></ListStackResourcesResponse>`;
  const res = (logical: string, status = "CREATE_COMPLETE") =>
    `<member><LogicalResourceId>${logical}</LogicalResourceId><PhysicalResourceId>wardensec-${logical}</PhysicalResourceId><ResourceType>AWS::Events::Rule</ResourceType><ResourceStatus>${status}</ResourceStatus></member>`;
  const refusal = (status: number, code: string) =>
    answer(
      status,
      `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
      { "content-type": "text/xml" },
    );
  const port = (handler: ConstructorParameters<typeof Fake>[0], creds: typeof CREDS | null = CREDS) => {
    const fake = new Fake(handler);
    const read = awsliteRecon(() => Promise.resolve(creds), { transport: fake.transport, now: () => AT });
    return { fake, read };
  };

  it("names the member stack the setup deploys and the recon rule's logical id in its template", () => {
    expect(MEMBER_STACK_NAME).toBe(MEMBER_STACK);
    const template = readFileSync(new URL("../../infra/cloudformation/wardensec-member.yaml", import.meta.url), "utf8");
    expect(template).toMatch(
      new RegExp(`\\n  ${RECON_RESOURCE}:\\n    Type: AWS::Events::Rule\\n    Condition: ReconMemberHere\\n`),
    );
  });

  it("is true where the member stack carries the recon rule, and asks only about that stack in that account-region", async () => {
    const yes = port(() => xmlAnswer(xml(res("TrailMain") + res("TrailRecon"))));
    expect(await yes.read(A, REGION)).toBe(true);
    expect(yes.fake.requests).toHaveLength(1);
    expect(yes.fake.requests[0]?.host).toBe(`cloudformation.${REGION}.amazonaws.com`);
    expect(yes.fake.form(0).get("Action")).toBe("ListStackResources");
    expect(yes.fake.form(0).get("StackName")).toBe("wardensec-member");
    expect(await port(() => xmlAnswer(xml(res("TrailMain")))).read(A, REGION)).toBe(false);
  });

  it("resolves the regional member StackSet instance before reading its selection", async () => {
    const name = "StackSet-wardensec-member-2f1c5a80-0000-4000-8000-000000000001";
    const arn = `arn:aws:cloudformation:${REGION}:${B}:stack/${name}/2f1c5a80-0000-4000-8000-000000000002`;
    const fake = new Fake((_req, n) => {
      if (n === 0) return refusal(400, "ValidationError");
      if (n === 1)
        return xmlAnswer(
          `<ListStacksResponse><ListStacksResult><StackSummaries><member><StackId>${arn}</StackId><StackName>${name}</StackName><StackStatus>CREATE_COMPLETE</StackStatus></member></StackSummaries></ListStacksResult><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></ListStacksResponse>`,
        );
      return xmlAnswer(xml(res("TrailRecon")));
    });
    const read = awsliteRecon(
      () => Promise.resolve(CREDS),
      { transport: fake.transport, now: () => AT },
      { account: A, region: REGION },
    );
    expect(await read(B, REGION)).toBe(true);
    expect(fake.form(1).get("Action")).toBe("ListStacks");
    expect(fake.form(2).get("StackName")).toBe(arn);
  });

  it("reads the A07 stack in the actual global Region and skips other same-account Regions", async () => {
    const fake = new Fake(() => xmlAnswer(xml(res("HubTrailGlobalRecon"))));
    const read = awsliteRecon(
      () => Promise.resolve(CREDS),
      { transport: fake.transport, now: () => AT },
      { account: A, region: REGION },
    );
    expect(await read(A, "us-east-1" as Region)).toBe(true);
    expect(await read(A, OTHER)).toBe(false);
    expect(fake.requests).toHaveLength(1);
    expect(fake.requests[0]?.host).toBe("cloudformation.us-east-1.amazonaws.com");
    expect(fake.form(0).get("StackName")).toBe("wardensec-hub-global");
  });

  it("does not owe a rule on its way out, nor on an account with no member stack", async () => {
    expect(await port(() => xmlAnswer(xml(res("TrailRecon", "DELETE_IN_PROGRESS")))).read(A, REGION)).toBe(false);
    expect(await port(() => refusal(400, "ValidationError")).read(A, REGION)).toBe(false);
  });

  it("is null for a refusal, a listing that never ends and no session, and asks nothing without one", async () => {
    expect(await port(() => refusal(403, "AccessDenied")).read(A, REGION)).toBeNull();
    const endless = port((_r, n) =>
      xmlAnswer(
        xml(res(`R${n}`).concat("").replace("</StackResourceSummaries>", "")).replace(
          "</StackResourceSummaries>",
          `</StackResourceSummaries><NextToken>p${n + 1}</NextToken>`,
        ),
      ),
    );
    expect(await endless.read(A, REGION)).toBeNull();
    const none = port(() => xmlAnswer(xml(res("TrailRecon"))), null);
    expect(await none.read(A, REGION)).toBeNull();
    expect(none.fake.requests).toEqual([]);
  });
});

describe("a member region the organization's stack does not reach", () => {
  const near = made("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:20:00Z", B, REGION);
  const away = made("PutBucketPolicy", "s3.amazonaws.com", "2026-10-20T08:25:00Z", B, OTHER);
  const at = (region: Region): EventScope => ({ account: B, region, ...WINDOW, families: FULL });
  const run = (o: { region?: Region; stack?: boolean | null; rules?: Rules; wired?: false }) => {
    const region = o.region ?? OTHER;
    const base = input({ lane: { [KEY]: object([near.line]) }, events: [near.record, away.record], rules: {} });
    return runLaneChecks({
      ...base,
      scopes: [
        { account: B, region: REGION },
        { account: B, region },
      ],
      eventScopes: [at(REGION), at(region)],
      ports: {
        ...base.ports,
        events: (_account, r) => Promise.resolve(eventsFake(r === REGION ? healthy(B) : (o.rules ?? {})).client),
        ...(o.wired === false ? {} : { forwarderStack: () => Promise.resolve(o.stack ?? null) }),
      },
    });
  };
  const receipt = (r: Awaited<ReturnType<typeof run>>, code: string) => r.receipts.find((x) => x.code === code);

  it("is named as not watched live, and is neither tampered with nor missing events", async () => {
    const r = await run({ stack: false });
    expect(r.signals).toEqual([]);
    expect(receipt(r, "FORWARDER_TAMPERED")).toEqual({
      code: "FORWARDER_TAMPERED",
      status: "complete",
      sentence: null,
    });
    expect(receipt(r, "LANE_GAP")?.status).toBe("partial");
    expect(receipt(r, "LANE_GAP")?.sentence).toContain(
      `in 1 member account in ${OTHER}, so writes there are not watched`,
    );
    // A Region already named there can also have lost its stack to a failure the rollout tolerated.
    expect(receipt(r, "LANE_GAP")?.sentence).toContain("MemberRegions");
    expect(receipt(r, "LANE_GAP")?.sentence).toContain("FailedMemberStacks");
    expect(receipt(r, "LANE_GAP")?.sentence).not.toContain("hub account");
  });

  it("is still tampering where its stack makes the forwarder and the rules are gone", async () => {
    const r = await run({ stack: true });
    expect(r.signals.map((s) => [s.code, s.region])).toEqual([
      ["LANE_GAP", OTHER],
      ["FORWARDER_TAMPERED", OTHER],
    ]);
  });

  it("is still tampering where one trail rule is left, whatever the stack says", async () => {
    const r = await run({
      stack: false,
      rules: { "wardensec-trail-extra": { pattern: "{}", state: "ENABLED", targets: [] } },
    });
    expect(r.signals.some((s) => s.code === "FORWARDER_TAMPERED" && s.region === OTHER)).toBe(true);
  });

  it("is owed in the global region, which the stack always reaches", async () => {
    const r = await run({ region: "us-east-1" as Region, stack: false });
    expect(r.signals.filter((x) => x.code === "FORWARDER_TAMPERED").map((x) => [x.account, x.region])).toEqual([
      [B, "us-east-1"],
    ]);
  });

  it("is unread, not vouched for and not accused, where the stack could not be read", async () => {
    const r = await run({ stack: null });
    expect(r.signals.filter((s) => s.code === "FORWARDER_TAMPERED")).toEqual([]);
    expect(receipt(r, "FORWARDER_TAMPERED")).toMatchObject({
      status: "partial",
      sentence: expect.stringContaining("the member stack of 1 account-region with no forwarder rule (CloudFormation)"),
    });
  });

  it("stays tampering when no stack read is offered", async () => {
    const r = await run({ wired: false });
    expect(r.signals.some((s) => s.code === "FORWARDER_TAMPERED" && s.region === OTHER)).toBe(true);
  });

  it("reads the forwarder's rule in the StackSet's own stack, by its id in the member template", async () => {
    const template = readFileSync(new URL("../../infra/cloudformation/wardensec-member.yaml", import.meta.url), "utf8");
    expect(template).toMatch(new RegExp(`\\n  ${FORWARDER_RESOURCE}:\\n    Type: AWS::Events::Rule\\n`));
    const name = "StackSet-wardensec-member-2f1c5a80-0000-4000-8000-000000000001";
    const arn = `arn:aws:cloudformation:${OTHER}:${B}:stack/${name}/2f1c5a80-0000-4000-8000-000000000002`;
    const xml = (op: string, body: string) =>
      xmlAnswer(
        `<${op}Response><${op}Result>${body}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`,
      );
    const read = (stacks: string, status = "CREATE_COMPLETE") => {
      const fake = new Fake((_req, n) =>
        n === 0
          ? answer(
              400,
              `<ErrorResponse><Error><Type>Sender</Type><Code>ValidationError</Code></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
              { "content-type": "text/xml" },
            )
          : n === 1
            ? xml("ListStacks", `<StackSummaries>${stacks}</StackSummaries>`)
            : xml(
                "ListStackResources",
                `<StackResourceSummaries><member><LogicalResourceId>${FORWARDER_RESOURCE}</LogicalResourceId><PhysicalResourceId>wardensec-trail</PhysicalResourceId><ResourceType>AWS::Events::Rule</ResourceType><ResourceStatus>${status}</ResourceStatus></member></StackResourceSummaries>`,
              ),
      );
      return awsliteForwarderStack(() => Promise.resolve(CREDS), { transport: fake.transport, now: () => AT })(
        B,
        OTHER,
      );
    };
    const instance = `<member><StackId>${arn}</StackId><StackName>${name}</StackName><StackStatus>CREATE_COMPLETE</StackStatus></member>`;
    expect(await read(instance)).toBe(true);
    expect(await read(instance, "DELETE_COMPLETE")).toBe(false);
    expect(await read("")).toBe(false);
    expect(await awsliteForwarderStack(() => Promise.resolve(null))(B, OTHER)).toBeNull();
  });
});

describe("the hub account alone, as a one-approval install leaves it", () => {
  const home = made("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:20:00Z", A, REGION);
  const away = made("PutBucketPolicy", "s3.amazonaws.com", "2026-10-20T08:25:00Z", A, OTHER);
  // No wardensec-member stack anywhere: CloudFormation answers ValidationError, which the recon port reads as absent.
  const absent = new Fake(() =>
    answer(
      400,
      `<ErrorResponse><Error><Type>Sender</Type><Code>ValidationError</Code></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
      { "content-type": "text/xml" },
    ),
  );
  const recon = awsliteRecon(() => Promise.resolve(CREDS), { transport: absent.transport, now: () => AT });

  it("vouches for the hub stack's forwarder in the home region and names the other regions as not watched live", async () => {
    const asked: string[] = [];
    const base = input({ lane: { [KEY]: object([home.line]) }, events: [home.record, away.record], rules: {} });
    const hubRules = healthy(A);
    const at = (region: Region): EventScope => ({ account: A, region, ...WINDOW, families: FULL });
    const r = await runLaneChecks({
      ...base,
      scopes: [
        { account: A, region: REGION },
        { account: A, region: OTHER },
      ],
      eventScopes: [at(REGION), at(OTHER)],
      ports: {
        ...base.ports,
        events: (account, region) => {
          asked.push(`${account}|${region}`);
          return Promise.resolve(eventsFake(region === REGION ? hubRules : {}).client);
        },
        recon,
      },
    });
    // The write in the other region, absent from the lane, is not a gap: nothing there was owed to it.
    expect(r.signals).toEqual([]);
    const receipt = (code: string) => r.receipts.find((x) => x.code === code);
    expect(receipt("FORWARDER_TAMPERED")).toEqual({ code: "FORWARDER_TAMPERED", status: "complete", sentence: null });
    expect(receipt("LANE_GAP")?.status).toBe("partial");
    expect(receipt("LANE_GAP")?.sentence).toBe(
      `Live write delivery is unproven in the hub account’s other region (${OTHER}). The hourly sweep reads Event history there.`,
    );
    // The forwarder read and the recon read are made in the home region only: the other region is neither unread nor tampered.
    expect(asked).toEqual([`${A}|${REGION}`]);
    expect(absent.requests.map((q) => q.host)).toEqual([`cloudformation.${REGION}.amazonaws.com`]);
  });
});
