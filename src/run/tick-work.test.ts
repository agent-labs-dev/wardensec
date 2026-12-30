import { gzipSync } from "node:zlib";
import type { S3ControlClient } from "@aws-sdk/client-s3-control";
import { describe, expect, it } from "vitest";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import type { LaneObjectReader } from "../collectors/aws/trail-stream.js";
import { s3ControlHosts } from "../install/gate-docs.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import type { AccountId, EventFamily, EventRecord, EvidenceRecord, Region, RunId } from "../model/index.js";
import { Allowlists, EVENT_FAMILIES, eidFor, PolicyFile } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { AssetClassifier } from "../normalise/assets.js";
import type { EventContext } from "../normalise/events.js";
import { normaliseEvidence } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { baseInput, event, receipt } from "../rules/__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput, ZERO_HASH } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { V015 } from "../rules/posture/V-015.js";
import type { HeldRead } from "../state/held.js";
import type { LaneHealth } from "./lane-health.js";
import { tickAsks, tickFields } from "./lifecycle.js";
import type { DescribeOutcome, RefreshTarget } from "./refresh.js";
import { secretReaderArn } from "./self.js";
import type { TickCall } from "./tick.js";
import { accountBlockReader } from "./tick-build.js";
import { awsliteDescriber } from "./tick-describe.js";
import {
  type ComposedAnswer,
  composedItem,
  composedOf,
  parseTickRecords,
  serialiseTickRecords,
  type TickNormaliser,
  type TickRecords,
} from "./tick-records.js";
import {
  failuresOf,
  hourlyRules,
  rejectionsOf,
  runTickWork,
  startsFrom,
  type TickRules,
  type TickScope,
  type TickWorkDeps,
  type TickWorkResult,
  windowHours,
} from "./tick-work.js";

// the tick does its work. The lane's objects are made the way the drain makes them (parseLaneMessage, then objectLine);
// the read, the refresh and the rule families are the production ones, and only the describer's wire and the estate's
// identity are stood in for.

const REGION = "eu-west-1";
const A = "111122223333" as AccountId;
const NOW = Date.parse("2026-10-20T09:00:00.000Z");
const SCOPE = { accounts: new Set([A]), regions: new Set([REGION]) };
const RUN = "01J9Q3ZK2M7HX8ABCDEFGHJKMN" as RunId;

let n = 0;
function line(name: string, source: string, at: string, requestParameters?: Record<string, unknown>): string {
  n += 1;
  const p = parseLaneMessage(
    JSON.stringify({
      version: "0",
      id: "a1b2c3d4-0000-4000-8000-000000000001",
      "detail-type": "AWS API Call via CloudTrail",
      source: `aws.${source.split(".")[0]}`,
      account: A,
      time: at,
      region: REGION,
      resources: [],
      detail: {
        eventVersion: "1.09",
        eventID: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
        eventTime: at,
        eventName: name,
        eventSource: source,
        awsRegion: REGION,
        readOnly: false,
        recipientAccountId: A,
        userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${A}:assumed-role/ops/alice` },
        ...(requestParameters === undefined ? {} : { requestParameters }),
      },
    }),
    SCOPE,
  );
  if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
  return objectLine(p.event, { queue: "lane", messageId: `m-${n}` });
}
const object = (lines: string[]) => gzipSync(Buffer.from(lines.join("\n"), "utf8"));
const K1 = "events/2026/10/20/08/20261020T080000Z-0a0b0c0d-0000.ndjson.gz";

function reader(objects: Record<string, Uint8Array>, failGet = false): LaneObjectReader {
  return {
    list: (prefix) => Promise.resolve(Object.keys(objects).filter((k) => k.startsWith(prefix))),
    get: (key) => (failGet ? Promise.reject(new Error("unreadable")) : Promise.resolve(objects[key] as Uint8Array)),
  };
}

// The normaliser's context, with the test keyring.
const ectx: EventContext = {
  keyed: keyedHasher(),
  handles: new HandleTable({ rng: seededRng(3) }),
  ipClass: IpClassifier.from([], [], [], [], []),
  orgAccounts: new Set([A]),
};

const SCOPE_OF: TickScope = { regions_by_account: { [A]: [REGION as Region] }, clusters: [], held: null };
const CALL: TickCall = {
  mark: NOW,
  window: { from: NOW - 15 * 60_000, to: NOW },
  in_process: false,
  signal: new AbortController().signal,
};
const config = {
  config: { instance_id: "wardensec", cloudtrail: { source: "auto" } },
  policy: PolicyFile.parse({}),
  allowlists: Allowlists.parse({}),
  hashes: { config_hash: ZERO_HASH, suppressions_hash: ZERO_HASH, allowlists_hash: ZERO_HASH },
} as unknown as LoadedConfig;

function deps(over: Partial<TickWorkDeps> & { described?: RefreshTarget[]; answer?: DescribeOutcome } = {}) {
  const described: RefreshTarget[] = over.described ?? [];
  const answer = over.answer ?? "found";
  const counting: TickRules = () => ({ evaluated: 3, skipped: 0, unobserved: 0, findings: 0, errors: 0 });
  const d: TickWorkDeps = {
    clock: new FakeClock(NOW),
    log: createObsLogger({ level: "silent" }),
    run_id: RUN,
    hub: { account: A, region: REGION as Region },
    lane: reader({
      [K1]: object([
        line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z"),
        line("AttachRolePolicy", "iam.amazonaws.com", "2026-10-20T08:30:00Z", { roleName: "deploy" }),
      ]),
    }),
    scope: () => Promise.resolve(SCOPE_OF),
    families: ["tamper", "write_sample"],
    recon: false,
    eventContext: {} as EventContext,
    describe: (t) => {
      described.push(t);
      return Promise.resolve(answer);
    },
    rules: counting,
    ...over,
  };
  return { d, described };
}

describe("the tick's work", () => {
  it("moves the header's clock to the newest true event, past one dated hours ahead", async () => {
    const seen: string[] = [];
    const { d } = deps({
      eventContext: ectx,
      lane: reader({
        [K1]: object([
          line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:10:00Z"),
          line("CreateTags", "ec2.amazonaws.com", "2026-10-20T11:00:00Z"),
          line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:55:00Z"),
        ]),
      }),
      lastEvent: (at) => {
        seen.push(at);
        return Promise.resolve(true);
      },
    });
    await runTickWork(d, CALL);
    expect(seen.map((s) => Date.parse(s))).toEqual([Date.parse("2026-10-20T08:55:00Z")]);
  });

  it("goes on after the clock's write fails", async () => {
    const { d } = deps({ eventContext: ectx, lastEvent: () => Promise.reject(new Error("network")) });
    const r = await runTickWork(d, CALL);
    expect(r.outcome).toBe("ok");
    expect(r.rules).not.toBeNull();
  });

  it("reads the lane's window, describes what the writes named, runs the rule families and answers ok with its receipts", async () => {
    const { d, described } = deps({ eventContext: ectx });
    const r = await runTickWork(d, CALL);
    expect(r.reasons).toEqual([]);
    expect(r.outcome).toBe("ok");
    expect(r.lane).toEqual({ objects: 1, events: 2, complete: true, status: "OK" });
    expect(r.receipt?.collector).toBe("trail-stream");
    expect(described).toEqual([{ account: A, region: "global", collector: "iam", api: "iam:GetRole", id: "deploy" }]);
    expect(r.refresh?.run.complete).toBe(true);
    expect(r.rules).toEqual({ evaluated: 3, skipped: 0, unobserved: 0, findings: 0, errors: 0 });
  });

  it("re-matches the stored inventory each tick, and an unread re-match is a reason, never a quiet ok", async () => {
    const answer = {
      status: "matched",
      run_id: null,
      resources: 2,
      affected: 1,
      new_matches: 1,
      source: "feed",
    } as const;
    const ok = await runTickWork(deps({ eventContext: ectx, vulns: () => Promise.resolve(answer) }).d, CALL);
    expect(ok.outcome).toBe("ok");
    expect(ok.vulns).toEqual(answer);
    const unread = await runTickWork(
      deps({ eventContext: ectx, vulns: () => Promise.resolve({ ...answer, status: "unread" }) }).d,
      CALL,
    );
    expect(unread).toMatchObject({ outcome: "partial", reasons: ["vulns_unread"] });
    const unwritten = await runTickWork(
      deps({ eventContext: ectx, vulns: () => Promise.resolve({ ...answer, published: "unwritten" }) }).d,
      CALL,
    );
    expect(unwritten).toMatchObject({ outcome: "partial", reasons: ["vulns_unrecorded"] });
    const threw = await runTickWork(deps({ eventContext: ectx, vulns: () => Promise.reject(new Error("x")) }).d, CALL);
    expect(threw).toMatchObject({ outcome: "partial", reasons: ["vulns_unread"], vulns: null });
  });

  it("hands the rules the lane's events and the per-name families of every account-region in scope", async () => {
    let seen: Parameters<TickRules>[0] | undefined;
    const { d } = deps({
      eventContext: ectx,
      rules: (i) => {
        seen = i;
        return { evaluated: 1, skipped: 0, unobserved: 0, findings: 0, errors: 0 };
      },
    });
    await runTickWork(d, CALL);
    expect(seen?.events.map((e) => e.event_name).sort()).toEqual(["AttachRolePolicy", "StopLogging"]);
    expect(seen?.receipts.map((x) => x.collector)).toEqual(["trail-stream"]);
    expect(seen?.event_families).toEqual([
      {
        account: A,
        region: REGION,
        families: expect.arrayContaining([expect.objectContaining({ family: "tamper", status: "OK" })]),
      },
    ]);
  });

  // the recon names are forwarded where a member stack says ReconEnabled yes, and the tick does not assume no.
  describe("the recon names", () => {
    const coverage = async (recon: TickWorkDeps["recon"]) => {
      let seen: Parameters<TickRules>[0] | undefined;
      const { d } = deps({
        eventContext: ectx,
        families: ["cognito"],
        recon,
        rules: (i) => {
          seen = i;
          return { evaluated: 1, skipped: 0, unobserved: 0, findings: 0, errors: 0 };
        },
      });
      const r = await runTickWork(d, CALL);
      return { r, status: seen?.event_families[0]?.families[0]?.status };
    };

    it("holds read coverage partial even where a stack selected the reads", async () => {
      const scopes: TickScope[] = [];
      const yes = await coverage((scope) => {
        scopes.push(scope);
        return Promise.resolve(true);
      });
      expect(yes.status).toBe("PARTIAL");
      expect(yes.r.reasons).toEqual([]);
      expect(scopes).toEqual([SCOPE_OF]);
      expect((await coverage(true)).status).toBe("PARTIAL");
    });

    it("reads them as not carried where no stack asks for them", async () => {
      const no = await coverage(() => Promise.resolve(false));
      expect(no.status).toBe("PARTIAL");
      expect(no.r.reasons).toEqual([]);
      expect(no.r.outcome).toBe("ok");
      expect((await coverage(false)).status).toBe("PARTIAL");
    });

    it("answers partial with recon_unread, and reads them as not carried, when the parameter could not be read", async () => {
      for (const read of [() => Promise.resolve(null), () => Promise.reject(new Error("denied"))]) {
        const out = await coverage(read);
        expect(out.status).toBe("PARTIAL");
        expect(out.r.reasons).toEqual(["recon_unread"]);
        expect(out.r.outcome).toBe("partial");
      }
    });
  });

  it("keeps valid vendor and customer events beside a rejected line without claiming completeness", async () => {
    const seen: string[] = [];
    const { d } = deps({
      eventContext: ectx,
      lane: reader({ [K1]: object(["bad", line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z")]) }),
      rules: (input) => {
        seen.push(...input.events.map((e) => e.event_name));
        return { evaluated: 1, skipped: 0, unobserved: 1, findings: 0, errors: 0 };
      },
      custom: (input) => {
        seen.push(...input.events.map((e) => e.event_name));
        return Promise.resolve({ ids: [], incomplete: false });
      },
    });
    const r = await runTickWork(d, CALL);
    expect(r.outcome).toBe("partial");
    expect(r.reasons).toContain("lane_incomplete");
    expect(seen).toEqual(["StopLogging", "StopLogging"]);
  });

  it("answers partial, and hands the rules no events, when an object could not be read", async () => {
    let events = -1;
    const { d } = deps({
      eventContext: ectx,
      lane: reader({ [K1]: object([line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z")]) }, true),
      rules: (i) => {
        events = i.events.length;
        return { evaluated: 1, skipped: 0, unobserved: 0, findings: 0, errors: 0 };
      },
    });
    const r = await runTickWork(d, CALL);
    expect(r.outcome).toBe("partial");
    expect(r.reasons).toContain("lane_incomplete");
    expect(r.lane?.complete).toBe(false);
    expect(events).toBe(0);
  });

  it("answers partial when a describe was denied, throttled or never reached", async () => {
    for (const answer of ["denied", "throttled", "failed"] as const) {
      const { d } = deps({ eventContext: ectx, answer });
      const r = await runTickWork(d, CALL);
      expect(r.outcome).toBe("partial");
      expect(r.reasons).toEqual(["refresh_incomplete"]);
    }
  });

  it("a resource a write named that is gone is an answer, not a failure", async () => {
    const { d } = deps({ eventContext: ectx, answer: "gone" });
    expect((await runTickWork(d, CALL)).outcome).toBe("ok");
  });

  it("answers failed when the estate cannot be read, and partial when the rules throw", async () => {
    const lost = deps({ eventContext: ectx, scope: () => Promise.reject(new Error("x")) }).d;
    expect(await runTickWork(lost, CALL)).toMatchObject({ outcome: "failed", reasons: ["scope_unread"] });
    const broken = deps({
      eventContext: ectx,
      rules: () => {
        throw new Error("x");
      },
    }).d;
    expect(await runTickWork(broken, CALL)).toMatchObject({ outcome: "partial", reasons: ["rules_failed"] });
    const errored = deps({
      eventContext: ectx,
      rules: () => ({ evaluated: 1, skipped: 0, unobserved: 0, findings: 0, errors: 1 }),
    }).d;
    expect(await runTickWork(errored, CALL)).toMatchObject({ outcome: "partial", reasons: ["rules_errored"] });
    // A finding the invariants refused is not a rule that errored: the rule ran, and its other findings stand.
    const refused = deps({
      eventContext: ectx,
      rules: () => ({ evaluated: 1, skipped: 0, unobserved: 0, findings: 2, errors: 0, rejected: 1 }),
    }).d;
    expect(await runTickWork(refused, CALL)).toMatchObject({ outcome: "partial", reasons: ["findings_rejected"] });
  });

  it("reads a window of the hours the ticks it covers span, at least one", () => {
    expect(windowHours({ window: { from: NOW - 15 * 60_000, to: NOW } })).toBe(1);
    expect(windowHours({ window: { from: NOW - 3 * 3_600_000, to: NOW } })).toBe(4);
    expect(windowHours({ window: { from: NOW - 100 * 3_600_000, to: NOW } })).toBe(24);
  });
});

describe("the tick's check of the lane that fed it (LANE_STALLED)", () => {
  const health =
    (over: Partial<LaneHealth> = {}) =>
    (): Promise<LaneHealth> =>
      Promise.resolve({
        oldestAgeS: { lane: 5, priority: 0 },
        lastReceiptEnded: NOW - 2 * 60_000,
        receiptsRead: true,
        ...over,
      });

  it("raises nothing, and still answers ok, while the drain is healthy", async () => {
    const { d } = deps({ eventContext: ectx, health: health() });
    const r = await runTickWork(d, CALL);
    expect(r.signals).toEqual([]);
    expect(r.outcome).toBe("ok");
  });

  it("a stopped drain (the oldest message past fifteen minutes) raises LANE_STALLED at the next tick, and the tick still answers ok", async () => {
    const { d } = deps({ eventContext: ectx, health: health({ oldestAgeS: { lane: 1200, priority: 0 } }) });
    const r = await runTickWork(d, CALL);
    expect(r.signals).toEqual([
      expect.objectContaining({ code: "LANE_STALLED", account: A, region: REGION, subject: "queue_backlog" }),
    ]);
    expect(r.outcome).toBe("ok");
  });

  it("a lane that wrote no receipt for a quarter hour is stalled even with empty queues", async () => {
    const { d } = deps({ eventContext: ectx, health: health({ lastReceiptEnded: NOW - 40 * 60_000 }) });
    expect((await runTickWork(d, CALL)).signals).toEqual([
      expect.objectContaining({ code: "LANE_STALLED", subject: "no_recent_receipt" }),
    ]);
  });

  it("waits for a first cycle only at initial startup, and never silences a later missing reader", async () => {
    const missing = health({ lastReceiptEnded: null, oldestAgeS: { lane: 2969, priority: 0 } });
    const { d } = deps({
      eventContext: ectx,
      health: missing,
      scope: async () => ({ ...SCOPE_OF, firstFullPending: true }),
    });
    const boot = await runTickWork(d, { ...CALL, firstTick: true });
    expect(boot.signals).toEqual([]);
    expect(boot.outcome).toBe("partial");
    expect((await runTickWork(d, CALL)).signals[0]?.subject).toBe("no_recent_receipt");
    const later = deps({ eventContext: ectx, health: missing });
    expect((await runTickWork(later.d, { ...CALL, firstTick: true })).signals[0]?.subject).toBe("no_recent_receipt");
  });

  it("a feed that could not be read is a reason, never a stall: the tick answers partial", async () => {
    for (const unread of [
      health({ oldestAgeS: { lane: null, priority: 0 } }),
      health({ receiptsRead: false, lastReceiptEnded: null }),
      () => Promise.reject(new Error("x")),
    ]) {
      const { d } = deps({ eventContext: ectx, health: unread });
      const r = await runTickWork(d, CALL);
      expect(r.signals).toEqual([]);
      expect(r.reasons).toEqual(["stall_unread"]);
      expect(r.outcome).toBe("partial");
    }
  });
});

describe("the hourly rule families over the lane's window", () => {
  it("judge each event need by the family the lane covered: a family it did not read leaves only its checks unobserved", async () => {
    const rules = hourlyRules(config, "1");
    const run = async (families: EventFamily[]) => {
      const { d } = deps({ eventContext: ectx, rules, families });
      return await runTickWork(d, CALL);
    };
    const withTamper = await run(["tamper", "write_sample"]);
    const without = await run(["write_sample"]);
    // The StopLogging finding the lane's window carries survives the invariants: the tick's only receipt is the lane's.
    expect(withTamper.rules?.errors).toBe(0);
    expect(withTamper.rules?.findings).toBeGreaterThan(0);
    expect(withTamper.rules?.evaluated).toBeGreaterThan(0);
    expect(withTamper.rules?.summary?.find((r) => r.rule === "V-002")?.checks).toEqual(
      expect.arrayContaining([expect.objectContaining({ findings_open: null })]),
    );
    // A family the lane did not read skips the checks that need it and no others.
    expect(without.rules?.evaluated).toBeGreaterThan(0);
    expect(without.rules?.skipped).toBeGreaterThan(withTamper.rules?.skipped ?? 0);
    expect(without.rules?.findings).toBe(0);
  });
});

describe("the tick's rules know the install's secret reader", () => {
  const keyed = keyedHasher();
  const withPartition = {
    ...config,
    config: {
      ...config.config,
      partition: "aws",
      spoke_role_name: "Wardensec-Spoke-ReadOnly",
      state: { bucket: `wardensec-state-${A}-abcdefgh` },
    },
  } as unknown as LoadedConfig;
  // Twelve different secrets in four minutes by the reader's session, on a window that read every secret read.
  const events = Array.from({ length: 12 }, (_, i) =>
    event({
      time: new Date(NOW - 10 * 60_000 + i * 20_000).toISOString(),
      account: A,
      region: REGION,
      source: "secretsmanager.amazonaws.com",
      name: "GetSecretValue",
      read_only: true,
      type: "AssumedRole",
      principal_h: keyed("session"),
      session_issuer_h: keyed(secretReaderArn("aws", A)),
      resource_h: keyed(`secret-${i}`),
    }),
  );
  const pass = (rules: TickRules, evs = events) =>
    rules({
      now: new Date(NOW).toISOString() as never,
      run_id: RUN,
      hub_account: A,
      events: evs,
      receipts: [receipt("cloudtrail-events", { account: A, region: REGION })],
      event_families: [
        {
          account: A,
          region: REGION as Region,
          families: [
            {
              family: "ember_probe",
              status: "OK",
              names: EVENT_FAMILIES.ember_probe.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
            },
          ],
        },
      ],
      scope: { regions_by_account: { [A]: [REGION as Region] }, clusters: [], held: null },
    });

  it("leaves its burst unfiled when the tick is given the install's keys, and files it without them", () => {
    const keyedPass = pass(hourlyRules(withPartition, "1", keyed));
    const unkeyedPass = pass(hourlyRules(withPartition, "1"));
    expect(keyedPass.errors).toBe(0);
    // Unkeyed, the reader's reads are a stranger's: a burst, and a first-day sweep.
    expect(keyedPass.findings).toBe(0);
    expect(unkeyedPass.findings).toBe(2);
  });

  it("knows every role the install makes: its asks for secrets not made yet open nothing; a refusal is judged", () => {
    const by = (role: string, error_code = "ResourceNotFoundException") =>
      events.map((e) => ({
        ...e,
        error_code,
        principal: { ...e.principal, session_issuer_h: keyed(`arn:aws:iam::${A}:role/${role}`) },
      }));
    const refused = (role: string, code?: string) =>
      pass(hourlyRules(withPartition, "1", keyed), by(role, code)).findings;
    expect(refused("Wardensec-Hub-ReadOnly")).toBe(0);
    expect(refused("Wardensec-Hub-ReadOnly-Lookalike")).toBe(1);
    expect(refused("Wardensec-Hub-ReadOnly", "AccessDenied")).toBe(1);
    // Setup's roles count as the install's only from a known watch start, which the tick does not hold.
    expect(refused("Wardensec-Installer")).toBe(1);
  });
});

// the tick's records and its state-mode pass, through the production composition: the lane's objects, the refresh plan,
// the describer (awslite's, over an SDK answer), the sweep's page join and kind specs, the held snapshot, and the rules
// (hourlyRules) the sweep runs. Only the wire (the SDK answer, the bucket) is stood in for.
describe("the tick files what a posture change shows", () => {
  const SG = "sg-0123456789abcdef0";
  const INSTANCE = "i-0123456789abcdef0";
  const OBSERVED = new Date(NOW).toISOString();
  const keyed = keyedHasher();
  const normalise: TickNormaliser = (p) => ({
    run_id: RUN,
    account: p.account as AccountId,
    region: p.region as Region,
    observed_at: p.observed_at,
    source: { api: p.api, page: 1, response_sha256: p.response_sha256 as never, request: {} },
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    assets: new AssetClassifier(),
  });
  const sgRaw = (open: boolean) => ({
    GroupId: SG,
    GroupName: "web",
    VpcId: "vpc-0123456789abcdef0",
    OwnerId: A,
    IpPermissions: open
      ? [{ IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }]
      : [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }],
  });
  const made = (kind: "ec2.instance" | "ec2.security_group", raw: object) => {
    const r = normaliseEvidence(
      kind,
      raw,
      normalise({
        account: A,
        region: REGION,
        api: "ec2:Describe" as never,
        response_sha256: "a".repeat(64),
        observed_at: OBSERVED as never,
      }),
    );
    if (!r.ok) throw new Error(`fixture rejected: ${r.detail}`);
    return r.record;
  };
  // What the last full sweep saw: a running instance with a public address in a group that admits only 443.
  const held = (): HeldRead => ({
    status: "read",
    run_id: RUN,
    age_hours: 1,
    evidence: [
      made("ec2.instance", {
        InstanceId: INSTANCE,
        State: { Name: "running" },
        PublicIpAddress: "203.0.113.10",
        SecurityGroups: [{ GroupId: SG }],
      }),
      made("ec2.security_group", sgRaw(false)),
    ],
    receipts: [receipt("ec2", { account: A, region: REGION })],
    regions_by_account: { [A]: [REGION as Region] },
    clusters: [],
  });
  const LANE = reader({
    [K1]: object([line("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", "2026-10-20T08:30:00Z", { groupId: SG })]),
  });
  const creds = () => Promise.resolve({ accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret" });
  const nope = () => Promise.reject(new Error("not called"));
  const describer = (answer: unknown) =>
    awsliteDescriber({
      credentialsFor: creds,
      home_region: REGION,
      sdk: { bucketPolicy: nope, secret: nope, dbInstance: nope, answer: () => Promise.resolve(answer) },
      records: { normalise, now: () => NOW },
    });
  const run = async (answer: unknown, over: Partial<TickWorkDeps> = {}) => {
    const kept: TickRecords[] = [];
    const { d } = deps({
      eventContext: ectx,
      lane: LANE,
      families: ["write_sample"],
      scope: () => Promise.resolve({ ...SCOPE_OF, held: held() }),
      describe: describer(answer),
      rules: hourlyRules(config, "1"),
      publish: (rec) => {
        kept.push(rec);
        return Promise.resolve(true);
      },
      ...over,
    });
    return { r: await runTickWork(d, CALL), kept };
  };

  it("judges the record it made of the group the write named over the held snapshot, and counts the finding that cites it", async () => {
    const { r, kept } = await run({ SecurityGroups: [sgRaw(true)] });
    expect(r.reasons).toEqual([]);
    expect(r.outcome).toBe("ok");
    expect(r.records).toEqual({ made: 1, gone: 0, unrecorded: 0, written: true });
    expect(r.rules?.state?.findings).toBeGreaterThan(0);
    expect(r.rules?.findings).toBeGreaterThanOrEqual(r.rules?.state?.findings ?? 0);
    expect(r.rules?.errors).toBe(0);
    // The object the next run files from: the record under the identity a sweep gives the group.
    expect(kept).toHaveLength(1);
    expect(kept[0]?.records.map((x) => x.eid)).toEqual([eidFor("ec2.security_group", A, REGION, SG)]);
  });

  it("V-051 over the group's record: fresh while no board holds it, and not once the full board does (lane-fast)", async () => {
    const opened = { SecurityGroups: [sgRaw(true)] };
    const { r } = await run(opened, { open: () => Promise.resolve(new Set<string>()) });
    expect(r.rules?.state?.findings).toBeGreaterThan(0);
    expect(r.trigger?.fresh).toBeGreaterThan(0);
    const ids = new Set(r.rules?.ids ?? []);
    const { r: held } = await run(opened, { open: () => Promise.resolve(ids) });
    expect(held.trigger).toEqual({ fresh: 0, open_read: true });
  });

  it("files nothing for a refresh that left the group as the held snapshot had it", async () => {
    const { r } = await run({ SecurityGroups: [sgRaw(false)] });
    expect(r.records?.made).toBe(1);
    expect(r.rules?.state?.findings).toBe(0);
  });

  it("keeps a group that is gone as a removed identity, and no record", async () => {
    const { r, kept } = await run({ SecurityGroups: [] });
    expect(r.refresh?.run.outcomes.gone).toBe(1);
    expect(kept[0]).toMatchObject({ records: [], gone: [eidFor("ec2.security_group", A, REGION, SG)] });
  });

  it("is partial with records_unwritten when the cycle's object cannot be written, never ok", async () => {
    for (const publish of [() => Promise.resolve(false), () => Promise.reject(new Error("denied")), undefined]) {
      const { r } = await run({ SecurityGroups: [sgRaw(true)] }, { publish });
      expect(r.outcome).toBe("partial");
      expect(r.reasons).toEqual(["records_unwritten"]);
      expect(r.records?.written).toBe(false);
    }
  });

  it("runs no state pass, and writes nothing, when no write the lane named has a recorded kind", async () => {
    const kept: TickRecords[] = [];
    const { d } = deps({
      eventContext: ectx,
      rules: hourlyRules(config, "1"),
      scope: () => Promise.resolve({ ...SCOPE_OF, held: held() }),
      publish: (rec) => {
        kept.push(rec);
        return Promise.resolve(true);
      },
    });
    const r = await runTickWork(d, CALL);
    expect(kept).toEqual([]);
    expect(r.records).toEqual({ made: 0, gone: 0, unrecorded: 1, written: null });
    expect(r.rules?.state).toBeNull();
  });

  it("writes the object in a shape the next run parses and refuses any other", () => {
    const rec: TickRecords = {
      v: 1,
      cycle: "20261020T090000Z-0a0b0c0d",
      records: [made("ec2.security_group", sgRaw(true))],
      gone: [],
    };
    expect(parseTickRecords(serialiseTickRecords(rec))).toEqual(rec);
    expect(() => serialiseTickRecords({ ...rec, cycle: "x" })).toThrow();
    expect(parseTickRecords(JSON.stringify({ ...rec, cycle: "x" }))).toBeNull();
    expect(parseTickRecords(`${serialiseTickRecords(rec).slice(0, -3)}`)).toBeNull();
    expect(parseTickRecords(JSON.stringify({ ...rec, extra: 1 }))).toBeNull();
  });
});

// Unit A (lane-fast): a tick that finds what no board holds asks for a log run. The ids it counts are the production
// rules' over the lane's own objects; the boards are stood in for by the set of ids open on them.
describe("the tick's ask for a change check (lane-fast)", () => {
  const FAMILIES: EventFamily[] = ["tamper", "identity", "key", "deploy", "trust", "write_sample"];
  const at = "2026-10-20T08:40:00Z";
  const SCENARIOS: Record<string, string> = {
    "V-002 trail stopped": line("StopLogging", "cloudtrail.amazonaws.com", at, { name: "org-trail" }),
    "V-009 trust policy edited": line("UpdateAssumeRolePolicy", "iam.amazonaws.com", at, {
      roleName: "deploy",
      policyDocument: JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: { AWS: "arn:aws:iam::999988887777:root" }, Action: "sts:AssumeRole" },
        ],
      }),
    }),
    "V-003 new user": line("CreateUser", "iam.amazonaws.com", at, { userName: "backdoor" }),
    "V-003 new role": line("CreateRole", "iam.amazonaws.com", at, { roleName: "backdoor-role" }),
  };
  // The held full run: it read IAM in the account (and found nothing the new principals could join to).
  const heldIam: HeldRead = {
    status: "read",
    run_id: RUN,
    age_hours: 1,
    evidence: [],
    receipts: [receipt("iam", { account: A, region: "global" })],
    regions_by_account: { [A]: [REGION as Region] },
    clusters: [],
  };
  const tick = async (lines: string[], open?: TickWorkDeps["open"]) => {
    const { d } = deps({
      eventContext: ectx,
      scope: () => Promise.resolve({ ...SCOPE_OF, held: heldIam }),
      rules: hourlyRules(config, "1"),
      families: FAMILIES,
      lane: reader({ [K1]: object(lines) }),
      ...(open === undefined ? {} : { open }),
    });
    return await runTickWork(d, CALL);
  };
  const none = () => Promise.resolve(new Set<string>());

  for (const [name, event] of Object.entries(SCENARIOS)) {
    it(`${name}: the tick counts it as fresh while no board holds it, and not once one does`, async () => {
      const first = await tick([event], none);
      expect(first.rules?.errors).toBe(0);
      const ids = first.rules?.ids ?? [];
      expect(ids.length).toBeGreaterThan(0);
      expect(first.trigger).toEqual({ fresh: new Set(ids).size, open_read: true });
      const held = await tick([event], () => Promise.resolve(new Set(ids)));
      expect(held.trigger).toEqual({ fresh: 0, open_read: true });
    });
  }

  it("counts the window's events each watching rule was handed: the stop is V-002's, and nothing is a zero", async () => {
    const r = await tick([SCENARIOS["V-002 trail stopped"] as string], none);
    const inputs = new Map((r.rules?.inputs ?? []).map((x) => [x.rule, x.events]));
    expect(inputs.get("V-002")).toBe(1);
    const quiet = await tick([], none);
    expect(quiet.rules?.inputs?.find((x) => x.rule === "V-002")).toEqual({ rule: "V-002", events: 0 });
  });

  it("reads a stop at the window's edges: drained just before the hour began, or delivered twenty minutes late", async () => {
    // The tick at 09:00 reads the hour back to 08:00, and objects the drain wrote up to five minutes before it.
    const edge = "events/2026/10/20/07/20261020T075600Z-0a0b0c0d-0000.ndjson.gz";
    const late = "events/2026/10/20/08/20261020T085900Z-0a0b0c0d-0000.ndjson.gz";
    for (const [key, at] of [
      [edge, "2026-10-20T07:55:30Z"],
      [late, "2026-10-20T08:39:00Z"],
    ] as const) {
      const { d } = deps({
        eventContext: ectx,
        scope: () => Promise.resolve({ ...SCOPE_OF, held: heldIam }),
        rules: hourlyRules(config, "1"),
        families: FAMILIES,
        lane: reader({ [key]: object([line("StopLogging", "cloudtrail.amazonaws.com", at, { name: "org-trail" })]) }),
        open: none,
      });
      const r = await runTickWork(d, CALL);
      expect(r.lane?.events, key).toBe(1);
      expect(r.trigger?.fresh, key).toBeGreaterThan(0);
    }
  });

  it("asks for nothing when the rules find nothing, and reads no board then", async () => {
    let reads = 0;
    const r = await tick([], () => {
      reads += 1;
      return Promise.resolve(new Set<string>());
    });
    expect(r.trigger).toBeNull();
    expect(reads).toBe(0);
  });

  it("counts every finding as fresh when the boards cannot be read, and says they were not", async () => {
    const r = await tick([SCENARIOS["V-002 trail stopped"] as string], () => Promise.reject(new Error("no board")));
    expect(r.trigger?.open_read).toBe(false);
    expect(r.trigger?.fresh).toBeGreaterThan(0);
    // An unread board is no reason of the tick's: the cadence row is the tick's own work, and stays as it was.
    expect(r.reasons).not.toContain("rules_failed");
  });

  it("without a board check (the tick before this unit) it never asks: the trigger is the new path", async () => {
    const r = await tick([SCENARIOS["V-002 trail stopped"] as string]);
    expect(r.rules?.findings).toBeGreaterThan(0);
    expect(r.trigger ?? null).toBeNull();
  });
});

describe("the tick names what errored (rules_errored) apart from what it refused (findings_rejected)", () => {
  const engine = {
    errors: [{ rule_id: "V-015a", error: "TypeError" }],
    rejected: [
      {
        rule_id: "V-002",
        finding_id: "f/123456789A",
        violations: [
          { invariant: "I1", detail: "x" },
          { invariant: "I9", detail: "y" },
          { invariant: "I1", detail: "z" },
        ],
      },
    ],
  } as unknown as Parameters<typeof failuresOf>[0] & Parameters<typeof rejectionsOf>[0];

  it("names each rule that threw by its error class, and each refused finding by its rule, id and invariants", () => {
    const failures = failuresOf(engine);
    const rejections = rejectionsOf(engine);
    expect(failures).toEqual([{ rule: "V-015a", error: "TypeError" }]);
    expect(rejections).toEqual([{ rule: "V-002", finding: "f/123456789A", invariants: ["I1", "I9"], fields: [] }]);
    const rules = {
      evaluated: 17,
      skipped: 0,
      unobserved: 0,
      findings: 0,
      errors: 1,
      rejected: 1,
      failures,
      rejections,
    };
    const base: TickWorkResult = {
      outcome: "partial",
      reasons: ["rules_errored", "findings_rejected"],
      lane: null,
      refresh: null,
      records: null,
      rules,
      receipt: null,
      signals: [],
    };
    const fields = tickFields(base);
    expect(fields.rules_failed).toEqual([{ rule: "V-015a", error: "TypeError" }]);
    expect(fields.findings_rejected).toEqual([
      { rule: "V-002", finding: "f/123456789A", invariants: ["I1", "I9"], fields: [] },
    ]);
    const odd = tickFields({
      ...base,
      rules: { ...rules, failures: [{ rule: "V-024", error: "Boom" }], rejections: [] },
    });
    expect(odd.rules_failed).toEqual([{ rule: "V-024", error: "other" }]);
    expect(odd.findings_rejected).toEqual([]);
  });
});

// The account's own block, switched off: the lane's record of the call as CloudTrail logs it, the refresh plan, the
// production account-block read gated by the hosts the install lists (install/gate-docs.ts s3ControlHosts, the same
// list config and the egress proxy carry), the record, and V-015 over the held snapshot. Only the S3 Control answer is
// stood in for.
describe("the tick reads an account block switched off and files V-015 (lane to finding)", () => {
  const OBSERVED = new Date(NOW).toISOString();
  const keyed = keyedHasher();
  const normalise: TickNormaliser = (p) => ({
    run_id: RUN,
    account: p.account as AccountId,
    region: p.region as Region,
    observed_at: p.observed_at,
    source: { api: p.api, page: 1, response_sha256: p.response_sha256 as never, request: {} },
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    assets: new AssetClassifier(),
  });
  const all = (on: boolean) => ({
    PublicAccessBlockConfiguration: {
      BlockPublicAcls: on,
      IgnorePublicAcls: on,
      BlockPublicPolicy: on,
      RestrictPublicBuckets: on,
    },
  });
  const blockTarget = {
    account: A,
    region: "global",
    collector: "s3" as const,
    api: "s3:GetAccountPublicAccessBlock" as const,
    id: A,
  };
  // What the last full sweep saw: a bucket whose own policy is public, held shut by the account's block.
  const bucketAnswer: ComposedAnswer = {
    kind: "s3.bucket",
    bucket: "bench-bucket",
    pab: null,
    policy_status: { PolicyStatus: { IsPublic: true } },
    policy: JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::bench-bucket/*" }],
    }),
    ownership: { OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] } },
    acl: { Grants: [] },
  };
  const swept = (): EvidenceRecord[] => {
    const raw = composedItem(bucketAnswer, A, OBSERVED as never);
    const bucket = normaliseEvidence(
      "s3.bucket",
      raw,
      normalise({
        account: A,
        region: REGION,
        api: "s3:ListBuckets",
        response_sha256: "b".repeat(64),
        observed_at: OBSERVED as never,
      }),
    );
    if (!bucket.ok) throw new Error(bucket.detail);
    const block = composedOf(
      blockTarget,
      { kind: "s3.account_pab", pab: all(true) },
      normalise,
      OBSERVED as never,
      REGION,
    ).record;
    if (block === undefined) throw new Error("no block");
    return [bucket.record, block];
  };
  const held = (): HeldRead => ({
    status: "read",
    run_id: RUN,
    age_hours: 1,
    evidence: swept(),
    receipts: [receipt("s3", { account: A, region: REGION })],
    regions_by_account: { [A]: [REGION as Region] },
    clusters: [],
  });
  // CloudTrail's record of the call: s3.amazonaws.com, the account in requestParameters, no resource.
  const LANE = reader({
    [K1]: object([
      line("PutAccountPublicAccessBlock", "s3.amazonaws.com", "2026-10-20T08:30:00Z", {
        ...all(false),
        accountId: A,
        Host: `${A}.s3-control.${REGION}.amazonaws.com`,
      }),
    ]),
  });
  const creds = () => Promise.resolve({ accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret" });
  const nope = () => Promise.reject(new Error("not called"));
  const run = async (hosts: readonly string[], answer = all(false)) => {
    const asked: unknown[] = [];
    const control = {
      send: (c: { input: unknown }) => {
        asked.push(c.input);
        return Promise.resolve(answer);
      },
    } as unknown as S3ControlClient;
    const dialled: string[] = [];
    const routed = { config: { network: { proxied_home_hosts: hosts } } } as unknown as LoadedConfig;
    const block = accountBlockReader(routed, REGION as Region, (account, region) => {
      dialled.push(`${account}@${region}`);
      return control;
    });
    const kept: TickRecords[] = [];
    const { d } = deps({
      eventContext: ectx,
      lane: LANE,
      families: ["write_sample"],
      scope: () => Promise.resolve({ ...SCOPE_OF, held: held() }),
      describe: awsliteDescriber({
        credentialsFor: creds,
        home_region: REGION,
        sdk: {
          bucketPolicy: nope,
          secret: nope,
          dbInstance: nope,
          answer: nope,
          composed: (t, _region, signal) => block(t.account, signal),
        },
        records: { normalise, now: () => NOW },
      }),
      rules: hourlyRules(config, "1"),
      publish: (rec) => {
        kept.push(rec);
        return Promise.resolve(true);
      },
    });
    return { r: await runTickWork(d, CALL), kept, asked, dialled };
  };
  // V-015's findings over the held snapshot with the tick's records laid over it, citing those records.
  const v015 = (records: readonly EvidenceRecord[]) => {
    const evidence = [...swept().filter((h) => !records.some((r) => r.eid === h.eid)), ...records];
    const input = baseInput({
      run: { run_id: RUN, hub_account: A },
      evidence,
      receipts: [receipt("s3", { account: A, region: REGION })],
      regions_by_account: { [A]: [REGION as Region] },
    });
    return runEngine([V015], buildRuleCtx(RuleCtxInput.parse(input)), "detect").findings.filter(
      (f) => f.state !== "UNOBSERVED" && f.evidence.some((e) => records.some((r) => r.eid === e.ref)),
    );
  };

  it("reads the block at the account's own listed host, and files V-015 on the bucket it no longer holds shut", async () => {
    const { r, kept, asked, dialled } = await run(s3ControlHosts(REGION, [A]));
    expect(asked).toEqual([{ AccountId: A }]);
    // The client is the account's own, at home.
    expect(dialled).toEqual([`${A}@${REGION}`]);
    expect(r.reasons).toEqual([]);
    expect(r.rules?.errors).toBe(0);
    expect(r.records).toMatchObject({ made: 1, written: true });
    const records = kept[0]?.records ?? [];
    expect(records.map((x) => x.kind)).toEqual(["s3.account_pab"]);
    const filed = v015(records);
    expect(filed.map((f) => f.facts.check)).toContain("public_read");
    expect(r.rules?.state?.findings).toBeGreaterThan(0);
    for (const f of filed) expect(r.rules?.ids).toContain(f.finding_id);
  });

  it("files nothing when the tick reads the block still on", async () => {
    const { r, kept } = await run(s3ControlHosts(REGION, [A]), all(true));
    expect(v015(kept[0]?.records ?? [])).toEqual([]);
    expect(r.rules?.state?.findings).toBe(0);
  });

  it("never dials S3 Control for an account whose host the install does not list: declared unrouted, nothing is filed", async () => {
    for (const hosts of [[], s3ControlHosts(REGION, ["999999999999"]), s3ControlHosts("us-east-1", [A])]) {
      const { r, asked } = await run(hosts);
      expect(asked, JSON.stringify(hosts)).toEqual([]);
      // A read the install declares it does not route is an answer, as the full run declares it: no failed read and
      // no errored rule.
      expect(r.reasons).toEqual([]);
      expect(r.refresh?.run.outcomes).toMatchObject({ unrouted: 1, failed: 0 });
      expect(r.rules?.errors).toBe(0);
      expect(r.records?.made ?? 0).toBe(0);
      expect(r.rules?.state?.findings ?? 0).toBe(0);
    }
  });
});

describe("a trail start the tick reads asks for a log run", () => {
  const at = (m: number) => new Date(NOW + m * 60_000).toISOString();
  const call = (over: Partial<EventRecord> = {}) =>
    ({
      time: at(0),
      event_source: "cloudtrail.amazonaws.com",
      event_name: "StartLogging",
      request: { trail_h: "a".repeat(32) },
      resources: [],
      ...over,
    }) as unknown as EventRecord;

  it("counts each successful StartLogging naming a trail, by its request or its resources, from the window on", () => {
    expect(startsFrom([call()], NOW)).toBe(1);
    const byResource = call({
      request: {},
      resources: [{ type: "AWS::CloudTrail::Trail", arn_h: "b".repeat(32) }] as unknown as EventRecord["resources"],
    });
    expect(startsFrom([call(), byResource], NOW)).toBe(2);
  });

  it("counts no failed start, no start naming no trail, no other call and no start before the window", () => {
    expect(startsFrom([call({ error_code: "AccessDenied" } as Partial<EventRecord>)], NOW)).toBe(0);
    expect(startsFrom([call({ request: {} })], NOW)).toBe(0);
    expect(startsFrom([call({ event_name: "StopLogging" })], NOW)).toBe(0);
    expect(startsFrom([call({ event_source: "iam.amazonaws.com" })], NOW)).toBe(0);
    expect(startsFrom([call({ time: at(-1) })], NOW)).toBe(0);
  });

  it("a tick asks for a run on a finding no board holds, or on a start; on neither it asks nothing", () => {
    expect(tickAsks({ trigger: { fresh: 1, open_read: true } })).toBe(true);
    expect(tickAsks({ trigger: null, starts: 1 })).toBe(true);
    expect(tickAsks({ trigger: { fresh: 0, open_read: true } })).toBe(false);
    expect(tickAsks({ trigger: null })).toBe(false);
  });
});
