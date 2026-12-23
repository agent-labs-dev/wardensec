import { createHash } from "node:crypto";
import type { MetricSeries } from "../../awslite/svc/cloudwatch.js";
import { withFindingHasher } from "../../fieldpolicy/finding-value.js";
import { ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import type { ConsoleConfig } from "../../model/config.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import {
  ACCOUNT,
  baseInput,
  healthyReceipts,
  OTHER_ACCOUNT,
  plannedReceipts,
  REGION,
  receipt,
} from "../../rules/__fixtures__/estate.js";
import {
  absenceControls,
  cmkUseEvent,
  detectorRecord,
  orgAccountRecord,
  organizationRecord,
  passwordPolicyRecord,
  TRAIL_OWNER_ACCOUNT,
  trailRecord,
  twoRegionInput,
} from "../../rules/__fixtures__/V-002.js";
import { accountRoot, EXTERNAL_ACCOUNT, roleRecord } from "../../rules/__fixtures__/V-009.js";
import { credentialReportRecord, ROOT_ARN_H } from "../../rules/__fixtures__/V-022.js";
import { group } from "../../rules/__fixtures__/V-051.js";
import { V002 } from "../../rules/core/V-002.js";
import { V009 } from "../../rules/core/V-009.js";
import { V022 } from "../../rules/core/V-022.js";
import { V025 } from "../../rules/core/V-025.js";
import { buildRuleCtx, RuleCtxInput } from "../../rules/ctx.js";
import { runEngine } from "../../rules/engine.js";
import { V051 } from "../../rules/posture/V-051.js";
import type { SelfSignal } from "../../rules/types.js";
import { queueAges } from "../../run/lane-health.js";
import { runVulnChain, stockedRoot } from "../../run/vuln-chain.js";
import { type ConsoleEdgeResult, evaluateConsoleEdge } from "../../selfcheck/console-edge.js";
import { checkDelegation } from "../../selfcheck/delegation.js";
import { laneStalled } from "../../selfcheck/lane.js";

// DEMO ONLY (tools/console-fresh.ts, the scenarios ecs, org-trail-member, edge-in-parent-zone and
// lane-startup-backlog): the inputs a live install read that made it say something false on its first day, run through
// the product's own checks, so a page of the local console says what the installed product would say from those
// inputs. Nothing here decides a row by hand: the self checks are selfcheck/lane.ts and selfcheck/console-edge.ts, the
// rows are the rules' own (V-025 for Warden's checks on itself, V-002 for the trail, V-051 for the default security
// group), each run by the engine over the inputs below.

/** The backlog the first live-event cycle after start carried on the ECS install that showed it: 929 s. */
export const STARTUP_BACKLOG_S = 929;
/** The live install's cadence: 18 cycles in an hour. */
export const LANE_CYCLE_MS = 200_000;
/** What the cycles after the backlog waited, in seconds, in turn. */
const FRESH_WAITS_S = [41, 3, 0, 2, 5, 1, 0, 4] as const;

const cycleId = (startMs: number, n: number): string =>
  `${new Date(startMs).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z-${createHash("sha256").update(`startup cycle ${n}`).digest("hex").slice(0, 8)}`;

/**
 * The live-event reader's receipts from its first cycle, which drained the queue it found on starting, to `nowMs`: the
 * first carries the backlog, the rest wait seconds. Newest first, at most the last 90 minutes.
 */
export function startupLaneReceipts(o: {
  readonly account: string;
  readonly region: string;
  readonly firstEndedMs: number;
  readonly nowMs: number;
}): string[] {
  const out: string[] = [];
  for (let n = 0; ; n++) {
    const ended = o.firstEndedMs + n * LANE_CYCLE_MS;
    if (ended > o.nowMs) break;
    if (o.nowMs - ended > 90 * 60_000) continue;
    const start = ended - (n === 0 ? 75_000 : 20_000);
    const t = new ReceiptTally(cycleId(start, n), start);
    const received = n === 0 ? 412 : 30 + ((n * 7) % 19);
    const waited = n === 0 ? STARTUP_BACKLOG_S : (FRESH_WAITS_S[(n - 1) % FRESH_WAITS_S.length] ?? 0);
    t.received(received, waited * 1000);
    const at = new Date(start - waited * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    for (let k = 0; k < received; k++) t.accepted(o.account, o.region, at);
    t.persisted(received);
    t.deleted(received);
    t.handedOff({ casesSeeded: 0, plansRequested: 0, budgetStops: 0 });
    out.unshift(serialiseReceipt(t.finish(ended, { receive: 0, persist: 0, delete: 0, fetch: 0 })));
  }
  return out;
}

/**
 * LANE_STALLED as the scan's lane check computes it at `scanMs` (run/lane-checks.ts): the queue's oldest message as the
 * product reads CloudWatch's ApproximateAgeOfOldestMessage (run/lane-health.ts queueAges), over a series with one
 * datapoint per cycle in the quarter hour before, each the age of the oldest message the cycle found, and the newest
 * receipt.
 */
export async function startupStallSignals(o: {
  readonly account: string;
  readonly region: string;
  readonly firstEndedMs: number;
  readonly scanMs: number;
}): Promise<SelfSignal[]> {
  const receipts = startupLaneReceipts({ ...o, nowMs: o.scanMs }).map(
    (t) => JSON.parse(t) as { started: string; ended: string; oldest_age_s: number },
  );
  const window = receipts.filter((r) => Date.parse(r.started) >= o.scanMs - 15 * 60_000);
  const series = (id: string, points: readonly { started: string; oldest_age_s: number }[]): MetricSeries => ({
    id,
    label: null,
    statusCode: "Complete",
    timestamps: points.map((r) => new Date(Math.floor(Date.parse(r.started) / 60_000) * 60_000)),
    values: points.map((r) => r.oldest_age_s),
  });
  const ages = await queueAges(
    { getMetricData: () => Promise.resolve({ items: [series("lane", window), series("priority", [])], next: null }) },
    o.scanMs,
  );
  const newest = receipts[0];
  return laneStalled({
    hub_account: o.account as never,
    home_region: o.region as never,
    now: o.scanMs,
    oldestAgeS: ages,
    lastReceiptEnded: newest === undefined ? null : Date.parse(newest.ended),
  }).signals;
}

/** The console address lives in its parent zone, whose four name servers setup recorded. */
export async function parentZoneCheck(o: {
  readonly console: ConsoleConfig;
  readonly account: string;
  readonly region: string;
  readonly nowMs: number;
  readonly authorityReachable: boolean;
}): Promise<ConsoleEdgeResult> {
  const zone = o.console.edge.zone ?? "";
  const parent = zone.split(".").slice(1).join(".");
  const servers = [...(o.console.edge.zone_name_servers ?? [])];
  const delegation = await checkDelegation(
    {
      resolveNs: (fqdn) =>
        fqdn === `${parent}.`
          ? Promise.resolve(servers)
          : Promise.reject(Object.assign(new Error("dns"), { code: "ENOTFOUND" })),
      resolve4: () => Promise.resolve(["192.0.2.53"]),
      query: () =>
        Promise.resolve({
          rcode: o.authorityReachable ? "NOERROR" : "TIMEOUT",
          authoritative: o.authorityReachable,
          answers: [],
          authority: o.authorityReachable ? [{ name: parent, type: "SOA", ttl: 300, data: "" }] : [],
        }),
    },
    zone,
    servers,
    new AbortController().signal,
  );
  return evaluateConsoleEdge({
    console: o.console,
    hub_account: o.account,
    home_region: o.region,
    cluster: null,
    bindings: undefined,
    ec2_pins: {},
    reads: { delegation, receipts: [] },
    now: o.nowMs,
  });
}

/**
 * ADVISORIES_STALE as the scan's vulnerability chain raises it before the first signature: no release is approved, so
 * the stocked root cannot be read (run/vuln-chain.ts stockedRoot: `release_unknown`) and the chain holds no knowledge.
 */
export async function beforeSignatureAdvisorySignals(o: {
  readonly account: string;
  readonly scanMs: number;
}): Promise<SelfSignal[]> {
  const stocked = await stockedRoot({
    release_sha256: null,
    builtInRoot: new Uint8Array([1]),
    get: () => Promise.resolve(null),
  });
  const r = await runVulnChain({
    sources: {
      objects: { bytes: () => Promise.resolve(null), stream: () => Promise.resolve(null) },
      root: stocked.root,
      ...(stocked.root_reason === undefined ? {} : { root_reason: stocked.root_reason }),
      baseline: stocked.baseline,
    },
    platforms: [],
    now: new Date(o.scanMs),
    hub: o.account as never,
    mode: "live",
    prior: null,
    sealed: null,
  });
  return r.signals;
}

/** Warden's checks on itself as rule V-025 files them from the scan's self signals. */
export function ownCheckFindings(signals: readonly SelfSignal[]): Finding[] {
  if (signals.length === 0) return [];
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(baseInput({ receipts: plannedReceipts(), self: { signals: [...signals] } })),
  );
  const out = withFindingHasher(keyedHasher(), () => runEngine([V025], ctx, "meta"));
  const codes = new Set(signals.map((s) => s.code));
  return out.findings.filter((f) => codes.has(f.facts.code as never));
}

/**
 * A member account whose only trail is the organisation trail another account owns, read as a shadow in the home Region
 * and in an idle Region that last delivered seven hours ago, with no delivery error and no CloudWatch Logs group
 * visible from here; GuardDuty on in both (rules/__fixtures__/V-002.ts, as V-002.shadows.test.ts reads it). The trail
 * rows V-002 files for it.
 */
export function orgTrailMemberFindings(): Finding[] {
  const member = (region: string, over: Parameters<typeof trailRecord>[1] = {}): EvidenceRecord =>
    trailRecord("org-trail", {
      region,
      home_region: "us-east-1",
      owner_account: TRAIL_OWNER_ACCOUNT,
      bucket_h: null,
      cmk_h: null,
      ...over,
    });
  const input = twoRegionInput({
    evidence: [
      member("us-east-1"),
      member("us-west-2", { delivered_minutes_ago: 430 }),
      detectorRecord(),
      detectorRecord({ region: "us-west-2" }),
      organizationRecord(),
      orgAccountRecord("123456789012"),
      orgAccountRecord("210987654321"),
      passwordPolicyRecord(),
    ],
    events: [cmkUseEvent()],
  });
  const ctx0 = buildRuleCtx(RuleCtxInput.parse(input));
  const ctx = { ...ctx0, run: { ...ctx0.run, cloudtrail_source: "auto" as const } };
  const out = withFindingHasher(keyedHasher(), () => runEngine([V002], ctx, "detect"));
  return out.findings.filter((f) => String(f.facts.check).startsWith("trail_"));
}

/** Credentialless root, the management role, and one role for an account whose membership is unknown. */
export function newMemberAccountFindings(regions: readonly string[]): Finding[] {
  const role = (name: string, account: string) => roleRecord(name, [{ aws: [accountRoot(account)] }]);
  const receipts = healthyReceipts().filter((r) => r.collector !== "orgs");
  const input = baseInput({
    regions_by_account: { [ACCOUNT]: [...regions] },
    evidence: [
      passwordPolicyRecord(),
      organizationRecord(OTHER_ACCOUNT),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, {
        is_root: true,
        password_enabled: false,
        root_access_keys_present: false,
        mfa_active: false,
      }),
      role("OrganizationAccountAccessRole", OTHER_ACCOUNT),
      role("OutsideRole", EXTERNAL_ACCOUNT),
    ],
    controls: absenceControls(),
    receipts: [
      ...receipts,
      ...regions
        .filter((region) => region !== REGION)
        .flatMap((region) =>
          receipts.filter((r) => r.region === REGION && r.collector !== "s3").map((r) => ({ ...r, region })),
        ),
      receipt("orgs", { status: "PARTIAL", reason: "AccessDenied", items: 1 }),
    ],
  });
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const out = withFindingHasher(keyedHasher(), () => runEngine([V002, V009, V022], ctx, "detect"));
  return out.findings.filter(
    (f) => f.facts.check === "gd_detector_absent" || f.rule_id === "V-009" || f.rule_id === "V-022",
  );
}

/**
 * The default security group of the network Warden's ECS stack makes, as AWS creates every VPC's: all traffic from
 * itself in, everything out. Rule V-051 files it as the estate's.
 */
export function ownDefaultGroupFindings(): Finding[] {
  const sg = group("wardensec-ecs-default", [], {
    isDefault: true,
    egress: 1,
    inbound: [{ IpProtocol: "-1", UserIdGroupPairs: [{ GroupId_h: "0".repeat(32) }] }],
  });
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [sg] })));
  const out = withFindingHasher(keyedHasher(), () => runEngine([V051], ctx, "detect"));
  return out.findings.filter((f) => f.facts.check === "default_sg_open");
}
