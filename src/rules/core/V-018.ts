import { baselinePrincipal, NAMES_LEARNED, roleHistory } from "../../diff/aggregates.js";
import type {
  AccountId,
  BehavioralAggregates,
  EventFamily,
  EventRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  Region,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, foreignNetwork, ruleMajor, sha256Hex, UserHandle } from "../../model/index.js";
import { type JoinedReads, joinBatchReads, namedResources } from "../../normalise/named-secrets.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { gateChecks, HELD_MAX_AGE_HOURS } from "../checks.js";
import { isVerifiedTrue, verified } from "../facts/index.js";
import { historyKey, regionalHistory } from "../facts/scope.js";
import { type Burst, type BurstPrior, burstFacts, burstsOf, namesCapped, priorOf } from "../shared/bursts.js";
import { ownRole, ownSession, setupSession } from "../shared/own.js";
import { requestTitles } from "../shared/request-titles.js";
import { byTime, densestHour, densestWithin, outcomeHour } from "../shared/windows.js";
import {
  type CheckDecl,
  type CoverageView,
  type Rule,
  type RuleCtx,
  type RuleNeed,
  type ScopeRef,
  stateSnapshot,
} from "../types.js";
import { roleInstance, secretSyncContext } from "./secret-sync.js";

// V-018 Secret-store reconnaissance (row V-018; aws SC-01, SC-02, SC-03, CP-04). HIGH; CRITICAL when a call went
// through (or, for the refused check, was attempted) by a principal outside the organization or the root user, or from
// a Tor exit or a listed address.
const RULE_ID = "V-018";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws SC-01", "aws SC-02", "aws SC-03", "aws CP-04"];
export const WARM_DAYS = 7;
export const REFUSED_PER_HOUR = 10;
export const NEW_PAIRS_PER_HOUR = 5;
export const LIST_CALLS_PER_HOUR = 5;
export const DECRYPT_SPIKE_FLOOR = 200;
export const DECRYPT_SPIKE_FACTOR = 5;
export const HARVEST_CALLS_PER_HOUR = 5;
// The burst needs no history: twice the warm sweep's count of secrets, in a twelfth of its window.
export const BURST_SECRETS = 10;
export const BURST_MINUTES = 5;
// The history a log run reads (collectors/aws/cloudtrail-events.ts eventWindow): 25 h ending now−15 min.
export const LOOKUP_WINDOW_HOURS = 25;
export const LOOKUP_LAG_MINUTES = 15;
const MAX_CITATIONS = 25;
const MAX_SESSIONS = 8;

export const TITLES = {
  SECRET_READS_REFUSED: "Secret reads refused in volume",
  SECRET_SWEEP_NEW: "Secrets or parameters read in a sweep by a principal that never read them",
  SECRET_BURST: "Many secrets read within minutes by one principal",
  STORE_LISTING_NEW: "Secret or parameter stores listed repeatedly by a principal that never listed them",
  PARAMETER_PATH_DECRYPT: "Parameter path read with decryption by a principal that never did",
  KMS_DECRYPT_SPIKE: "Key decryption far above the principal's usual volume",
  INSTANCE_SECRET_HARVEST: "Instance passwords or launch data read in a burst",
} as const;
export type Code = keyof typeof TITLES;
export const CODES = Object.keys(TITLES) as Code[];

interface Reads {
  family: EventFamily;
  source: string;
  names: readonly string[];
}
const READS: Readonly<Record<Code, readonly Reads[]>> = {
  SECRET_READS_REFUSED: [
    { family: "ember_probe", source: "secretsmanager.amazonaws.com", names: ["GetSecretValue", "BatchGetSecretValue"] },
  ],
  SECRET_SWEEP_NEW: [
    { family: "ember_probe", source: "secretsmanager.amazonaws.com", names: ["GetSecretValue", "BatchGetSecretValue"] },
    { family: "ember_probe", source: "ssm.amazonaws.com", names: ["GetParameter", "GetParameters"] },
  ],
  SECRET_BURST: [
    { family: "ember_probe", source: "secretsmanager.amazonaws.com", names: ["GetSecretValue", "BatchGetSecretValue"] },
  ],
  STORE_LISTING_NEW: [
    { family: "secret_recon", source: "secretsmanager.amazonaws.com", names: ["ListSecrets"] },
    { family: "secret_recon", source: "ssm.amazonaws.com", names: ["DescribeParameters"] },
  ],
  PARAMETER_PATH_DECRYPT: [{ family: "ember_probe", source: "ssm.amazonaws.com", names: ["GetParametersByPath"] }],
  KMS_DECRYPT_SPIKE: [
    {
      family: "sign",
      source: "kms.amazonaws.com",
      names: ["Decrypt", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext"],
    },
  ],
  INSTANCE_SECRET_HARVEST: [
    { family: "secret_recon", source: "ec2.amazonaws.com", names: ["GetPasswordData", "GetLaunchTemplateData"] },
  ],
};
const CHECK_SOURCES: Readonly<Record<Code, readonly SourceRef[]>> = {
  SECRET_READS_REFUSED: ["aws SC-01"],
  SECRET_SWEEP_NEW: ["aws SC-01", "aws SC-02"],
  SECRET_BURST: ["aws SC-01"],
  STORE_LISTING_NEW: ["aws SC-01", "aws SC-02"],
  PARAMETER_PATH_DECRYPT: ["aws SC-02"],
  KMS_DECRYPT_SPIKE: ["aws SC-03"],
  INSTANCE_SECRET_HARVEST: ["aws CP-04"],
};
const ATTCK: Readonly<Record<Code, readonly string[]>> = {
  SECRET_READS_REFUSED: ["T1555.006"],
  SECRET_SWEEP_NEW: ["T1555.006"],
  SECRET_BURST: ["T1555.006"],
  STORE_LISTING_NEW: ["T1555.006", "T1580"],
  PARAMETER_PATH_DECRYPT: ["T1555.006"],
  KMS_DECRYPT_SPIKE: ["T1555.006"],
  INSTANCE_SECRET_HARVEST: ["T1552"],
};
export const CROSS_REGION_CODES: ReadonlySet<Code> = new Set([
  "SECRET_SWEEP_NEW",
  "STORE_LISTING_NEW",
  "KMS_DECRYPT_SPIKE",
]);
// The behavioral checks that compare calls, not secrets: a role is one principal across its sessions.
const BY_ROLE: ReadonlySet<Code> = new Set(["STORE_LISTING_NEW", "PARAMETER_PATH_DECRYPT", "KMS_DECRYPT_SPIKE"]);
export const LOG_CODES: ReadonlySet<Code> = new Set([
  "SECRET_READS_REFUSED",
  "SECRET_BURST",
  "INSTANCE_SECRET_HARVEST",
]);
// The install's own work: listing the stores, and asking for a secret setup has not made yet. A refusal is never
// work; only the secret reader reads values.
const NOT_MADE = "ResourceNotFoundException";
function ownWork(code: Code, e: EventRecord): boolean {
  return code === "STORE_LISTING_NEW"
    ? e.error_code === undefined
    : code === "SECRET_READS_REFUSED" && e.error_code === NOT_MADE;
}

const needsOf = (code: Code): RuleNeed[] =>
  READS[code].flatMap((r) => r.names.map((n) => `ev:${r.family}/${n}` as RuleNeed));

export const CHECKS: readonly CheckDecl[] = CODES.map((code) => ({
  id: code,
  mode: LOG_CODES.has(code) ? "log" : "behavioral",
  needs: needsOf(code),
  ...(code === "SECRET_BURST"
    ? { snapshot_needs: { kinds: ["iam.role"], max_age_hours: HELD_MAX_AGE_HOURS, optional: true } }
    : {}),
  titles: [TITLES[code]],
}));

const WATCH: readonly string[] = [
  ...new Set(CODES.flatMap((c) => READS[c].flatMap((r) => r.names))),
  "AssumeRoleWithWebIdentity",
];
const FIELDS: FieldPath[] = [
  "event_name",
  "error_code",
  "principal.arn_h",
  "principal.type",
  "principal.in_org",
  "principal.account",
  "src.ip_class",
];

function codesOf(e: EventRecord): Code[] {
  return CODES.filter((code) => READS[code].some((r) => r.source === e.event_source && r.names.includes(e.event_name)));
}

function judged(e: EventRecord): boolean {
  return e.principal.type !== "AWSService" && e.principal.slr !== true;
}

// ---- the baseline ----

interface Baseline {
  // Retained days before today on which the family drained in the account.
  days: number;
  // Those of them that also learned the secrets a call named only in its request.
  named: number;
  // principal_h|event_name, principal_h|resource_h seen on those days.
  calls: ReadonlySet<string>;
  pairs: ReadonlySet<string>;
  // role_h|resource_h: what a role's sessions read on those days; a role's session names change, the role does not.
  rolePairs: ReadonlySet<string>;
  // principal_h → the most calls of the given names on one baseline day.
  busiest: ReadonlyMap<KeyedHash, number>;
  // The first baseline day (YYYY-MM-DD), and the role IDs IAM shows created on or after it: a role recreated under the
  // same name is a new generation, and the secrets its ARN read on earlier days are not its own.
  since?: string;
  newer?: ReadonlySet<KeyedHash>;
}

export function baselineOf(
  aggregates: BehavioralAggregates | null,
  now: string,
  account: AccountId,
  region: string,
  family: EventFamily,
  names: readonly string[] = [],
): Baseline {
  const today = now.slice(0, 10);
  const calls = new Set<string>();
  const pairs = new Set<string>();
  const rolePairs = new Set<string>();
  const busiest = new Map<KeyedHash, number>();
  let days = 0;
  let named = 0;
  let since: string | undefined;
  for (const [day, agg] of Object.entries(aggregates?.daily ?? {})) {
    if (day >= today) continue;
    const read = agg.drained[`${historyKey(RULE_ID, account, region, "maturity")}|${family}`] === 1;
    if (!read) continue;
    days++;
    if (Object.hasOwn(agg.role_secret_pairs, NAMES_LEARNED)) named++;
    if (since === undefined || day < since) since = day;
    const daily = new Map<KeyedHash, number>();
    for (const [k, n] of Object.entries(agg.principal_event)) {
      calls.add(k);
      const [p, name] = k.split("|") as [KeyedHash, string];
      if (names.includes(name)) daily.set(p, (daily.get(p) ?? 0) + n);
    }
    for (const k of Object.keys(agg.principal_secret_pairs)) pairs.add(k);
    for (const k of Object.keys(agg.role_secret_pairs)) rolePairs.add(k);
    for (const [p, n] of daily) busiest.set(p, Math.max(busiest.get(p) ?? 0, n));
  }
  return { days, named, calls, pairs, rolePairs, busiest, ...(since === undefined ? {} : { since }) };
}

// ---- findings ----

interface Group {
  code: Code;
  account: AccountId;
  principal: KeyedHash;
  events: EventRecord[];
  // What the window measured: distinct secrets or parameters, calls, or the spike's baseline.
  distinct?: number;
  busiest?: number;
  // The window counts secrets named only in a request: its history is the days that learned such names.
  byName?: boolean;
  crossRegion?: boolean;
  window_minutes?: number;
  // A burst check's bursts in the read window, the latest cited; and whether a read of its names was capped.
  bursts?: readonly Burst[];
  capped?: boolean;
  prior?: BurstPrior;
  historyFrom?: number;
  // The cited burst was made wholly before the install first watched: shown at INFO, never paged.
  before?: boolean;
  // Setup's own work only (rules/shared/own.ts): shown at INFO, never a case.
  setup?: boolean;
  sync?: "differs" | "unknown";
  role?: KeyedHash;
}

const HOSTILE: ReadonlySet<string> = new Set(["tor_exit", "known_bad"]);
// Membership as the event carries it: inside (its own account or the organization), outside, or not known.
function membershipOf(ctx: RuleCtx, e: EventRecord): "member" | "not_member" | "unknown" {
  if (e.principal.account === e.account || e.principal.in_org) return "member";
  return isVerifiedTrue(ctx.facts.ownership.callerOutsideOrg(e)) ? "not_member" : "unknown";
}

type MembershipOf = (event: EventRecord) => ReturnType<typeof membershipOf>;
const flagged = (e: EventRecord, membership: MembershipOf): boolean =>
  membership(e) === "not_member" || e.principal.type === "Root" || HOSTILE.has(e.src.ip_class);

function conditionKeys(code: string, principal: string, account: string, region?: string): string[] {
  return [code, `p:${principal}`, `acct:${account}`, ...(region ? [region] : [])];
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  g: Group,
  base: Baseline,
  membership: MembershipOf,
  reads: JoinedReads,
): Finding {
  const head = g.events[0] as EventRecord;
  const behavioral = !LOG_CODES.has(g.code);
  const learning = behavioral && base.days < WARM_DAYS;
  const role = g.role;
  const issuer = UserHandle.safeParse(head.request.role_issuer_handle);
  const grouped = issuer.success && role !== undefined;
  const sessions = new Map<KeyedHash, EventRecord>();
  if (grouped)
    for (const e of g.events) {
      const key = e.principal.access_key_h;
      if (key !== undefined && !sessions.has(key)) sessions.set(key, e);
    }
  const shown = [...sessions.values()]
    .flatMap((e) => {
      const h = UserHandle.safeParse(e.request.role_session_handle);
      return h.success ? [{ e, handle: h.data }] : [];
    })
    .slice(0, MAX_SESSIONS);
  const byResource = new Map<string, EventRecord>();
  // Every secret of the window is cited before a second read of any.
  if (g.code === "SECRET_BURST" || g.code === "SECRET_SWEEP_NEW") {
    for (const e of g.events) {
      for (const r of resourcesOf(e)) if (!byResource.has(r)) byResource.set(r, e);
    }
  }
  const regional = g.crossRegion ? [...new Map(g.events.map((e) => [e.region, e])).values()] : [];
  // A batch's own call is cited too: it alone records the address, client and key its secrets were read with. One
  // goes before the secrets, the others after every secret.
  const [batch, ...batches] = new Set(g.events.flatMap((e) => reads.batchOf.get(e.tid) ?? []));
  const evidence = [
    ...new Set(
      [
        // First, in the order of the session resources: evidence-view.ts pairs the two by position.
        ...shown.map((s) => s.e),
        ...regional,
        ...(batch === undefined ? [] : [batch]),
        ...byResource.values(),
        ...batches,
        ...g.events,
      ].map((e) => reads.recorded.get(e.tid) ?? e),
    ),
  ].slice(0, MAX_CITATIONS);
  const memberships = g.events.map(membership);
  const outside = memberships.includes("not_member");
  const judgedOn = g.code === "SECRET_READS_REFUSED" ? g.events : g.events.filter((e) => e.error_code === undefined);
  const escalates = judgedOn.some((e) => flagged(e, membership));
  const prov = { source: "cloudtrail.event", kind: "event" as const, observed_at: head.time, refs: [head.tid] };
  const escalatesFact = verified("reach", "secret_recon_escalated", escalates, prov);
  const rootFact = ctx.facts.reach.callerRootAny(g.events);
  const hostileFact = ctx.facts.reach.callerHostileIp(g.events);
  const externalFact = ctx.facts.reach.externalPrincipal(
    judgedOn.some((e) => membership(e) === "not_member"),
    "cloudtrail.event",
    head.time,
    [head.tid],
    "event",
  );
  const isInfo = g.setup === true || g.before === true;
  const infoFact = verified("environment", "secret_recon_setup_or_history", isInfo, prov);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: isInfo ? "info" : "high",
    ceiling: g.code === "SECRET_BURST" && !escalates ? "high" : "critical",
    band: rule.band,
    escalate: isInfo ? [] : [{ when: escalatesFact, to: "critical" }],
    externalPrincipal: externalFact,
    basis: [rootFact, hostileFact, infoFact],
  });
  const facts: Facts = {
    code: g.code,
    principal_h: grouped ? (head.principal.session_issuer_h ?? g.principal) : readerOf(g.code, head),
    sync_identity_h: g.principal,
    ...(grouped && role !== undefined
      ? { role_instance_h: role, sessions: sessions.size, sessions_shown: shown.length }
      : {}),
    ...(g.sync === undefined ? {} : { sync_context: g.sync }),
    principal_type: head.principal.type,
    calls: g.events.length,
    // A burst row is the bursts it counts, and is history by its latest burst, as the burst logic decides.
    ...lastCallOf(g.bursts === undefined ? g.events : g.bursts.flatMap((b) => b.events)),
    denied: g.events.filter((e) => e.error_code !== undefined).length,
    outside_org: outside,
    by_root: isVerifiedTrue(rootFact),
    hostile_source: isVerifiedTrue(hostileFact),
    ...(g.distinct === undefined ? {} : { distinct: g.distinct }),
    ...(g.busiest === undefined ? {} : { baseline_daily_max: g.busiest }),
    ...(g.window_minutes === undefined ? {} : { window_minutes: g.window_minutes }),
    ...(g.bursts === undefined
      ? {}
      : {
          before_install: g.before === true,
          ...burstFacts(g.bursts, g.capped === true, g.prior, g.historyFrom ?? 0, BURST_MINUTES * 60_000),
        }),
    ...(behavioral ? { baseline_days: base.days, learning } : {}),
    ...(g.setup === true ? { setup_role: true } : {}),
  };
  const regions = regional.map((e) => e.region).sort();
  regions.forEach((region, i) => {
    facts[`region_${i + 1}`] = region;
  });
  const region = behavioral && !g.crossRegion ? head.region : undefined;
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeys(g.code, g.principal, g.account, region),
    ...(region ? { region } : {}),
    mode: behavioral ? "behavioral" : "log",
    title: g.code !== "SECRET_READS_REFUSED" && facts.denied ? requestTitles[RULE_ID] : TITLES[g.code],
    account: g.account,
    resources: grouped
      ? [
          { handle: issuer.data, type: "AWS::IAM::Role", asset_class: "identity" },
          ...shown.map(({ handle }) => ({
            handle,
            type: "AWS::STS::Session",
            asset_class: "identity" as const,
          })),
        ]
      : [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    evidence: evidence.map((e) =>
      citeEvent(e, [
        ...FIELDS,
        ...(grouped ? (["principal.session_issuer_h", "request.role_instance_h"] as const) : []),
        ...(g.crossRegion ? (["region"] as const) : []),
      ]),
    ),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...ATTCK[g.code]], sources: [...CHECK_SOURCES[g.code]] },
    exposure: graded.exposure,
  });
  return learning ? { ...f, state: "LEARNING" } : f;
}

// ---- the checks ----

const principalOf = (e: EventRecord): string => e.principal.arn_h;
const readerOf = (code: Code, e: EventRecord): KeyedHash =>
  BY_ROLE.has(code) ? baselinePrincipal(e) : e.principal.arn_h;
const resourcesOf = (e: EventRecord): string[] => namedResources(e).map((r) => r.arn_h);

// Without a keyed name, the id asked for: a per-run handle no baseline day vouches for.
function secretsOf(e: EventRecord): string[] {
  const named = resourcesOf(e);
  if (named.length > 0) return named;
  const id = e.request.secretId;
  return typeof id === "string" ? [`id:${id}`] : [];
}

// A secret the caller read on a baseline day, by this session or by the role behind it (a sync job's sessions change).
// The role counts by its ARN, as alpha.2 kept it, and by its immutable role ID, which the aggregates now also keep.
function knownTo(e: EventRecord, base: Baseline, secret: string): boolean {
  const issuer = e.principal.session_issuer_h;
  const role = roleInstance(e);
  const generation = role !== undefined && base.newer?.has(role) === true;
  return (
    base.pairs.has(`${principalOf(e)}|${secret}`) ||
    (issuer !== undefined && !generation && base.rolePairs.has(`${issuer}|${secret}`)) ||
    (role !== undefined && base.rolePairs.has(`${role}|${secret}`))
  );
}

type Windowed = (
  events: readonly EventRecord[],
  base: (event: EventRecord) => Baseline,
  historyFrom: number,
  prior: BurstPrior | undefined,
  sync: ReturnType<typeof secretSyncContext>,
  watched: number | undefined,
  membership: MembershipOf,
  heldFrom: (e: EventRecord) => number,
) => Partial<Group> | null;

function sourceOf(e: EventRecord): string {
  return JSON.stringify([
    e.region,
    e.principal.account,
    e.src.ip_h,
    e.vpc_endpoint === true,
    foreignNetwork(e),
    e.request.role_ua_h ?? e.ua_class,
  ]);
}

function readTimes(events: readonly EventRecord[], before: number): Map<string, number[]> {
  const times = new Map<string, number[]>();
  for (const e of events) {
    const at = Date.parse(e.time);
    if (e.error_code !== undefined || at >= before) continue;
    const source = sourceOf(e);
    const keys = [source, ...secretsOf(e).map((secret) => `${source}|${secret}`)];
    for (const key of keys) {
      const seen = times.get(key);
      if (seen === undefined) times.set(key, [at]);
      else seen.push(at);
    }
  }
  return times;
}

const BURST_SPAN_MS = BURST_MINUTES * 60_000;

function peakRate(times: readonly number[]): number {
  let left = 0;
  let peak = 0;
  for (const [right, at] of times.entries()) {
    while (at - (times[left] as number) > BURST_SPAN_MS) left++;
    peak = Math.max(peak, right - left + 1);
  }
  return peak;
}

function rateExceeded(times: readonly number[], limit: number): ReadonlySet<number> {
  const exceeded = new Set<number>();
  let markedThrough = -1;
  for (let right = limit; right < times.length; right++) {
    const left = right - limit;
    if ((times[right] as number) - (times[left] as number) > BURST_SPAN_MS) continue;
    for (let i = Math.max(left, markedThrough + 1); i <= right; i++) exceeded.add(times[i] as number);
    markedThrough = right;
  }
  return exceeded;
}

function scheduled(
  events: readonly EventRecord[],
  historyFrom: (e: EventRecord) => number,
  watched: number | undefined,
  openedMs = Number.POSITIVE_INFINITY,
): (e: EventRecord, secret: string) => boolean {
  const cutoff = Math.min(watched ?? Number.POSITIVE_INFINITY, openedMs);
  const times = readTimes(events, cutoff);
  const overRate = new Map<string, ReadonlySet<number>>();
  if (watched !== undefined) {
    for (const [key, observed] of readTimes(events, Number.POSITIVE_INFINITY)) {
      const past = times.get(key);
      if (past !== undefined) overRate.set(key, rateExceeded(observed, peakRate(past)));
    }
  }
  return (e, secret) => {
    const t = Date.parse(e.time);
    const source = sourceOf(e);
    const key = `${source}|${secret}`;
    const at = times.get(key) ?? [];
    if (watched !== undefined && t >= watched) {
      // Two separated observations preceding the watch (and any open burst) establish the secret and its rate.
      const first = at[0];
      const last = at.at(-1);
      return (
        first !== undefined &&
        last !== undefined &&
        last - first > BURST_SPAN_MS &&
        t - first > BURST_SPAN_MS &&
        !overRate.get(key)?.has(t) &&
        !overRate.get(source)?.has(t)
      );
    }
    if (at.some((x) => x < t - BURST_SPAN_MS)) return true;
    const next = at.find((x) => x > t + BURST_SPAN_MS);
    return next !== undefined && t - (next - t) < historyFrom(e);
  };
}

function cappedIn(coverage: CoverageView, account: AccountId, region: Region, names: readonly string[]): boolean {
  return (coverage.eventFamilies?.({ account, region } as ScopeRef) ?? []).some((f) =>
    f.names.some((n) => names.includes(n.name) && n.stop === "PageBudget"),
  );
}

function assumed(e: EventRecord): boolean {
  return e.principal.type === "AssumedRole" || e.principal.session_issuer_h !== undefined;
}

function identityOf(e: EventRecord): KeyedHash {
  const role = roleInstance(e);
  if (role !== undefined || !assumed(e)) return role ?? e.principal.arn_h;
  // Without a credential the session ARN is the reader: one call is never a reader of its own, or no burst could form.
  const key = e.principal.access_key_h;
  const issuer = e.principal.session_issuer_h ?? null;
  const identity = key === undefined ? [e.principal.arn_h, issuer] : [key, e.principal.arn_h, issuer];
  return sha256Hex(JSON.stringify(identity)).slice(0, 32);
}

// A legacy row can keep its identity only when its own cited calls establish exactly one role generation.
function aliasesOf(ctx: RuleCtx, events: readonly EventRecord[]): Map<string, string> {
  const byTid = new Map<string, EventRecord>(events.map((e) => [e.tid, e]));
  const changes = new Map<string, Set<string>>();
  const generations = new Map<string, Set<string>>();
  for (const e of events) {
    const arn = e.principal.session_issuer_h;
    if (arn === undefined) continue;
    const key = `${e.account}|${arn}`;
    const ids = generations.get(key) ?? new Set<string>();
    ids.add(roleInstance(e) ?? "unknown");
    generations.set(key, ids);
  }
  const previous = [...ctx.history.baseline, ...(ctx.sync_predecessors ?? [])];
  const stored = new Set(previous.map((f) => f.fingerprint));
  for (const f of previous) {
    if (f.rule_id !== RULE_ID || typeof f.facts.code !== "string") continue;
    const arn = f.facts.principal_h;
    const identity = f.facts.sync_identity_h ?? f.facts.role_instance_h ?? arn;
    if (
      typeof arn !== "string" ||
      typeof identity !== "string" ||
      f.fingerprint !==
        fingerprintFor(RULE_ID, ruleMajor(VERSION), conditionKeys(f.facts.code, identity, f.account, f.region))
    )
      continue;
    let generation = f.facts.role_instance_h;
    if (typeof generation !== "string") {
      if (f.evidence.length === 0) continue;
      const resolved = f.evidence.map((c) => byTid.get(c.ref));
      const first = resolved[0];
      generation = first === undefined ? undefined : roleInstance(first);
      if (
        generation === undefined ||
        generations.get(`${f.account}|${arn}`)?.size !== 1 ||
        !resolved.every(
          (e) =>
            e !== undefined &&
            e.account === f.account &&
            e.principal.session_issuer_h === arn &&
            roleInstance(e) === generation,
        )
      )
        continue;
      const canonical = fingerprintFor(
        RULE_ID,
        ruleMajor(VERSION),
        conditionKeys(f.facts.code, generation, f.account, f.region),
      );
      if (stored.has(canonical)) continue;
    }
    if (typeof generation !== "string") continue;
    const key = conditionKeys(f.facts.code, generation, f.account, f.region).join("|");
    const claims = changes.get(key) ?? new Set<string>();
    claims.add(identity);
    changes.set(key, claims);
  }
  const aliases = new Map<string, string>();
  const claims = new Map<string, string>();
  const conflicted = new Set<string>();
  for (const [key, ids] of changes) {
    const [id] = ids;
    if (ids.size !== 1 || id === undefined) continue;
    const [code, , account, region] = key.split("|");
    const claim = `${code}|${account}|${region ?? ""}|${id}`;
    const prior = claims.get(claim);
    if (prior !== undefined) {
      aliases.delete(prior);
      conflicted.add(claim);
    } else if (!conflicted.has(claim)) {
      aliases.set(key, id);
      claims.set(claim, key);
    }
  }
  return aliases;
}

function reconHour(events: readonly EventRecord[], minimum: number, membership: MembershipOf) {
  return outcomeHour(
    events,
    (e) => e.tid,
    minimum,
    (e) => flagged(e, membership),
  );
}

// Per check: the events (already filtered to its names and a single principal) that make a finding, or null.
const JUDGE: Readonly<Record<Code, Windowed>> = {
  SECRET_READS_REFUSED: (events) => {
    const refused = events.filter((e) => e.error_code !== undefined);
    const w = densestHour(refused, (e) => e.tid, REFUSED_PER_HOUR);
    return w === null ? null : { events: w };
  },
  SECRET_SWEEP_NEW: (events, base, _history, _prior, sync) => {
    // Only the resources the principal never read count, each of them: one event may name several.
    const unread = (e: EventRecord): string[] =>
      sync.routine.has(e.tid) ? [] : resourcesOf(e).filter((r) => !knownTo(e, base(e), r));
    const fresh = events.filter((e) => e.error_code === undefined && unread(e).length > 0);
    // After an upgrade the older days learned listed resources only. What those days can judge is judged first, so
    // secrets known only by name never turn a finding with a full history back into one that is still learning.
    const early = (e: EventRecord) => e.resources.length === 0 && base(e).named < Math.min(base(e).days, WARM_DAYS);
    const listed = fresh.filter((e) => !early(e));
    const settled = densestHour(listed, unread, NEW_PAIRS_PER_HOUR);
    const w = settled ?? (listed.length === fresh.length ? null : densestHour(fresh, unread, NEW_PAIRS_PER_HOUR));
    if (w === null) return null;
    return { events: w, distinct: new Set(w.flatMap(unread)).size, byName: w.some(early) };
  },
  SECRET_BURST: (events, base, historyFrom, prior, sync, watched, membership, heldFrom) => {
    const routine = scheduled(events, heldFrom, watched, prior === undefined ? undefined : Date.parse(prior.first));
    const fresh = (e: EventRecord): string[] => {
      if (sync.routine.has(e.tid)) return [];
      if (flagged(e, membership) || sync.differs.has(e.tid)) return secretsOf(e);
      const historical = watched === undefined || Date.parse(e.time) < watched;
      return secretsOf(e).filter((s) => !(historical && knownTo(e, base(e), s)) && !routine(e, s));
    };
    const read = events.filter((e) => e.error_code === undefined && fresh(e).length > 0);
    const span = BURST_MINUTES * 60_000;
    // Once a burst reaches the moment watching began, the bursts made wholly before it are history, not this row's.
    const all = burstsOf(read, fresh, BURST_SECRETS, span);
    const live = watched === undefined ? all : all.filter((b) => b.events.some((e) => Date.parse(e.time) >= watched));
    const bursts = live.length > 0 ? live : all;
    const latest = bursts.at(-1);
    if (latest === undefined) return null;
    const w = densestWithin(latest.events, fresh, BURST_SECRETS, span) as EventRecord[];
    return {
      events: w,
      distinct: new Set(w.flatMap(fresh)).size,
      window_minutes: BURST_MINUTES,
      bursts,
      ...(prior === undefined ? {} : { prior }),
      historyFrom,
    };
  },
  STORE_LISTING_NEW: (events, base, _history, _prior, _sync, _watched, membership) => {
    const fresh = events.filter((e) => !base(e).calls.has(`${baselinePrincipal(e)}|${e.event_name}`));
    const w = reconHour(fresh, LIST_CALLS_PER_HOUR, membership);
    return w === null ? null : { events: w };
  },
  PARAMETER_PATH_DECRYPT: (events, base) => {
    const fresh = events.filter(
      (e) => e.request.withDecryption === true && !base(e).calls.has(`${baselinePrincipal(e)}|${e.event_name}`),
    );
    return fresh.length === 0 ? null : { events: fresh };
  },
  KMS_DECRYPT_SPIKE: (events, base, _history, _prior, _sync, _watched, membership) => {
    const all = events.filter((e) => e.invoked_by === undefined);
    if (all.length === 0) return null;
    // A role no earlier day counted has no volume of its own to compare its sessions' sum with: each session is judged
    // alone, and the row is the worst one that reaches the floor, a flagged call before a larger count.
    if (!all.some((e) => base(e).busiest.has(baselinePrincipal(e)))) {
      const sessions = new Map<string, EventRecord[]>();
      for (const e of all) {
        const list = sessions.get(principalOf(e));
        if (list === undefined) sessions.set(principalOf(e), [e]);
        else list.push(e);
      }
      const windows = [...sessions.values()].flatMap((es) => {
        const w = reconHour(es, DECRYPT_SPIKE_FLOOR, membership);
        return w === null ? [] : [w];
      });
      const rank = (w: readonly EventRecord[]): number => (w.some((e) => flagged(e, membership)) ? 1 : 0);
      const [worst] = windows.sort((a, b) => rank(b) - rank(a) || b.length - a.length);
      return worst === undefined ? null : { events: worst, busiest: 0 };
    }
    const regionalMaxima = new Map(all.map((e) => [e.region, base(e).busiest.get(baselinePrincipal(e)) ?? 0]));
    const busiest = Math.min(...regionalMaxima.values());
    const threshold = Math.max(DECRYPT_SPIKE_FLOOR, DECRYPT_SPIKE_FACTOR * busiest);
    // The role's own volume explains its workload's calls. It explains nothing about calls from a listed address.
    const w =
      reconHour(all, threshold, membership) ??
      reconHour(
        all.filter((e) => HOSTILE.has(e.src.ip_class)),
        DECRYPT_SPIKE_FLOOR,
        membership,
      );
    return w === null ? null : { events: w, busiest };
  },
  INSTANCE_SECRET_HARVEST: (events, _base, _history, _prior, _sync, _watched, membership) => {
    const w = reconHour(events, HARVEST_CALLS_PER_HOUR, membership);
    return w === null ? null : { events: w };
  },
};

export const V018: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Secret-store reconnaissance",
  titles: [...Object.values(TITLES), requestTitles[RULE_ID]],
  pack: "core",
  mode: ["log", "behavioral"],
  band: ["info", "critical"],
  sources: [...SOURCES],
  needs: [...CODES.flatMap(needsOf), "iam.role"],
  eventWatch: [...WATCH],
  checkFact: "code",
  checks: CHECKS,
  warmDays: WARM_DAYS,
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-018/pos/refused-reads-and-secret-sweep.json",
      "fixtures/rules/V-018/pos/listing-path-and-harvest.json",
      "fixtures/rules/V-018/pos/path-decrypt-learning.json",
      "fixtures/rules/V-018/pos/day-zero-secret-burst.json",
    ],
    negative: [
      "fixtures/rules/V-018/neg/known-readers-services-and-low-volume.json",
      "fixtures/rules/V-018/neg/role-reads-its-usual-secrets.json",
    ],
    empty: ["fixtures/rules/V-018/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const reads = joinBatchReads(ctx.events);
    const events = [...reads.events].sort(byTime);
    const sync = secretSyncContext(ctx);
    const membership: MembershipOf = (e) => membershipOf(ctx, e);
    const aliases = aliasesOf(ctx, events);
    const baselines = new Map<string, Baseline>();
    const roles = stateSnapshot(ctx).byKind("iam.role");
    const baseFor = (account: AccountId, region: string, code: Code): Baseline => {
      const family = (READS[code][0] as Reads).family;
      const k = `${account}|${region}|${code}`;
      let b = baselines.get(k);
      if (b === undefined) {
        b = baselineOf(
          roleHistory(regionalHistory(ctx, RULE_ID, account, region), events),
          ctx.clock.now,
          account,
          region,
          family,
          code === "KMS_DECRYPT_SPIKE" ? READS[code].flatMap((r) => r.names) : [],
        );
        const since = b.since === undefined ? Number.NaN : Date.parse(`${b.since}T00:00:00Z`);
        const newer = new Set<KeyedHash>();
        for (const r of roles) {
          const created = Date.parse(String(r.material.CreateDate));
          if (r.source.account === account && created >= since) newer.add(r.resource.stable_id_h);
        }
        b = { ...b, newer };
        baselines.set(k, b);
      }
      return b;
    };
    // (code, account, principal) → its events, in time order.
    const buckets = new Map<
      string,
      Pick<Group, "code" | "account" | "principal" | "role" | "events" | "crossRegion">
    >();
    // A name or a run-shaped source identity proves nothing: the reader and the install's roles go by ARN.
    const reader = new Set<KeyedHash>(ctx.run.self_secret_reader_h === undefined ? [] : [ctx.run.self_secret_reader_h]);
    const own = ownSession(ctx.run);
    const setup = setupSession(ctx.run);
    for (const e of events) {
      if (!judged(e)) continue;
      const read = ownRole(e, reader) && (e.error_code === undefined || e.error_code === NOT_MADE);
      for (const code of codesOf(e)) {
        if (read || ((own(e) || ownRole(e, reader)) && ownWork(code, e))) continue;
        const grouped = code === "SECRET_BURST" || code === "SECRET_SWEEP_NEW" || code === "SECRET_READS_REFUSED";
        const role = grouped ? roleInstance(e) : undefined;
        const canonical = grouped ? identityOf(e) : readerOf(code, e);
        const region = LOG_CODES.has(code) ? undefined : e.region;
        const scopes = CROSS_REGION_CODES.has(code) ? [region, undefined] : [region];
        for (const scope of scopes) {
          const key = conditionKeys(code, canonical, e.account, scope).join("|");
          const principal = aliases.get(key) ?? canonical;
          const b = buckets.get(key);
          if (b === undefined)
            buckets.set(key, {
              code,
              account: e.account,
              principal,
              ...(role === undefined ? {} : { role }),
              ...(scope === undefined && region !== undefined ? { crossRegion: true } : {}),
              events: [e],
            });
          else b.events.push(e);
        }
      }
    }
    const historyFrom = Date.parse(ctx.clock.now) - (LOOKUP_LAG_MINUTES + LOOKUP_WINDOW_HOURS * 60) * 60_000;
    // A capped read of the trail is newest first: in that Region the history it holds begins at its oldest read.
    const oldest = new Map<string, number>();
    for (const e of events) {
      const k = `${e.account}|${e.region}`;
      if (!oldest.has(k) && codesOf(e).includes("SECRET_BURST")) oldest.set(k, Date.parse(e.time));
    }
    const heldFrom = (e: EventRecord): number =>
      cappedIn(ctx.coverage, e.account, e.region, READS.SECRET_BURST[0]?.names ?? [])
        ? Math.max(historyFrom, oldest.get(`${e.account}|${e.region}`) ?? historyFrom)
        : historyFrom;
    const watched = ctx.run.watching_since === undefined ? undefined : Date.parse(ctx.run.watching_since);
    const out: Finding[] = [];
    for (const b of buckets.values()) {
      const baseOf = (e: EventRecord) => baseFor(e.account, e.region, b.code);
      if (b.crossRegion && new Set(b.events.map((e) => e.region)).size < 2) continue;
      const prior =
        b.code === "SECRET_BURST"
          ? priorOf(
              ctx.history.baseline,
              fingerprintFor(RULE_ID, ruleMajor(VERSION), conditionKeys(b.code, b.principal, b.account)),
              ctx.history.elsewhere,
            )
          : undefined;
      const verdict = JUDGE[b.code](b.events, baseOf, historyFrom, prior, sync, watched, membership, heldFrom);
      if (verdict === null) continue;
      const regional = [...new Map((verdict.events ?? b.events).map((e) => [e.region, e])).values()];
      if (b.crossRegion && regional.length < 2) continue;
      const history = (b: Baseline): Baseline => (verdict.byName === true ? { ...b, days: b.named } : b);
      const base = regional
        .map((e) => history(baseOf(e)))
        .reduce((least, observed) => (observed.days < least.days ? observed : least));
      const capped =
        b.code === "SECRET_BURST" && namesCapped(ctx.coverage, b.account, READS.SECRET_BURST[0]?.names ?? []);
      const last = verdict.bursts?.at(-1)?.events.at(-1);
      const before = last !== undefined && watched !== undefined && Date.parse(last.time) < watched;
      const g = { ...b, ...verdict, ...(capped ? { capped } : {}), ...(before ? { before } : {}) };
      const syncContext = g.events.some((e) => sync.differs.has(e.tid))
        ? "differs"
        : g.events.some(assumed)
          ? "unknown"
          : undefined;
      out.push(
        finding(
          V018,
          ctx,
          {
            ...g,
            ...(syncContext === undefined ? {} : { sync: syncContext }),
            setup: g.events.every((e) => setup(e) && ownWork(b.code, e)),
          },
          base,
          membership,
          reads,
        ),
      );
    }
    return gateChecks(V018, ctx, out);
  },
  fingerprint(f) {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(
        String(f.facts.code),
        String(f.facts.sync_identity_h ?? f.facts.role_instance_h ?? f.facts.principal_h),
        f.account,
        f.region,
      ),
    );
  },
};
