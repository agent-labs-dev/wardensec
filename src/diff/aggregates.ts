import { familyOf as eventFamily } from "../model/event.js";
import {
  AGGREGATE_WINDOW_DAYS,
  accountRegionKey,
  type BaselineDimension,
  type BehavioralAggregates,
  type CollectorReceipt,
  type DailyAggregate,
  EDGE_IDS_MAX,
  EDGE_MINUTES,
  type EventFamilyCoverage,
  type EventRecord,
  emptyDailyAggregate,
  type FingerprintKeyId,
  type IsoDate,
  type IsoDateTime,
  type K8sVerbClass,
  type KeyedHash,
  type UseTier,
  type VerbClass,
} from "../model/index.js";
import type { ScopedHistory } from "../model/scoped-history.js";
import { namedResources } from "../normalise/named-secrets.js";

// 30-day aggregate roll (4b, BehavioralAggregates): today's counters are written only from events whose
// cloudtrail-events receipt drained pagination (next_token_exhausted), days older than the window are dropped, and a
// fingerprint-key rotation re-keys every hash it can map in memory.

// One account-region's event read this run (run/composition.ts EventScope): its window and per-name family receipts.
export interface RollScope {
  account: string;
  region: string;
  from: IsoDateTime;
  to: IsoDateTime;
  families?: readonly EventFamilyCoverage[];
}

export interface RollInput {
  previous: BehavioralAggregates | null;
  previousHistory?: ScopedHistory;
  date: IsoDate;
  events: readonly EventRecord[];
  receipts: readonly CollectorReceipt[];
  fingerprintKeyId: FingerprintKeyId;
  rekey?: ReadonlyMap<KeyedHash, KeyedHash>;
  // The run's event reads: where each ended, what drained, and so which earlier day this read completes.
  scopes?: readonly RollScope[];
  // The cluster audit's per-principal request counts for the day (`k8s_principal_verb`); only authenticated, allowed
  // requests are learned.
  k8s?: readonly K8sPrincipalUse[];
  // What a learned event may teach: every baseline counter ("all", the default), none of them, or only the named
  // dimensions, each released by a signed `baseline.accept`. Failure and delivery counters never ask.
  teach?: (e: EventRecord) => Teach;
}

export type Teach = "all" | "none" | ReadonlySet<BaselineDimension>;

export interface K8sPrincipalUse {
  principal_h: KeyedHash;
  verb: string;
  count: number;
  authenticated: boolean;
  allowed: boolean;
}

export interface RollOutput {
  scoped_history?: ScopedHistory;
  aggregates: BehavioralAggregates;
  scopes_counted: number;
  scopes_skipped: number;
  events_counted: number;
  events_skipped: number;
  days_dropped: number;
  rekeyed: number;
  // Events the previous day already counted, re-read in this window's overlap and not counted again.
  events_deduped: number;
  // Scope-family pairs this run's read made complete on an earlier day.
  completed: number;
}

const DAY_MS = 24 * 3600 * 1000;
export const SECRET_EVENTS: ReadonlySet<string> = new Set([
  "GetSecretValue",
  "BatchGetSecretValue",
  "GetParameter",
  "GetParameters",
  "GetParametersByPath",
]);
const ECR_PULL_EVENTS: ReadonlySet<string> = new Set(["GetDownloadUrlForLayer", "BatchGetImage"]);
// A reserved key of a Region's role counters: that day also learned the secrets a call named only in its request. A day
// stored before this lacks it, so a caller missing from that day may still have read the secret. It matches no caller.
export const NAMES_LEARNED = `${"0".repeat(32)}|names`;
const COUNTER_TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/;

// ---- what is learned ----
//
// A baseline learns only an authenticated call that succeeded: no errorCode, and an access key in userIdentity, which
// CloudTrail fills only for a request AWS signed-in with a key it issued (a successful call proves AWS accepted it).
export function isLearned(e: EventRecord): boolean {
  if (e.error_code !== undefined || e.principal.access_key_h === undefined) return false;
  return !(e.event_name === "ConsoleLogin" && e.request.ConsoleLogin === "Failure");
}

const ASSUME_EVENTS: ReadonlySet<string> = new Set([
  "AssumeRole",
  "AssumeRoleWithSAML",
  "AssumeRoleWithWebIdentity",
  "AssumeRoot",
]);
// Calls that create a credential: a key, a password, a session token.
const MINT_EVENTS: ReadonlySet<string> = new Set([
  "CreateAccessKey",
  "GetSessionToken",
  "GetFederationToken",
  "CreateLoginProfile",
  "UpdateLoginProfile",
  "CreateServiceSpecificCredential",
  "ResetServiceSpecificCredential",
]);
// Services whose every write administers identity, accounts or the audit trail.
const ADMIN_SOURCES: ReadonlySet<string> = new Set([
  "iam.amazonaws.com",
  "organizations.amazonaws.com",
  "sso.amazonaws.com",
  "identitystore.amazonaws.com",
  "cloudtrail.amazonaws.com",
]);
// A write elsewhere that changes who may do what: a resource policy, a permission, a grant.
const ADMIN_NAME = /Policy$|Policy[A-Z]|Permission|Grant/;
const DELETE_NAME = /^(Delete|Remove|Terminate|Deregister|Purge|Destroy|ScheduleKeyDeletion)/;

// The verb class of one call: assume and mint first (AssumeRole and GetSessionToken are read-only to CloudTrail), then
// administration, deletion, and the trail's own read-only flag.
export function verbClass(e: EventRecord): VerbClass {
  if (ASSUME_EVENTS.has(e.event_name)) return "assume";
  if (MINT_EVENTS.has(e.event_name)) return "mint";
  if (e.read_only) return "read";
  if (ADMIN_SOURCES.has(e.event_source) && !DELETE_NAME.test(e.event_name)) return "admin";
  if (ADMIN_NAME.test(e.event_name)) return "admin";
  if (DELETE_NAME.test(e.event_name)) return "delete";
  return "write";
}

// "<source stem>:<verb class>": the event source less ".amazonaws.com".
export function familyOf(e: EventRecord): string {
  return `${e.event_source.slice(0, -".amazonaws.com".length)}:${verbClass(e)}`;
}

// Hour of week in UTC, Monday 00:00 = "000" to Sunday 23:00 = "167".
export function hourOfWeek(time: IsoDateTime): string {
  const d = new Date(time);
  return String(((d.getUTCDay() + 6) % 7) * 24 + d.getUTCHours()).padStart(3, "0");
}

// The privilege tier one call exercises, by the actions rules/iam/privilege.ts ranks: funds (kms:Sign,
// kms:PutKeyPolicy), privesc (the escalation combos), admin (any other write administering identity or accounts), data
// (secret reads, s3:GetObject, sts:AssumeRole, kms decryption).
const FUNDS_EVENTS: ReadonlySet<string> = new Set(["Sign", "PutKeyPolicy"]);
const PRIVESC_EVENTS: ReadonlySet<string> = new Set([
  "CreatePolicyVersion",
  "SetDefaultPolicyVersion",
  "AttachUserPolicy",
  "PutUserPolicy",
  "UpdateAssumeRolePolicy",
  "CreateAccessKey",
  "AddUserToGroup",
]);
const ADMIN_TIER_SOURCES: ReadonlySet<string> = new Set([
  "iam.amazonaws.com",
  "organizations.amazonaws.com",
  "sso.amazonaws.com",
  "identitystore.amazonaws.com",
]);
const DATA_EVENTS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["secretsmanager.amazonaws.com", new Set(["GetSecretValue", "BatchGetSecretValue"])],
  ["s3.amazonaws.com", new Set(["GetObject"])],
  ["sts.amazonaws.com", new Set(["AssumeRole"])],
  ["kms.amazonaws.com", new Set(["Decrypt", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext", "ReEncrypt"])],
]);
export function tierOf(e: EventRecord): UseTier | undefined {
  if (e.event_source === "kms.amazonaws.com" && FUNDS_EVENTS.has(e.event_name)) return "funds";
  if (e.event_source === "iam.amazonaws.com" && PRIVESC_EVENTS.has(e.event_name)) return "privesc";
  if (ADMIN_TIER_SOURCES.has(e.event_source) && !e.read_only) return "admin";
  if (DATA_EVENTS.get(e.event_source)?.has(e.event_name) === true) return "data";
  return undefined;
}

const K8S_VERBS: ReadonlyMap<string, K8sVerbClass> = new Map([
  ["get", "read"],
  ["list", "read"],
  ["watch", "read"],
  ["create", "write"],
  ["update", "write"],
  ["patch", "write"],
  ["delete", "delete"],
  ["deletecollection", "delete"],
  ["bind", "escalate"],
  ["escalate", "escalate"],
  ["impersonate", "escalate"],
  ["approve", "escalate"],
  ["sign", "escalate"],
]);
export function k8sVerbClass(verb: string): K8sVerbClass {
  return K8S_VERBS.get(verb) ?? "other";
}

function bump(map: Record<string, number>, key: string): void {
  map[key] = (map[key] ?? 0) + 1;
}

// Every hash of a key, wherever it stands: a signer's before its scope, a waiting secret's after its mark.
function rekeyed(key: string, rekey: ReadonlyMap<KeyedHash, KeyedHash>, hits: { n: number }): string {
  return key.replace(/[^|:]+/g, (part) => {
    const mapped = rekey.get(part);
    if (mapped === undefined) return part;
    hits.n++;
    return mapped;
  });
}

export function rekeyDay(
  day: DailyAggregate,
  rekey: ReadonlyMap<KeyedHash, KeyedHash>,
  hits: { n: number } = { n: 0 },
): DailyAggregate {
  const counters = (m: Record<string, number>): Record<string, number> => {
    const out: Record<string, number> = {};
    for (const [key, value] of Object.entries(m)) {
      const mapped = rekeyed(key, rekey, hits);
      out[mapped] = (out[mapped] ?? 0) + value;
    }
    return out;
  };
  const first_seen: Record<string, string> = {};
  for (const [k, v] of Object.entries(day.first_seen)) first_seen[rekeyed(k, rekey, hits)] = v;
  return {
    principal_event: counters(day.principal_event),
    key_signer: counters(day.key_signer),
    principal_regions: counters(day.principal_regions),
    principal_secret_pairs: counters(day.principal_secret_pairs),
    role_secret_pairs: counters(day.role_secret_pairs),
    ecr_puller: counters(day.ecr_puller),
    denied: counters(day.denied),
    first_seen,
    bedrock_principals: counters(day.bedrock_principals),
    instance_types: counters(day.instance_types),
    // Keyed by scope, not by hash: a rotation has nothing to map here.
    write_scope: { ...day.write_scope },
    principal_net: counters(day.principal_net),
    login_failures: counters(day.login_failures),
    // Scope keys and event ids are not principal hashes: a rotation has nothing to map in them.
    read_to: { ...day.read_to },
    edge: { ...day.edge },
    drained: { ...day.drained },
    days_complete: { ...day.days_complete },
    principal_family: counters(day.principal_family),
    principal_ua: counters(day.principal_ua),
    principal_how: counters(day.principal_how),
    principal_tier_use: counters(day.principal_tier_use),
    k8s_principal_verb: counters(day.k8s_principal_verb),
  };
}

// The newest retained day before `date` whose read reached this scope: the read this run's window overlaps.
function priorRead(
  daily: Readonly<Record<string, DailyAggregate>>,
  date: IsoDate,
  scope: string,
): { day: string; agg: DailyAggregate; to: IsoDateTime } | undefined {
  let best: { day: string; agg: DailyAggregate; to: IsoDateTime } | undefined;
  for (const [day, agg] of Object.entries(daily)) {
    const to = agg.read_to[scope];
    if (day >= date || to === undefined) continue;
    if (best === undefined || day > best.day) best = { day, agg, to };
  }
  return best;
}

// Whether the previous day already counted this event ("de-duplicates by event id"): an event at or before that read's
// end was counted then unless it is a late arrival, known by its id missing from that day's edge.
function countedBefore(e: EventRecord, prior: { agg: DailyAggregate; to: IsoDateTime } | undefined, scope: string) {
  if (prior === undefined || Date.parse(e.time) > Date.parse(prior.to)) return false;
  const edge = prior.agg.edge[scope];
  if (edge === undefined || Date.parse(e.time) <= Date.parse(prior.to) - EDGE_MINUTES * 60_000) return true;
  return edge.includes(e.tid);
}

// Whose routine a call belongs to. A role's session name is the caller's to choose and a workload's changes with every
// pod, task or run, so a role is one principal across its sessions. AWS names an Identity Center session after the
// person, so there the session is the principal (`sso` is read from the role's reserved path, never from a name).
export function baselinePrincipal(e: EventRecord): KeyedHash {
  const { type, sso, session_issuer_h, arn_h } = e.principal;
  return type === "AssumedRole" && sso !== true ? (session_issuer_h ?? arn_h) : arn_h;
}

const PRINCIPAL_COUNTERS = [
  "principal_event",
  "principal_regions",
  "principal_net",
  "principal_family",
  "principal_ua",
  "principal_how",
  "principal_tier_use",
  "instance_types",
  "bedrock_principals",
] as const;

// Days stored before a role was learned as one principal hold its sessions under their own names. Read the sessions seen
// today as their role. A day that holds both counted the same calls twice, so the larger count stands, never the sum.
export function roleHistory(
  history: BehavioralAggregates | null,
  events: readonly EventRecord[],
): BehavioralAggregates | null {
  if (history === null) return null;
  const roles = new Map<string, KeyedHash>();
  for (const e of events) {
    const role = baselinePrincipal(e);
    if (role !== e.principal.arn_h) roles.set(e.principal.arn_h, role);
  }
  if (roles.size === 0) return history;
  const fold = (counter: Record<string, number>, as: (key: string) => string | undefined): Record<string, number> => {
    const kept: Record<string, number> = {};
    const sessions: Record<string, number> = {};
    for (const [key, n] of Object.entries(counter)) {
      const role = as(key);
      if (role === undefined) kept[key] = n;
      else sessions[role] = (sessions[role] ?? 0) + n;
    }
    for (const [key, n] of Object.entries(sessions)) kept[key] = Math.max(kept[key] ?? 0, n);
    return kept;
  };
  const leading = (key: string): string | undefined => {
    const bar = key.indexOf("|");
    const role = roles.get(bar < 0 ? key : key.slice(0, bar));
    return role === undefined ? undefined : bar < 0 ? role : `${role}${key.slice(bar)}`;
  };
  const signer = (key: string): string | undefined => {
    const m = /^([^|]+)\|([^:]+)(.*)$/.exec(key);
    const role = m === null ? undefined : roles.get(m[2] as string);
    return m === null || role === undefined ? undefined : `${m[1]}|${role}${m[3]}`;
  };
  const daily: Record<string, DailyAggregate> = {};
  for (const [date, day] of Object.entries(history.daily)) {
    const folded: DailyAggregate = { ...day, key_signer: fold(day.key_signer, signer) };
    for (const counter of PRINCIPAL_COUNTERS) folded[counter] = fold(day[counter], leading);
    const first_seen: Record<string, IsoDateTime> = {};
    for (const [key, at] of Object.entries(day.first_seen)) {
      const p = roles.get(key) ?? key;
      const seen = first_seen[p];
      if (seen === undefined || at < seen) first_seen[p] = at;
    }
    daily[date] = { ...folded, first_seen };
  }
  return { ...history, daily };
}

function learnEvent(
  today: DailyAggregate,
  e: EventRecord,
  teach: Exclude<Teach, "none">,
  known: boolean,
  scoped: boolean,
): void {
  // Regional history, which the rules compare with, holds one principal per role. The unscoped history keeps each
  // session and adds the role beside it. A federated session does not teach its issuing user.
  const role = baselinePrincipal(e);
  const p = scoped ? role : e.principal.arn_h;
  const may = (d: BaselineDimension): boolean => teach === "all" || teach.has(d);
  const issuer = e.principal.session_issuer_h;
  const learnPrincipal = (counter: Record<string, number>, value: string) => {
    bump(counter, `${p}|${value}`);
    if (!scoped && e.principal.type === "AssumedRole" && issuer !== undefined && issuer !== p)
      bump(counter, `${issuer}|${value}`);
  };
  if (may("region")) learnPrincipal(today.principal_regions, e.region);
  if (may("network") && e.src.net_h !== undefined) learnPrincipal(today.principal_net, e.src.net_h);
  if (may("api_family")) bump(today.principal_family, `${p}|${familyOf(e)}`);
  if (may("ua_class")) bump(today.principal_ua, `${p}|${e.ua_class}`);
  if (may("hour")) bump(today.principal_how, `${p}|${hourOfWeek(e.time)}`);
  const tier = tierOf(e);
  if (may("tier") && tier !== undefined) bump(today.principal_tier_use, `${p}|${tier}`);
  // The rest has no dimension a decision can name: only an event taught whole teaches it.
  if (teach !== "all") return;
  learnPrincipal(
    today.principal_event,
    scoped && eventFamily(e.event_source, e.event_name) === undefined ? "other" : e.event_name,
  );
  if (e.event_source === "kms.amazonaws.com" && e.event_name === "Sign") {
    const key = e.resources.find((r) => /KMS::Key$/.test(r.type));
    if (key !== undefined)
      for (const signer of new Set([p, role]))
        bump(today.key_signer, `${key.arn_h}|${signer}:${e.account}:${e.region}`);
  }
  if (SECRET_EVENTS.has(e.event_name) && (!scoped || eventFamily(e.event_source, e.event_name) === "ember_probe")) {
    for (const r of namedResources(e)) {
      // By session: the role's own reads are `role_secret_pairs`, which its immutable ID also keys.
      bump(today.principal_secret_pairs, `${e.principal.arn_h}|${r.arn_h}`);
      if (issuer !== undefined) {
        bump(today.role_secret_pairs, `${issuer}|${r.arn_h}`);
        const instance = e.request.role_instance_h;
        if (typeof instance === "string" && /^[a-f0-9]{32}$/.test(instance))
          bump(today.role_secret_pairs, `${instance}|${r.arn_h}`);
      }
    }
  }
  if (e.event_source === "ecr.amazonaws.com" && ECR_PULL_EVENTS.has(e.event_name)) bump(today.ecr_puller, p);
  if (e.event_source.startsWith("bedrock")) bump(today.bedrock_principals, p);
  if (e.event_name === "RunInstances") {
    const type = e.request.instanceType;
    if (typeof type === "string" && COUNTER_TOKEN.test(type)) bump(today.instance_types, `${p}|${type}|${e.region}`);
  }
  if (!known) {
    const prev = today.first_seen[p];
    if (prev === undefined || e.time < prev) today.first_seen[p] = e.time;
  }
}

export function rollAggregates(input: RollInput): RollOutput {
  const cutoff = Date.parse(input.date) - AGGREGATE_WINDOW_DAYS * DAY_MS;
  const hits = { n: 0 };
  const rotate = input.previous !== null && input.previous.fingerprint_key_id !== input.fingerprintKeyId;
  const daily: Record<string, DailyAggregate> = {};
  let days_dropped = 0;
  for (const [day, agg] of Object.entries(input.previous?.daily ?? {})) {
    if (Date.parse(day) <= cutoff || day === input.date) {
      days_dropped++;
      continue;
    }
    daily[day] = rotate && input.rekey !== undefined ? rekeyDay(agg, input.rekey, hits) : agg;
  }
  // A rotation without a map (no previous key mounted this run) keeps the old hashes: they do not match and age out.

  const exhausted = new Set<string>();
  let scopes_skipped = 0;
  for (const r of input.receipts) {
    if (r.collector !== "cloudtrail-events") continue;
    if (r.next_token_exhausted) exhausted.add(`${r.account}/${r.region ?? r.cluster ?? "?"}`);
    else scopes_skipped++;
  }

  // A principal is known when any retained day counted it, not only when its first_seen row survived the roll.
  const knownPrincipals = new Set<string>();
  for (const agg of Object.values(daily)) {
    for (const h of Object.keys(agg.first_seen)) knownPrincipals.add(h);
    for (const k of Object.keys(agg.principal_event)) knownPrincipals.add(k.slice(0, k.indexOf("|")));
  }

  const scopedToday = new Map<string, DailyAggregate>();
  for (const r of input.receipts) {
    if (r.collector === "cloudtrail-events" && r.next_token_exhausted && r.region && r.region !== "global")
      scopedToday.set(accountRegionKey(r.account, r.region), {
        ...emptyDailyAggregate(),
        role_secret_pairs: { [NAMES_LEARNED]: 1 },
      });
  }
  const today = emptyDailyAggregate();
  let events_counted = 0;
  let events_skipped = 0;
  let events_deduped = 0;
  const priors = new Map<string, ReturnType<typeof priorRead>>();
  const edges = new Map<string, Set<string>>();
  const scopeTo = new Map((input.scopes ?? []).map((s) => [accountRegionKey(s.account, s.region), s.to] as const));
  for (const e of input.events) {
    if (!exhausted.has(`${e.account}/${e.region}`)) {
      events_skipped++;
      continue;
    }
    const scope = accountRegionKey(e.account, e.region);
    if (!priors.has(scope)) priors.set(scope, priorRead(daily, input.date, scope));
    if (countedBefore(e, priors.get(scope), scope)) {
      events_deduped++;
      continue;
    }
    const to = scopeTo.get(scope);
    if (to !== undefined && Date.parse(e.time) > Date.parse(to) - EDGE_MINUTES * 60_000) {
      const set = edges.get(scope) ?? new Set<string>();
      set.add(e.tid);
      edges.set(scope, set);
    }
    events_counted++;
    if (!e.read_only) bump(today.write_scope, accountRegionKey(e.account, e.region));
    const p = e.principal.arn_h;
    if (e.error_code !== undefined) bump(today.denied, `${p}|${e.event_name}`);
    if (e.event_name === "ConsoleLogin" && e.request.ConsoleLogin === "Failure") {
      bump(today.login_failures, `${e.src.ip_h}|${e.account}`);
    }
    // Every counter below is a baseline: learned calls only, and of those only what this run may teach.
    if (!isLearned(e)) continue;
    const teach = input.teach?.(e) ?? "all";
    if (teach === "none") continue;
    learnEvent(today, e, teach, knownPrincipals.has(p), false);
    const local = scopedToday.get(scope);
    if (local) learnEvent(local, e, teach, false, true);
  }
  for (const u of input.k8s ?? []) {
    if (!u.authenticated || !u.allowed || u.count <= 0) continue;
    const key = `${u.principal_h}|${k8sVerbClass(u.verb)}`;
    today.k8s_principal_verb[key] = (today.k8s_principal_verb[key] ?? 0) + u.count;
  }
  const completed = completeness(input, daily, today, edges, exhausted);
  daily[input.date] = today;

  const days = Object.keys(daily).sort();
  const ordered: Record<string, DailyAggregate> = {};
  for (const d of days) ordered[d] = daily[d] as DailyAggregate;

  const history: ScopedHistory = {};
  const scopes = new Set([...scopedToday.keys(), ...Object.keys(input.previousHistory ?? {})]);
  const coverageByScope = new Map<
    string,
    { drained: DailyAggregate["drained"]; days_complete: DailyAggregate["days_complete"] }
  >();
  for (const [date, aggregate] of Object.entries(daily)) {
    for (const field of ["drained", "days_complete"] as const) {
      for (const key of Object.keys(aggregate[field])) {
        const scope = key.slice(0, key.lastIndexOf("|"));
        const index = `${date}|${scope}`;
        const coverage = coverageByScope.get(index) ?? { drained: {}, days_complete: {} };
        coverage[field][key] = 1;
        coverageByScope.set(index, coverage);
      }
    }
  }
  for (const scope of scopes) {
    const prior = input.previousHistory?.[scope];
    const local: Record<string, DailyAggregate> = {};
    for (const date of days) {
      const row = date === input.date ? scopedToday.get(scope) : prior?.daily[date];
      if (!row) continue;
      const rotated =
        prior && prior.fingerprint_key_id !== input.fingerprintKeyId && input.rekey && date !== input.date
          ? rekeyDay(row, input.rekey)
          : row;
      local[date] = { ...rotated, ...(coverageByScope.get(`${date}|${scope}`) ?? { drained: {}, days_complete: {} }) };
    }
    const count = Object.keys(local).length;
    if (count) history[scope] = { fingerprint_key_id: input.fingerprintKeyId, warm_days: count, daily: local };
  }
  return {
    ...(scopes.size ? { scoped_history: history } : {}),
    aggregates: { fingerprint_key_id: input.fingerprintKeyId, warm_days: days.length, daily: ordered },
    scopes_counted: exhausted.size,
    scopes_skipped,
    events_counted,
    events_skipped,
    days_dropped,
    rekeyed: hits.n,
    events_deduped,
    completed,
  };
}

// This day's read per scope (where it ended, its edge ids, the families that drained), and the second read it makes of
// the previous day: a later day's read whose window began at or before that day's read end re-read its tail, so every
// family that drained on both reads makes that day complete for the family (`days_complete`).
function completeness(
  input: RollInput,
  daily: Record<string, DailyAggregate>,
  today: DailyAggregate,
  edges: ReadonlyMap<string, ReadonlySet<string>>,
  counted: ReadonlySet<string>,
): number {
  let completed = 0;
  // Each earlier day is copied once, on its first change, and that copy takes every later scope's marks. The caller's
  // own day is never edited.
  const copied = new Map<string, DailyAggregate>();
  for (const s of input.scopes ?? []) {
    const scope = accountRegionKey(s.account, s.region);
    // Only a read whose events were counted marks where counting ended: the next day counts an undrained day's again.
    if (counted.has(`${s.account}/${s.region}`)) {
      today.read_to[scope] = s.to;
      const ids = [...(edges.get(scope) ?? [])].sort();
      if (ids.length <= EDGE_IDS_MAX) today.edge[scope] = ids;
    }
    const drainedNow = new Set((s.families ?? []).filter((f) => f.status === "OK").map((f) => f.family));
    for (const f of drainedNow) today.drained[`${scope}|${f}`] = 1;
    const prior = priorRead(daily, input.date, scope);
    if (prior === undefined || Date.parse(s.from) > Date.parse(prior.to)) continue;
    let copy = copied.get(prior.day);
    for (const f of drainedNow) {
      const key = `${scope}|${f}`;
      if (prior.agg.drained[key] !== 1 || prior.agg.days_complete[key] === 1) continue;
      if (copy === undefined) {
        copy = { ...prior.agg, days_complete: { ...prior.agg.days_complete } };
        copied.set(prior.day, copy);
        daily[prior.day] = copy;
      }
      copy.days_complete[key] = 1;
      completed++;
    }
  }
  return completed;
}
