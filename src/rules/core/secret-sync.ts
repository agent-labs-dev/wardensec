import {
  type BehavioralAggregates,
  type CollectorReceipt,
  type EventRecord,
  type EvidenceRecord,
  foreignNetwork,
  KeyedHash as Hash,
  type KeyedHash,
  sha256Hex,
  type Tid,
} from "../../model/index.js";
import { namedResources } from "../../normalise/named-secrets.js";
import { HELD_MAX_AGE_HOURS } from "../checks.js";
import { type RuleCtx, stateSnapshot } from "../types.js";

const MINUTE_MS = 60_000;
const REFRESH_SEPARATION_MS = 5 * MINUTE_MS;
const CALLS_PER_MINUTE_MAX = 128;
const OBSERVATIONS_MAX = 512;
const ISSUANCE = "AssumeRoleWithWebIdentity";
const OBSERVATION = /^([a-f0-9]{32})\|sync:([a-f0-9]{64})$/;

interface SyncWindow {
  readonly account: string;
  readonly region: string;
  readonly from: string;
  readonly to: string;
  readonly normalized_names?: readonly string[];
}

interface SyncInput {
  events: readonly EventRecord[];
  windows: readonly SyncWindow[];
  receipts: readonly CollectorReceipt[];
  identityReceipts: readonly CollectorReceipt[];
  roles: readonly EvidenceRecord[];
}

export function roleInstance(e: EventRecord): KeyedHash | undefined {
  const role = Hash.safeParse(e.request.role_instance_h);
  return role.success && e.principal.session_issuer_h !== undefined ? role.data : undefined;
}

function scopeOf(account: string, region: string): string {
  return `${account}/${region}`;
}

function windowIndex(input: SyncInput, observed: boolean): ReadonlyMap<string, SyncWindow> {
  const windows = new Map<string, SyncWindow>();
  const good = new Set<string>();
  const bad = new Set<string>();
  for (const r of input.receipts) {
    if (r.collector !== "cloudtrail-events" || r.region === undefined) continue;
    const scope = scopeOf(r.account, r.region);
    (r.status === "OK" || (observed && r.status === "PARTIAL") ? good : bad).add(scope);
  }
  for (const window of input.windows) {
    const scope = scopeOf(window.account, window.region);
    if (good.has(scope) && !bad.has(scope)) windows.set(scope, window);
  }
  return windows;
}

function includes(window: SyncWindow | undefined, names: readonly string[], from: number, to: number): boolean {
  return (
    window !== undefined &&
    from >= Date.parse(window.from) &&
    to <= Date.parse(window.to) &&
    names.every((name) => window.normalized_names?.includes(name) === true)
  );
}

interface Minute {
  calls: EventRecord[];
  cut: boolean;
}

// The secrets are part of what makes a minute the sync's own: the same number of reads of any other secrets, from the
// same address and client, is another minute. A call that names no secret, or several, gives its minute no profile.
function fingerprint(minute: Minute): string | undefined {
  if (minute.cut) return undefined;
  const calls: string[] = [];
  for (const e of minute.calls) {
    const [secret, ...more] = namedResources(e);
    if (secret === undefined || more.length > 0 || secret.type !== "AWS::SecretsManager::Secret") return undefined;
    calls.push(JSON.stringify([e.src.ip_h, e.request.role_ua_h, e.vpc_endpoint === true, secret.arn_h]));
  }
  return sha256Hex(JSON.stringify(calls.sort()));
}

// `foreign` picks the reads made through a VPC endpoint that is not the estate's own instead of all the others. Whoever
// owns that endpoint picks the address, so those reads are never part of a job's profile.
function samples(input: SyncInput, observed = false, foreign = false): Map<string, Map<number, Minute>> {
  const windows = windowIndex(input, observed);
  if (windows.size === 0) return new Map();
  const mints = new Map<KeyedHash, EventRecord | null>();
  for (const e of input.events) {
    const key = e.response_ref?.access_key_h;
    if (key === undefined || e.event_source !== "sts.amazonaws.com" || e.event_name !== ISSUANCE) continue;
    mints.set(key, mints.has(key) ? null : e);
  }
  const iam = new Set(
    input.identityReceipts.filter((r) => r.collector === "iam" && r.status === "OK").map((r) => r.account),
  );
  for (const r of input.identityReceipts) if (r.collector === "iam" && r.status !== "OK") iam.delete(r.account);
  const roles = new Map<string, EvidenceRecord | null>();
  for (const role of input.roles) {
    const arn = role.material.Arn_h;
    if (
      typeof arn !== "string" ||
      !iam.has(role.source.account) ||
      typeof role.material.CreateDate !== "string" ||
      !Number.isFinite(Date.parse(role.material.CreateDate))
    )
      continue;
    const key = `${role.source.account}/${arn}`;
    roles.set(key, roles.has(key) ? null : role);
  }
  const cohorts = new Map<string, Map<number, Minute>>();
  for (const e of input.events) {
    const key = e.principal.access_key_h;
    const id = roleInstance(e);
    if (
      e.event_source !== "secretsmanager.amazonaws.com" ||
      e.event_name !== "GetSecretValue" ||
      e.error_code !== undefined ||
      !e.read_only ||
      e.principal.account !== e.account ||
      e.request.sync_current_version !== true ||
      !Hash.safeParse(e.request.role_ua_h).success ||
      e.src.net_h === undefined ||
      (foreignNetwork(e) !== undefined) !== foreign ||
      e.src.ip_class === "tor_exit" ||
      e.src.ip_class === "known_bad" ||
      (e.ember?.length ?? 0) > 0 ||
      key === undefined ||
      id === undefined
    )
      continue;
    const mint = mints.get(key);
    const role = roles.get(`${e.account}/${e.principal.session_issuer_h}`);
    if (
      mint == null ||
      role == null ||
      role.resource.stable_id_h !== id ||
      Date.parse(String(role.material.CreateDate)) > Date.parse(mint.time) ||
      mint.error_code !== undefined ||
      !Hash.safeParse(mint.request.workload_h).success ||
      mint.request.workload_role_instance_h !== id ||
      mint.request.workload_role_h !== e.principal.session_issuer_h ||
      mint.request.workload_session_h !== e.principal.arn_h ||
      mint.account !== e.account ||
      mint.account !== e.principal.account ||
      mint.time > e.time ||
      typeof mint.request.workload_expires !== "string" ||
      mint.request.workload_expires <= e.time
    )
      continue;
    const endpoint = mint.request.workload_endpoint;
    if (endpoint !== "regional" && !(endpoint === "global" && mint.region === "us-east-1")) continue;
    const at = Math.floor(Date.parse(e.time) / MINUTE_MS) * MINUTE_MS;
    const issued = Date.parse(mint.time);
    const scope = scopeOf(e.account, e.region);
    if (
      !includes(windows.get(scope), observed ? [] : ["GetSecretValue", "BatchGetSecretValue"], at, at + MINUTE_MS) ||
      !includes(windows.get(scopeOf(mint.account, mint.region)), observed ? [] : [ISSUANCE], issued, Date.parse(e.time))
    )
      continue;
    // The role's immutable generation and the exact AWS-attested workload are part of the observation key.
    const cohort = sha256Hex(JSON.stringify([scope, id, mint.request.workload_h])).slice(0, 32);
    const minutes = cohorts.get(cohort) ?? new Map<number, Minute>();
    if (!cohorts.has(cohort)) cohorts.set(cohort, minutes);
    const minute = minutes.get(at) ?? { calls: [], cut: false };
    if (!minutes.has(at)) minutes.set(at, minute);
    if (minute.calls.length < CALLS_PER_MINUTE_MAX) minute.calls.push(e);
    else minute.cut = true;
  }
  return cohorts;
}

// Reserved keys in the existing role counters. Older readers treat these as inert: the value after the
// separator can never be a keyed resource ARN. The timestamp is the end of the independently observed interval.
export function withoutSyncObservations(previous: BehavioralAggregates | null): BehavioralAggregates | null {
  return previous === null
    ? null
    : {
        ...previous,
        daily: Object.fromEntries(
          Object.entries(previous.daily).map(([day, entry]) => [
            day,
            {
              ...entry,
              role_secret_pairs: Object.fromEntries(
                Object.entries(entry.role_secret_pairs).filter(([key]) => !OBSERVATION.test(key)),
              ),
            },
          ]),
        ),
      };
}

export function recordSyncObservations(
  input: SyncInput,
  aggregates: BehavioralAggregates,
  day: string,
  observedAt: number,
  blocked: (event: EventRecord) => boolean,
): void {
  const today = aggregates.daily[day];
  if (today === undefined) return;
  const start = Date.parse(day);
  let kept = 0;
  for (const [cohort, minutes] of samples(input)) {
    const local = [...minutes]
      .filter(([at]) => at >= start && at < start + 24 * 60 * MINUTE_MS)
      .sort(([a], [b]) => a - b);
    const first = local[0];
    if (first === undefined || local.length < 3 || local.some(([, m]) => m.calls.some(blocked))) continue;
    const profile = fingerprint(first[1]);
    if (
      profile === undefined ||
      !local.slice(0, 3).every(([at, m], i) => at === first[0] + i * MINUTE_MS && fingerprint(m) === profile)
    )
      continue;
    if (!local.every(([, m]) => fingerprint(m) === profile)) continue;
    if (kept >= OBSERVATIONS_MAX) break;
    today.role_secret_pairs[`${cohort}|sync:${profile}`] = observedAt;
    kept++;
  }
}

function committed(aggregates: BehavioralAggregates): ReadonlyMap<string, { profile: string; after: number }> {
  const pinned = new Map<string, { profile: string; after: number }>();
  const seen = new Map<string, number>();
  for (const [day, record] of Object.entries(aggregates.daily).sort(([a], [b]) => a.localeCompare(b))) {
    const start = Date.parse(day);
    for (const [key, after] of Object.entries(record.role_secret_pairs)) {
      const match = OBSERVATION.exec(key);
      if (match === null || after <= start || after > start + 24 * 60 * MINUTE_MS) continue;
      const [, cohort, profile] = match;
      if (cohort === undefined || profile === undefined) continue;
      // Two consecutive UTC dates, each containing a separately measured interval committed by a full scan.
      if (!pinned.has(cohort) && seen.get(key) === start - 24 * 60 * MINUTE_MS) pinned.set(cohort, { profile, after });
      seen.set(key, start);
    }
  }
  return pinned;
}

export function secretSyncContext(ctx: RuleCtx): { routine: ReadonlySet<Tid>; differs: ReadonlySet<Tid> } {
  const routine = new Set<Tid>();
  const differs = new Set<Tid>();
  const held = ctx.held;
  if (
    ctx.sync_history === undefined ||
    (ctx.run.profile === "log" &&
      (held?.status !== "read" || held.age_hours === null || held.age_hours > HELD_MAX_AGE_HOURS))
  )
    return { routine, differs };
  const baseline = ctx.sync_history === undefined ? new Map() : committed(ctx.sync_history);
  const watching = Date.parse(ctx.run.watching_since ?? "");
  const input: SyncInput = {
    events: ctx.events,
    windows: ctx.run.event_windows ?? [],
    receipts: ctx.coverage.receipts,
    identityReceipts: (held?.coverage ?? ctx.coverage).receipts,
    roles: stateSnapshot(ctx).byKind("iam.role"),
  };
  if (baseline.size > 0) {
    for (const [cohort, minutes] of samples(input)) {
      const prior = baseline.get(cohort);
      if (prior === undefined) continue;
      const signatures = new Map([...minutes].map(([at, minute]) => [at, fingerprint(minute)]));
      for (const [at, minute] of minutes) {
        const signature = signatures.get(at);
        if (signature === undefined || at < prior.after) continue;
        if (signature !== prior.profile) {
          for (const e of minute.calls) differs.add(e.tid);
        } else if (signatures.get(at - MINUTE_MS) === signature || signatures.get(at + MINUTE_MS) === signature) {
          for (const e of minute.calls) routine.add(e.tid);
        }
      }
    }
  }
  if (baseline.size > 0) {
    for (const [cohort, minutes] of samples(input, false, true)) {
      const prior = baseline.get(cohort);
      if (prior === undefined) continue;
      for (const [at, minute] of minutes) if (at >= prior.after) for (const e of minute.calls) differs.add(e.tid);
    }
  }
  if (!input.windows.some((w) => Date.parse(w.from) + 2 * MINUTE_MS <= watching)) {
    return { routine, differs };
  }
  // Use only positively observed calls in the first-day comparison. A cap never proves that a read was absent.
  for (const [cohort, minutes] of samples(input, true)) {
    if (baseline.has(cohort)) continue;
    const signatures = new Map([...minutes].map(([at, minute]) => [at, fingerprint(minute)]));
    const historical = new Map<string, { first: number; last: number }>();
    for (const [at, signature] of signatures) {
      if (signature === undefined || at + 2 * MINUTE_MS > watching) continue;
      if (signatures.get(at + MINUTE_MS) !== signature) continue;
      const prior = historical.get(signature) ?? { first: at, last: at };
      historical.set(signature, { first: Math.min(prior.first, at), last: Math.max(prior.last, at) });
    }
    for (const [at, minute] of minutes) {
      const signature = signatures.get(at);
      if (signature === undefined) continue;
      const prior = historical.get(signature);
      if (prior === undefined) continue;
      const repeated = signatures.get(at - MINUTE_MS) === signature || signatures.get(at + MINUTE_MS) === signature;
      if (!repeated || !(at - prior.first >= REFRESH_SEPARATION_MS || prior.last - at >= REFRESH_SEPARATION_MS))
        continue;
      for (const e of minute.calls) routine.add(e.tid);
    }
  }
  return { routine, differs };
}
