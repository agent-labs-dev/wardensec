import { z } from "zod";
import { eventWindow } from "../../collectors/aws/cloudtrail-events.js";
import { baselinePrincipal, familyOf, hourOfWeek, isLearned, roleHistory, tierOf } from "../../diff/aggregates.js";
import type {
  AccountId,
  BehavioralAggregates,
  DailyAggregate,
  EventRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  Sev,
  SourceRef,
  UseTier,
} from "../../model/index.js";
import {
  EVENT_FAMILIES,
  familyOf as eventFamilyOf,
  fingerprintFor,
  IsoDateTime,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
} from "../../model/index.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { gateChecks } from "../checks.js";
import { verified } from "../facts/index.js";
import { historyKey, regionalHistory, regionNoveltyHistory } from "../facts/scope.js";
import { type Burst, burstFacts, burstsOf, namesCapped, ON_PACE, priorOf } from "../shared/bursts.js";
import { signedDefendCalls } from "../shared/defend-acts.js";
import { ownFuseRotation } from "../shared/deploy-window.js";
import { deployIdentityOf, deploymentEvidence } from "../shared/deployment.js";
import { ownSession, setupSession } from "../shared/own.js";
import { requestTitles } from "../shared/request-titles.js";
import { type CheckDecl, type Rule, type RuleCtx, type RuleNeed, stateSnapshot } from "../types.js";

// V-043 Principal behaviour off its own baseline. Each principal is compared with its own learned history: the counters
// the learn step wrote for the days before today (src/baseline/learn.ts), rolled only from authenticated calls that
// succeeded and never from what a run accused. One check needs no history: the enumeration burst.
const RULE_ID = "V-043";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["attck T1078", "attck T1087.004"];
export const WARM_DAYS = 7;
export const COMPLETE_FLOOR = 7;
export const HOUR_MIN_ACTIVE_DAYS = 10;
export const VOLUME_MIN_ACTIVE_DAYS = 7;
export const VOLUME_MIN_EVENTS = 50;
export const YOUNG_DAYS = 30;
// The burst: this many distinct IAM listings by one principal within this many minutes. The console fans one page
// into many listings, so console sessions do not count.
export const BURST_DISTINCT_NAMES = 12;
export const BURST_WINDOW_MINUTES = 5;
export const BURST_RECUR_COUNT = 6;
export const BURST_RECUR_MINUTES = 45;
export const BURST_STEADY = 1.5;
const MAX_CITATIONS = 25;
const DAY_MS = 86_400_000;
const WEEK_MS = 7 * DAY_MS;
export const BUCKET_MS = 2 * 3_600_000;

export const TITLES = {
  NEW_API_FAMILY: "A principal used a kind of call it has not used before",
  NEW_REGION: "A principal acted in a region it has not used before",
  NEW_UA_CLASS: "A principal used a client it has not used before",
  NEW_HOUR: "A principal acted at an hour of the week outside its routine",
  FIRST_PRIVILEGED_USE: "A principal used a privilege tier for the first time",
  VOLUME_SPIKE: "A principal made far more calls than it usually does",
  COMPOSITE: "Several departures from one principal's routine within two hours",
  ENUMERATION_BURST: "A principal listed the account's identities and permissions in a burst",
} as const;
const CLOSED_TITLE = "A Warden deployment window closed with no role calls observed";
const DEPLOYMENT_TITLE = "A Warden deployment role used privileges without matching deployment evidence";
export type Check = keyof typeof TITLES;
export const CHECK_IDS = Object.keys(TITLES) as Check[];
type Novelty = "NEW_API_FAMILY" | "NEW_REGION" | "NEW_UA_CLASS" | "NEW_HOUR";
const NOVELTY: readonly Novelty[] = ["NEW_API_FAMILY", "NEW_REGION", "NEW_UA_CLASS", "NEW_HOUR"];

// The baseline checks read the ReadOnly=false sample at least; the burst reads each IAM listing by name.
const SAMPLE: RuleNeed[] = ["ev:write_sample"];
const LISTINGS: readonly string[] = EVENT_FAMILIES.iam_recon;
const BURST_NEEDS: RuleNeed[] = LISTINGS.map((n) => `ev:iam_recon/${n}` as RuleNeed);
const NEEDS: RuleNeed[] = [...SAMPLE, ...BURST_NEEDS];
export const CHECKS: readonly CheckDecl[] = CHECK_IDS.map((id) => ({
  id,
  mode: id === "ENUMERATION_BURST" ? "log" : "behavioral",
  needs: id === "ENUMERATION_BURST" ? BURST_NEEDS : SAMPLE,
  ...(id === "FIRST_PRIVILEGED_USE" ? { optional: ["iam.user", "iam.role"] as RuleNeed[] } : {}),
  titles: id === "FIRST_PRIVILEGED_USE" ? [TITLES[id], DEPLOYMENT_TITLE, CLOSED_TITLE] : [TITLES[id]],
}));

const FIELDS: Readonly<Record<Check, FieldPath[]>> = {
  NEW_API_FAMILY: ["principal.arn_h", "event_source", "event_name", "read_only"],
  NEW_REGION: ["principal.arn_h", "region"],
  NEW_UA_CLASS: ["principal.arn_h", "ua_class"],
  NEW_HOUR: ["principal.arn_h", "time"],
  FIRST_PRIVILEGED_USE: ["principal.arn_h", "event_source", "event_name"],
  VOLUME_SPIKE: ["principal.arn_h", "event_name"],
  COMPOSITE: ["principal.arn_h", "event_name"],
  ENUMERATION_BURST: ["principal.arn_h", "principal.type", "event_source", "event_name", "error_code", "time"],
};

// ---- the principal's own history ----

interface History {
  first_ms: number | null;
  active_days: number;
  // Values seen per dimension, and how many were new on a day after the first active one (the novelty rate).
  values: Record<Novelty | "tier", Set<string>>;
  news: Record<Novelty, number>;
  // Hour of week -> the distinct week indexes it was used in.
  hour_weeks: Map<string, Set<number>>;
  totals: number[];
  admin: boolean;
}

function emptyHistory(): History {
  return {
    first_ms: null,
    active_days: 0,
    values: {
      NEW_API_FAMILY: new Set(),
      NEW_REGION: new Set(),
      NEW_UA_CLASS: new Set(),
      NEW_HOUR: new Set(),
      tier: new Set(),
    },
    news: { NEW_API_FAMILY: 0, NEW_REGION: 0, NEW_UA_CLASS: 0, NEW_HOUR: 0 },
    hour_weeks: new Map(),
    totals: [],
    admin: false,
  };
}

// The counter each dimension is learned in, keyed `<principal_h>|<value>`.
const COUNTER: Readonly<Record<Novelty | "tier", keyof DailyAggregate>> = {
  NEW_API_FAMILY: "principal_family",
  NEW_REGION: "principal_regions",
  NEW_UA_CLASS: "principal_ua",
  NEW_HOUR: "principal_how",
  tier: "principal_tier_use",
};

function split(key: string): [string, string] {
  const i = key.indexOf("|");
  return [key.slice(0, i), key.slice(i + 1)];
}

interface Baseline {
  days: readonly string[];
  complete: Map<AccountId, number>;
  principals: Map<KeyedHash, History>;
}

function dayComplete(d: DailyAggregate, account: string, regions: readonly string[]): boolean {
  return regions.every((r) => {
    const prefix = `${account}|${r}|`;
    const done = Object.keys(d.days_complete).filter((k) => k.startsWith(prefix));
    const read = Object.keys(d.drained).filter((k) => k.startsWith(prefix));
    return done.length > 0 && read.every((k) => Object.hasOwn(d.days_complete, k));
  });
}

export function baselineOf(
  aggregates: BehavioralAggregates | null,
  today: string,
  regionsByAccount: Readonly<Record<string, readonly string[]>>,
  acrossRegions = false,
): Baseline {
  const days = Object.keys(aggregates?.daily ?? {})
    .filter((d) => d < today)
    .sort();
  const complete = new Map<AccountId, number>();
  const principals = new Map<KeyedHash, History>();
  const of = (p: string): History => {
    let h = principals.get(p);
    if (h === undefined) {
      h = emptyHistory();
      principals.set(p, h);
    }
    return h;
  };
  for (const day of days) {
    const d = aggregates?.daily[day] as DailyAggregate;
    const dayMs = Date.parse(`${day}T00:00:00Z`);
    for (const [account, regions] of Object.entries(regionsByAccount)) {
      const read = acrossRegions
        ? [
            ...new Set(
              Object.keys(d.drained)
                .filter((k) => k.startsWith(`${account}|`))
                .map((k) => k.split("|")[1] as string),
            ),
          ]
        : regions;
      if (read.length > 0 && dayComplete(d, account, read)) complete.set(account, (complete.get(account) ?? 0) + 1);
    }
    const totals = new Map<string, number>();
    for (const [k, n] of Object.entries(d.principal_event)) {
      const [p] = split(k);
      totals.set(p, (totals.get(p) ?? 0) + n);
    }
    // The day's values per principal and dimension, read once per counter.
    const dayValues = new Map<Novelty | "tier", Map<string, string[]>>();
    for (const dim of [...NOVELTY, "tier"] as const) {
      const byP = new Map<string, string[]>();
      for (const k of Object.keys(d[COUNTER[dim]] as Record<string, number>)) {
        const [p, v] = split(k);
        const list = byP.get(p);
        if (list === undefined) byP.set(p, [v]);
        else list.push(v);
      }
      dayValues.set(dim, byP);
    }
    for (const [p, n] of totals) {
      const h = of(p);
      // The day's new values, counted before the day's own are added; a principal's first day counts none.
      if (h.active_days > 0) {
        for (const dim of NOVELTY) {
          for (const v of dayValues.get(dim)?.get(p) ?? []) if (!h.values[dim].has(v)) h.news[dim]++;
        }
      }
      h.active_days++;
      h.totals.push(n);
      h.first_ms ??= dayMs;
    }
    const week = Math.floor(dayMs / WEEK_MS);
    for (const [dim, byP] of dayValues) {
      for (const [p, values] of byP) {
        const h = of(p);
        for (const v of values) {
          h.values[dim].add(v);
          if (dim === "tier" && v === "admin") h.admin = true;
          if (dim === "NEW_HOUR") {
            const weeks = h.hour_weeks.get(v) ?? new Set<number>();
            weeks.add(week);
            h.hour_weeks.set(v, weeks);
          }
        }
      }
    }
    for (const [p, iso] of Object.entries(d.first_seen)) {
      const ms = Date.parse(iso);
      const h = of(p);
      if (h.first_ms === null || ms < h.first_ms) h.first_ms = ms;
    }
  }
  return { days, complete, principals };
}

// ---- integer statistics ----

// Twice the median: an integer for an even count too.
function median2(xs: readonly number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length;
  if (n === 0) return 0;
  return n % 2 === 1 ? 2 * (s[(n - 1) / 2] as number) : (s[n / 2 - 1] as number) + (s[n / 2] as number);
}

// today > median + 6 MAD and today > 3 x median and today >= 50, in integers: with m2 = 2 median and d = median2(|2x -
// m2|) = 4 MAD, 4 today > 2 m2 + 6 d and 2 today > 3 m2.
export function isSpike(today: number, prior: readonly number[]): boolean {
  if (today < VOLUME_MIN_EVENTS || prior.length < VOLUME_MIN_ACTIVE_DAYS) return false;
  const m2 = median2(prior);
  const d = median2(prior.map((x) => Math.abs(2 * x - m2)));
  return 4 * today > 2 * m2 + 6 * d && 2 * today > 3 * m2;
}

// ---- today's rows ----

interface Row {
  check: Check;
  title?: string;
  account: AccountId;
  principal: KeyedHash;
  value: string | null;
  events: EventRecord[];
  floor: Sev;
  facts: Facts;
}

function push<K>(m: Map<K, EventRecord[]>, k: K, e: EventRecord): void {
  const list = m.get(k);
  if (list === undefined) m.set(k, [e]);
  else list.push(e);
}

function judged(e: EventRecord, own: ReadonlySet<string>): boolean {
  if (own.has(e.tid)) return false;
  return isLearned(e) && e.principal.type !== "AWSService" && e.principal.slr !== true;
}

function dimensionValue(dim: Novelty, e: EventRecord): string {
  switch (dim) {
    case "NEW_API_FAMILY":
      return familyOf(e);
    case "NEW_REGION":
      return e.region;
    case "NEW_UA_CLASS":
      return e.ua_class;
    case "NEW_HOUR":
      return hourOfWeek(e.time);
  }
}

const Material = z.looseObject({ Arn_h: KeyedHashSchema.optional(), CreateDate: IsoDateTime.optional() });

// When each IAM user and role this run read was created, by its keyed ARN.
function createdIndex(ctx: RuleCtx): Map<KeyedHash, number> {
  const out = new Map<KeyedHash, number>();
  const state = stateSnapshot(ctx);
  for (const kind of ["iam.user", "iam.role"] as const) {
    for (const r of state.byKind(kind)) {
      const m = Material.safeParse(r.material);
      if (!m.success || m.data.Arn_h === undefined || m.data.CreateDate === undefined) continue;
      out.set(`${r.source.account}|${m.data.Arn_h}`, Date.parse(m.data.CreateDate));
    }
  }
  return out;
}

const YOUNG_TIERS: ReadonlySet<UseTier> = new Set(["admin", "funds", "privesc"]);

// A row whose every call was made before the install first watched is history: shown at INFO, never paged.
function asHistory(r: Row, watched: IsoDateTime | undefined): Row {
  const before = watched !== undefined && r.events.every((e) => Date.parse(e.time) < Date.parse(watched));
  return before ? { ...r, floor: "info", facts: { ...r.facts, before_install: true } } : r;
}

function rowsFor(
  principal: KeyedHash,
  events: readonly EventRecord[],
  base: Baseline,
  nowMs: number,
  created: ReadonlyMap<KeyedHash, number>,
  workload: (e: EventRecord) => boolean,
  deploymentWriter: (e: EventRecord) => boolean,
  regionNovelty?: (event: EventRecord) => boolean,
): Row[] {
  const head = events[0] as EventRecord;
  const account = head.account;
  const h = base.principals.get(principal) ?? emptyHistory();
  const learning = h.first_ms === null || nowMs - h.first_ms < WARM_DAYS * DAY_MS;
  const decidable = (base.complete.get(account) ?? 0) >= COMPLETE_FLOOR;
  const rows: Row[] = [];
  const common = (extra: Facts): Facts => ({
    principal_h: principal,
    principal_type: head.principal.type,
    active_days: h.active_days,
    complete_days: base.complete.get(account) ?? 0,
    ...extra,
  });

  if (decidable && !learning) {
    for (const dim of NOVELTY) {
      if ((dim === "NEW_REGION") !== Boolean(regionNovelty)) continue;
      if (dim === "NEW_HOUR" && h.active_days < HOUR_MIN_ACTIVE_DAYS) continue;
      const known = (v: string): boolean =>
        dim === "NEW_HOUR" ? (h.hour_weeks.get(v)?.size ?? 0) >= 2 : h.values[dim].has(v);
      const byValue = new Map<string, EventRecord[]>();
      for (const e of events) {
        const v = dimensionValue(dim, e);
        if (regionNovelty ? !regionNovelty(e) : known(v)) continue;
        push(byValue, v, e);
      }
      if (byValue.size === 0) continue;
      // The novelty budget: above 0.3 new values per active day the dimension folds into one row.
      const noisy = dim !== "NEW_HOUR" && 10 * h.news[dim] > 3 * Math.max(1, h.active_days);
      if (noisy) {
        rows.push({
          check: dim,
          account,
          principal,
          value: null,
          events: [...byValue.values()].flat(),
          floor: "info",
          facts: common({ noisy: true, values: byValue.size, new_values_30d: h.news[dim] }),
        });
        continue;
      }
      for (const [v, evs] of byValue) {
        rows.push({ check: dim, account, principal, value: v, events: evs, floor: "low", facts: common({ value: v }) });
      }
    }
    if (!regionNovelty && isSpike(events.length, h.totals)) {
      const m2 = median2(h.totals);
      rows.push({
        check: "VOLUME_SPIKE",
        account,
        principal,
        value: null,
        events: [...events],
        floor: "low",
        facts: common({ calls: events.length, median_x2: m2 }),
      });
    }
  }

  if (regionNovelty) return rows;

  // First privileged use: in the window once warm and decidable; a young principal's whatever its warm-up.
  const born =
    created.get(`${account}|${principal}`) ??
    (head.principal.session_issuer_h === undefined
      ? undefined
      : created.get(`${account}|${head.principal.session_issuer_h}`));
  const young = born !== undefined && nowMs - born < YOUNG_DAYS * DAY_MS;
  const byTier = new Map<UseTier, EventRecord[]>();
  for (const e of events) {
    const t = tierOf(e);
    // Routine use of a tier is never authority for a deployment writer. Its attested calls
    // were removed before grouping. Keep every remaining administration, escalation or funds call.
    if (t === undefined || (h.values.tier.has(t) && !(YOUNG_TIERS.has(t) && deploymentWriter(e)))) continue;
    push(byTier, t, e);
  }
  for (const [tier, evs] of byTier) {
    const windowed = decidable && !learning;
    const youngUse = young && YOUNG_TIERS.has(tier);
    const unproven = YOUNG_TIERS.has(tier) && evs.some(deploymentWriter);
    if (!windowed && !youngUse && !unproven) continue;
    rows.push({
      check: "FIRST_PRIVILEGED_USE",
      ...(unproven ? { title: DEPLOYMENT_TITLE } : {}),
      account,
      principal,
      value: tier,
      events: evs,
      // After proven deployment and signed acts are removed, a workload escalating privileges
      // (including an unproven fuse version) warrants the same floor as other IAM administration.
      floor:
        unproven || tier === "admin" || tier === "funds" || (tier === "privesc" && evs.some(workload))
          ? "high"
          : "medium",
      facts: common({ value: tier, young }),
    });
  }

  return rows;
}

function compositeRows(rows: Row[], events: EventRecord[], local: (event: EventRecord) => Baseline): Row[] {
  const { account } = events[0] as EventRecord;
  const principal = baselinePrincipal(events[0] as EventRecord);
  const out: Row[] = [];
  // Composite: distinct checks inside one 2-hour bucket, folded rows included.
  const buckets = new Map<number, { checks: Set<Check>; events: Set<EventRecord> }>();
  for (const r of rows) {
    for (const e of r.events) {
      const b = Math.floor(Date.parse(e.time) / BUCKET_MS);
      const slot = buckets.get(b) ?? { checks: new Set<Check>(), events: new Set<EventRecord>() };
      slot.checks.add(r.check);
      slot.events.add(e);
      buckets.set(b, slot);
    }
  }
  for (const [b, slot] of [...buckets].sort((x, y) => x[0] - y[0])) {
    if (slot.checks.size < 2) continue;
    const calls = [...slot.events];
    const admin = calls.some((e) => tierOf(e) === "admin" || local(e).principals.get(principal)?.admin === true);
    out.push({
      check: "COMPOSITE",
      account,
      principal,
      value: slotOf(b),
      events: [...slot.events].sort((x, y) =>
        x.time < y.time ? -1 : x.time > y.time ? 1 : x.tid < y.tid ? -1 : x.tid > y.tid ? 1 : 0,
      ),
      floor: slot.checks.size >= 3 || admin ? "high" : "medium",
      facts: {
        principal_h: principal,
        principal_type: events[0]?.principal.type ?? "Unknown",
        active_days: calls.reduce((n, e) => Math.max(n, local(e).principals.get(principal)?.active_days ?? 0), 0),
        complete_days: calls.reduce((n, e) => Math.min(n, local(e).complete.get(account) ?? 0), Infinity),
        value: slotOf(b),
        checks: slot.checks.size,
        admin_tier: admin,
      },
    });
  }
  return out;
}

// Never an AWS service, a service-linked role, the install's own roles (rules/shared/own.ts) or a browser on a console
// session (CloudTrail's own flag and a browser client: CloudShell's CLI counts). A refused listing counts.
function listing(e: EventRecord, own: (e: EventRecord) => boolean): boolean {
  if (eventFamilyOf(e.event_source, e.event_name) !== "iam_recon") return false;
  if (e.principal.type === "AWSService" || e.principal.slr === true) return false;
  if (e.conn?.console === true && e.ua_class === "console") return false;
  return !own(e);
}

// The first call of each name in a burst: what it cites.
function firstOfEachName(events: readonly EventRecord[]): EventRecord[] {
  const first = new Map<string, EventRecord>();
  for (const e of events) if (!first.has(e.event_name)) first.set(e.event_name, e);
  return [...first.values()];
}

// Where each window-sized cut of a principal's listings holding BURST_DISTINCT_NAMES begins: from the first call that
// starts such a window, the window grows to its full minutes, and the next cut starts after it. A lister that never
// pauses is many cuts.
function cutsOf(events: readonly EventRecord[]): number[] {
  const span = BURST_WINDOW_MINUTES * 60_000;
  const at = (k: number): number => Date.parse((events[k] as EventRecord).time);
  const out: number[] = [];
  const counts = new Map<string, number>();
  let lo = 0;
  for (let hi = 0; hi < events.length; hi++) {
    const name = (events[hi] as EventRecord).event_name;
    counts.set(name, (counts.get(name) ?? 0) + 1);
    while (at(hi) - at(lo) > span) {
      const gone = (events[lo] as EventRecord).event_name;
      const n = (counts.get(gone) ?? 0) - 1;
      if (n === 0) counts.delete(gone);
      else counts.set(gone, n);
      lo++;
    }
    if (counts.size < BURST_DISTINCT_NAMES) continue;
    let end = hi;
    while (end + 1 < events.length && at(end + 1) - at(lo) <= span) end++;
    out.push(at(lo));
    counts.clear();
    lo = end + 1;
    hi = end;
  }
  return out;
}

// A schedule is a pace Warden watched. Only cuts that began at or after the watch start count (with no watch start
// known, none does), so what a lister did before the install watched never makes it routine. A sitting is a cut at
// least BURST_RECUR_MINUTES after the last sitting. The last BURST_RECUR_COUNT sittings, and the starts of the last
// BURST_RECUR_COUNT watched bursts, must each keep a steady pace: the longest gap at most BURST_STEADY times the
// shortest, so a burst between two sittings breaks it at once, or at the next sitting when it fell late in the gap.
// Warden must have watched BURST_RECUR_COUNT sittings: in the read, or counted on the open row across reads
// (facts.watched_sittings), with at least three in the read. With no row open, a pace of at least three sittings that
// the read's start cut (its first sitting within the steady bound of that start, and enough time watched before that
// first sitting to hold BURST_RECUR_COUNT sittings at the observed pace) holds while its last sittings age out.
interface Pace {
  readonly sittings: readonly number[];
  readonly bursts: readonly number[];
  readonly watchedMs: number;
  readonly counted: number;
  readonly open: boolean;
  readonly windowFromMs: number;
}

function sittingsOf(cuts: readonly number[], watchedMs: number): number[] {
  const out: number[] = [];
  for (const t of cuts) {
    if (t < watchedMs || t - (out.at(-1) ?? Number.NEGATIVE_INFINITY) < BURST_RECUR_MINUTES * 60_000) continue;
    out.push(t);
  }
  return out;
}

function steady(points: readonly number[]): boolean {
  const last = points.slice(-BURST_RECUR_COUNT);
  const gaps = last.slice(1).map((t, i) => t - (last[i] as number));
  return gaps.length === 0 || Math.max(...gaps) <= BURST_STEADY * Math.min(...gaps);
}

function scheduled(p: Pace): boolean {
  const { sittings } = p;
  if (sittings.length < 3 || !steady(sittings) || !steady(p.bursts.filter((t) => t >= p.watchedMs))) return false;
  if (Math.max(sittings.length, p.counted) >= BURST_RECUR_COUNT) return true;
  const last = sittings.slice(-BURST_RECUR_COUNT);
  const shortest = Math.min(...last.slice(1).map((t, i) => t - (last[i] as number)));
  const first = sittings[0] as number;
  return (
    !p.open &&
    p.watchedMs < p.windowFromMs &&
    first - p.windowFromMs <= BURST_STEADY * shortest &&
    first - p.watchedMs >= BURST_RECUR_COUNT * shortest
  );
}

// Who listed: a role across its sessions, but an Identity Center session as its person.
function lister(e: EventRecord): KeyedHash {
  const p = e.principal;
  return p.sso === true ? p.arn_h : (p.name_h ?? p.session_issuer_h ?? p.arn_h);
}

interface BurstRead {
  own: (e: EventRecord) => boolean;
  watched: IsoDateTime | undefined;
  setup: (e: EventRecord) => boolean;
  capped: (account: AccountId) => boolean;
  board: readonly Finding[];
  elsewhere: Parameters<typeof priorOf>[2];
  windowFromMs: number;
}

function burstRows(events: readonly EventRecord[], read: BurstRead): Row[] {
  const { own, watched, setup, capped } = read;
  const byPrincipal = new Map<string, EventRecord[]>();
  for (const e of events) if (listing(e, own)) push(byPrincipal, `${e.account}|${lister(e)}`, e);
  const rows: Row[] = [];
  for (const evs of byPrincipal.values()) {
    const span = BURST_WINDOW_MINUTES * 60_000;
    const all = burstsOf(evs, (e) => e.event_name, BURST_DISTINCT_NAMES, span);
    if (all.length === 0) continue;
    const first = evs[0] as EventRecord;
    const keys = conditionKeys("ENUMERATION_BURST", lister(first), first.account, null);
    const prior = priorOf(read.board, fingerprintFor(RULE_ID, ruleMajor(VERSION), keys), read.elsewhere);
    const watchedMs = watched === undefined ? Number.POSITIVE_INFINITY : Date.parse(watched);
    const counts = burstFacts(all, capped(first.account), prior, read.windowFromMs, span);
    // The sittings Warden watched: the open row's, and this read's after the latest call that row's read held.
    const sittings = sittingsOf(cutsOf(evs), watchedMs);
    const heldTo = prior === undefined ? Number.NEGATIVE_INFINITY : Date.parse(prior.until ?? prior.last);
    const watchedSittings = (prior?.sittings ?? 0) + sittings.filter((t) => t > heldTo).length;
    const onPace = scheduled({
      sittings,
      bursts: all.map((b) => Date.parse(b.from)),
      watchedMs,
      counted: watchedSittings,
      open: prior !== undefined,
      windowFromMs: read.windowFromMs,
    });
    // A lister on its schedule files nothing; one with a row open keeps it, on the pace, untold (diff/lifecycle.ts).
    if (onPace && prior === undefined) continue;
    // The row cites the latest burst; one made wholly before the install watched is shown at INFO, never paged.
    const burst = firstOfEachName((all.at(-1) as Burst).events);
    const head = burst[0] as EventRecord;
    const end = (all.at(-1) as Burst).events.at(-1) as EventRecord;
    const before = watched !== undefined && Date.parse(end.time) < Date.parse(watched);
    // Setup's installer reads the account's IAM: its burst is shown at INFO, never paged.
    const bySetup = burst.every(setup);
    rows.push({
      check: "ENUMERATION_BURST",
      account: head.account,
      principal: lister(head),
      value: null,
      events: burst,
      floor: before || bySetup ? "info" : "medium",
      facts: {
        principal_h: lister(head),
        principal_type: head.principal.type,
        distinct_names: burst.length,
        window_minutes: BURST_WINDOW_MINUTES,
        before_install: before,
        // A burst row is the bursts it counts, and is history by its latest burst, as the burst logic decides.
        ...lastCallOf(all.flatMap((b) => b.events)),
        ...counts,
        watched_sittings: watchedSittings,
        ...(onPace ? { [ON_PACE]: true } : {}),
        ...(bySetup ? { setup_role: true } : {}),
      },
    });
  }
  return rows;
}

// A composite's two-hour slot of the week ("s00" Monday 00:00 to "s83" Sunday 22:00 UTC): which bucket it was, without
// the date, so the same departure a week later is the same finding.
function slotOf(bucket: number): string {
  const hour = Number(hourOfWeek(new Date(bucket * BUCKET_MS).toISOString()));
  return `s${String(Math.floor(hour / 2)).padStart(2, "0")}`;
}

function conditionKeys(check: string, principal: string, account: string, value: string | null): string[] {
  return [check, `p:${principal}`, `acct:${account}`, ...(value === null ? [] : [`v:${value}`])];
}

function findingOf(rule: Rule, ctx: RuleCtx, r: Row): Finding {
  const head = r.events[0] as EventRecord;
  const regional = !["ENUMERATION_BURST", "NEW_REGION", "COMPOSITE"].includes(r.check);
  const outsideFact = ctx.facts.ownership.callerOutsideOrg(head);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: r.floor,
    ceiling: r.facts.before_install === true || r.facts.unused_window === true ? "info" : rule.band[1],
    band: rule.band,
    externalPrincipal: outsideFact,
    basis: [
      verified("use", `baseline_${r.check.toLowerCase()}`, true, {
        source: "cloudtrail.event",
        kind: "event",
        observed_at: head.time,
        refs: [head.tid],
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [...conditionKeys(r.check, r.principal, r.account, r.value), ...(regional ? [head.region] : [])],
    ...(regional ? { region: head.region } : {}),
    mode: r.check === "ENUMERATION_BURST" ? "log" : "behavioral",
    title:
      r.check === "ENUMERATION_BURST" && r.events.some((e) => e.error_code !== undefined)
        ? requestTitles[RULE_ID]
        : (r.title ?? TITLES[r.check]),
    account: r.account,
    resources: [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    evidence: r.events.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, FIELDS[r.check])),
    facts: { check: r.check, events: r.events.length, ...lastCallOf(r.events), ...r.facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack:
      r.check === "ENUMERATION_BURST"
        ? { attck: ["T1087.004"], sources: ["attck T1087.004"] }
        : { attck: ["T1078"], sources: ["attck T1078"] },
    exposure: graded.exposure,
  });
}

export const V043: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Principal behavior off its own baseline",
  titles: [...Object.values(TITLES), DEPLOYMENT_TITLE, CLOSED_TITLE, requestTitles[RULE_ID]],
  pack: "core",
  mode: ["behavioral", "log"],
  band: ["info", "high"],
  sources: [...SOURCES],
  needs: NEEDS,
  eventWatch: [...LISTINGS],
  checkFact: "check",
  checks: CHECKS,
  warmDays: WARM_DAYS,
  remediation: "R-18",
  fixtures: {
    positive: [
      "fixtures/rules/V-043/pos/stolen-key-off-routine.json",
      "fixtures/rules/V-043/pos/iam-enumeration-burst.json",
    ],
    negative: [
      "fixtures/rules/V-043/neg/routine-day.json",
      "fixtures/rules/V-043/neg/listings-by-console-own-role-and-one-call.json",
    ],
    empty: ["fixtures/rules/V-043/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const nowMs = Date.parse(ctx.clock.now);
    const baselines = new Map<string, Baseline>();
    const baseFor = (e: EventRecord, wider: boolean) => {
      const key = historyKey(RULE_ID, e.account, e.region, "maturity", wider);
      let base = baselines.get(key);
      if (!base) {
        const aggregates = wider
          ? regionNoveltyHistory(ctx, e.account)
          : regionalHistory(ctx, RULE_ID, e.account, e.region);
        const regions = wider ? (ctx.coverage.regions_by_account[e.account] ?? []) : [e.region];
        base = baselineOf(
          roleHistory(aggregates, ctx.events),
          ctx.clock.now.slice(0, 10),
          { [e.account]: regions },
          wider,
        );
        baselines.set(key, base);
      }
      return base;
    };
    const created = createdIndex(ctx);
    const workload = ownSession(ctx.run);
    const writers = new Set([...(ctx.run.self_deployment_writers_h ?? []), ...(ctx.run.self_deploy?.openers_h ?? [])]);
    if (ctx.run.self_deploy) writers.add(ctx.run.self_deploy.role_h);
    const deploymentWriter = (e: EventRecord) =>
      e.principal.type === "AssumedRole" &&
      e.principal.session_issuer_h !== undefined &&
      writers.has(e.principal.session_issuer_h);
    const byPrincipal = new Map<string, EventRecord[]>();
    const events = [...ctx.events].sort((a, b) =>
      a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0,
    );
    // The install's own work proven by a record is no behaviour of a principal: its deployment (rules/shared/
    // deployment.ts), and the calls Defend made under an act a person signed (rules/shared/defend-acts.ts). The act
    // role's calls the ledger does not hold are judged as anyone's, at full severity.
    const readEnd = ctx.run.read_end ?? eventWindow(ctx.clock.now).to;
    const { proven, unused } = deploymentEvidence(events, deployIdentityOf(ctx.run), readEnd);
    const clean = new Map<string, EventRecord[]>();
    const own = new Set<string>([...proven, ...signedDefendCalls(events, ctx.run)]);
    for (const e of events) {
      if (ownFuseRotation(e, ctx.run.hub_account) || !judged(e, own)) continue;
      const k = `${e.account}|${baselinePrincipal(e)}`;
      if (unused.has(e.tid)) push(clean, `${k}|${e.region}`, e);
      else push(byPrincipal, k, e);
    }
    const out: Finding[] = [];
    for (const calls of clean.values()) {
      const first = calls[0] as EventRecord;
      out.push(
        findingOf(V043, ctx, {
          check: "FIRST_PRIVILEGED_USE",
          title: CLOSED_TITLE,
          account: first.account,
          principal: baselinePrincipal(first),
          value: "closed",
          events: calls,
          floor: "info",
          facts: {
            principal_h: baselinePrincipal(first),
            principal_type: first.principal.type,
            value: "closed",
            unused_window: true,
            install_own: true,
          },
        }),
      );
    }
    for (const evs of byPrincipal.values()) {
      const p = baselinePrincipal(evs[0] as EventRecord);
      const first = evs[0] as EventRecord;
      const across = baseFor(first, true);
      const rows = rowsFor(p, evs, across, nowMs, created, workload, deploymentWriter, (e) => {
        const destination = baseFor(e, false);
        return (
          destination.complete.get(e.account) === across.days.length &&
          !destination.principals.get(p)?.values.NEW_REGION.has(e.region)
        );
      });
      const local = new Map<string, EventRecord[]>();
      for (const e of evs) push(local, e.region, e);
      for (const regional of local.values())
        rows.push(
          ...rowsFor(
            p,
            regional,
            baseFor(regional[0] as EventRecord, false),
            nowMs,
            created,
            workload,
            deploymentWriter,
          ),
        );
      for (const r of [...rows, ...compositeRows(rows, evs, (e) => baseFor(e, false))]) {
        out.push(findingOf(V043, ctx, asHistory(r, ctx.run.watching_since)));
      }
    }
    const read: BurstRead = {
      own: workload,
      watched: ctx.run.watching_since,
      setup: setupSession(ctx.run),
      capped: (account) => namesCapped(ctx.coverage, account, LISTINGS),
      board: ctx.history.baseline,
      elsewhere: ctx.history.elsewhere,
      windowFromMs: Date.parse(eventWindow(ctx.clock.now).from),
    };
    for (const r of burstRows(events, read)) out.push(findingOf(V043, ctx, r));
    return gateChecks(V043, ctx, out);
  },
  fingerprint(f) {
    const value = f.facts.value === undefined ? null : String(f.facts.value);
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
      ...conditionKeys(String(f.facts.check), String(f.facts.principal_h), f.account, value),
      ...(f.region ? [f.region] : []),
    ]);
  },
};
