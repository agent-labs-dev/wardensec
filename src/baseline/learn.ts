// Learn after the seal.

import type { BaselineAccept } from "../authority/kernel/kinds/baseline-accept.js";
import { acceptInForce } from "../authority/kernel/kinds/baseline-accept.js";
import {
  baselinePrincipal,
  familyOf,
  hourOfWeek,
  type RollInput,
  type RollOutput,
  rekeyDay,
  rollAggregates,
  SECRET_EVENTS,
  type Teach,
  tierOf,
} from "../diff/aggregates.js";
import {
  AGGREGATE_WINDOW_DAYS,
  accountRegionKey,
  type BaselineDimension,
  type DailyAggregate,
  type EventRecord,
  EXCLUDED_MAX,
  type ExcludedIndex,
  type ExcludedSet,
  type ExclusionReason,
  type Finding,
  KeyedHash,
  type RunId,
  type Tid,
} from "../model/index.js";
import type { ScopedHistory } from "../model/scoped-history.js";
import { joinBatchReads, namedResources, sourceShown } from "../normalise/named-secrets.js";

export interface LearnInput extends Omit<RollInput, "teach"> {
  run_id: RunId;
  // The run's clock: a release is judged in force against it.
  now_ms: number;
  // Every finding of this run after late meta, every state.
  findings: readonly Finding[];
  // The day's exclusion union as the trusted read found it (trusted_state `excluded_index`), or null.
  prior_index: ExcludedIndex | null;
  // The applied `baseline.accept` decisions (authority fold `intel_records`).
  accepts: readonly BaselineAccept[];
  // The run's keyed hasher, for event ids: exclusion files hold no raw id.
  hash_tid: (tid: Tid) => KeyedHash;
  // A bound index the trusted read could not read: the day's earlier exclusions are unknown, so the day is saturated
  // (nothing is taught) rather than learned without them.
  prior_unread?: boolean;
  // The saturation bound; EXCLUDED_MAX unless a test lowers it.
  max_excluded?: number;
}

export interface LearnOutput {
  roll: RollOutput;
  // This run's own exclusions, `aggregates/excluded/<date>/<run_id>.json`.
  excluded: ExcludedSet;
  // The day's union, bound as `excluded_index`.
  index: ExcludedIndex;
  events_excluded: number;
  // Excluded events a release re-admitted for at least one dimension.
  events_released: number;
  saturated: boolean;
}

const HIGH: ReadonlySet<string> = new Set(["high", "critical"]);
const REVOKED_CODES: ReadonlySet<string> = new Set(["post_revocation", "post_revocation_unobserved"]);
// The checks that file a call only because the baseline does not hold it yet. What they say while the baseline is being
// built is that it is being built.
const NOVELTY_CHECKS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["V-005", new Set(["SIGN_PAIR_NEW"])],
  ["V-018", new Set(["STORE_LISTING_NEW", "PARAMETER_PATH_DECRYPT", "SECRET_SWEEP_NEW"])],
  ["V-026", new Set(["GPU_LAUNCH_NEW", "FLEET_REQUEST_NEW", "ML_COMPUTE_NEW", "MODEL_ACCESS_NEW", "MAIL_SENDING_NEW"])],
]);
// Of those, the check whose calls would be a theft if they were not a routine. They teach only as a habit: the same
// caller reads the same secret on HABIT_DAYS days, each time from a network of the estate or one the caller already used.
// A job with no such network (a function outside a VPC, hosted CI) has only its regularity: the same caller, client and
// secrets on STEADY_DAYS days, each of them shown as a finding, and past the warm-up too.
const HABIT_CHECK = { rule: "V-018", code: "SECRET_SWEEP_NEW" } as const;
export const HABIT_DAYS = 3;
export const STEADY_DAYS = 7;
const HOSTILE_CLASSES: ReadonlySet<string> = new Set(["tor_exit", "known_bad"]);
// The most events any rule cites on one finding.
const CITED_MAX = 25;
const REASON_ORDER: readonly ExclusionReason[] = ["finding_high", "lineage", "ember_touched", "revoked_then_used"];

function sortedUnique<T extends string>(xs: Iterable<T>): T[] {
  return [...new Set(xs)].sort();
}

// Whether a finding says only that a call is new: a novelty check, with every call it cites read here and made by a
// caller inside the organization who is not root and not at a listed address. While it is still learning it accuses
// nobody, and keeping those calls back would leave the baseline without the routine it is learning. The facts and the
// calls must both say so. A Critical has a second ground and stays out, unless that ground is only which key was used: a
// funds key's routine signer is still routine.
function onlyNew(f: Finding, cited: readonly (EventRecord | undefined)[]): cited is readonly EventRecord[] {
  if (NOVELTY_CHECKS.get(f.rule_id)?.has(String(f.facts.code)) !== true) return false;
  if (f.severity.assigned === "critical" && f.facts.funds_key !== true) return false;
  if (f.facts.outside_org === true || f.facts.by_root === true || f.facts.hostile_source === true) return false;
  return (
    cited.length > 0 &&
    cited.every(
      (e) =>
        e !== undefined &&
        (e.principal.in_org || e.principal.account === e.account) &&
        e.principal.type !== "Root" &&
        !HOSTILE_CLASSES.has(e.src.ip_class),
    )
  );
}

// The calls a finding is about: those it cites and, where it cites fewer than it counted, every call of the principal it
// names. One row speaks for all of a role's sessions, so a call past the last citation is accused as much as the first.
function accusedOf(
  f: Finding,
  cited: readonly (EventRecord | undefined)[],
  events: readonly EventRecord[],
): readonly (EventRecord | undefined)[] {
  const counted = Number(f.facts.calls ?? f.facts.events ?? 0);
  if (cited.length < CITED_MAX && counted <= cited.length) return cited;
  const named = cited.find((e) => e !== undefined && baselinePrincipal(e) === f.facts.principal_h);
  if (named === undefined) return cited;
  const all = new Set(cited);
  for (const e of events) {
    if (e.account === named.account && baselinePrincipal(e) === f.facts.principal_h) all.add(e);
  }
  return [...all];
}

const isAttempt = (e: EventRecord): boolean => namedResources(e).length > 0 && SECRET_EVENTS.has(e.event_name);
// A refused read is no use of the secret: it is no day of a habit, and keeps no other read from becoming one.
const isRead = (e: EventRecord): boolean => isAttempt(e) && e.error_code === undefined;

// Who reads a secret: the role by its immutable id where the call carries it, else by its ARN; a person signed in
// through Identity Center, and anyone else, by their own.
function readerOf(e: EventRecord): KeyedHash {
  const id = KeyedHash.safeParse(e.request.role_instance_h);
  if (e.principal.type !== "AssumedRole" || e.principal.sso === true) return e.principal.arn_h;
  return id.success ? id.data : (e.principal.session_issuer_h ?? e.principal.arn_h);
}
// One use of a credential; a call without one is never learned.
const sessionOf = (e: EventRecord): string => e.principal.access_key_h ?? e.tid;
const inScope = (e: EventRecord): string => accountRegionKey(e.account, e.region);

// Every read, refused or not, the callers of a sweep made in this run beside the ones it accuses. A finding cites its
// densest hour only, and a thief who uses the same role in another hour must not be learned at once while the job's own
// reads wait.
function readsBeside(accused: readonly (EventRecord | undefined)[], events: readonly EventRecord[]) {
  const readers = new Set(accused.flatMap((e) => (e === undefined ? [] : [`${e.account}|${readerOf(e)}`])));
  const all = new Set(accused);
  for (const e of events) if (isAttempt(e) && readers.has(`${e.account}|${readerOf(e)}`)) all.add(e);
  return [...all];
}

interface OwnExclusions {
  tids: Set<Tid>;
  lineage: Set<KeyedHash>;
  reasons: Set<ExclusionReason>;
  // Calls that accuse nobody and teach only as a habit.
  waits: Set<EventRecord>;
  // Calls kept back past the warm-up by the habit check alone: the day counts toward a habit and teaches nothing else.
  pending: Set<EventRecord>;
}

// This run's own exclusions, before the union.
function ownExclusions(input: LearnInput, steady: (e: EventRecord) => boolean): OwnExclusions {
  const byTid = new Map(input.events.map((e) => [e.tid, e] as const));
  const tids = new Set<Tid>();
  const lineage = new Set<KeyedHash>();
  const reasons = new Set<ExclusionReason>();
  const waits = new Set<EventRecord>();
  const pending = new Set<EventRecord>();
  // Calls that show no read prove no routine.
  const routine = (calls: readonly EventRecord[]): boolean => {
    const read = calls.filter(isRead);
    return read.length > 0 && read.every(steady);
  };
  // What anything but the habit check accuses, by call and by credential.
  const barred = new Set<string>();
  for (const f of input.findings) {
    const high = HIGH.has(f.severity.assigned);
    const revoked = f.rule_id === "V-004" && REVOKED_CODES.has(String(f.facts.code));
    if (!high && !revoked) continue;
    const cited = f.evidence.map((c) => byTid.get(c.ref as Tid));
    const learning = f.state === "LEARNING" && f.facts.learning === true;
    const habit = f.rule_id === HABIT_CHECK.rule && f.facts.code === HABIT_CHECK.code;
    const named = high ? accusedOf(f, cited, input.events) : cited;
    const accused = habit ? readsBeside(named, input.events) : named;
    const harmless = onlyNew(f, accused);
    if (harmless && (learning || (habit && routine(accused)))) {
      if (habit) for (const e of accused) waits.add(e);
      continue;
    }
    for (const e of accused) {
      if (e === undefined) continue;
      if (harmless && habit) pending.add(e);
      else for (const id of [e.tid, e.principal.access_key_h]) if (id !== undefined) barred.add(id);
      tids.add(e.tid);
      reasons.add(high ? "finding_high" : "revoked_then_used");
      if (high && e.principal.access_key_h !== undefined) {
        lineage.add(e.principal.access_key_h);
        reasons.add("lineage");
      }
    }
  }
  for (const e of input.events) {
    if (e.ember === undefined) continue;
    tids.add(e.tid);
    barred.add(e.tid);
    reasons.add("ember_touched");
  }
  for (const e of pending) if (barred.has(e.tid) || barred.has(e.principal.access_key_h ?? "")) pending.delete(e);
  return { tids, lineage, reasons, waits, pending };
}

// ---- habits ----

// Reserved keys of a Region's role counters: the caller read this secret that day and it was not taught yet, from a
// network it may learn from, or from elsewhere with this client. They match no secret.
const waitKey = (reader: KeyedHash, secret: KeyedHash): string => `${reader}|waits:${secret}`;
const awayKey = (reader: KeyedHash, secret: KeyedHash, e: EventRecord): string =>
  `${reader}|away.${e.ua_class}:${secret}`;

interface Marks {
  // The mark today's use of a waiting call leaves for each secret, or none where the record hides its source.
  of(e: EventRecord): string[];
  // Whether every secret of the call was read on enough earlier days for its regularity alone to make it a habit.
  steady(e: EventRecord): boolean;
  // Or on fewer of them from a network of the caller's own.
  habitual(e: EventRecord): boolean;
}

interface Habits {
  // Whether a waiting call has become one, and so teaches like any other.
  settled(e: EventRecord): boolean;
  // Counts today's use of a waiting call.
  note(e: EventRecord): void;
  // Writes what was counted into the rolled day.
  write(history: ScopedHistory | undefined, date: string): void;
}

function marksOf(input: LearnInput): Marks {
  const cutoff = Date.parse(input.date) - AGGREGATE_WINDOW_DAYS * 86_400_000;
  const days = new Map<string, DailyAggregate[]>();
  const before = (e: EventRecord): readonly DailyAggregate[] => {
    const scope = inScope(e);
    const held = days.get(scope);
    if (held !== undefined) return held;
    const kept = input.previousHistory?.[scope];
    const rekey = kept?.fingerprint_key_id === input.fingerprintKeyId ? undefined : input.rekey;
    const out = Object.entries(kept?.daily ?? {}).flatMap(([day, row]) =>
      day < input.date && Date.parse(day) > cutoff ? [rekey === undefined ? row : rekeyDay(row, rekey)] : [],
    );
    days.set(scope, out);
    return out;
  };
  // An address behind somebody else's endpoint is one its owner picked: a copied range is not a network of the caller's.
  const ownNetwork = (e: EventRecord): boolean =>
    sourceShown(e) &&
    (e.src.ip_class === "org_egress" ||
      (e.src.net_h !== undefined &&
        before(e).some((d) => Object.hasOwn(d.principal_net, `${baselinePrincipal(e)}|${e.src.net_h}`))));
  const learned = (e: EventRecord, secret: KeyedHash): boolean =>
    before(e).some(
      (d) =>
        Object.hasOwn(d.role_secret_pairs, `${readerOf(e)}|${secret}`) ||
        Object.hasOwn(d.principal_secret_pairs, `${e.principal.arn_h}|${secret}`),
    );
  // Whether each secret was learned already, or read on all but one of the days asked for: today is the last.
  const readOn = (e: EventRecord, need: number, marks: (secret: KeyedHash) => readonly string[]): boolean =>
    namedResources(e).every(({ arn_h }) => {
      const any = marks(arn_h);
      const held = (d: DailyAggregate) => any.some((k) => Object.hasOwn(d.role_secret_pairs, k));
      return learned(e, arn_h) || before(e).filter(held).length >= need - 1;
    });
  // Days on the caller's own network name no client, so they vouch for no call from elsewhere.
  const steady = (e: EventRecord): boolean => {
    const own = ownNetwork(e);
    return (
      sourceShown(e) &&
      readOn(e, STEADY_DAYS, (s) => [...(own ? [waitKey(readerOf(e), s)] : []), awayKey(readerOf(e), s, e)])
    );
  };
  return {
    of: (e) =>
      namedResources(e).flatMap(({ arn_h }) =>
        ownNetwork(e) ? [waitKey(readerOf(e), arn_h)] : sourceShown(e) ? [awayKey(readerOf(e), arn_h, e)] : [],
      ),
    steady,
    habitual: (e) => (ownNetwork(e) && readOn(e, HABIT_DAYS, (s) => [waitKey(readerOf(e), s)])) || steady(e),
  };
}

function habitsOf(marks: Marks, { waits, pending }: OwnExclusions): Habits {
  // A call that names no secret, and any other call of a waiting session, waits for the reads of its own session. A
  // refused one among them is never a habit, so what else that session did stays out.
  const open = new Set<string>();
  for (const e of waits) if (isAttempt(e) && !(isRead(e) && marks.habitual(e))) open.add(sessionOf(e));
  const notes = new Map<string, Set<string>>();
  return {
    settled: (e) => (waits.has(e) && isRead(e) ? marks.habitual(e) : !open.has(sessionOf(e))),
    note(e) {
      if (!(waits.has(e) || pending.has(e)) || !isRead(e)) return;
      const scope = inScope(e);
      const keys = notes.get(scope) ?? new Set<string>();
      for (const k of marks.of(e)) keys.add(k);
      notes.set(scope, keys);
    },
    write(history, date) {
      for (const [scope, keys] of notes) {
        const day = history?.[scope]?.daily[date];
        if (day !== undefined) for (const k of keys) day.role_secret_pairs[k] = 1;
      }
    },
  };
}

// The value an event shows on one dimension, as a release names it.
function valueOn(e: EventRecord, d: BaselineDimension): string | undefined {
  switch (d) {
    case "region":
      return e.region;
    case "network":
      return e.src.net_h;
    case "api_family":
      return familyOf(e);
    case "ua_class":
      return e.ua_class;
    case "hour":
      return hourOfWeek(e.time);
    case "tier":
      return tierOf(e);
  }
}

export function learn(read: LearnInput): LearnOutput {
  const input = { ...read, events: joinBatchReads(read.events).events };
  const max = input.max_excluded ?? EXCLUDED_MAX;
  const marks = marksOf(input);
  const own = ownExclusions(input, marks.steady);
  const ownTidsH = sortedUnique([...own.tids].map((t) => input.hash_tid(t)));
  const ownLineage = sortedUnique(own.lineage);
  const ownReasons = REASON_ORDER.filter((r) => own.reasons.has(r));

  const prior = input.prior_index !== null && input.prior_index.date === input.date ? input.prior_index : null;
  const unionTids = sortedUnique([...(prior?.tids_h ?? []), ...ownTidsH]);
  const unionLineage = sortedUnique([...(prior?.lineage_h ?? []), ...ownLineage]);
  const unionReasons = REASON_ORDER.filter((r) => own.reasons.has(r) || (prior?.reasons ?? []).includes(r));
  const ownSaturated = ownTidsH.length > max || ownLineage.length > max;
  const saturated =
    input.prior_unread === true ||
    prior?.saturated === true ||
    ownSaturated ||
    unionTids.length > max ||
    unionLineage.length > max;

  const tidSet = new Set<string>(unionTids);
  const lineageSet = new Set<string>(unionLineage);
  const live = input.accepts.filter((a) => acceptInForce(a, input.now_ms));
  let events_excluded = 0;
  let events_released = 0;
  const habits = habitsOf(marks, own);
  const teach = (e: EventRecord): Teach => {
    if (saturated) return "none";
    const kept =
      tidSet.has(input.hash_tid(e.tid)) ||
      (e.principal.access_key_h !== undefined && lineageSet.has(e.principal.access_key_h));
    if (!kept && habits.settled(e)) return "all";
    if (!kept || own.pending.has(e)) habits.note(e);
    events_excluded++;
    const dims = new Set<BaselineDimension>();
    // A finding names the principal its baseline is kept for: the role, or on an earlier board the session.
    for (const a of live) {
      const named = a.principal_h === e.principal.arn_h || a.principal_h === baselinePrincipal(e);
      if (named && valueOn(e, a.dimension) === a.value) dims.add(a.dimension);
    }
    if (dims.size === 0) return "none";
    events_released++;
    return dims;
  };
  // The roll asks only of events it would learn from, so the counts say what was kept from the baseline.
  const roll = rollAggregates({ ...input, teach });
  habits.write(roll.scoped_history, input.date);

  const runs = sortedUnique([...(prior?.runs ?? []), input.run_id]);
  const excluded: ExcludedSet = ownSaturated
    ? { v: 1, date: input.date, tids_h: [], lineage_h: [], reasons: ownReasons, saturated: true }
    : { v: 1, date: input.date, tids_h: ownTidsH, lineage_h: ownLineage, reasons: ownReasons };
  const index: ExcludedIndex = saturated
    ? { v: 1, date: input.date, runs, tids_h: [], lineage_h: [], reasons: unionReasons, saturated: true }
    : { v: 1, date: input.date, runs, tids_h: unionTids, lineage_h: unionLineage, reasons: unionReasons };
  return { roll, excluded, index, events_excluded, events_released, saturated };
}
