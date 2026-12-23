// Learn after the seal.

import type { BaselineAccept } from "../authority/kernel/kinds/baseline-accept.js";
import { acceptInForce } from "../authority/kernel/kinds/baseline-accept.js";
import {
  familyOf,
  hourOfWeek,
  type RollInput,
  type RollOutput,
  rollAggregates,
  type Teach,
  tierOf,
} from "../diff/aggregates.js";
import {
  type BaselineDimension,
  type EventRecord,
  EXCLUDED_MAX,
  type ExcludedIndex,
  type ExcludedSet,
  type ExclusionReason,
  type Finding,
  type KeyedHash,
  type RunId,
  type Tid,
} from "../model/index.js";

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
const REASON_ORDER: readonly ExclusionReason[] = ["finding_high", "lineage", "ember_touched", "revoked_then_used"];

function sortedUnique<T extends string>(xs: Iterable<T>): T[] {
  return [...new Set(xs)].sort();
}

// This run's own exclusions, before the union.
function ownExclusions(input: LearnInput): { tids: Set<Tid>; lineage: Set<KeyedHash>; reasons: Set<ExclusionReason> } {
  const byTid = new Map(input.events.map((e) => [e.tid, e] as const));
  const tids = new Set<Tid>();
  const lineage = new Set<KeyedHash>();
  const reasons = new Set<ExclusionReason>();
  for (const f of input.findings) {
    const high = HIGH.has(f.severity.assigned);
    const revoked = f.rule_id === "V-004" && REVOKED_CODES.has(String(f.facts.code));
    if (!high && !revoked) continue;
    for (const c of f.evidence) {
      const e = byTid.get(c.ref as Tid);
      if (e === undefined) continue;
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
    reasons.add("ember_touched");
  }
  return { tids, lineage, reasons };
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

export function learn(input: LearnInput): LearnOutput {
  const max = input.max_excluded ?? EXCLUDED_MAX;
  const own = ownExclusions(input);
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
  const teach = (e: EventRecord): Teach => {
    if (saturated) return "none";
    const kept =
      tidSet.has(input.hash_tid(e.tid)) ||
      (e.principal.access_key_h !== undefined && lineageSet.has(e.principal.access_key_h));
    if (!kept) return "all";
    events_excluded++;
    const dims = new Set<BaselineDimension>();
    for (const a of live) {
      if (a.principal_h === e.principal.arn_h && valueOn(e, a.dimension) === a.value) dims.add(a.dimension);
    }
    if (dims.size === 0) return "none";
    events_released++;
    return dims;
  };
  // The roll asks only of events it would learn from, so the counts say what was kept from the baseline.
  const roll = rollAggregates({ ...input, teach });

  const runs = sortedUnique([...(prior?.runs ?? []), input.run_id]);
  const excluded: ExcludedSet = ownSaturated
    ? { v: 1, date: input.date, tids_h: [], lineage_h: [], reasons: ownReasons, saturated: true }
    : { v: 1, date: input.date, tids_h: ownTidsH, lineage_h: ownLineage, reasons: ownReasons };
  const index: ExcludedIndex = saturated
    ? { v: 1, date: input.date, runs, tids_h: [], lineage_h: [], reasons: unionReasons, saturated: true }
    : { v: 1, date: input.date, runs, tids_h: unionTids, lineage_h: unionLineage, reasons: unionReasons };
  return { roll, excluded, index, events_excluded, events_released, saturated };
}
