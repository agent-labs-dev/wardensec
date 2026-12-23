// Bounded blast radius without a lock.
//
// What one keeper can do with no lock is capped per keeper per UTC day, and a burst of it pages:
//
// - **Which signatures count** (`countedAs`). Restraint never counts, nor a countermand or a regenesis claim: taking
//   power away is never capped. A locked record never counts: it is already announced and delayed. An unlocked narrow
//   suppression counts against `quiet_narrow`; any other unlocked authority record, of any class, against
//   `authority`. A stand-down counts toward the burst only: `defend.pause` is the instant stop, and capping it would
//   lock the one thing a keeper must always reach. Standard Defend acts (`defend_act`) and bridge renewals
//   (`bridge_renewal`) are counted by the Defend verifier with the same functions.
// - **The cap** (`effectiveCaps`) is floors.json's default per kind, or the estate's signed `assurance.unlocked_caps`
//   entry when it lies inside its bounds (a quarter of the default, never below 1, up to the ceiling).
// - **Past the cap** (`pastCap`): a narrow suppression or an authority record waits `caps.past_cap_lock_s` (one hour);
//   a standard Defend act needs a confirmation, and with one keeper the 15-minute `defend.act.past_cap` hold, so a
//   founder in a large incident is never refused; a bridge renewal is refused.
// - **Slots** (`slotKeys`, `claimSlot`): where counting happens in a store rather than in the ordered ledger (the
//   Defend verifier, DF 3.18), a cap of N is N fixed keys for the keeper, kind and UTC day, each claimed with a
//   put-if-absent swap. Two tabs can never both take the last slot. The fold counts in ledger order, which is the same
//   total order the slots give.
// - **The burst** (`signingBursts`): `caps.burst.count` (5) counted signatures by one keeper inside
//   `caps.burst.window_s` (10 minutes), over standard Defend acts, stand-downs and authority records, raise
//   `KEEPER_SIGNING_BURST` (high, paged): "You, or a script, signed five actions in ten minutes." Narrow suppressions
//   are not counted (a founder triaging a first report suppresses in bursts; their cap and batched notice bound
//   them), nor bridge renewals, nor anything locked.
// - **The first-week baseline** (`baselinePass`): for `caps.baseline.window_s` (7 days) after the first complete run,
//   a solo `quiet` record that quiets only findings from a run completed before it, with its ceiling equal to
//   `quiets_total` and nothing at CRITICAL, waits `caps.baseline.solo_lock_s` (1 hour) instead of 12. It cannot
//   quiet a finding nobody has seen, so it cannot hide a new attack.
//
// Every refusal is a fixed word. Keeper ids enter a slot key only after they match the kernel's keeper-id alphabet.
//
// This file imports only sibling kernel files.

import type { KindClass } from "./body.js";
import { FLOORS, holdSeconds, UNLOCKED_CAP_KINDS, type UnlockedCapKind, unlockedCapMin } from "./classes.js";
import { type AwsInstant, formatUtcSeconds } from "./clock.js";
import type { Json } from "./strictjson.js";

const S = 1000;
const DAY_MS = 86_400 * S;

/** The alarm this file decides, and its severity: high, paged. */
export const CAPS_ALARMS = Object.freeze({ KEEPER_SIGNING_BURST: "high" } as const);

export const CAPS_REFUSALS = Object.freeze(["unlocked_cap_reached"] as const);
export type CapsRefusal = (typeof CAPS_REFUSALS)[number];

/** What an unlocked signature counts as: one of the caps, or a stand-down (burst only). */
export type CountedKind = UnlockedCapKind | "standdown";

/** The kinds the burst counts. */
export const BURST_KINDS: ReadonlySet<CountedKind> = new Set<CountedKind>(["defend_act", "standdown", "authority"]);

const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;

/**
 * What an authority record of this class counts as, given the lock it takes before any cap: null for restraint, a
 * countermand, a regenesis claim and every locked record.
 */
export function countedAs(cls: KindClass, lockS: number): "quiet_narrow" | "authority" | "standdown" | null {
  if (cls === "restraint" || cls === "countermand" || cls === "special") return null;
  if (lockS !== 0) return null;
  if (cls === "standdown") return "standdown";
  return cls === "quiet.narrow" ? "quiet_narrow" : "authority";
}

const isObj = (v: Json): v is { readonly [k: string]: Json } =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Each kind's cap per keeper per UTC day: the signed entry inside its bounds, else floors.json's default. */
export function effectiveCaps(signed: Json): Readonly<Record<UnlockedCapKind, number>> {
  const out = {} as Record<UnlockedCapKind, number>;
  for (const k of UNLOCKED_CAP_KINDS) {
    const row = FLOORS.assurance.unlocked_caps[k];
    const v = isObj(signed) && Object.hasOwn(signed, k) ? signed[k] : undefined;
    const ok = typeof v === "number" && Number.isSafeInteger(v) && v >= unlockedCapMin(k) && v <= row.ceiling;
    out[k] = ok ? v : row.default;
  }
  return Object.freeze(out);
}

/** Whether one more signature fits, `used` being what the keeper already counted in this window. */
export function withinCap(used: number, cap: number): boolean {
  return used < cap;
}

export type PastCap =
  | { readonly kind: "lock"; readonly lock_s: number }
  | { readonly kind: "confirm"; readonly hold_s: number }
  | { readonly kind: "refused"; readonly reason: CapsRefusal };

/** What a signature past its keeper's cap takes. `solo`: the estate has one keeper (K = 1). */
export function pastCap(kind: UnlockedCapKind, solo: boolean): PastCap {
  switch (kind) {
    case "quiet_narrow":
    case "authority":
      return { kind: "lock", lock_s: FLOORS.caps.past_cap_lock_s };
    case "defend_act":
      return { kind: "confirm", hold_s: solo ? holdSeconds("defend.act.past_cap") : 0 };
    case "bridge_renewal":
      return { kind: "refused", reason: "unlocked_cap_reached" };
  }
}

/** The UTC day a signature at `ms` counts in, as `YYYY-MM-DD`. */
export function capWindow(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms < 0) throw new RangeError("a time is whole milliseconds");
  return formatUtcSeconds(Math.floor(ms / DAY_MS) * DAY_MS).slice(0, 10);
}

/**
 * The cap's fixed slot keys for one keeper, kind and UTC day: `cap` keys, indexes 00 upward. The day is that of an
 * instant AWS set (the request's LastModified), never a node clock's.
 */
export function slotKeys(kind: UnlockedCapKind, keeper: string, at: AwsInstant, cap: number): readonly string[] {
  if (!(UNLOCKED_CAP_KINDS as readonly string[]).includes(kind)) throw new RangeError("not a cap kind");
  if (typeof keeper !== "string" || !KEEPER_ID.test(keeper)) throw new RangeError("not an approver id");
  if (!Number.isSafeInteger(cap) || cap < 1 || cap > 100) throw new RangeError("a cap is 1 to 100 slots");
  const day = capWindow(at);
  return Object.freeze(
    Array.from(
      { length: cap },
      (_, i) => `defend/slots/keeper/${keeper}/${kind}/${day}/${String(i).padStart(2, "0")}.json`,
    ),
  );
}

/** A store with a put-if-absent swap (`PutObject` with `If-None-Match: *`): true when this call created the key. */
export interface SlotStore {
  putIfAbsent(key: string): Promise<boolean>;
}

export type SlotClaim =
  | { readonly ok: true; readonly index: number; readonly key: string }
  | { readonly ok: false; readonly reason: "cap_hit" | "store_failed" };

/**
 * Claims the lowest free slot. A lost swap tries the next index; when none is free the cap is hit. A store failure
 * stops the claim: an unknown slot is neither skipped nor counted as taken.
 */
export async function claimSlot(store: SlotStore, keys: readonly string[]): Promise<SlotClaim> {
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i] as string;
    let won: boolean;
    try {
      won = (await store.putIfAbsent(key)) === true;
    } catch {
      return { ok: false, reason: "store_failed" };
    }
    if (won) return { ok: true, index: i, key };
  }
  return { ok: false, reason: "cap_hit" };
}

/** One unlocked signature: its keeper, when it was counted, and what it counted as. */
export interface UnlockedSignature {
  readonly keeper: string;
  readonly at_ms: number;
  readonly kind: CountedKind;
}

export interface SigningBurst {
  readonly keeper: string;
  /** The time of the signature that completed the burst. */
  readonly at_ms: number;
  /** Its index in the input. */
  readonly index: number;
}

/**
 * Every burst: `caps.burst.count` counted signatures by one keeper inside `caps.burst.window_s`. Each run is reported
 * once, at the signature that completes it; the next burst needs as many new signatures again.
 */
export function signingBursts(sigs: readonly UnlockedSignature[]): readonly SigningBurst[] {
  const { count, window_s } = FLOORS.caps.burst;
  const byKeeper = new Map<string, { at_ms: number; index: number }[]>();
  sigs.forEach((s, index) => {
    if (!BURST_KINDS.has(s.kind)) return;
    const list = byKeeper.get(s.keeper) ?? [];
    list.push({ at_ms: s.at_ms, index });
    byKeeper.set(s.keeper, list);
  });
  const out: SigningBurst[] = [];
  for (const [keeper, list] of byKeeper) {
    list.sort((a, b) => a.at_ms - b.at_ms || a.index - b.index);
    let from = 0;
    for (let j = count - 1; j < list.length; j += 1) {
      if (j - from + 1 < count) continue;
      const first = list[j - count + 1] as { at_ms: number };
      const last = list[j] as { at_ms: number; index: number };
      if (last.at_ms - first.at_ms < window_s * S) {
        out.push({ keeper, at_ms: last.at_ms, index: last.index });
        from = j + 1;
      }
    }
  }
  return Object.freeze(out.sort((a, b) => a.at_ms - b.at_ms || a.index - b.index));
}

/** What the baseline pass is judged on: the record's own facts and the run history the caller read. */
export interface BaselineFacts {
  readonly cls: KindClass;
  /** The class wanted two keepers and the census is one. */
  readonly solo: boolean;
  /** When the first complete run finished, or null when none has. */
  readonly first_complete_run_ms: number | null;
  /** The record's position (LastModified). */
  readonly record_ms: number;
  /** When the run its `effect.basis` names finished, or null when it names none or the run is unknown. */
  readonly basis_run_ms: number | null;
  /** How many findings `effect.quiets` lists. */
  readonly quiets: number;
  readonly quiets_total: number;
  readonly ceiling: number;
  /** Any listed finding is at CRITICAL. */
  readonly critical: boolean;
}

/** The baseline's two numbers: how long the window stays open and the lock a passing record waits, in seconds. */
export interface BaselineRule {
  readonly window_s: number;
  readonly solo_lock_s: number;
}

/**
 * The stricter of this kernel's baseline and the met floors' (trust.ts): the shorter window and the longer lock. The
 * meet already takes the stricter of two releases; this keeps the kernel's own numbers a floor under it.
 */
export function baselineRule(met?: BaselineRule): BaselineRule {
  const own = FLOORS.caps.baseline;
  if (met === undefined) return own;
  return { window_s: Math.min(own.window_s, met.window_s), solo_lock_s: Math.max(own.solo_lock_s, met.solo_lock_s) };
}

/** Whether a record waits the first-week baseline lock instead of its solo lock. */
export function baselinePass(f: BaselineFacts, rule: BaselineRule = FLOORS.caps.baseline): boolean {
  if (f.cls !== "quiet" || !f.solo || f.critical) return false;
  if (f.first_complete_run_ms === null || f.basis_run_ms === null) return false;
  if (f.record_ms < f.first_complete_run_ms) return false;
  if (f.record_ms >= f.first_complete_run_ms + rule.window_s * S) return false;
  if (f.basis_run_ms >= f.record_ms) return false;
  return f.quiets > 0 && f.quiets <= f.quiets_total && f.ceiling === f.quiets_total;
}

/** The lock a record that passes the baseline waits, in seconds. */
export function baselineLockSeconds(rule: BaselineRule = FLOORS.caps.baseline): number {
  return rule.solo_lock_s;
}

// ---------------------------------------------------------------------------------------------------------------
// Run facts (WIRING-AUDIT): what the baseline is judged on from the run history, as the folder read it from the
// chained run ledger (src/authority/run-facts.ts). The kernel never reads them itself; every folder passes the same
// facts in FoldInput. A fact the reader could not prove is absent, and an absent fact never passes the baseline.

/** One chained run the reader proved: when AWS ingested its ledger record and whether it had an open CRITICAL. */
export interface RunFact {
  readonly run_id: string;
  readonly at_ms: number;
  readonly critical: boolean;
}

export interface RunFacts {
  /** When AWS ingested the first COMPLETE run's ledger record, or null when the proven chain holds none. */
  readonly first_complete_ms: number | null;
  /** Proven chained runs, oldest first, at most `MAX_RUN_FACTS`. */
  readonly runs: readonly RunFact[];
}

export const MAX_RUN_FACTS = 512;
const RUN_ID = /^[A-Za-z0-9-]{1,64}$/;
const isMs = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** The facts exactly as the kernel takes them, or null for anything else: an unreadable fact is an absent one. */
export function checkRunFacts(v: unknown): RunFacts | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (Object.keys(o).length !== 2 || !Object.hasOwn(o, "first_complete_ms") || !Object.hasOwn(o, "runs")) return null;
  if (o.first_complete_ms !== null && !isMs(o.first_complete_ms)) return null;
  if (!Array.isArray(o.runs) || o.runs.length > MAX_RUN_FACTS) return null;
  const runs: RunFact[] = [];
  const seen = new Set<string>();
  for (const r of o.runs as unknown[]) {
    if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
    const x = r as Record<string, unknown>;
    if (Object.keys(x).length !== 3) return null;
    if (typeof x.run_id !== "string" || !RUN_ID.test(x.run_id) || seen.has(x.run_id)) return null;
    if (!isMs(x.at_ms) || typeof x.critical !== "boolean") return null;
    seen.add(x.run_id);
    runs.push(Object.freeze({ run_id: x.run_id, at_ms: x.at_ms, critical: x.critical }));
  }
  return Object.freeze({ first_complete_ms: o.first_complete_ms as number | null, runs: Object.freeze(runs) });
}

/** The first-week window the facts open: from the first complete run for `rule.window_s`, or null when unproven. */
export function baselineWindow(
  facts: RunFacts | null,
  rule: BaselineRule = FLOORS.caps.baseline,
): { readonly from_ms: number; readonly until_ms: number } | null {
  if (facts === null || facts.first_complete_ms === null) return null;
  return { from_ms: facts.first_complete_ms, until_ms: facts.first_complete_ms + rule.window_s * S };
}
