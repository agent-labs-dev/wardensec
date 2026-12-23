import type { PolicyReader } from "../authority/kernel/assurance.js";
import { holdFor, pastCapAct } from "../verifier/judge/quorum.js";
import { soloKeeperHold } from "../verifier/judge/suggest.js";
import type { DefendClass } from "../verifier/parse.js";

/** Who must sign: the rule check 8 applies. */
export interface SigningNeed {
  /** Distinct keepers, a confirmation counting as its keeper's signature. */
  readonly keepers: number;
  /** A mailed confirmation (or, under `second_path: terminal`, a terminal signature) is the second rendering. */
  readonly confirmation: boolean;
  /** With one keeper, the hold after the confirmation; 0 otherwise. */
  readonly hold_s: number;
  readonly why: "standard" | "critical" | "solo_keeper" | "past_cap";
}

/**
 * Who must sign at census `k` of the `defend_critical` floor. An undo is always critical and one approver waits the
 * early-undo row; a renewal takes the act's class, critical without a wait. The one-approver bridge for a critical
 * renewal is check 8's alone and is not promised here.
 */
export function signingNeed(
  a: {
    readonly cls: DefendClass;
    readonly intent: "apply" | "revert" | "renew";
    readonly past_cap?: boolean;
  },
  k: number,
  read?: PolicyReader,
): SigningNeed {
  if (!Number.isSafeInteger(k) || k < 1) throw new RangeError("a census is at least one approver");
  const solo = soloKeeperHold(a);
  const pastCap = pastCapAct(a);
  if (a.cls === "standard" && !solo && !pastCap) {
    return { keepers: 1, confirmation: false, hold_s: 0, why: "standard" };
  }
  const hold = k === 1 ? holdFor(a, read ?? (() => null)) : 0;
  const why = solo ? "solo_keeper" : pastCap ? "past_cap" : "critical";
  return { keepers: Math.min(2, k), confirmation: true, hold_s: hold, why };
}
