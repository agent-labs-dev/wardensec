import { changeWaitRowFor, judgeDraftWait } from "../../authority/kernel/draft-wait.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { licenseAdmits } from "../../authority/kernel/licstate.js";
import { evaluateChange, policyLicenseNeed } from "../../authority/kernel/policykeys.js";
import { countsAsWaiting, pendingCapReached } from "../../authority/kernel/sologuards.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { policyContextOf } from "./effect-draft.js";
import type { ScopeEffect } from "./policy-form.js";

export interface ScopeEffectOpts {
  readonly hasBasis?: boolean;
}

export function scopeEffectOf(
  state: FoldState,
  keeper: string | null,
  nowMs: number,
  opts?: ScopeEffectOpts,
): ((key: string, before: Json, after: Json) => ScopeEffect | null) | undefined {
  const waits = state.change_waits;
  if (waits === undefined) return undefined;
  const hasBasis = opts?.hasBasis ?? state.baseline !== undefined;
  const frozen = new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  return (key, before, after) => {
    let v: ReturnType<typeof evaluateChange>;
    try {
      v = evaluateChange({ key, op: "set", value: after }, before, policyContextOf(state, nowMs));
    } catch {
      return null;
    }
    if (!v.ok) return v.reason === "no_change" ? null : { refused: v.reason };
    if (!licenseAdmits(policyLicenseNeed(v.row, v.class, v.license_exempt), state.license).ok) {
      return { refused: "unlicensed" };
    }
    if (v.class === "quiet" && !hasBasis) return { refused: "basis_unavailable" };
    if (keeper !== null) {
      const kv = state.roster.keepers.find((k) => k.keeper_id === keeper);
      if (kv === undefined || kv.state !== "confirmed") return { refused: "not_a_keeper" };
      const liveKeys = kv.credentials.filter((c) => c.state === "live" && !frozen.has(c.credential_id));
      if (liveKeys.length === 0) return { refused: "credential_frozen" };
    }
    const row = changeWaitRowFor(v.class, { long: v.long, away_end: v.away_end }, key);
    const verdict = judgeDraftWait(waits, {
      row,
      cls: v.class,
      key,
      author: keeper ?? "",
      at_ms: nowMs,
      quiet: null,
    });
    if (!verdict.ok) return { refused: verdict.reason, until_ms: verdict.until_ms };
    if (keeper !== null && countsAsWaiting(v.class) && (verdict.quorum > 1 || verdict.lock_s > 0)) {
      const waiting = state.decisions.filter(
        (d) => d.author === keeper && countsAsWaiting(d.cls) && (d.status === "pending" || d.status === "locked"),
      ).length;
      if (pendingCapReached(waiting)) return { refused: "pending_cap" };
    }
    return {
      cls: v.class,
      quorum: verdict.quorum,
      lock_s: verdict.lock_s,
      capped: verdict.capped,
      solo_notice: verdict.solo_notice,
      away_hold_until_ms: verdict.away_hold_until_ms,
    };
  };
}
