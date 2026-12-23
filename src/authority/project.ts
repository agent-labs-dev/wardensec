import { removalStarted } from "../verifier/removal.js";
import type { Now } from "./kernel/clock.js";
import { defendOn, pauseStands } from "./kernel/defend-on.js";
import type { FoldDegraded, FoldState } from "./kernel/fold.js";
import { entitlementsOf } from "./kernel/licstate.js";
import type { CredentialState, KeeperState } from "./kernel/quorum.js";
import type { Json } from "./kernel/strictjson.js";
import type { KeyClass } from "./kernel/webauthn.js";

// The projection (3.9 step 7).

// ---------------------------------------------------------------------------------------------------------------
//
// The counts block.

export interface AuthorityCounts {
  /** Confirmed keepers. */
  readonly keepers: number;
  /** Every credential of every keeper not removed, by its state now (a freeze in force makes a live key frozen). */
  readonly credentials_by_state: Readonly<Record<CredentialState, number>>;
  /** Decisions of these classes waiting for approvals or out their lock. */
  readonly pending: { readonly access: number; readonly root: number; readonly defend: number };
  /** Applied quiet and quiet.narrow decisions still in force, judged on `now.late` (quiet ends early). */
  readonly active_quiet: number;
  /** The soonest expiry among them, as UTC whole seconds, or null. */
  readonly nearest_quiet_expiry: string | null;
  /** Refused records the previous fold had not seen. */
  readonly refused_new: number;
  /** Freezes in force. */
  readonly frozen: number;
}

/** What the previous run's fold had seen: its head position and when it folded. null for a first run. */
export interface SeenBefore {
  readonly head_seq: number | null;
  readonly at_ms: number | null;
}

const PENDING: ReadonlySet<string> = new Set(["pending", "locked"]);

function iso(ms: number): string {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function frozenIds(state: FoldState): Set<string> {
  return new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
}

function activeQuiet(state: FoldState, now: Now): number[] {
  const out: number[] = [];
  for (const d of state.decisions) {
    if (d.status !== "applied" || (d.cls !== "quiet" && d.cls !== "quiet.narrow")) continue;
    if (d.expires_ms !== undefined && d.expires_ms <= now.late) continue;
    out.push(d.expires_ms ?? Number.POSITIVE_INFINITY);
  }
  return out;
}

export function authorityCounts(state: FoldState, now: Now, seen: SeenBefore | null): AuthorityCounts {
  const frozen = frozenIds(state);
  const byState: Record<CredentialState, number> = { live: 0, frozen: 0, revoked: 0, distrusted: 0 };
  let keepers = 0;
  for (const k of state.roster.keepers) {
    if (k.state === "removed") continue;
    if (k.state === "confirmed") keepers += 1;
    for (const c of k.credentials) {
      const s: CredentialState = c.state === "live" && frozen.has(c.credential_id) ? "frozen" : c.state;
      byState[s] += 1;
    }
  }
  const pending = { access: 0, root: 0, defend: 0 };
  for (const d of state.decisions) {
    if (!PENDING.has(d.status)) continue;
    if (d.cls === "access" || d.cls === "root" || d.cls === "defend") pending[d.cls] += 1;
  }
  const quiet = activeQuiet(state, now);
  const nearest = quiet.length === 0 ? Number.POSITIVE_INFINITY : Math.min(...quiet);
  let refusedNew = 0;
  for (const r of state.refused) {
    if (seen === null) refusedNew += 1;
    else if (
      r.seq !== null ? seen.head_seq === null || r.seq > seen.head_seq : seen.at_ms === null || r.lm > seen.at_ms
    ) {
      refusedNew += 1;
    }
  }
  return Object.freeze({
    keepers,
    credentials_by_state: Object.freeze(byState),
    pending: Object.freeze(pending),
    active_quiet: quiet.length,
    nearest_quiet_expiry: Number.isFinite(nearest) ? iso(nearest) : null,
    refused_new: refusedNew,
    frozen: state.freezes.filter((f) => f.in_force).length,
  });
}

// ---------------------------------------------------------------------------------------------------------------
//
// operatorsView: who may sign, with which keys. No key bytes.

export interface OperatorCredential {
  readonly credential_id: string;
  readonly state: CredentialState;
  readonly key_class: KeyClass;
  readonly label: string | null;
  readonly spki_sha256: string;
}

export interface Operator {
  readonly keeper_id: string;
  readonly display: string;
  readonly state: KeeperState;
  readonly credentials: readonly OperatorCredential[];
  /** Confirmed and holding at least one live key not frozen. */
  readonly can_sign: boolean;
}

export function operatorsView(state: FoldState): readonly Operator[] {
  const frozen = frozenIds(state);
  return Object.freeze(
    state.roster.keepers
      .filter((k) => k.state !== "removed")
      .map((k) => {
        const credentials = k.credentials.map((c) =>
          Object.freeze({
            credential_id: c.credential_id,
            state: (c.state === "live" && frozen.has(c.credential_id) ? "frozen" : c.state) as CredentialState,
            key_class: c.key_class,
            label: c.label,
            spki_sha256: c.spki_sha256,
          }),
        );
        return Object.freeze({
          keeper_id: k.keeper_id,
          display: k.display,
          state: k.state,
          credentials: Object.freeze(credentials),
          can_sign: k.state === "confirmed" && credentials.some((c) => c.state === "live"),
        });
      }),
  );
}

// ---------------------------------------------------------------------------------------------------------------
//
// policyView: what detection applies.

export interface PolicyView {
  /** `ledger`: the policy keys signed changes set. `defaults`: a degraded fold, so the adopted defaults alone. */
  readonly source: "ledger" | "defaults";
  /** The policy keys some applied change set; every other key is its default. */
  readonly values: Readonly<Record<string, Json>>;
  readonly degraded?: FoldDegraded;
}

/** Detection's view. */
export function policyView(state: FoldState): PolicyView {
  if (state.degraded !== null)
    return Object.freeze({ source: "defaults", values: Object.freeze({}), degraded: state.degraded });
  if (state.status !== "folded") return Object.freeze({ source: "defaults", values: Object.freeze({}) });
  return Object.freeze({ source: "ledger", values: state.policy });
}

/**
 * Defend proposals' view: the last known good's policy while the fold is degraded, so allowlisted findings do not
 * suddenly propose; the fold's own otherwise.
 */
export function lkgPolicyView(state: FoldState, lkgState: FoldState | null): PolicyView {
  if (state.degraded === null || lkgState === null) return policyView(state);
  const own = policyView(lkgState);
  return Object.freeze({ ...own, degraded: state.degraded });
}

// ---------------------------------------------------------------------------------------------------------------
//
// defendView: whether Defend may act. Pass the LKG fold while the fold is degraded.

export interface DefendView {
  /** Defend is on: the fold's one reading (kernel/defend-on.ts `defendOn`). */
  readonly enabled: boolean;
  /** A `defend.pause` stands (not countermanded), a regenesis paused Defend, or a signed removal is in force. */
  readonly paused: boolean;
  readonly witness_bound: boolean;
  /** The license entitles Defend. */
  readonly licensed: boolean;
  readonly degraded: FoldDegraded | null;
}

export function defendView(state: FoldState, now: Now): DefendView {
  return Object.freeze({
    enabled: defendOn(state),
    // A regenesis pauses Defend until a resume; a signed removal in force holds its new acts (the verifier's test).
    paused: state.defend_paused_by_recovery || pauseStands(state, now) || removalStarted(state) !== undefined,
    witness_bound: state.witness !== null,
    licensed: entitlementsOf(state.license).defend,
    degraded: state.degraded,
  });
}
