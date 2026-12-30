// The authority adapter: the sweep's authority step. Every reader folds for itself.
//
// The verifier refolds the authority ledger with its own embedded kernel immediately before every act and firing, and
// this file turns that fold into what the judge reads: the roster, enablement and pause, the license, the signed
// settings, and the fold's health for check 6. It reads the kernel and nothing else.
//
// Health, in order:
// - a fold that is degraded (unread, flooded, unfetchable, genesis mismatch) or still awaiting genesis is
//   `ledger_broken` (DEFEND_LEDGER_BROKEN, critical);
// - a head that does not extend the anchor this verifier last recorded (the walked chain does not hold the anchored
//   hash at the anchored seq) is `anchor_rollback` (DEFEND_ANCHOR_ROLLBACK, critical);
// - a kernel that is not the adopted one (the embedded kernel's sha256 differs from the ledger's adopted
//   `kernel_sha256`) refuses new acts as `ledger_broken` (RELEASE_NOT_ADOPTED, high): the closed refusal list has no
//   word of its own for it yet.
// In each, no new act or firing runs; renewals and scheduled reverts continue on the verifier's own last known good
// its roster, enablement, pause, license and settings. Nothing a ledger fault does ends or shortens a live
// containment, removes a protection, lowers a limit or changes enablement. With no last known good at all there is
// nothing anyone could have renewed: the roster is empty and Defend reads as disabled.
//
// The three requirements Defend makes of the authority table, enforced here whatever the kernel says:
// 1. `defend.settings` (and every other Defend decision but the two stand-downs) counts only at class `defend`: a
//    decision of any other class is not admitted.
// 2. A `defend.pause` without a cosig lapses 60 minutes after it was written, while the census is two or more keepers
// with one keeper it stands, durable after the kernel's 60-minute solo lock, unless its author
//    withdraws it. A countermand ends it. One keeper's third consecutive stand-down on the same subject within 24 hours
//    is not honoured. A cosigned pause lasts until an admitted `defend.resume` after it.
// 3. No authority record ends or shortens live containment: enablement, pause, disable, freezes and every fault stop
//    new acts only (check 2 and check 6 admit `renew`), frozen keys still count for a renewal, and the settings come
//    only from what genesis signed or from admitted class-`defend` decisions.
//
// Floors, the census and the solo rule are the kernel's (`effectiveFloor`, `censusAtFloor`, `defendStanddownState`).
// The counter floor is the Defend ledger's per-credential mark, merged by the judge with the authority mark.

import {
  type AssuranceKeeper,
  censusAtFloor,
  effectiveFloor,
  type PolicyReader,
} from "../authority/kernel/assurance.js";
import { lockSeconds } from "../authority/kernel/classes.js";
import type { Now } from "../authority/kernel/clock.js";
import {
  admitsDefendDecision,
  defendConfig,
  defendStanddownStands,
  pauseStands,
} from "../authority/kernel/defend-on.js";
import type { DecisionView, DefendOrderView, FoldState } from "../authority/kernel/fold.js";
import type { DefendClass as ActionClass } from "../authority/kernel/genesiscarry.js";
import { signedDeployAssumers } from "../authority/kernel/kinds/defend.js";
import { NIGHT_WATCH_BOUNDS } from "../authority/kernel/kinds/order.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import type { CredentialState } from "../authority/kernel/quorum.js";
import { soloLockSeconds } from "../authority/kernel/solo.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { CounterMark } from "../authority/kernel/webauthn.js";
import type { Enablement } from "./judge/checks.js";
import { DEFAULT_LIMITS, effectiveLimits, type Limits } from "./judge/limits.js";
import type { JudgeKeeper, Roster } from "./judge/quorum.js";
import { removalStarted } from "./removal.js";

/** The codes this adapter raises, with their bands. Fixed words only. */
export const AUTHORITY_ALARMS = Object.freeze({
  DEFEND_LEDGER_BROKEN: "critical",
  DEFEND_ANCHOR_ROLLBACK: "critical",
  RELEASE_NOT_ADOPTED: "high",
  DEFEND_PAUSED: "high",
} as const);
export type AuthorityAlarm = keyof typeof AUTHORITY_ALARMS;

export type AuthorityFault = "degraded" | "awaiting_genesis" | "rollback" | "kernel_not_adopted";

/** The authority head this verifier recorded in its last act (`authority {head_seq, head_hash, mailbox_seen}`). */
export interface AuthorityAnchor {
  readonly head_seq: number;
  readonly head_hash: string;
  readonly mailbox_seen: number;
}

export interface AuthorityInput {
  /** The fold made immediately before this act or firing. */
  readonly fold: FoldState;
  /** The verifier's own last known good: a clean fold it made, refolded with its kept instant. Null when none. */
  readonly lkg: FoldState | null;
  /** The newest anchor the verifier recorded, or null before its first act. */
  readonly anchor: AuthorityAnchor | null;
  /** sha256 of the kernel embedded in this verifier build. */
  readonly kernel_sha256: string;
  /** The Defend ledger's highest counter per credential. */
  readonly defend_marks: ReadonlyMap<string, CounterMark>;
  readonly now: Now;
}

export interface DefendAuthority {
  /** Check 6's fold health. */
  readonly health: "healthy" | "ledger_broken" | "anchor_rollback";
  readonly fault: AuthorityFault | null;
  /** The roster the judge counts against: the fold's when healthy, the last known good's otherwise. */
  readonly roster: Roster;
  readonly enablement: Enablement;
  /** The action classes enabled (`identity`, `contain`, `exposure`), for the catalogue check. */
  readonly action_classes: readonly ActionClass[];
  readonly license: LicenseStatus;
  readonly limits: Limits;
  /** Unique ids from the customer's signed protected list. */
  readonly protected_ids: readonly string[];
  /** Pins from signed installer trust, deploy assumers and break-glass identities. */
  readonly recovery_ids?: ReadonlyMap<string, string>;
  /** Admitted class-`defend` decisions (requirement 1), by body hash, for the steps that read their bodies. */
  readonly admitted: readonly string[];
  /** The head to record in the act: present only when healthy. */
  readonly anchor: AuthorityAnchor | null;
  readonly alarms: readonly AuthorityAlarm[];
}

const QUORUM_CLASSES = Object.freeze(["standard", "critical"] as const);

export function readerOf(state: FoldState): PolicyReader {
  return (key) => (Object.hasOwn(state.policy, key) ? (state.policy[key] as Json) : (POLICY_DEFAULTS[key] as Json));
}

function frozenNow(state: FoldState): ReadonlySet<string> {
  return new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
}

/** The kernel roster as the judge reads it: a freeze in force makes a live key frozen. Passkeys only (no `sshsk`). */
export function rosterOf(state: FoldState, marks: ReadonlyMap<string, CounterMark>): Roster {
  const frozen = frozenNow(state);
  const keepers: JudgeKeeper[] = state.roster.keepers.map((k) => ({
    keeper_id: k.keeper_id,
    state: k.state,
    credentials: k.credentials.map((c) => {
      const st: CredentialState = c.state === "live" && frozen.has(c.credential_id) ? "frozen" : c.state;
      return {
        credential_id: c.credential_id,
        type: "webauthn",
        state: st,
        key_class: c.key_class,
        backup_eligible: c.backup_eligible,
        alg: c.alg,
        key: c.spki,
        mark: c.mark,
      };
    }),
  }));
  const install = state.install;
  const policy = state.genesis?.companion;
  return {
    ...(policy && state.epoch >= policy.from_epoch ? { companionKeys: policy.keys } : {}),
    keepers,
    party: { rp_id: install?.signing_rp_id ?? "", origin: install?.signing_origin ?? "" },
    instance_id: install?.instance_id ?? "",
    read: readerOf(state),
    defend_marks: marks,
  };
}

const EMPTY_ROSTER = (marks: ReadonlyMap<string, CounterMark>): Roster => ({
  keepers: [],
  party: { rp_id: "", origin: "" },
  instance_id: "",
  read: (key) => POLICY_DEFAULTS[key] as Json,
  defend_marks: marks,
});

/** The kernel's census at the Defend floor: confirmed keepers with a live or frozen credential at it. */
export function defendCensus(state: FoldState): number {
  const frozen = frozenNow(state);
  const keepers: AssuranceKeeper[] = state.roster.keepers.map((k) => {
    const usable = k.credentials.filter((c) => c.state === "live");
    return {
      confirmed: k.state === "confirmed",
      live: usable.filter((c) => !frozen.has(c.credential_id)).map((c) => c.key_class),
      frozen: usable.filter((c) => frozen.has(c.credential_id)).map((c) => c.key_class),
    };
  });
  return censusAtFloor(keepers, effectiveFloor("defend", readerOf(state)));
}

// Requirement 1 and the on/off predicate live with the fold, shared with the gate and the console.
export { admitsDefendDecision, pauseStands };

/**
 * The standing orders in force now, the one reading the verifier's standing-orders step and Settings › Defend share.
 * An applied `defend.order` is in force while Defend is on (`defendConfig`), before its own expiry and never past 30
 * days after it took effect, and while no `defend.order_end` naming it stands. A countermanded end puts the order back
 * in force if it has not expired (standdown.ts `countermandRestores`).
 */
export function ordersInForce(state: FoldState, now: Now): readonly DefendOrderView[] {
  if (defendConfig(state) === null) return [];
  return state.defend_orders.filter((o) => {
    const ends = Math.min(o.order.expires_ms, o.effective_at + ORDER_MAX_LIFE_MS);
    if (now.late >= ends) return false;
    const mine = state.standdowns.filter((s) => s.kind === "defend.order_end" && s.order === o.body_sha256);
    return !defendStanddownStands(state, mine, o.body_sha256, now);
  });
}

const ORDER_MAX_LIFE_MS = NIGHT_WATCH_BOUNDS.max_life_s * 1000;

/** How long a resume of the verifier's own pause waits after it is signed, in seconds. */
export function verifierPauseLock(state: FoldState, solo: boolean): number {
  const row = "defend.resume.after_verifier_pause";
  return solo ? soloLockSeconds(row, readerOf(state)("assurance.solo_locks")) : lockSeconds(row, false);
}

/**
 * When a signed `defend.resume` ends the verifier's own pause, epoch ms, or null while none in effect does. Only one
 * signed after `wrong_ms`, the newest wrong write, counts, and it waits the longer lock such a resume has. The verifier
 * counts applied ones; the console's `counts` adds one still in its ordinary lock, to say when it will.
 */
export function verifierPauseEnds(
  state: FoldState,
  wrong_ms: number,
  counts: (d: DecisionView) => boolean = admitsDefendDecision,
): number | null {
  const ends = state.decisions.flatMap((d) => {
    if (d.kind !== "defend.resume" || !counts(d) || d.lm <= wrong_ms) return [];
    const lock = verifierPauseLock(state, d.solo);
    return [(d.effective_at ?? d.apply_at ?? d.lm) + Math.max(0, lock - d.lock_s) * 1000];
  });
  return ends.length === 0 ? null : Math.min(...ends);
}

/**
 * When a keeper last opened this order's rehearsal report (its latest applied `defend.order_review`), or null. The
 * verifier passes it as NightWatchContext.reviewed_at; a review from before the rehearsal ended does not count.
 */
export function orderReviewedAt(o: DefendOrderView): number | null {
  return o.reviews.reduce<number | null>((m, r) => (m === null || r.effective_at > m ? r.effective_at : m), null);
}

/**
 * Enablement, action classes and signed settings from one fold (the fold itself, or the last known good), all from the
 * fold's one Defend reading (kernel/defend-on.ts): the configuration in effect, or the disable that ended it. A signed
 * removal pauses it after its signed window opens.
 */
function defendOf(state: FoldState, now: Now) {
  const cfg = defendConfig(state);
  const enabled = cfg !== null;
  const removing = removalStarted(state) !== undefined;
  const held = state.defend_paused_by_recovery || pauseStands(state, now);
  const enablement: Enablement = Object.freeze({
    // "disabled" lets live acts be renewed until their boxes end; "off" never had Defend on.
    state: enabled ? "enabled" : state.defend.off_by !== null ? "disabled" : "off",
    classes: enabled ? QUORUM_CLASSES : [],
    paused: held || removing,
  });
  const signed = cfg?.settings ?? {};
  const lim = effectiveLimits(signed.limits);
  const recovery = new Map<string, string>();
  const arnParams: Readonly<Record<string, string>> = {
    "base.InstallerPrincipals": "installer",
    "gate.BreakglassPrincipals": "recovery",
    "edge.ControllerRoleArn": "service",
    "cluster.NodeRoleArn": "service",
    "base.NodeRoleArn": "service",
    "gate.NodeRoleArn": "service",
    "hub.InstallerRoleArn": "installer",
    "hub.DeployRoleArn": "deploy",
  };
  for (const p of state.install_records.params) {
    if (p.stack === "hub" && p.name === "OperatorRoleName")
      recovery.set(`${state.install?.hub_account_id}/${p.value_sha256}`, "operator");
    const source = arnParams[`${p.stack}.${p.name}`];
    if (source) for (const pin of p.shown?.split(",") ?? [p.value_sha256]) recovery.set(pin.trim(), source);
  }
  for (const cluster of state.witness_records.clusters) recovery.set(cluster.role_arn, "service");
  if (state.witness?.keeper_role_arn) recovery.set(state.witness.keeper_role_arn, "witness");
  for (const p of (cfg && signedDeployAssumers(cfg)) ?? [])
    for (const pin of [p.arn, p.unique_id]) recovery.set(pin, "deploy");
  for (const p of cfg?.breakglass ?? []) for (const pin of [p.arn, p.unique_id]) recovery.set(pin, "recovery");
  return {
    enablement,
    // The pause is the signed removal's alone: expected, so not alarmed as a pause.
    removal_only: removing && !held,
    action_classes: cfg?.classes ?? [],
    // A settings value the judge cannot read keeps the defaults: never a value an unsigned writer chose.
    limits: lim.ok ? lim.limits : DEFAULT_LIMITS,
    // The kernel folds protected_add/protected_remove as deltas into one list (kinds/defend.ts).
    protected_ids: cfg?.protected ?? [],
    recovery_ids: recovery,
    admitted: state.decisions.filter(admitsDefendDecision).map((d) => d.body_sha256),
  };
}

function extendsAnchor(state: FoldState, anchor: AuthorityAnchor | null): boolean {
  if (anchor === null) return true;
  const head = state.head;
  if (head === null || head.seq < anchor.head_seq) return false;
  // The chain must pass through the anchored record: a fork rewritten from before it and extended past its seq is a
  // rollback, however long it is.
  return state.chain.get(anchor.head_seq) === anchor.head_hash;
}

/** Turns the refold into what the judge reads (see the head of the file). */
export function defendAuthority(i: AuthorityInput): DefendAuthority {
  const f = i.fold;
  let fault: AuthorityFault | null = null;
  if (f.degraded !== null) fault = "degraded";
  else if (f.status !== "folded") fault = "awaiting_genesis";
  else if (!extendsAnchor(f, i.anchor)) fault = "rollback";
  else if (f.trust.adopted === null || f.trust.adopted.kernel_sha256 !== i.kernel_sha256) fault = "kernel_not_adopted";

  // A fault in the ledger itself serves from the last known good; an unadopted kernel's own fold still serves
  // renewals (they only keep containment), never a new act.
  const fromLkg = fault === "degraded" || fault === "awaiting_genesis" || fault === "rollback";
  const source = fromLkg ? (i.lkg !== null && i.lkg.degraded === null && i.lkg.status === "folded" ? i.lkg : null) : f;

  const alarms: AuthorityAlarm[] = [];
  if (fault === "degraded" || fault === "awaiting_genesis") alarms.push("DEFEND_LEDGER_BROKEN");
  if (fault === "rollback") alarms.push("DEFEND_ANCHOR_ROLLBACK");
  if (fault === "kernel_not_adopted") alarms.push("RELEASE_NOT_ADOPTED");

  if (source === null) {
    const none: DefendAuthority = {
      health: fault === "rollback" ? "anchor_rollback" : "ledger_broken",
      fault,
      roster: EMPTY_ROSTER(i.defend_marks),
      enablement: { state: "disabled", classes: [], paused: true },
      action_classes: [],
      license: { state: "unlicensed" },
      limits: DEFAULT_LIMITS,
      protected_ids: [],
      admitted: [],
      anchor: null,
      alarms,
    };
    return Object.freeze(none);
  }
  const d = defendOf(source, i.now);
  if (d.enablement.state === "enabled" && d.enablement.paused && !d.removal_only) alarms.push("DEFEND_PAUSED");
  const head = f.head;
  return Object.freeze({
    health: fault === null ? "healthy" : fault === "rollback" ? "anchor_rollback" : "ledger_broken",
    fault,
    roster: rosterOf(source, i.defend_marks),
    enablement: d.enablement,
    action_classes: Object.freeze([...d.action_classes]),
    license: source.license,
    limits: d.limits,
    protected_ids: Object.freeze(d.protected_ids),
    recovery_ids: Object.freeze(d.recovery_ids),
    admitted: Object.freeze(d.admitted),
    anchor:
      fault === null && head !== null
        ? Object.freeze({ head_seq: head.seq, head_hash: head.hash, mailbox_seen: f.mailbox_seen })
        : null,
    alarms: Object.freeze(alarms),
  });
}

/** Customer protections and recovery identities both constrain containment. */
export function protectedPins(a: DefendAuthority | null): readonly string[] {
  return [...(a?.protected_ids ?? []), ...(a?.recovery_ids?.keys() ?? [])];
}
