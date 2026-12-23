// Who signed a Defend act, and whether that is enough (principle 2).
//
// Signatures (check 7). Every signature on the request must verify, under a credential of a confirmed keeper, whose
// recorded class meets the signed floor (`assurance.key_floor.defend`, `.defend_critical` for a critical act; default:
// every passkey). A WebAuthn assertion signs the tagged challenge SHA-256("WDD1" 0x00 ‖ canonical(body)) on the
// install's one signing origin, with UP and UV, the enrolled BE, alg −7, −8 or −257 in their one strict spelling. A
// terminal `sshsig` signs the same tagged bytes under namespace `wardensec-defend-v1` with an `ed25519-sk` key of
// application `ssh:wardensec-` and the install name, UP and UV set and no other flag. The counter is judged against
// the higher of the authority ledger's mark and the Defend ledger's: lower or equal after a non-zero count is a clone
// (`counter_regression`) unless the key is synced, or the body was drafted before the mark landed (a second tab: the
// signature is refused as `signature`, never named a clone). A frozen credential counts only for `renew` (D11).
//
// Quorum (check 8). Standard: one keeper. Critical, and every early revert: `min(2, K)` distinct keepers, K the census
// at the critical floor (frozen credentials count in it), plus the second rendering: an accepted mailed confirmation
// (`defend.confirm`, verified by confirm.ts, stored between the act's own storing and its `not_after`), or a counted `sshsig` when `assurance.second_path` is `terminal` or the
// plan asks for one. A confirmation counts as its keeper's signature. Two keys of one keeper count once. With one
// keeper, the act then waits its hold (15 minutes by default, 30 for an early revert, none for a renewal) unless it is
// cancelled; a drill skips the hold. A critical renewal may instead use the bridge: one keeper, once per 24 hours, at
// most 4 hours, never past 72 hours from the act's start.
//
// A new standard act (suggest.ts, the solo-keeper hold) is counted like a critical act, at the `defend_critical` floor,
// with the `defend.act.solo_keeper` hold (15 minutes) for one keeper. An act that
// reaches its `not_after` short of quorum is refused `second_keeper_missing` or `expired`; a confirmation after
// `not_after` never counts. A solo hold that started in time runs to its end even past `not_after` (a standard act
// lives 15 minutes, as long as its hold), and is met for one sweep window (`HELD_GRACE_S`) after; later it is
// `expired`. Only an act already judged once (`counted`) reaches this check after `not_after`, a first sight is refused
// `expired` by check 4.
//
// A new standard act whose keeper has spent the day's `defend_act` slots (12 by default, `assurance.unlocked_caps`) is
// counted the same way at its own class's floor: a second keeper's confirmation, or with one keeper the keeper's own
// confirmation and the `defend.act.past_cap` hold (15 minutes). An act that matches more than one hold row waits the
// longest. Whether a held act may run (its notice sent, its settle minute passed, no cancel listed) is hold.ts's gate,
// after this check; both hold the same `heldRanOut` bound.
//
// Nothing here throws for attacker-controlled input; a roster that breaks its own rules is a programming error.

import { effectiveFloor, maxClass, meetsFloor, type PolicyReader } from "../../authority/kernel/assurance.js";
import { countDefendAct, holdSeconds } from "../../authority/kernel/classes.js";
import { decodeBase64url } from "../../authority/kernel/license.js";
import { type CredentialState, census, type KeeperState } from "../../authority/kernel/quorum.js";
import { pairedSignature } from "../../authority/kernel/record.js";
import { type CounterMark, type KeyClass, type SigningParty, verifyPasskey } from "../../authority/kernel/webauthn.js";
import { verifySshsig } from "../../release/sshsig.js";
import type { RefusalCode } from "../actions/table.js";
import { challengeOf, type DefendTag, RESPONSE_PLAN_TAG, signedMessage, taggedHash } from "../challenge.js";
import type { DefendClass } from "../parse.js";
import { soloKeeperHold } from "./suggest.js";

export const SSHSIG_NAMESPACE = "wardensec-defend-v1";
export const BRIDGE_MAX_S = 4 * 3600;
export const BRIDGE_EVERY_S = 24 * 3600;
export const BRIDGE_HORIZON_S = 72 * 3600;
/**
 * How long past its end a solo hold still executes once the act is past `not_after`: one sweep window (every AWS act
 * is swept at least every 5 minutes). The hold's execution path must hold the same bound.
 */
export const HELD_GRACE_S = 5 * 60;
/** No hold may exceed 45 minutes. */
export const MAX_HOLD_S = 45 * 60;

/**
 * Whether a solo hold that ended at `until_ms` has run out: the act is past its `not_after` and more than one sweep
 * window (`HELD_GRACE_S`) past the hold's end. Check 8 and the execution gate (hold.ts) judge by this one rule.
 */
export function heldRanOut(until_ms: number, not_after_ms: number, now: { readonly late: number }): boolean {
  return now.late > not_after_ms && now.late > until_ms + HELD_GRACE_S * 1000;
}

export interface JudgeCredential {
  readonly credential_id: string;
  readonly type: "webauthn" | "sshsk";
  readonly state: CredentialState;
  readonly key_class: KeyClass;
  /** WebAuthn: BE at enrolment. An `sshsk` key never has it. */
  readonly backup_eligible: boolean;
  /** WebAuthn: the COSE algorithm. Ignored for `sshsk`. */
  readonly alg: number;
  /** WebAuthn: DER SubjectPublicKeyInfo; `sshsk`: the OpenSSH public key wire blob. Unpadded base64url. */
  readonly key: string;
  /** The authority ledger's counter mark. */
  readonly mark: CounterMark;
}

export interface JudgeKeeper {
  readonly keeper_id: string;
  readonly state: KeeperState;
  readonly credentials: readonly JudgeCredential[];
}

/** The keepers as the last good fold left them, and what the judge reads beside them. */
export interface Roster {
  readonly companionKeys?: Readonly<Record<string, string>>;
  readonly keepers: readonly JudgeKeeper[];
  readonly party: SigningParty;
  readonly instance_id: string;
  /** The fold's effective policy value for a key. */
  readonly read: PolicyReader;
  /** The Defend ledger's highest counter per credential. */
  readonly defend_marks: ReadonlyMap<string, CounterMark>;
}

type Sig = { readonly [key: string]: unknown };
type Why = Extract<RefusalCode, "signature" | "key_class_changed" | "counter_regression">;
type Verified =
  | { readonly ok: true; readonly counter: number; readonly mark: CounterMark }
  | { readonly ok: false; readonly why: Why };

const BAD: Verified = Object.freeze({ ok: false, why: "signature" });

/** The higher of the two marks by counter; on equal counters the later time (the side that reads a second tab). */
export function mergedMark(mark: CounterMark, floor: CounterMark | undefined): CounterMark {
  if (floor === undefined || floor.last_counter < mark.last_counter) return mark;
  if (floor.last_counter === mark.last_counter && floor.last_counter_at <= mark.last_counter_at) return mark;
  return floor;
}

// `seen` is the counter this same request's signature under this credential counted at its first judgement. A
// waiting act (pending_quorum, held) is judged again on every sweep, and a later signature by the same key moves the
// mark past its counter; the counter it already counted is accepted again, and the mark is never moved back. The
// kernel gets the same result by judging each record against the marks at its own position in the fold.
function counterRule(
  cls: KeyClass,
  counter: number,
  m: CounterMark,
  createdMs: number,
  lmMs: number,
  seen: number | undefined,
): Verified {
  if (counter > m.last_counter) return { ok: true, counter, mark: { last_counter: counter, last_counter_at: lmMs } };
  if (m.last_counter === 0 || cls === "synced" || seen === counter) return { ok: true, counter, mark: m };
  return createdMs <= m.last_counter_at ? BAD : { ok: false, why: "counter_regression" };
}

export interface SigCheck {
  readonly tag: DefendTag;
  readonly body_c14n: string;
  readonly created_ms: number;
  readonly last_modified_ms: number;
  /**
   * The counters this request's signatures counted at its first judgement, by credential id (the verifier persists
   * them with a pending or held verdict). Absent on first sight: then every counter is judged against the mark.
   */
  readonly counted?: ReadonlyMap<string, number>;
}

/**
 * One Defend signature against one credential. Used for act signatures here and for confirmations by confirm.ts
 * (tag `WDDC`). A terminal signature signs acts and response plans (so that `assurance.second_path: terminal` can be met
 * for a plan's held tranche), never a confirmation.
 */
export function verifyDefendSig(c: SigCheck, sig: Sig, cred: JudgeCredential, roster: Roster): Verified {
  if (sig.credential_id !== cred.credential_id) return BAD;
  const keeper = place(roster, cred.credential_id)?.keeper.keeper_id;
  if (!keeper || !pairedSignature(roster.companionKeys, keeper, c.tag, c.body_c14n, sig)) return BAD;
  const floor = mergedMark(cred.mark, roster.defend_marks.get(cred.credential_id));
  const seen = c.counted?.get(cred.credential_id);
  const message = signedMessage(c.tag, c.body_c14n);
  if (sig.kind === "sshsig") {
    const blob = typeof cred.key === "string" ? decodeBase64url(cred.key) : null;
    if (
      cred.type !== "sshsk" ||
      (c.tag !== "WDD1" && c.tag !== RESPONSE_PLAN_TAG) ||
      blob === null ||
      typeof sig.sshsig !== "string"
    )
      return BAD;
    const v = verifySshsig({
      message,
      sig: sig.sshsig,
      namespace: SSHSIG_NAMESPACE,
      application: `ssh:wardensec-${roster.instance_id}`,
      key: blob,
    });
    if (!v.ok || v.counter === null) return BAD;
    return counterRule(cred.key_class, v.counter, floor, c.created_ms, c.last_modified_ms, seen);
  }
  if (sig.kind !== "webauthn" || cred.type !== "webauthn") return BAD;
  const challenge = challengeOf(taggedHash(c.tag, c.body_c14n));
  const v = verifyPasskey(sig, challenge, roster.party, { ...cred, spki: cred.key });
  if (!v.ok) return v.reason === "key_class_changed" ? { ok: false, why: v.reason } : BAD;
  return counterRule(cred.key_class, v.counter, floor, c.created_ms, c.last_modified_ms, seen);
}

/** Only a terminal signature under its enrolled key can occupy the write-once slot. */
export function verifyTerminalPasteSig(c: SigCheck, sig: Sig, cred: JudgeCredential, roster: Roster): Verified {
  return sig.kind === "sshsig" ? verifyDefendSig(c, sig, cred, roster) : BAD;
}

// ---- check 7

export interface CountedSig {
  readonly keeper_id: string;
  readonly credential_id: string;
  readonly kind: "webauthn" | "sshsig";
  readonly key_class: KeyClass;
  /** The signature's own counter: persisted with a pending or held verdict as this act's first-sight count. */
  readonly counter: number;
  /** The Defend ledger's mark for the credential after this signature. */
  readonly mark: CounterMark;
}

type Placed = { readonly keeper: JudgeKeeper; readonly cred: JudgeCredential };

function place(roster: Roster, credentialId: unknown): Placed | null {
  let found: Placed | null = null;
  for (const keeper of roster.keepers) {
    for (const cred of keeper.credentials) {
      if (cred.credential_id !== credentialId) continue;
      if (found !== null) throw new RangeError("a credential belongs to one approver");
      found = { keeper, cred };
    }
  }
  return found;
}

/**
 * The signed key floor for a class. A new standard act under the solo-keeper hold is covered by `defend_critical` and never
 * by less than its own class: the stricter of the two.
 */
export function floorFor(cls: DefendClass, read: PolicyReader, solo = false): KeyClass {
  const own = effectiveFloor(cls === "critical" ? "defend_critical" : "defend", read);
  return solo ? maxClass(own, effectiveFloor("defend_critical", read)) : own;
}

/** Whether a credential of this keeper may count toward a Defend decision of this class and intent, by its state. */
function standing(p: Placed | null, renew: boolean, floor: KeyClass): RefusalCode | null {
  if (p === null || p.keeper.state !== "confirmed") return "not_keeper";
  if (p.cred.state === "revoked" || p.cred.state === "distrusted") return "not_keeper";
  if (p.cred.state === "frozen" && !renew) return "frozen";
  if (!meetsFloor(p.cred.key_class, floor)) return "not_keeper";
  return null;
}

export type SignaturesResult =
  | { readonly ok: true; readonly signers: readonly CountedSig[] }
  | { readonly ok: false; readonly why: RefusalCode };

/** Check 7: every signature on the request counts, or the request is refused with the first fault's code. */
export function judgeSignatures(
  c: SigCheck & { readonly cls: DefendClass; readonly renew: boolean; readonly solo?: boolean },
  sigs: readonly Sig[],
  roster: Roster,
): SignaturesResult {
  const floor = floorFor(c.cls, roster.read, c.solo === true);
  const signers: CountedSig[] = [];
  for (const sig of sigs) {
    const p = place(roster, sig.credential_id);
    const why = standing(p, c.renew, floor);
    if (why !== null || p === null) return { ok: false, why: why ?? "not_keeper" };
    const v = verifyDefendSig(c, sig, p.cred, roster);
    if (!v.ok) return { ok: false, why: v.why };
    const kind = sig.kind === "sshsig" ? "sshsig" : "webauthn";
    signers.push({
      keeper_id: p.keeper.keeper_id,
      credential_id: p.cred.credential_id,
      kind,
      key_class: p.cred.key_class,
      counter: v.counter,
      mark: v.mark,
    });
  }
  return { ok: true, signers };
}

// ---- check 8

/** A mailed confirmation confirm.ts accepted (assertion and words verified) for this act. */
export interface AcceptedConfirm {
  readonly keeper_id: string;
  readonly credential_id: string;
  /** The confirmation's S3 LastModified. */
  readonly at_ms: number;
}

/** The live act a renewal or an early revert names. */
export interface LiveAct {
  readonly cls: DefendClass;
  readonly started_ms: number;
  readonly last_bridge_ms: number | null;
}

export interface QuorumInput {
  readonly cls: DefendClass;
  readonly plan_cls: DefendClass;
  readonly intent: "apply" | "renew" | "revert";
  /**
   * The signing keeper had spent the day's `defend_act` slots when this request was stored (hold.ts `keeperCapSpent`,
   * over the UTC day of its LastModified). Read only for a new standard act.
   */
  readonly past_cap?: boolean;
  readonly drill: boolean;
  readonly terminal_required: boolean;
  /** The longest item box, seconds. */
  readonly box_s: number;
  readonly not_after_ms: number;
  readonly held_until_ms?: number;
  readonly last_modified_ms: number;
  readonly signers: readonly CountedSig[];
  readonly confirmations: readonly AcceptedConfirm[];
  readonly cancelled: boolean;
  readonly live_act: LiveAct | null;
  /** Epoch ms, `early <= late`. */
  readonly now: { readonly early: number; readonly late: number };
}

export type QuorumResult =
  | { readonly outcome: "refused"; readonly why: RefusalCode }
  | { readonly outcome: "pending_quorum"; readonly until_ms: number }
  /** `hold_s`: the hold row's length, so the gate can start it again from a late notice (hold.ts). */
  | { readonly outcome: "held"; readonly until_ms: number; readonly hold_s: number }
  | {
      readonly outcome: "met";
      readonly keepers: readonly string[];
      readonly bridge: boolean;
      readonly solo: boolean;
      /** The solo hold this act waits (0: none); the sweep never runs it before a held record and its gate. */
      readonly hold_s: number;
    };

const RANK: Readonly<Record<DefendClass, number>> = Object.freeze({ standard: 0, critical: 1 });

/** A new standard act past its keeper's daily cap. */
export function pastCapAct(q: Pick<QuorumInput, "cls" | "intent" | "past_cap">): boolean {
  return q.past_cap === true && q.cls === "standard" && q.intent === "apply";
}

export function holdFor(q: Pick<QuorumInput, "cls" | "intent" | "past_cap">, read: PolicyReader): number {
  if (q.intent === "revert") return holdSeconds("defend.act.early_revert");
  // An act on two rows (the solo-keeper hold, past the cap) waits the longer of them.
  const rows: number[] = [];
  if (soloKeeperHold(q)) rows.push(holdSeconds("defend.act.solo_keeper"));
  if (pastCapAct(q)) rows.push(holdSeconds("defend.act.past_cap"));
  if (rows.length > 0) return Math.max(...rows);
  if (q.intent === "renew") return holdSeconds("defend.act.critical_renewal");
  const v = read("assurance.critical_hold");
  const fallback = holdSeconds("defend.act.critical");
  if (v === undefined || v === null) return fallback;
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0 || v > MAX_HOLD_S) {
    throw new RangeError("assurance.critical_hold is not a hold the kernel admits");
  }
  return v;
}

function bridgeAdmits(q: QuorumInput): boolean {
  const a = q.live_act;
  if (q.intent !== "renew" || a === null || a.cls !== "critical") return false;
  if (q.box_s > BRIDGE_MAX_S || q.signers.length === 0) return false;
  if (q.now.late + q.box_s * 1000 > a.started_ms + BRIDGE_HORIZON_S * 1000) return false;
  return a.last_bridge_ms === null || q.now.early >= a.last_bridge_ms + BRIDGE_EVERY_S * 1000;
}

/** Check 8: enough distinct keepers for the class, its second rendering, and with one keeper its hold. */
export function judgeQuorum(q: QuorumInput, roster: Roster): QuorumResult {
  if (q.cancelled) return { outcome: "refused", why: "cancelled" };
  if (q.cls !== q.plan_cls) return { outcome: "refused", why: "class_mismatch" };
  // Early revert is always critical; a renewal needs at least the class of the act it renews.
  if (q.intent === "revert" && q.cls !== "critical") return { outcome: "refused", why: "class_mismatch" };
  if (q.live_act !== null && q.intent !== "apply" && RANK[q.cls] < RANK[q.live_act.cls]) {
    return { outcome: "refused", why: "class_mismatch" };
  }
  const late = q.now.late > q.not_after_ms;
  const solo = soloKeeperHold(q);
  const pastCap = pastCapAct(q);
  const actKeepers = [...new Set(q.signers.map((s) => s.keeper_id))];
  if (q.cls === "standard" && !solo && !pastCap) {
    return late
      ? { outcome: "refused", why: "expired" }
      : { outcome: "met", keepers: actKeepers, bridge: false, solo: false, hold_s: 0 };
  }

  // Past the cap alone, a standard act stays at its own floor; the cap bounds how many, not who may sign.
  const floor = solo
    ? floorFor(q.cls, roster.read, true)
    : pastCap
      ? floorFor("standard", roster.read)
      : floorFor("critical", roster.read);
  const k = census(roster.keepers, null, floor);
  const terminal = roster.read("assurance.second_path") === "terminal";
  if (terminal && !q.terminal_required) return { outcome: "refused", why: "terminal_required" };
  const renew = q.intent === "renew";
  const confirms = q.confirmations.filter(
    (c) =>
      c.at_ms >= q.last_modified_ms &&
      c.at_ms <= q.not_after_ms &&
      standing(place(roster, c.credential_id), renew, floor) === null &&
      place(roster, c.credential_id)?.keeper.keeper_id === c.keeper_id,
  );
  const keepers = [...new Set([...actKeepers, ...confirms.map((c) => c.keeper_id)])];
  let met: boolean;
  if (q.terminal_required) {
    met = k >= 1 && keepers.length >= Math.min(2, k) && q.signers.some((s) => s.kind === "sshsig");
  } else {
    const confirmer = confirms.find((c) => actKeepers.some((a) => a !== c.keeper_id)) ?? confirms[0];
    const act = actKeepers.find((a) => a !== confirmer?.keeper_id) ?? actKeepers[0];
    met =
      k >= 1 &&
      act !== undefined &&
      countDefendAct({ act_keeper: act, confirm_keeper: confirmer?.keeper_id ?? null }, k).met;
  }
  if (!met) {
    if (late) return { outcome: "refused", why: solo || pastCap ? "second_keeper_missing" : "expired" };
    if (bridgeAdmits(q)) return { outcome: "met", keepers: actKeepers, bridge: true, solo: k === 1, hold_s: 0 };
    return { outcome: "pending_quorum", until_ms: q.not_after_ms };
  }
  let hold_s = 0;
  if (k === 1 && !q.drill) {
    const start = Math.max(q.last_modified_ms, ...confirms.map((c) => c.at_ms));
    hold_s = holdFor(q, roster.read);
    const until = Math.max(start + hold_s * 1000, q.held_until_ms ?? 0);
    if (q.now.early < until) return { outcome: "held", until_ms: until, hold_s };
    // Past `not_after`, a hold is honoured only within one sweep window of its end: a held act judged later (the
    // schedule was off, Defend was paused) would execute long after its signed life with no fresh signature.
    if (heldRanOut(until, q.not_after_ms, q.now)) return { outcome: "refused", why: "expired" };
  } else if (late) {
    return { outcome: "refused", why: "expired" };
  }
  return { outcome: "met", keepers, bridge: false, solo: k === 1, hold_s };
}
