import { readBody } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { exceptionFloor, lockSeconds } from "../../authority/kernel/classes.js";
import { formatUtcSeconds, fromLastModified, parseUtcSeconds } from "../../authority/kernel/clock.js";
import { describeWarrant, durationWords } from "../../authority/kernel/describe.js";
import { basisId, MAX_QUIETS, quietClassFor } from "../../authority/kernel/effect.js";
import type { ExceptionView, FoldState } from "../../authority/kernel/fold.js";
import {
  type ClassSpec,
  EXCEPTION_MAX_MS,
  EXCEPTION_REASON_CODES,
  type ExceptionReasonCode,
  exceptionHashes,
  MAX_CLASS_FACTS,
  PRIVATE_PACKAGE,
  readAcceptClass,
  readSuppress,
  SUPPRESS_NARROW_MAX_MS,
  type SuppressTarget,
  suppressCapMs,
} from "../../authority/kernel/kinds/exceptions.js";
import { lockRowFor } from "../../authority/kernel/kinds/index.js";
import { isNeverQuiet } from "../../authority/kernel/policykeys.js";
import { census, quorumNeed } from "../../authority/kernel/quorum.js";
import { soloLockSeconds } from "../../authority/kernel/solo.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { markerReason } from "../../fieldpolicy/finding-value.js";
import type { HeldQuiet } from "../../model/board-quiet.js";
import type { Finding } from "../../model/index.js";
import { classAcceptable } from "../../policy/bind.js";
import { exceptionId, passOffers } from "../../policy/effective.js";
import { projectFactValue } from "../../rules/evidence-view.js";
import {
  EXCEPTION_COUNT_WORDS,
  EXCEPTIONS_SECTION,
  type ExceptionRefusalWord,
  FINDING_EXCEPTION_WORDS,
  type RenewBatchExtraRefusal,
  type RenewSkipReason,
} from "../words/exceptions.js";
import { EFFECT_WORDS, WAIT_WORDS } from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import { type AuthorityDraft, type DraftRefusal, decisionCensus, draftAuthority } from "./draft.js";
import type { RenewQueueSkipped } from "./renew-queue.js";

// The finding page's "Not a problem" and "Accept all like this", and Settings, Exceptions' Renew and End, drafted as
// kernel records.
//
// - Not a problem: a `suppress` of one finding, bound to its fingerprint and the material hash of what it cites.
//   quiet.narrow below CRITICAL (at most 30 days), quiet at CRITICAL (at most 90). Ceiling 1.
// - Accept all like this: an `accept_class` of the finding's rule and its whole facts map, at most 90 days. Its ceiling
//   is exactly what it quiets on the newest board, so a new match stays loud until a keeper signs `pass.extend`.
// - Renew: the same binding signed again with a new end, offered 14 days before the old one ends.
// - End: a `revoke` of the record. Restraint: it floats and takes effect at once.
// - Let this one through (Needs you): a `pass.extend` of a class pass for one finding the pass matches and leaves
//   loud on the newest board (policy/effective.ts `passOffers`). The class of a suppression of that finding; ceiling 1.
//
// Everything the body binds comes from the newest board the console read, by the finding's id; the form carries only
// the finding id, the reason and the number of days. The kernel recomputes the class, the hashes and the ceiling and
// refuses any mismatch, so this is courtesy, never authority. Nothing here signs, writes or decides.

const DAY_MS = 86_400_000;
/** The console offers Renew this long before an exception ends. */
export const RENEW_AHEAD_MS = 14 * DAY_MS;

export type ExceptionDraftRefusal = ExceptionRefusalWord | DraftRefusal;

/** The newest finished run's board, as the console read and hash-checked it. */
export interface BoardBasis {
  readonly run_id: string;
  readonly report_hash: string;
  readonly findings: readonly Finding[];
  /** The quiet decisions that run held over their ceilings, with what each would have quieted. */
  readonly held?: readonly HeldQuiet[];
}

export interface ExceptionDraft {
  readonly draft: AuthorityDraft;
  /** The warrant in plain words, recomputed from the drafted body's class and end. */
  readonly words: string;
}

export type ExceptionDraftOutcome =
  | { readonly ok: true; readonly exception: ExceptionDraft }
  | {
      readonly ok: false;
      readonly refusal: ExceptionDraftRefusal;
      readonly tooLarge?: import("./limits.js").TooLargeDetail;
    };

function no(refusal: ExceptionDraftRefusal): { readonly ok: false; readonly refusal: ExceptionDraftRefusal } {
  return { ok: false, refusal };
}

// States a suppression may quiet (policy/bind.ts SUPPRESSIBLE): an open finding.
const OPEN: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN", "BASELINE"]);

/** The most days a suppression of this finding may run: 30 below CRITICAL, 90 at CRITICAL. */
export function suppressMaxDays(f: Pick<Finding, "severity">): number {
  return quietClassFor(f.severity.assigned) === "quiet" ? EXCEPTION_MAX_MS / DAY_MS : SUPPRESS_NARROW_MAX_MS / DAY_MS;
}

/** The reason words a keeper may give, or null for a word the kernel does not know. */
export function reasonCodeOf(v: string | null): ExceptionReasonCode | null {
  return EXCEPTION_REASON_CODES.find((c) => c === v) ?? null;
}

/**
 * The target a suppression of this finding binds: its rule, fingerprint and material hash, and for a rule with a
 * kernel floor row (V-047) the check, because that row's caps are by check. A `private_package` exception is bound to
 * the hash of what the finding cites, so it ends when the component changes.
 */
export function targetOf(f: Finding, ahash: string, reason: ExceptionReasonCode | null): SuppressTarget {
  const check =
    typeof f.facts.check === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(f.facts.check) ? f.facts.check : null;
  const floored = exceptionFloor(f.rule_id) !== null;
  return {
    rule_id: f.rule_id,
    fingerprint: f.fingerprint,
    ahash,
    max_severity: f.severity.assigned,
    finding_id: basisId(f.finding_id),
    ...(floored && check !== null ? { check } : {}),
    ...(reason === PRIVATE_PACKAGE ? { component_sha256: ahash } : {}),
  };
}

/**
 * The most days a suppression of this finding may run under this reason, by the kernel's own cap (V-047: 30 days, one
 * day for a malicious package, 90 for a private package bound to its hash), or 0 when the kernel would refuse it.
 */
export function suppressDaysFor(f: Finding, ahash: string, reason: ExceptionReasonCode | null): number {
  const cls = quietClassFor(f.severity.assigned);
  if (cls === null) return 0;
  const cap = suppressCapMs(targetOf(f, ahash, reason), reason ?? undefined, cls);
  return cap === null ? 0 : Math.floor(cap / DAY_MS);
}
export const CLASS_MAX_DAYS = EXCEPTION_MAX_MS / DAY_MS;
export const SUPPRESS_NARROW_DAYS = SUPPRESS_NARROW_MAX_MS / DAY_MS;

/** A renewal keeps the original target, check and reason. A missing required check admits no duration. */
export function renewalMaxDays(x: ExceptionView): number {
  if (x.target === undefined) return x.accept === undefined ? 0 : CLASS_MAX_DAYS;
  const cls = quietClassFor(x.target.max_severity);
  if (cls === null) return 0;
  const cap = suppressCapMs(x.target, x.reason_code, cls);
  return cap === null ? 0 : Math.floor(cap / DAY_MS);
}

/** Why a finding cannot be quieted at all, or null. */
export function unquietable(f: Pick<Finding, "mode" | "rule_id" | "state">): ExceptionRefusalWord | null {
  if (f.mode === "meta" || isNeverQuiet(f.rule_id)) return "never_quiet";
  if (!OPEN.has(f.state)) return "not_suppressible";
  return null;
}

// Whole-map equality, as the engine applies a class (policy/bind.ts applyClassAcceptances).
function sameFacts(a: Readonly<Record<string, unknown>>, b: Readonly<Record<string, unknown>>): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && b[k] === a[k]);
}

/**
 * The board's findings a class would quiet today: open, same rule, same whole facts, at or under its cap. `heldBy`
 * (a renew) also admits the findings the class itself holds today, SUPPRESSED under its own id (`K-<seq>`); a
 * working class's matches are exactly those, and a renew that left them out would count none.
 */
export function classMatches(board: readonly Finding[], cls: ClassSpec, heldBy?: string): readonly Finding[] {
  const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;
  const admissible = (x: Finding): boolean =>
    unquietable(x) === null ||
    (heldBy !== undefined &&
      x.state === "SUPPRESSED" &&
      x.suppression?.id === heldBy &&
      x.mode !== "meta" &&
      !isNeverQuiet(x.rule_id));
  return board.filter(
    (x) =>
      x.rule_id === cls.rule_id &&
      admissible(x) &&
      classAcceptable(x) &&
      rank[x.severity.assigned] <= rank[cls.max_severity] &&
      sameFacts(x.facts, cls.facts),
  );
}

function classOf(f: Finding): ClassSpec | null {
  const entries = Object.entries(f.facts);
  if (entries.length < 1 || entries.length > MAX_CLASS_FACTS) return null;
  for (const [field, value] of entries) {
    if (typeof value === "number" && !Number.isSafeInteger(value)) return null;
    if (typeof value === "string" && markerReason(value) === undefined && !projectFactValue(field, value).meaningful)
      return null;
  }
  return { rule_id: f.rule_id, facts: f.facts as ClassSpec["facts"], max_severity: f.severity.assigned };
}

function basisOf(b: BoardBasis): Record<string, Json> {
  return { run_id: b.run_id, report_hash: b.report_hash };
}

/** The warrant: what it does, how long it waits, when it ends, and what it quiets (`count`, a counts line). */
function warrant(
  state: FoldState,
  kind: "suppress" | "accept_class" | "pass.extend" | "revoke",
  cls: "quiet" | "quiet.narrow" | "restraint",
  expires: string | null,
  count: string | null,
): string | null {
  const need = quorumNeed(kind, cls, decisionCensus(state, kind, cls), state.quorums);
  if (!need.available) return null;
  if (cls === "restraint") return `${EFFECT_WORDS.restraint} ${EXCEPTION_COUNT_WORDS.ends_now}`;
  const out: string[] = [EFFECT_WORDS.quiet];
  const row = lockRowFor(kind, cls, {});
  const wait = need.solo ? soloLockSeconds(row, state.policy["assurance.solo_locks"] ?? null) : lockSeconds(row, false);
  if (need.need > 1) out.push(WAIT_WORDS.approvals(need.need));
  if (wait > 0) out.push(WAIT_WORDS.waits(durationWords(wait)));
  else out.push(need.need > 1 ? WAIT_WORDS.on_approvals(need.need) : WAIT_WORDS.at_once);
  if (expires !== null) out.push(WAIT_WORDS.ends(expires.slice(0, 10)));
  if (count !== null) out.push(count);
  return out.join(" ");
}

export interface QuietEffectiveTiming {
  readonly waitSeconds: number;
  readonly need: number;
  readonly solo: boolean;
  readonly effectiveAtIso: string | null;
  readonly sentence: string;
}

/**
 * Exact effective time / wait duration for a finding quieting form, computed directly from the kernel's
 * lockSeconds / soloLockSeconds so neither solo locks nor wait windows are ever omitted.
 */
export function quietEffectiveTiming(
  state: FoldState | null,
  kind: "suppress" | "accept_class",
  severity: Finding["severity"]["assigned"],
  now: Date,
): QuietEffectiveTiming {
  const cls = kind === "accept_class" ? "quiet" : (quietClassFor(severity) ?? "quiet.narrow");
  const row = lockRowFor(kind, cls, {});
  if (state === null) {
    const normal = lockSeconds(row, false);
    const solo = soloLockSeconds(row, null);
    if (normal === 0 && solo === 0) {
      return {
        waitSeconds: 0,
        need: 1,
        solo: false,
        effectiveAtIso: now.toISOString(),
        sentence: FINDING_EXCEPTION_WORDS.effective_now(1),
      };
    }
    const soloAt = now.getTime() + solo * 1000;
    if (normal === solo) {
      return {
        waitSeconds: normal,
        need: 1,
        solo: false,
        effectiveAtIso: new Date(soloAt).toISOString(),
        sentence: FINDING_EXCEPTION_WORDS.effective_wait(durationWords(normal), dateTimeWords(soloAt), 1, false),
      };
    }
    return {
      waitSeconds: solo,
      need: 1,
      solo: true,
      effectiveAtIso: new Date(soloAt).toISOString(),
      sentence: FINDING_EXCEPTION_WORDS.effective_unknown_roster(
        normal === 0 ? null : durationWords(normal),
        durationWords(solo),
        dateTimeWords(soloAt),
      ),
    };
  }
  const need = quorumNeed(kind, cls, census(state.roster.keepers), state.quorums);
  if (!need.available) {
    return {
      waitSeconds: 0,
      need: 0,
      solo: false,
      effectiveAtIso: null,
      sentence: FINDING_EXCEPTION_WORDS.effective_no_quorum,
    };
  }
  const wait = need.solo ? soloLockSeconds(row, state.policy["assurance.solo_locks"] ?? null) : lockSeconds(row, false);
  const atMs = now.getTime() + wait * 1000;
  return {
    waitSeconds: wait,
    need: need.need,
    solo: need.solo,
    effectiveAtIso: new Date(atMs).toISOString(),
    sentence:
      wait === 0
        ? FINDING_EXCEPTION_WORDS.effective_now(need.need)
        : FINDING_EXCEPTION_WORDS.effective_wait(durationWords(wait), dateTimeWords(atMs), need.need, need.solo),
  };
}

function endOf(now: Date, days: number, maxDays: number): string | null {
  if (!Number.isSafeInteger(days) || days < 1 || days > maxDays) return null;
  return formatUtcSeconds(Math.floor(now.getTime() / 1000) * 1000 + days * DAY_MS);
}

/** In place of a count line: the kernel warrant's own blast line, the one the signer prints. */
const BLAST: unique symbol = Symbol("the warrant's blast line");

function finish(
  state: FoldState,
  kind: "suppress" | "accept_class" | "pass.extend" | "revoke",
  cls: "quiet" | "quiet.narrow" | "restraint",
  fields: Record<string, Json>,
  note: string,
  actor: string | null,
  now: Date,
  expires: string | null,
  count: string | null | typeof BLAST,
  nonce?: string,
): ExceptionDraftOutcome {
  const out = draftAuthority(state, { kind, cls, fields: canon(fields), note, actor }, now, nonce);
  if (!out.ok) return out;
  // A class pass and an extension say what they quiet in the signer's own words, so the review and the page the
  // passkey signs on cannot disagree about it.
  const described = count === BLAST ? describeWarrant(out.draft.text, out.draft.facts) : null;
  if (described !== null && (!described.ok || described.warrant.blast_line === null)) return no("bad_body");
  const line = described === null ? (count as string | null) : described.warrant.blast_line;
  const words = warrant(state, kind, cls, expires, line);
  if (words === null) return no("no_keepers");
  return { ok: true, exception: { draft: out.draft, words } };
}

export interface SuppressInput {
  readonly finding: Finding;
  /** The material hash of what the finding cites, from the run's bundle (policy/bind.ts materialAhashOf). */
  readonly ahash: string;
  readonly basis: BoardBasis | null;
  readonly days: number;
  readonly note: string;
  readonly actor: string | null;
  /**
   * the keeper ticked "I read the counter-evidence" on a contested proposal. It becomes the signed body's
   * `read_counter_evidence: true`, so the record itself says the keeper read it; absent, the field is absent.
   */
  readonly readCounterEvidence?: boolean;
  /** why, in the kernel's closed words; absent for the original three, which the note carries. */
  readonly reasonCode?: ExceptionReasonCode;
}

function suppressBody(
  target: SuppressTarget,
  cls: "quiet" | "quiet.narrow",
  b: BoardBasis,
  expires: string,
  note: string,
) {
  return {
    target: target as unknown as Json,
    reason: note,
    expires,
    effect: {
      class: cls,
      ...exceptionHashes(target),
      basis: basisOf(b),
      quiets: [target.finding_id],
      quiets_total: 1,
      ceiling: 1,
    },
  };
}

/** Not a problem: a `suppress` of one finding on the newest board. */
export function draftSuppress(state: FoldState, i: SuppressInput, now: Date, nonce?: string): ExceptionDraftOutcome {
  const f = i.finding;
  const why = unquietable(f);
  if (why !== null) return no(why);
  if (i.basis === null) return no("basis_unavailable");
  const cls = quietClassFor(f.severity.assigned);
  if (cls === null) return no("not_suppressible");
  const reason = i.reasonCode ?? null;
  // The kernel's cap for this rule, check and reason; the original rules keep 30 days below CRITICAL and 90 at CRITICAL.
  const max =
    exceptionFloor(f.rule_id) === null && reason !== PRIVATE_PACKAGE
      ? suppressMaxDays(f)
      : suppressDaysFor(f, i.ahash, reason);
  const expires = endOf(now, i.days, max);
  if (expires === null) return no("bad_days");
  const target = targetOf(f, i.ahash, reason);
  const fields: Record<string, Json> = suppressBody(target, cls, i.basis, expires, i.note);
  if (reason !== null) fields.reason_code = reason;
  if (i.readCounterEvidence === true) fields.read_counter_evidence = true;
  return finish(
    state,
    "suppress",
    cls,
    fields,
    i.note,
    i.actor,
    now,
    expires,
    EXCEPTION_COUNT_WORDS.quiets(1, 1),
    nonce,
  );
}

export interface AcceptClassInput {
  readonly finding: Finding;
  readonly basis: BoardBasis | null;
  readonly days: number;
  readonly note: string;
  readonly actor: string | null;
}

function classBody(cls: ClassSpec, b: BoardBasis, expires: string, note: string, heldBy?: string) {
  const quieted = classMatches(b.findings, cls, heldBy)
    .map((x) => basisId(x.finding_id))
    .sort();
  const total = quieted.length;
  return {
    total,
    fields: {
      class: cls as unknown as Json,
      reason: note,
      expires,
      effect: {
        class: "quiet",
        ...exceptionHashes(cls),
        basis: basisOf(b),
        quiets: quieted.slice(0, MAX_QUIETS),
        quiets_total: total,
        ceiling: total,
      },
    } as Record<string, Json>,
  };
}

/** Accept all like this: an `accept_class` of the finding's rule and whole facts, ceiling exactly what it quiets now. */
export function draftAcceptClass(
  state: FoldState,
  i: AcceptClassInput,
  now: Date,
  nonce?: string,
): ExceptionDraftOutcome {
  const f = i.finding;
  const why = unquietable(f);
  if (why !== null) return no(why);
  if (!classAcceptable(f)) return no("class_refused");
  const cls = classOf(f);
  if (cls === null) return no("class_facts");
  if (i.basis === null) return no("basis_unavailable");
  const expires = endOf(now, i.days, CLASS_MAX_DAYS);
  if (expires === null) return no("bad_days");
  const { total, fields } = classBody(cls, i.basis, expires, i.note);
  // The finding itself is on the board, so a class quiets at least it; a basis that lacks it is not this board.
  if (total < 1) return no("basis_unavailable");
  return finish(state, "accept_class", "quiet", fields, i.note, i.actor, now, expires, BLAST, nonce);
}

/** Whether Settings offers Renew: the exception ends within 14 days. */
export function renewDue(view: Pick<ExceptionView, "expires_ms">, now: Date): boolean {
  return view.expires_ms - now.getTime() <= RENEW_AHEAD_MS;
}

/** Canonical binding hash of an exception's target or class, matching the kernel's effect.after_sha256. */
function exceptionBindingHash(x: Pick<ExceptionView, "target" | "accept">): string | null {
  if (x.target !== undefined) return exceptionHashes(x.target).after_sha256;
  if (x.accept !== undefined) return exceptionHashes(x.accept).after_sha256;
  return null;
}

/** An in-flight (`pending` or `locked`) renewal decision read from the ledger before its lock matures. */
export interface PendingRenewal {
  readonly seq: number;
  readonly kind: "suppress" | "accept_class";
  readonly bindingHash: string;
  readonly expiresMs: number;
}

/**
 * Pending or locked exception renewals already recorded on the ledger, read from their stored canonical bodies.
 * Used alongside applied `state.exceptions` so Findings and step re-validation recognise exceptions already renewed
 * even while the new record is still waiting out its lock.
 */
export async function pendingRenewalsOn(
  state: FoldState,
  bodyOf?: (bodySha256: string) => Promise<string | null>,
): Promise<readonly PendingRenewal[]> {
  if (bodyOf === undefined) return [];
  const candidates = state.decisions.filter(
    (d) =>
      (d.status === "pending" || d.status === "locked") &&
      (d.kind === "suppress" || d.kind === "accept_class") &&
      d.seq !== null,
  );
  if (candidates.length === 0) return [];
  const out: PendingRenewal[] = [];
  for (const d of candidates) {
    let raw: string | null = null;
    try {
      raw = await bodyOf(d.body_sha256);
    } catch {
      raw = null;
    }
    if (raw === null) continue;
    const read = readBody(raw);
    if (!read.ok) continue;
    const createdMs = parseUtcSeconds(read.header.created);
    if (createdMs === null) continue;
    if (d.kind === "suppress") {
      const sup = readSuppress(read.body, createdMs);
      if (sup === null) continue;
      out.push({
        seq: d.seq as number,
        kind: "suppress",
        bindingHash: exceptionHashes(sup.target).after_sha256,
        expiresMs: sup.expires_ms,
      });
    } else if (d.kind === "accept_class") {
      const acc = readAcceptClass(read.body, createdMs);
      if (acc === null) continue;
      out.push({
        seq: d.seq as number,
        kind: "accept_class",
        bindingHash: exceptionHashes(acc.class).after_sha256,
        expiresMs: acc.expires_ms,
      });
    }
  }
  return out;
}

/**
 * Whether `x` has already been superseded on the ledger by a newer renewal (either already applied in `state.exceptions`
 * or recorded and waiting in `pending`) that extends expiry beyond `RENEW_AHEAD_MS`.
 */
export function isExceptionRenewed(
  state: FoldState,
  x: ExceptionView,
  now: Date,
  pending: readonly PendingRenewal[] = [],
): boolean {
  const binding = exceptionBindingHash(x);
  if (binding === null) return false;
  for (const other of state.exceptions) {
    if (other.seq === x.seq || other.kind !== x.kind) continue;
    if (other.expires_ms <= x.expires_ms || renewDue(other, now)) continue;
    if (exceptionBindingHash(other) === binding) return true;
  }
  const nowMs = now.getTime();
  for (const p of pending) {
    if (p.seq <= x.seq || p.kind !== x.kind) continue;
    if (p.expiresMs <= x.expires_ms || p.expiresMs - nowMs <= RENEW_AHEAD_MS) continue;
    if (p.bindingHash === binding) return true;
  }
  return false;
}

/** Live exceptions within RENEW_AHEAD_MS that are eligible for renewal (excluding never-quiet and already-renewed). */
export function renewableExceptionsOn(
  state: FoldState,
  now: Date,
  pending: readonly PendingRenewal[] = [],
): readonly ExceptionView[] {
  const nowMs = now.getTime();
  return state.exceptions.filter((x) => {
    const ruleId = x.target?.rule_id ?? x.accept?.rule_id ?? "";
    return (
      x.expires_ms > nowMs &&
      renewDue(x, now) &&
      ruleId !== "" &&
      !isNeverQuiet(ruleId) &&
      renewalMaxDays(x) > 0 &&
      !isExceptionRenewed(state, x, now, pending)
    );
  });
}

/** Count of expiring exceptions on the ledger that already have a newer applied or waiting renewal. */
export function renewedExpiringCount(state: FoldState, now: Date, pending: readonly PendingRenewal[] = []): number {
  const nowMs = now.getTime();
  let count = 0;
  for (const x of state.exceptions) {
    const ruleId = x.target?.rule_id ?? x.accept?.rule_id ?? "";
    if (
      x.expires_ms > nowMs &&
      renewDue(x, now) &&
      ruleId !== "" &&
      !isNeverQuiet(ruleId) &&
      isExceptionRenewed(state, x, now, pending)
    ) {
      count += 1;
    }
  }
  return count;
}

export const MAX_RENEW_BATCH = 20;

export interface RenewBatchInput {
  readonly seqs: readonly number[];
  readonly basis: BoardBasis | null;
  readonly days: number;
  readonly note: string;
  readonly actor: string | null;
  readonly pending?: readonly PendingRenewal[];
}

export interface RenewBatchPreview {
  readonly seq: number;
  readonly kind: "suppress" | "accept_class";
  readonly ruleId: string;
  readonly label: string;
  readonly currentExpiresMs: number;
  readonly quorum: number;
  readonly words: string;
}

export interface RenewDraftedStep {
  readonly seq: number;
  readonly kind: "suppress" | "accept_class";
  readonly ruleId: string;
  readonly label: string;
  readonly currentExpiresMs: number;
  readonly newExpiresIso: string;
  readonly exception: ExceptionDraft;
}

export type RenewBatchRefusal = ExceptionDraftRefusal | RenewBatchExtraRefusal;

export type RenewBatchOutcome =
  | {
      readonly ok: true;
      /** Every selected exception in renewal order. Only the drafted step has an exact new expiry. */
      readonly plan: readonly RenewBatchPreview[];
      /** ONLY item 1 is drafted now, against the real current ledger head. Items 2..N are drafted after the previous lands. */
      readonly first: RenewDraftedStep;
      /** Remaining selected exception seqs after item 1, in order. */
      readonly remainingSeqs: readonly number[];
      readonly days: number;
    }
  | {
      readonly ok: false;
      readonly refusal: RenewBatchRefusal;
      readonly failedSeq?: number;
      readonly tooLarge?: import("./limits.js").TooLargeDetail;
    };

function labelForException(x: Pick<ExceptionView, "target" | "accept">): string {
  return x.target !== undefined
    ? EXCEPTIONS_SECTION.quiets_one(x.target.rule_id, `f/${x.target.finding_id}`)
    : EXCEPTIONS_SECTION.quiets_class(x.accept?.rule_id ?? "");
}

function previewRenewal(
  state: FoldState,
  x: ExceptionView,
  basis: BoardBasis,
  days: number,
  note: string,
  now: Date,
):
  | { readonly ok: true; readonly preview: RenewBatchPreview; readonly expires: string }
  | { readonly ok: false; readonly refusal: ExceptionDraftRefusal } {
  const ruleId = x.target?.rule_id ?? x.accept?.rule_id ?? "";
  const label = labelForException(x);
  if (x.target !== undefined) {
    const cls = quietClassFor(x.target.max_severity);
    if (cls === null) return { ok: false, refusal: "not_suppressible" };
    const expires = endOf(now, days, renewalMaxDays(x));
    if (expires === null) return { ok: false, refusal: "bad_days" };
    const need = quorumNeed("suppress", cls, census(state.roster.keepers), state.quorums);
    if (!need.available) return { ok: false, refusal: "no_keepers" };
    const words = warrant(state, "suppress", cls, null, EXCEPTION_COUNT_WORDS.quiets(1, 1));
    if (words === null) return { ok: false, refusal: "no_keepers" };
    return {
      ok: true,
      expires,
      preview: {
        seq: x.seq,
        kind: "suppress",
        ruleId,
        label,
        currentExpiresMs: x.expires_ms,
        quorum: need.need,
        words,
      },
    };
  }
  if (x.accept === undefined) return { ok: false, refusal: "not_in_force" };
  const expires = endOf(now, days, CLASS_MAX_DAYS);
  if (expires === null) return { ok: false, refusal: "bad_days" };
  const { total } = classBody(x.accept, basis, expires, note, exceptionId(x.seq));
  if (total < 1) return { ok: false, refusal: "basis_unavailable" };
  const need = quorumNeed("accept_class", "quiet", census(state.roster.keepers), state.quorums);
  if (!need.available) return { ok: false, refusal: "no_keepers" };
  const words = warrant(state, "accept_class", "quiet", null, EXCEPTION_COUNT_WORDS.quiets(total, total));
  if (words === null) return { ok: false, refusal: "no_keepers" };
  return {
    ok: true,
    expires,
    preview: {
      seq: x.seq,
      kind: "accept_class",
      ruleId,
      label,
      currentExpiresMs: x.expires_ms,
      quorum: need.need,
      words,
    },
  };
}

/**
 * Plan a multi-exception renewal review and draft ONLY item 1 against the real current ledger head.
 * Every selected exception is validated and described in full in `plan`; items 2..N are NEVER drafted here —
 * each next item is drafted by `draftNextRenewStep` only after the preceding record has landed on the ledger.
 */
export function draftRenewBatch(
  state: FoldState,
  input: RenewBatchInput,
  now: Date,
  nonce?: string,
): RenewBatchOutcome {
  if (input.seqs.length === 0) return { ok: false, refusal: "none_selected" };
  if (input.seqs.length > MAX_RENEW_BATCH) return { ok: false, refusal: "too_many_selected" };
  if (input.basis === null) return { ok: false, refusal: "basis_unavailable" };
  const seen = new Set<number>();
  for (const seq of input.seqs) {
    if (seen.has(seq)) return { ok: false, refusal: "duplicate_selected", failedSeq: seq };
    seen.add(seq);
  }
  const plan: RenewBatchPreview[] = [];
  const nowMs = now.getTime();
  const pending = input.pending ?? [];

  for (const seq of input.seqs) {
    const x = exceptionAt(state, seq);
    if (x === null || x.expires_ms <= nowMs) return { ok: false, refusal: "not_in_force", failedSeq: seq };
    const ruleId = x.target?.rule_id ?? x.accept?.rule_id ?? "";
    if (ruleId === "" || isNeverQuiet(ruleId)) return { ok: false, refusal: "never_quiet", failedSeq: seq };
    if (isExceptionRenewed(state, x, now, pending)) return { ok: false, refusal: "already_renewed", failedSeq: seq };
    if (!renewDue(x, now)) return { ok: false, refusal: "not_renew_due", failedSeq: seq };
    const prev = previewRenewal(state, x, input.basis, input.days, input.note, now);
    if (!prev.ok) return { ok: false, refusal: prev.refusal, failedSeq: seq };
    plan.push(prev.preview);
  }

  const firstPreview = plan[0];
  if (firstPreview === undefined) return { ok: false, refusal: "none_selected" };
  const stepped = draftNextRenewStep(
    state,
    {
      remainingSeqs: [firstPreview.seq],
      basis: input.basis,
      days: input.days,
      note: input.note,
      actor: input.actor,
      pending,
    },
    now,
    nonce,
  );
  if (!stepped.ok) {
    return {
      ok: false,
      refusal: stepped.refusal,
      failedSeq: firstPreview.seq,
      ...(stepped.tooLarge === undefined ? {} : { tooLarge: stepped.tooLarge }),
    };
  }
  if (stepped.next === null) return { ok: false, refusal: "not_in_force", failedSeq: firstPreview.seq };
  // Use the drafted body's exact warrant words for item 1 so preview and drafted record cannot disagree.
  plan[0] = { ...firstPreview, words: stepped.next.exception.words };
  return {
    ok: true,
    plan,
    first: stepped.next,
    remainingSeqs: input.seqs.slice(1),
    days: input.days,
  };
}

export interface NextRenewStepInput {
  readonly remainingSeqs: readonly number[];
  readonly basis: BoardBasis | null;
  readonly days: number;
  readonly note: string;
  readonly actor: string | null;
  readonly pending?: readonly PendingRenewal[];
}

export type NextRenewStepOutcome =
  | {
      readonly ok: true;
      /** Next drafted renewal linked to the current real ledger head, or null if every remaining item was skipped. */
      readonly next: RenewDraftedStep | null;
      readonly remainingSeqs: readonly number[];
      readonly skipped: readonly RenewQueueSkipped[];
    }
  | {
      readonly ok: false;
      readonly refusal: ExceptionDraftRefusal;
      readonly failedSeq?: number;
      readonly skipped: readonly RenewQueueSkipped[];
      readonly tooLarge?: import("./limits.js").TooLargeDetail;
    };

const ITEM_LEVEL_DRAFT_REFUSALS: ReadonlySet<ExceptionDraftRefusal> = new Set([
  "not_in_force",
  "never_quiet",
  "not_suppressible",
  "bad_days",
  "basis_unavailable",
]);

function skipReasonForMissing(state: FoldState, seq: number): RenewSkipReason {
  const decision = state.decisions.find((d) => d.seq === seq && (d.kind === "suppress" || d.kind === "accept_class"));
  if (decision?.status === "applied") return "expired";
  return "withdrawn";
}

/**
 * Re-validate queued exceptions against the freshly folded ledger and draft ONLY the next eligible item against
 * `state.head`. Any item that expired, was withdrawn, or was already renewed meanwhile is skipped with its reason
 * and never drafted.
 */
export function draftNextRenewStep(
  state: FoldState,
  input: NextRenewStepInput,
  now: Date,
  nonce?: string,
): NextRenewStepOutcome {
  if (state.degraded !== null) return { ok: false, refusal: "ledger_degraded", skipped: [] };
  if (state.status !== "folded" || state.head === null) return { ok: false, refusal: "ledger_not_folded", skipped: [] };
  if (input.basis === null) return { ok: false, refusal: "basis_unavailable", skipped: [] };

  const skipped: RenewQueueSkipped[] = [];
  const nowMs = now.getTime();
  const pending = input.pending ?? [];

  for (let i = 0; i < input.remainingSeqs.length; i++) {
    const seq = input.remainingSeqs[i] as number;
    const x = exceptionAt(state, seq);
    if (x === null) {
      skipped.push({ seq, reason: skipReasonForMissing(state, seq) });
      continue;
    }
    if (x.expires_ms <= nowMs) {
      skipped.push({ seq, reason: "expired" });
      continue;
    }
    const ruleId = x.target?.rule_id ?? x.accept?.rule_id ?? "";
    if (ruleId === "" || isNeverQuiet(ruleId)) {
      skipped.push({ seq, reason: "never_quiet" });
      continue;
    }
    if (isExceptionRenewed(state, x, now, pending)) {
      skipped.push({ seq, reason: "already_renewed" });
      continue;
    }
    if (!renewDue(x, now)) {
      skipped.push({ seq, reason: "not_renew_due" });
      continue;
    }
    const prev = previewRenewal(state, x, input.basis, input.days, input.note, now);
    if (!prev.ok) {
      if (ITEM_LEVEL_DRAFT_REFUSALS.has(prev.refusal)) {
        skipped.push({ seq, reason: "not_draftable" });
        continue;
      }
      return { ok: false, refusal: prev.refusal, failedSeq: seq, skipped };
    }
    const out = draftRenew(
      state,
      { seq, basis: input.basis, days: input.days, note: input.note, actor: input.actor },
      now,
      nonce,
    );
    if (!out.ok) {
      if (ITEM_LEVEL_DRAFT_REFUSALS.has(out.refusal)) {
        skipped.push({ seq, reason: "not_draftable" });
        continue;
      }
      return {
        ok: false,
        refusal: out.refusal,
        failedSeq: seq,
        skipped,
        ...(out.tooLarge === undefined ? {} : { tooLarge: out.tooLarge }),
      };
    }
    return {
      ok: true,
      next: {
        seq,
        kind: x.kind,
        ruleId,
        label: labelForException(x),
        currentExpiresMs: x.expires_ms,
        newExpiresIso: prev.expires,
        exception: out.exception,
      },
      remainingSeqs: input.remainingSeqs.slice(i + 1),
      skipped,
    };
  }
  return { ok: true, next: null, remainingSeqs: [], skipped };
}

/** The exception in force at this position, or null. */
export function exceptionAt(state: FoldState, seq: number): ExceptionView | null {
  return state.exceptions.find((x) => x.seq === seq) ?? null;
}

export interface RenewInput {
  readonly seq: number;
  readonly basis: BoardBasis | null;
  readonly days: number;
  readonly note: string;
  readonly actor: string | null;
}

/** Renew: the same binding signed again from now, against the newest board. The old record runs out on its own. */
export function draftRenew(state: FoldState, i: RenewInput, now: Date, nonce?: string): ExceptionDraftOutcome {
  const x = exceptionAt(state, i.seq);
  if (x === null) return no("not_in_force");
  if (i.basis === null) return no("basis_unavailable");
  if (x.target !== undefined) {
    const cls = quietClassFor(x.target.max_severity);
    if (cls === null) return no("not_suppressible");
    const expires = endOf(now, i.days, renewalMaxDays(x));
    if (expires === null) return no("bad_days");
    const fields: Record<string, Json> = suppressBody(x.target, cls, i.basis, expires, i.note);
    if (x.reason_code !== undefined) fields.reason_code = x.reason_code;
    return finish(
      state,
      "suppress",
      cls,
      fields,
      i.note,
      i.actor,
      now,
      expires,
      EXCEPTION_COUNT_WORDS.quiets(1, 1),
      nonce,
    );
  }
  if (x.accept === undefined) return no("not_in_force");
  const expires = endOf(now, i.days, CLASS_MAX_DAYS);
  if (expires === null) return no("bad_days");
  const { total, fields } = classBody(x.accept, i.basis, expires, i.note, exceptionId(i.seq));
  if (total < 1) return no("basis_unavailable");
  return finish(state, "accept_class", "quiet", fields, i.note, i.actor, now, expires, BLAST, nonce);
}

export interface EndInput {
  readonly seq: number;
  /** The record's canonical body, which a revoke names exactly (authority deps `body`). */
  readonly body_c14n: string | null;
  readonly note: string;
  readonly actor: string | null;
}

/** End: a `revoke` of the exception. Restraint: it floats and makes Warden louder at once. */
export function draftEnd(state: FoldState, i: EndInput, now: Date, nonce?: string): ExceptionDraftOutcome {
  const x = exceptionAt(state, i.seq);
  if (x === null || i.body_c14n === null) return no("not_in_force");
  const fields = { ref: { seq: x.seq, body_sha256: x.body_sha256 }, ref_body_c14n: i.body_c14n };
  return finish(state, "revoke", "restraint", fields, i.note, i.actor, now, null, null, nonce);
}

/**
 * The body hash of the pass at `seq` a `pass.extend` may name: a class pass in force, or an applied capped quiet change
 * on an allowlist or asset row made by a record of this generation. Null for anything else, a change a genesis carried
 * among them: it has no record here to name.
 */
export function passBodyAt(state: FoldState, seq: number): string | null {
  const x = exceptionAt(state, seq);
  if (x !== null) return x.accept === undefined ? null : x.body_sha256;
  if (seq < 1) return null;
  for (const [key, list] of Object.entries(state.policy_changes)) {
    const index = list.findIndex((c) => c.seq === seq && c.carried_seq === undefined);
    const c = list[index];
    if (c === undefined) continue;
    return c.class === "quiet" && c.quiet !== undefined ? (state.policy_by[key]?.[index] ?? null) : null;
  }
  return null;
}

export interface PassExtendInput {
  /** The pass's record position: a class pass or an allowlist change. */
  readonly seq: number;
  /** The pass's canonical body, which the extension names exactly (authority deps `body`). */
  readonly body_c14n: string | null;
  readonly finding: Finding;
  /** The material hash of what the finding cites, from the run's bundle (policy/bind.ts materialAhashOf). */
  readonly ahash: string;
  readonly basis: BoardBasis | null;
  readonly note: string;
  readonly actor: string | null;
}

/**
 * Let this one through: a `pass.extend` of the class pass at `seq` for one finding, offered only when the pass matches
 * that finding and leaves it loud on the newest board. It binds the pass by position and body hash and the finding by
 * id, fingerprint, material hash and severity; the kernel raises that pass's ceiling by one from this position.
 */
export function draftPassExtend(
  state: FoldState,
  i: PassExtendInput,
  now: Date,
  nonce?: string,
): ExceptionDraftOutcome {
  const body = passBodyAt(state, i.seq);
  if (body === null) return no("pass_not_in_force");
  if (i.body_c14n === null) return no("pass_unread");
  if (i.basis === null) return no("basis_unavailable");
  const f = i.finding;
  const why = unquietable(f);
  if (why !== null) return no(why);
  const offer = passOffers(state, fromLastModified(now.getTime()), i.basis.findings, i.basis.held ?? []).find(
    (o) => o.seq === i.seq && o.finding.finding_id === f.finding_id && o.finding.fingerprint === f.fingerprint,
  );
  if (offer === undefined || offer.body_sha256 !== body) return no("not_a_pass_match");
  const cls = quietClassFor(f.severity.assigned);
  if (cls === null) return no("not_suppressible");
  const id = basisId(f.finding_id);
  const finding = { id, fingerprint: f.fingerprint, ahash: i.ahash, severity: f.severity.assigned };
  const fields: Record<string, Json> = {
    ref: { seq: i.seq, body_sha256: body },
    ref_body_c14n: i.body_c14n,
    finding,
    effect: {
      class: cls,
      ...exceptionHashes(finding),
      basis: basisOf(i.basis),
      quiets: [id],
      quiets_total: 1,
      ceiling: 1,
    },
  };
  return finish(state, "pass.extend", cls, fields, i.note, i.actor, now, null, BLAST, nonce);
}
