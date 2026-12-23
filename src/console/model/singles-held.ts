// The single actions in force, from the Defend page's own read (routes/defend.ts defendHeld).

import { type ActOrigin, inForce, type LiveRow, type PendingRow } from "../pages/defend.js";
import { actionName, durationWords } from "../pages/defend-review.js";
import type { HeldRow } from "../pages/settings/defend.js";
import { clockDayWords } from "../words/blocks.js";
import { SINGLE_HELD_WORDS as W } from "../words/defend-page.js";

/** An undo signed for an action in force and not run yet. */
export interface UndoWaiting {
  readonly state: PendingRow["state"];
  readonly not_after_ms: number;
  readonly at_ms: number | null;
  readonly hold_s: number | null;
}

/** One item of a single action in force. */
export interface SingleHeld {
  readonly act12: string;
  readonly action: string;
  readonly origin: ActOrigin;
  readonly applied_ms: number | null;
  readonly ends_ms: number;
  readonly undo: UndoWaiting | null;
}

/** The undo signed for `act12` and not run yet, if one waits. */
export function undoFor(pending: readonly PendingRow[], act12: string): UndoWaiting | null {
  const p = pending.find((x) => x.intent === "revert" && x.ref12 === act12 && x.drill !== true);
  if (p === undefined) return null;
  return {
    state: p.state,
    not_after_ms: p.not_after_ms,
    at_ms: p.state === "held" ? (p.held_until_ms ?? null) : null,
    hold_s: p.state === "held" ? (p.hold_s ?? null) : null,
  };
}

/** Each item of a single action in force: a live item with its stored request, not a plan step, not past its end. */
export function singlesHeld(
  held: { readonly live: readonly LiveRow[]; readonly pending: readonly PendingRow[] },
  nowMs: number,
): SingleHeld[] {
  return held.live
    .filter((l) => l.plan === undefined && l.origin?.apply === true && inForce(l) && l.expires_ms > nowMs)
    .map((l) => ({
      act12: l.act12,
      action: l.action,
      origin: l.origin as ActOrigin,
      applied_ms: l.applied_ms ?? null,
      ends_ms: l.expires_ms,
      undo: undoFor(held.pending, l.act12),
    }));
}

/** Those planned from one of `findings` (a case's, or one finding's). */
export function singlesFrom<T extends { readonly origin: ActOrigin }>(
  singles: readonly T[],
  findings: readonly string[],
): T[] {
  return singles.filter((x) => x.origin.finding !== null && findings.includes(x.origin.finding.id));
}

/**
 * How a single action that left force ended, from Defend's ledger: by itself, undone by a signed undo, reversed by
 * Warden, undone outside Warden, or with nothing left to undo.
 */
export type SingleEnd =
  | { readonly how: "expired"; readonly at_ms: number }
  | { readonly how: "undone"; readonly at_ms: number; readonly by: readonly string[] }
  | { readonly how: "early" | "external" | "moot"; readonly at_ms: number };

/** One single action that took effect and has ended. */
export interface SinglePast {
  readonly act12: string;
  readonly action: string;
  readonly origin: ActOrigin;
  readonly applied_ms: number;
  readonly end: SingleEnd;
}

/** "ended by itself at 17:56 UTC", "undone at 17:31 UTC, signed by You". */
export function endWords(e: SingleEnd, nowMs: number): string {
  const at = clockDayWords(e.at_ms, nowMs);
  if (e.how === "undone") return W.end_undone(at, e.by.length === 0 ? null : e.by.join(" and "));
  return W[`end_${e.how}`](at);
}

/** The undo's words, by what it waits for now: "An undo is signed and takes effect at 17:30 UTC, …". */
export function undoWords(u: UndoWaiting, nowMs: number): string {
  if (u.state === "held" && u.at_ms !== null) {
    const at = clockDayWords(u.at_ms, nowMs);
    return nowMs < u.at_ms
      ? W.undo_held(at, durationWords(u.hold_s ?? Math.max(60, Math.round((u.at_ms - nowMs) / 1000))))
      : W.undo_held_over(at);
  }
  if (u.state === "confirm") return W.undo_confirm(clockDayWords(u.not_after_ms, nowMs));
  return W.undo_signed;
}

/** Holding now's rows (Settings › Defend, Install › Uninstall): each live item, what it holds, any undo signed for it. */
export function heldRows(
  held: { readonly live: readonly LiveRow[]; readonly pending: readonly PendingRow[] },
  nowMs: number,
): HeldRow[] {
  return held.live.filter(inForce).map((h) => {
    const undo = undoFor(held.pending, h.act12);
    return {
      act12: h.act12,
      action_words: actionName(h.action),
      expires_ms: h.expires_ms,
      ...(h.origin === undefined ? {} : { target: h.origin.target }),
      ...(h.plan === undefined ? {} : { plan: { case_id: h.plan.case_id, headline_html: h.plan.headline_html } }),
      ...(undo === null ? {} : { undo: undoWords(undo, nowMs) }),
    };
  });
}
