// Night watch's pages and its morning report (6.2 "Alarms" and "Morning report").

import { holdSeconds } from "../authority/kernel/classes.js";
import type { NightWindow } from "../authority/kernel/kinds/order.js";
import { actStateOf, type StateEntry } from "../defend/act-state.js";
import { ACT_STATE_WORDS } from "../defend/act-state-words.js";
import { displayWords } from "../defend/display-words.js";
import { ACTION_WORDS, STANDING_TARGET_WORDS } from "../defend/words.js";
import type { AccountId } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { DefendActionId } from "../verifier/actions/table.js";
import {
  actRef,
  minuteIn,
  NIGHT_WATCH_CODE,
  type NightPageInput,
  nightPageWords,
  orderRef,
} from "../verifier/standing/night-page.js";
import { windowAt } from "../verifier/standing/night-watch.js";
import { type MailDraft, wrapWords } from "../witness/courier/mail.js";
import { NIGHT_WORDS } from "./words.js";

/** The channels a night watch page goes to, each with the same words. */
export const NIGHT_WATCH_CHANNELS = Object.freeze(["email", "webhook", "pager"] as const);
export type NightWatchChannel = (typeof NIGHT_WATCH_CHANNELS)[number];

// The words are the verifier's (src/verifier/standing/night-page.ts), so its own page and these say the same.
export { actRef, minuteIn, NIGHT_WATCH_CODE, orderRef };

const NUMBER_MAX = 999;
const n = (v: number): string => String(Math.min(Math.max(0, Math.trunc(v)), NUMBER_MAX));

/** One page: its key (one firing, one page), its words, and the channels it goes to. */
export interface NightWatchPage {
  readonly key: string;
  readonly order_ref: string;
  readonly code: typeof NIGHT_WATCH_CODE;
  readonly frozen: number;
  readonly held: number;
  readonly draft: MailDraft;
  readonly channels: readonly NightWatchChannel[];
}

export type NightWatchPageInput = NightPageInput;

/** The page for one firing, or null when the decision is no firing (ignored, or a rehearsal). */
export function nightWatchPage(i: NightWatchPageInput): NightWatchPage | null {
  const w = nightPageWords(i);
  if (w === null) return null;
  const sentences = w.sentences.includes(STANDING_TARGET_WORDS) ? w.sentences : [...w.sentences, STANDING_TARGET_WORDS];
  return Object.freeze({
    key: w.key,
    order_ref: w.order_ref,
    code: w.code,
    frozen: w.frozen,
    held: w.held,
    draft: { subject: w.subject, lines: sentences.flatMap((s) => wrapWords(s)) },
    channels: NIGHT_WATCH_CHANNELS,
  });
}

/** The pages a set of decisions owes: one per firing. */
export function nightWatchPages(inputs: readonly NightWatchPageInput[]): NightWatchPage[] {
  const seen = new Set<string>();
  const out: NightWatchPage[] = [];
  for (const i of inputs) {
    const p = nightWatchPage(i);
    if (p === null || seen.has(p.key)) continue;
    seen.add(p.key);
    out.push(p);
  }
  return out;
}

/** NIGHT_WATCH_FIRED for one page: the order's reference and the counts, never a name. */
export function nightWatchSignal(p: NightWatchPage, hub: AccountId): SelfSignal {
  return {
    code: "NIGHT_WATCH_FIRED",
    account: hub,
    subject: `order:${p.order_ref}`,
    facts: { frozen: p.frozen, held: p.held },
  };
}

// ---- The morning report ----

/** The bulk revert "Undo all from last night" files: one critical undo per act still in force. */
export interface UndoAll {
  readonly acts: readonly string[];
  /** the order and the night it undoes, which the console's Undo all takes as its filter. */
  readonly order12: string;
  readonly night: string;
  readonly class: "critical";
  /** With one keeper, how long the bulk revert waits before it runs (AM1's early-revert hold). */
  readonly solo_hold_s: number;
  /** The console page that drafts it. */
  readonly page: "/defend/undo-all";
}

export interface MorningReport {
  readonly order_ref: string;
  readonly acts: readonly { readonly act12: string; readonly live: boolean; readonly undo: string | null }[];
  readonly undo_all: UndoAll | null;
  readonly draft: MailDraft;
}

/**
 * One act as the morning report reads it: the fields of the scanner's DefendActFact (src/analytics/defend-acts.ts) it
 * needs, declared here because nothing outside src/analytics imports analytics.
 */
export interface NightActFact {
  readonly act12: string;
  readonly action: string;
  readonly source: "manual" | "standing" | "drill";
  readonly order12?: string;
  /** the night a firing's act was taken in (its body's `night`). */
  readonly night?: string;
  readonly t: { readonly accepted?: string };
  /** All state rows for this firing, or null when the ledger walk was incomplete. */
  readonly history: readonly StateEntry[] | null;
  readonly end:
    | "reverted_early"
    | "expired"
    | "renewed_live"
    | "held"
    | "revert_failed"
    | "undone_externally"
    | "live"
    | "refused";
}

export interface MorningReportInput {
  readonly order_hash: string;
  /** The act facts of the night, from the undo ledger. */
  readonly acts: readonly NightActFact[];
  readonly time_zone: string;
  /** The night reported: the local date the window opened on (night-watch.ts `windowAt`). */
  readonly night: string;
}

function actionName(id: string): string {
  return Object.hasOwn(ACTION_WORDS, id) ? displayWords(ACTION_WORDS[id as DefendActionId].name) : "a Defend act";
}

/** The morning report for one order's night: each act it took with its Undo, and Undo all. */
export function morningReport(i: MorningReportInput): MorningReport {
  const order12 = i.order_hash.slice(0, 12);
  // Only this order's acts of this night: another night's, or another order's, are not "last night".
  const mine = i.acts.filter(
    (a) => a.source === "standing" && a.order12 === order12 && a.night === i.night && a.end !== "refused",
  );
  const ref = orderRef(i.order_hash);
  const lines = wrapWords(
    mine.length === 0 ? NIGHT_WORDS.none(ref) : NIGHT_WORDS.some(n(mine.length), mine.length !== 1, ref),
  );
  const acts = mine.map((a) => {
    const state = a.history === null ? "unread" : actStateOf(a.history).state;
    const live = state === "in_force";
    const at = a.t.accepted === undefined ? "" : ` at ${minuteIn(a.t.accepted, i.time_zone)}`;
    lines.push(
      ...wrapWords(
        `${actRef(a.act12)}: ${actionName(a.action)}${at}. ${ACT_STATE_WORDS[state]}${live ? ` ${NIGHT_WORDS.live}` : ""}`,
      ),
    );
    return { act12: a.act12, live, undo: live ? `/defend/a/${a.act12}/undo` : null };
  });
  const liveActs = acts.filter((a) => a.live).map((a) => a.act12);
  const undo_all: UndoAll | null =
    liveActs.length === 0
      ? null
      : {
          acts: liveActs,
          order12,
          night: i.night,
          class: "critical",
          solo_hold_s: holdSeconds("defend.act.early_revert"),
          page: "/defend/undo-all",
        };
  if (undo_all !== null) {
    lines.push("", ...wrapWords(NIGHT_WORDS.undoAll(n(undo_all.acts.length), Math.round(undo_all.solo_hold_s / 60))));
  }
  return Object.freeze({
    order_ref: ref,
    acts,
    undo_all,
    draft: { subject: NIGHT_WORDS.subject(ref), lines },
  });
}

/** The report is due once, at the window's end: the previous check was inside the night and this one is not. */
export function morningReportDue(w: NightWindow, prev_ms: number, now_ms: number): boolean {
  if (w.mode === "always") return false;
  return windowAt(w, prev_ms).inside && !windowAt(w, now_ms).inside;
}
