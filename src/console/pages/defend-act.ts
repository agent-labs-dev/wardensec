import type { Json } from "../../authority/kernel/strictjson.js";
import { type ActState, actStateOf, type StateEntry } from "../../defend/act-state.js";
import { displayWords } from "../../defend/display-words.js";
import { DRILL_WORDS, drillSecondWords } from "../../defend/drill.js";
import {
  ACT_MAIL_WORDS,
  earlyUndoWords,
  RECOVERY_WARNING,
  REFUSAL_WORDS,
  STEP_UNKNOWN_WORDS,
  STEP_WORDS,
} from "../../defend/words.js";
import { escHtml } from "../../render/dashboard.js";
import type { RefusalCode } from "../../verifier/actions/table.js";
import { clockDayWords } from "../words/blocks.js";
import {
  ACT_STATE_WORDS,
  ACT_TIMELINE_WORDS,
  CONFIRM_MAIL_WORDS,
  DEFEND_PAGE_WORDS,
  FIRING_PAGE_WORDS,
  IDENTITY_WORDS,
} from "../words/defend-page.js";
import { dateTimeWords } from "../words/when.js";
import { actionName, durationWords, targetLine } from "./defend-review.js";

// The act page `/defend/a/<act12>` and the shared review `/defend/r/<act12>` (steps 5 and 6).

type Obj = { readonly [key: string]: Json };

/** The words for the ledger kinds an act's page shows, in the order they happen. Other kinds are not drawn. */
export const TIMELINE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  pending_quorum: "Waiting for its second reading",
  drill_passed: "Dry run passed; nothing was changed",
  intent: "Write requested",
  applied: "Applied",
  read_back_ok: "Applied (read back)",
  read_back_failed: "The effect could not be verified",
  step_failed: "A step failed",
  compensated: "Put back after a failed step",
  confirmed: "Confirmed in CloudTrail",
  unconfirmed: "Not seen in CloudTrail",
  deviation: "Changed by someone else since",
  renewed: "Renewed",
  revert_accepted: ACT_TIMELINE_WORDS.undo_approved,
  expiring: "Ending soon",
  revert_intent: "Undoing",
  reverted: "Undone",
  revert_held: "Undo is waiting for a safe check",
  revert_failed: "Undo needs operator review",
  moot: "Nothing left to undo",
  undone_externally: "Undone outside Warden",
});

export { type ActState, actStateOf, type StateEntry } from "../../defend/act-state.js";

export type SecondReading = "none" | "mail" | "terminal";

export interface ActView {
  readonly act12: string;
  readonly seal: string;
  readonly body: Obj;
  /** Signatures on the request and beside it. */
  readonly signatures: number;
  readonly signed_ms: number;
  readonly not_after_ms: number;
  readonly verdict: { readonly verdict: string; readonly why: string | null; readonly at_ms: number } | null;
  /** a `keeper_task` entry carries the op left to a person (`task`); `seq` orders the ledger's own entries. */
  readonly entries: readonly (StateEntry & {
    readonly at_ms: number;
    readonly task?: string;
    readonly bridge?: true;
    readonly heldTranche?: true;
    readonly decision?: true;
    readonly refusal?: string | null;
  })[];
  /** False when part of the ledger could not be read back: the timeline then says it may be missing steps. */
  readonly timeline_complete: boolean;
  /** The head's countdown for this act, or null when nothing of it is live. */
  readonly expires_ms: number | null;
  /** How this act gets its second reading, if it needs one. */
  readonly second: SecondReading;
  /** One keeper at the critical floor. */
  readonly solo: boolean;
  /**
   * Whether the four words reached the approver reading the page, from the install service's runs "sent" is said
   * only for `confirmed`, a subscription read confirmed at or before the verifier's mail. Absent or `unread` is not known.
   */
  readonly mail?: Exclude<keyof typeof CONFIRM_MAIL_WORDS, "unknown"> | "unread";
  /** The verifier's held record for this act: its second reading passed and it waits out its hold. */
  readonly held?: { readonly until_ms: number; readonly hold_s: number };
}

const utc = (ms: number): string => dateTimeWords(ms);

function time(ms: number): string {
  return `<time datetime="${escHtml(new Date(ms).toISOString())}">${escHtml(utc(ms))}</time>`;
}

function items(body: Obj): Obj[] {
  const plan = body.plan as Obj | undefined;
  return Array.isArray(plan?.items) ? (plan.items as Obj[]) : [];
}

function itemsHtml(body: Obj): string {
  return `<ul class="list">${items(body)
    .map((it) => {
      const t = (it.target ?? {}) as Obj;
      const acct = t.cloud === "aws" ? ` <span class="muted">account ${escHtml(String(t.account ?? ""))}</span>` : "";
      return `<li><b>${escHtml(actionName(String(it.action)))}</b> ${targetLine(t)}${acct}</li>`;
    })
    .join("")}</ul>`;
}

/** Whether the act is decided: a final verdict, or a deciding ledger entry. */
function decided(v: ActView): boolean {
  return v.verdict !== null;
}

function undoApproved(v: ActView): boolean {
  return v.body.intent === "apply" && v.entries.some((e) => e.kind === "revert_accepted");
}

function timeline(v: ActView, nowMs: number, state: ActState | null): string {
  const rows: { at: number; html: string }[] = [
    {
      at: v.signed_ms,
      html: `Signed <span class="muted">(${v.signatures} signature${v.signatures === 1 ? "" : "s"})</span>`,
    },
  ];
  const recordedRef = v.entries.some(
    (e) =>
      (v.body.intent === "revert" && e.kind === "revert_accepted") ||
      (v.body.intent === "renew" && e.kind === "renewed"),
  );
  if (v.verdict !== null && !(v.verdict.verdict === "accepted" && recordedRef)) {
    const word =
      v.verdict.verdict === "accepted"
        ? "Accepted"
        : v.verdict.verdict === "drill_passed"
          ? "Dry run passed; nothing was changed"
          : v.verdict.verdict === "expired"
            ? "Expired before enough approvers signed"
            : "Refused";
    const why =
      v.verdict.why === "schema" && invalidReferenceDrill(v.body)
        ? ` ${escHtml(DRILL_WORDS.reference_refused)}`
        : v.verdict.why !== null && Object.hasOwn(REFUSAL_WORDS, v.verdict.why)
          ? `: ${escHtml(displayWords(REFUSAL_WORDS[v.verdict.why as RefusalCode]))}`
          : "";
    rows.push({ at: v.verdict.at_ms, html: `${word}${why}` });
  }
  for (const e of v.entries) {
    if (e.kind === "keeper_task" && e.task !== undefined) {
      const left = (STEP_WORDS as Readonly<Record<string, string>>)[e.task] ?? STEP_UNKNOWN_WORDS;
      rows.push({ at: e.at_ms, html: `${escHtml(ACT_MAIL_WORDS.keeper_task)} Left to you: ${escHtml(left)}` });
      continue;
    }
    const reason = e.outcome === undefined ? undefined : IDENTITY_WORDS[e.outcome];
    let w = e.kind === "renewed" && e.bridge === true ? ACT_TIMELINE_WORDS.bridge_renewed : TIMELINE_WORDS[e.kind];
    if (e.outcome === "FenceMismatch" && (e.kind === "read_back_failed" || e.kind === "step_failed"))
      w = ACT_TIMELINE_WORDS.cutoff_mismatch;
    if (e.kind === "applied" && e.outcome === "unknown") w = ACT_TIMELINE_WORDS.write_unknown;
    if (e.kind === "applied" && e.mode === "revert") w = "Undo step completed";
    if (e.kind === "compensated" && e.outcome === "NoMutation") w = "No change was made";
    if (e.kind === "compensated" && e.outcome === "UndoVerified") w = "Undo verified";
    if (e.kind === "compensated" && e.outcome === "KeeperUndoRequired") w = ACT_TIMELINE_WORDS.undo_needs_you;
    if (e.kind === "revert_failed") {
      const step = e.op === undefined ? undefined : (STEP_WORDS as Readonly<Record<string, string>>)[e.op];
      const target = items(v.body)[e.item ?? 0]?.target as Obj | undefined;
      const id = target?.unique_id;
      const verify =
        typeof id === "string"
          ? `Verify the current ${target?.type === "iam.role" ? "RoleId" : "UserId"} matches ${id} before making any change.`
          : ACT_TIMELINE_WORDS.verify_target;
      const detail = reason ?? (e.outcome === undefined ? "" : `Last outcome was ${e.outcome}.`);
      w = `Automatic undo stopped.${detail === "" ? "" : ` ${detail}`}${step === undefined ? "" : ` Check the remaining step: ${step}.`} ${verify}`;
    } else if (reason !== undefined && w !== undefined) {
      w = e.kind === "step_failed" ? `${reason} This attempt made no change.` : `${w}. ${reason}`;
    }
    if (w !== undefined && !(e.kind === "drill_passed" && v.verdict?.verdict === "drill_passed")) {
      rows.push({ at: e.at_ms, html: escHtml(w) });
    }
  }
  rows.sort((a, b) => a.at - b.at);
  const out = rows.map((r) => `<li>${r.html} <span class="muted">${time(r.at)}</span></li>`);
  if (!v.timeline_complete) {
    out.push(
      `<li class="muted">Part of this action's history could not be read, so this list may be missing steps. Check the action in Ledger.</li>`,
    );
  }
  if (
    !decided(v) &&
    v.body.intent === "renew" &&
    nowMs <= v.not_after_ms &&
    v.entries.some((e) => e.kind === "pending_quorum")
  ) {
    out.push(`<li>${escHtml(ACT_TIMELINE_WORDS.bridge_waiting)}</li>`);
  }
  if (v.body.intent === "revert" && v.verdict?.verdict === "accepted" && typeof v.body.act_ref === "string") {
    out.push(
      `<li><a href="/defend/a/${escHtml(v.body.act_ref.slice(0, 12))}">${escHtml(ACT_TIMELINE_WORDS.undo_progress_link)}</a></li>`,
    );
  }
  if (
    undoApproved(v) &&
    v.expires_ms !== null &&
    !v.entries.some((e) => ["revert_held", "revert_failed", "keeper_task"].includes(e.kind))
  ) {
    out.push(`<li>${escHtml(ACT_TIMELINE_WORDS.undo_in_progress)}</li>`);
  }
  if (state !== null && state !== "in_force") {
    out.push(`<li><b>${escHtml(ACT_STATE_WORDS[state])}</b></li>`);
  } else if (state === "in_force" && v.expires_ms !== null && !undoApproved(v)) {
    const left = Math.max(0, Math.ceil((v.expires_ms - nowMs) / 60_000));
    out.push(
      `<li>Ends by itself at ${time(v.expires_ms)} <span class="muted">(in ${escHtml(durationWords(left * 60))})</span></li>`,
    );
  }
  return `<ol class="list">${out.join("")}</ol>`;
}

/** Confirmed and waiting out its hold, in Defend's own words for that state. */
function heldCard(held: NonNullable<ActView["held"]>, nowMs: number): string {
  const W = DEFEND_PAGE_WORDS;
  const at = clockDayWords(held.until_ms, nowMs);
  const words = nowMs < held.until_ms ? W.waiting_held(at, durationWords(held.hold_s)) : W.waiting_held_over(at);
  return `<section class="card" id="confirm"><p>${escHtml(words)}</p></section>`;
}

function recoveryWarning(v: ActView): string {
  return v.body.drill || v.body.intent === "revert" ? "" : `<p class="warn">${escHtml(RECOVERY_WARNING)}</p>`;
}

function secondReading(v: ActView, nowMs: number, confirm: ConfirmField | null): string {
  if (decided(v) || invalidReferenceDrill(v.body)) return "";
  // The verifier's held record says where the act stands: its second reading passed.
  if (v.held !== undefined) return heldCard(v.held, nowMs);
  if (v.second === "none" || nowMs > v.not_after_ms) return "";
  if (v.second === "terminal") {
    const drill = v.body.drill === true ? `<p>${escHtml(drillSecondWords("terminal"))}</p>` : "";
    return `<section class="card"><h2>Second reading</h2>${recoveryWarning(v)}${drill}<p>${v.signatures} of 2 signed, expires at ${time(v.not_after_ms)}.</p><p>Another approver reads the action in their terminal and pastes the signature on <a href="/defend/r/${escHtml(v.act12)}">the shared review</a>.</p></section>`;
  }
  const lead = CONFIRM_MAIL_WORDS[v.mail === undefined || v.mail === "unread" ? "unknown" : v.mail];
  const drill = v.body.drill === true ? `<p>${escHtml(drillSecondWords("mail"))}</p>` : "";
  const field =
    confirm === null
      ? ""
      : `<form method="post" action="/defend/a/${escHtml(v.act12)}/confirm"><input type="hidden" name="intent" value="${escHtml(confirm.intent)}"><label class="field-label" for="words">The four words</label><input id="words" name="words" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="128" required><button class="button primary" type="submit">Confirm with your passkey</button></form>`;
  return `<section class="card" id="confirm"><h2>Second reading</h2><p><b>${lead}</b></p>${drill}${recoveryWarning(v)}<p>Read the action in the Warden email, on your phone if you can. If it is the action you meant, type its four words here. If you did not just sign an action, type nothing.</p>${field}<p class="muted">Valid until ${time(v.not_after_ms)}.</p></section>`;
}

function invalidReferenceDrill(body: Obj): boolean {
  return body.drill === true && body.intent !== "apply";
}

function banner(body: Obj): string {
  if (invalidReferenceDrill(body)) return "";
  return body.drill === true
    ? `<p class="muted">${escHtml(DRILL_WORDS.banner)}</p><p>${escHtml(DRILL_WORDS.lead)}</p>`
    : `<p class="muted">Runtime defense: this changes your accounts</p>`;
}

/** The act page's confirmation field: the intent for POST /defend/a/<act12>/confirm, or null for a non-keeper. */
export interface ConfirmField {
  readonly intent: string;
}

/** the intents for this act's Undo now and Renew forms, for a keeper while the act is in force. */
export interface EndingForms {
  readonly undo: string;
  readonly renew: string;
}

function endingForm(v: Pick<ActView, "act12">, path: "undo" | "renew", label: string, intent: string): string {
  const id = `act-${v.act12}-${path}`;
  return `<form method="post" action="/defend/a/${escHtml(v.act12)}/${path}" class="policy-form"><input type="hidden" name="intent" value="${escHtml(intent)}"><label for="${id}-note">Why</label><input type="text" id="${id}-note" name="note" maxlength="200" required><button type="submit">${escHtml(label)}</button></form>`;
}

function endings(v: ActView, forms: EndingForms | null, state: ActState | null): string {
  if (v.expires_ms === null || (state !== "in_force" && state !== "applying") || undoApproved(v)) return "";
  if (state === "applying") return forms === null ? "" : endingForm(v, "undo", "Undo now", forms.undo);
  const undo = earlyUndoWords(v.solo);
  const controls =
    forms === null
      ? ""
      : `${endingForm(v, "undo", "Undo now", forms.undo)}${endingForm(v, "renew", "Renew", forms.renew)}`;
  return `<section class="card"><h2>Ending it</h2><p>It ends by itself at ${time(v.expires_ms)}. <b>Renew</b> keeps it in force longer with a fresh signature. <b>Undo now</b>: ${escHtml(undo)}</p>${controls}</section>`;
}

export function renderFiringPage(act12: string, body: Obj, state: ActState, forms: EndingForms | null): string {
  const trigger = body.trigger as Obj;
  const w = FIRING_PAGE_WORDS;
  return `<section class="card"><h1>${escHtml(w.title(act12))}</h1><p>${escHtml(w.evidence(String(body.order).slice(0, 12), String(trigger.event_id), utc(Date.parse(String(body.created)))))}</p>${itemsHtml(body)}<p><b>${escHtml(ACT_STATE_WORDS[state])}</b></p>${forms === null ? "" : endingForm({ act12 }, "undo", w.undo, forms.undo) + endingForm({ act12 }, "renew", w.renew, forms.renew)}</section>`;
}

/** The act page. */
export function renderActPage(
  v: ActView,
  nowMs: number,
  confirm: ConfirmField | null = null,
  ending: EndingForms | null = null,
): string {
  const state =
    v.verdict?.verdict === "accepted" && v.body.intent === "apply"
      ? v.timeline_complete
        ? actStateOf(v.entries).state
        : "unread"
      : null;
  return `<section class="card">${banner(v.body)}<h1 class="page-title">Action ${escHtml(v.act12)}</h1><p><b>${escHtml(v.seal)}</b></p>${itemsHtml(v.body)}${timeline(v, nowMs, state)}</section>${secondReading(v, nowMs, confirm)}${endings(v, ending, state)}`;
}

export interface PasteForm {
  /** The intent for POST /defend/r/<act12>/paste. */
  readonly intent: string;
  /** The signed-in keeper's own credentials, by id. */
  readonly credentials: readonly string[];
}

/** The shared review for a further keeper. The paste form appears only under `second_path: terminal`. */
export function renderSharedReview(v: ActView, paste: PasteForm | null, nowMs: number): string {
  const head = `<section class="card">${banner(v.body)}<h1 class="page-title">Review action ${escHtml(v.act12)}</h1><p><b>${escHtml(v.seal)}</b></p>${itemsHtml(v.body)}<p class="muted">Expires at ${time(v.not_after_ms)}.</p></section>`;
  if (invalidReferenceDrill(v.body)) return `${head}<p>${escHtml(DRILL_WORDS.reference_refused)}</p>`;
  if (decided(v) || nowMs > v.not_after_ms) {
    return `${head}<section class="card"><p>This action is no longer waiting. Its life is on <a href="/defend/a/${escHtml(v.act12)}">its page</a>.</p></section>`;
  }
  if (v.second !== "terminal" || paste === null) {
    return `${head}<section class="card"><p>The second reading of this action is the four-word Warden email. Open <a href="/defend/a/${escHtml(v.act12)}">the action page</a> to confirm it.</p></section>`;
  }
  const opts = paste.credentials
    .map((c) => `<option value="${escHtml(c)}">${escHtml(c.slice(0, 12))}</option>`)
    .join("");
  return `${head}<section class="card"><h2>Second reading</h2>${recoveryWarning(v)}<p>${v.signatures} of 2 signed. Read the action in your terminal, check the check words above match, then paste the signature.</p><form method="post" action="/defend/r/${escHtml(v.act12)}/paste"><input type="hidden" name="intent" value="${escHtml(paste.intent)}"><label class="field-label" for="credential">Your key</label><select id="credential" name="credential">${opts}</select><label class="field-label" for="sshsig">Terminal signature</label><textarea id="sshsig" name="sshsig" rows="8" spellcheck="false"></textarea><button class="button primary" type="submit">Record the signature</button></form></section>`;
}
