import type { KeyClass } from "../../authority/kernel/webauthn.js";
import type { DrillPath, DrillRow } from "../../defend/drill.js";
import { ENDING_MIN_MS } from "../../defend/ending.js";
import { DEFEND_TILE_STATES, type DefendTileState } from "../../defend/tile-states.js";
import { escHtml } from "../../render/dashboard.js";
import { DEFEND_ACCESS_URL, DEFEND_DEMO_URL } from "../defend-access.js";
import { button, pageHeader } from "../html.js";
import { UNREAD_WORDS } from "../live-read.js";
import type { DefendCanonicalState } from "../model/verdict.js";
import { commandBlock, OPERATOR_SESSION, terminalCommand } from "../terminal-command.js";
import { BLOCKS_WORDS, blockEndsOf, clockDayWords } from "../words/blocks.js";
import { DEFEND_ACCESS_WORDS as AW } from "../words/defend-access.js";
import {
  ACT_STATE_WORDS,
  DEFEND_ACTIVATION_WORDS,
  DEFEND_APPROVAL_WORDS,
  DEFEND_PAGE_WORDS,
} from "../words/defend-page.js";
import { DEFEND_CHOSEN_WORDS as CW } from "../words/defend-setup.js";
import { attackLicence } from "../words/plain.js";
import { ORDERS_CARD_WORDS as OW } from "../words/proactive.js";
import { DEFEND_WORDS, KEY_CLASS_WORDS } from "../words/settings.js";
import { SIGN_PATH_WORDS, timeLeftWords } from "../words/sign-path.js";
import { DEFEND_STATE_LABELS } from "../words/verdict.js";
import { dateTimeWords } from "../words/when.js";
import type { ActState } from "./defend-act.js";
import { NIGHT_WATCH_START } from "./defend-orders.js";
import { accountWords, durationWords } from "./defend-review.js";

// `/defend`, Defend's status (observability fit 1.6): the Defend Health tile in fixed words, live acts with their
// countdowns, overdue reverts in red, acts waiting for a second reading, and the manual-act budget left today.

export type { DefendTileState };
export { DEFEND_TILE_STATES };

/**
 * A row says "Ends in N min" and offers Renew once the verifier has written its ENDING notice for that box end (the
 * row's `ending`, with the same lead as the mail: defend/ending.ts), and in any case inside the shortest lead.
 */
export const ENDING_SOON_MS = ENDING_MIN_MS;

/** A revert this long past its act's end has not happened when it should have. */
export const REVERT_OVERDUE_MS = 10 * 60 * 1000;

export interface LiveRow {
  readonly act12: string;
  readonly action: string;
  readonly cls: string;
  readonly expires_ms: number;
  /** The verifier wrote its ENDING notice for this box end (an `expiring` entry): the mail went out. */
  readonly ending?: boolean;
  /** A step of a signed response plan (its item is `plan12.n`): the plan and its case, from the live record. */
  readonly plan?: LivePlan;
  /** What the item is now, from its ledger; unread when its history is incomplete. */
  readonly state?: ActState;
  /** A single action's target, finding, case and signers, from its stored request; absent for a plan step or a firing. */
  readonly origin?: ActOrigin;
  /** When its act was accepted (its ledger's `accepted` entry), when the walk reached it. */
  readonly applied_ms?: number;
}

/** Where a single action came from and who signed it, read from its stored request. */
export interface ActOrigin {
  /** The target as a person names it ("role/ci-deployer"), plain text. */
  readonly target: string;
  /** What the target is, whichever pins a request or a plan names it by (targetKey). */
  readonly target_key: string;
  /** A new action, not a practice run: what contains its target. */
  readonly apply?: true;
  readonly account: string | null;
  /** The finding the action was planned from: its id and its rule's title. */
  readonly finding: { readonly id: string; readonly title: string } | null;
  /** The open case that finding belongs to, from the live record. */
  readonly case: { readonly case_id: string; readonly headline_html: string } | null;
  /** Each signer's name as the roster holds it, "You" for the reader, "An approver" without one. */
  readonly signers: readonly string[];
  readonly signed_ms: number;
}

/** In force: its effect was read back after the write, as recorded in its ledger. */
export const inForce = (l: LiveRow): boolean => l.state === "in_force";

export interface LivePlan {
  readonly plan_id: string;
  readonly case_id: string;
  readonly headline_html: string;
}

export interface PendingRow {
  readonly act12: string;
  readonly action: string;
  readonly not_after_ms: number;
  /**
   * What it waits for now: `signed`, the verifier has not judged it yet; `confirm`, its confirmation (the verifier wrote
   * its pending_quorum entry); `held`, confirmed and waiting out its hold (the verifier wrote its held record).
   */
  readonly state: "signed" | "confirm" | "held";
  /** The second reading the install asks for: the four mailed words, or a terminal signature. */
  readonly path: "mail" | "terminal";
  /** For `held`: when the hold ends, and how long it is. */
  readonly held_until_ms?: number;
  readonly hold_s?: number;
  /** An undo or a renewal of a live action; absent for a new one. */
  readonly intent?: "revert" | "renew";
  /** For an undo or a renewal: the act12 of the action (or the plan) it names. */
  readonly ref12?: string;
  readonly drill?: boolean;
  readonly origin?: ActOrigin;
}

/** A response plan drafted for a case and not signed yet: what Waiting lists first. */
export interface WaitingPlan {
  readonly plan_id: string;
  readonly case_id: string;
  readonly headline_html: string;
  readonly steps: number;
  readonly sign_by_ms: number;
}

interface StepApproval {
  readonly floor: KeyClass;
  readonly approvers: number;
  readonly holdSeconds: number;
}

export interface DefendApproval {
  readonly planFloor: KeyClass;
  readonly manual: StepApproval;
  readonly critical: StepApproval;
}

export interface DefendStatus {
  readonly on: boolean;
  readonly approval: DefendApproval;
  readonly cases?: {
    readonly open: number;
    readonly waiting: number;
    readonly attacks: number;
    readonly firstAttack: string | null;
  } | null;
  /** Chosen at setup; not read back. */
  readonly chosen?: boolean;
  /** Every pause that stands, signed or the verifier's own, each in words, with an end when the head names one. */
  readonly paused: { readonly until_ms: number | null; readonly lines?: readonly string[] } | null;
  /** Some of the verifier's newest entries could not be read, so a pause or its times may be missing. */
  readonly pause_incomplete?: boolean;
  /** The newest healthy tick, when the health plane can say; null otherwise. */
  readonly tick_ms: number | null;
  readonly probed: boolean;
  /** When Defend's first self-check is due, while it is not yet and none has been reported; absent or null otherwise. */
  readonly first_due_ms?: number | null;
  readonly live: readonly LiveRow[];
  readonly pending: readonly PendingRow[];
  /** False when not every recent act request was read: "Waiting" then says it may be missing acts. */
  readonly pending_complete: boolean;
  /** Manual acts today: the signed cap and the slots taken. Null when the slots could not be listed. */
  readonly budget: { readonly cap: number; readonly used: number } | null;
  /** Response plans signed today: their own signed cap and the slots taken. Absent: not read; null: unreadable. */
  readonly plans_today?: { readonly cap: number; readonly used: number } | null;
  /** one drill per keeper, from the verifier's `drill_passed` verdicts. Absent or null: not read. */
  readonly drills?: DrillStatus | null;
  /** Response plans waiting for a signature, from the live record. Absent: not read; null: could not be read. */
  readonly plans?: readonly WaitingPlan[] | null;
  /** New single actions signed today (practice runs aside). Absent: not read; null: could not be read. */
  readonly acts_today?: { readonly n: number; readonly complete: boolean } | null;
  /** Single actions that took effect in the last 30 days, and the median from signature to effect. */
  readonly singles?: { readonly n: number; readonly median_s: number | null; readonly complete: boolean } | null;
}

export interface DrillStatus {
  readonly path: DrillPath;
  readonly rows: readonly DrillRow[];
  readonly you: string | null;
  /** False when not every act was checked: a keeper with no drill found then reads "not found", not "not yet". */
  readonly complete: boolean;
  /** Each keeper's display name, as the roster holds it. A keeper without one reads "A keeper", never the id. */
  readonly names?: Readonly<Record<string, string>>;
}

/** The standing orders in force, and whether this visitor may start one; null when they could not be read. */
export interface OrdersStatus {
  readonly in_force: number;
  readonly rehearsing?: number;
  readonly can_issue: boolean;
  readonly issue_reason?: string | null;
}

/** "Standing orders", a prominent card. Orders in force, or none and what one would do. */
export function ordersCard(o: OrdersStatus | null, primary = true): string {
  const head = `<section class="card orders-card" data-orders-card><h2>${OW.title}</h2>`;
  if (o === null)
    return `${head}<p class="muted">${OW.unread}</p><p><a href="/defend/orders">${OW.manage}</a></p></section>`;
  const body = o.in_force > 0 ? `<p>${OW.in_force(o.in_force)}</p>` : `<p>${OW.none}</p>`;
  const create = o.can_issue ? button(NIGHT_WATCH_START, OW.create, primary ? "primary" : "secondary") : "";
  const reason = !o.can_issue && o.issue_reason ? `<p class="muted">${escHtml(o.issue_reason)}</p>` : "";
  return `${head}${body}${reason}<p class="button-row">${create}<a href="/defend/orders">${OW.manage}</a></p></section>`;
}

export { DEFEND_PAGE_WORDS };

function keeperLabel(d: DrillStatus, id: string): string {
  if (id === d.you) return "You";
  const name = d.names?.[id];
  return name === undefined || name.trim() === "" ? "An approver" : escHtml(name);
}

function drillsCard(d: DrillStatus | null | undefined, newestPlan: string | null): string {
  if (d === undefined) return "";
  const head = `<h2>${escHtml(DEFEND_PAGE_WORDS.practice_title)}</h2>`;
  if (d === null)
    return `<section class="card">${head}<p class="muted">${DEFEND_PAGE_WORDS.practice_unread}</p></section>`;
  const rows = d.rows.map((r) => {
    const who = keeperLabel(d, r.keeper_id);
    if (r.drilled !== null) {
      return `<li>${who}: done, action <a href="/defend/a/${escHtml(r.drilled.act12)}"><code>${escHtml(r.drilled.act12)}</code></a>, passed ${escHtml(utc(r.drilled.at_ms))}.</li>`;
    }
    return `<li>${who}: ${d.complete ? "not yet." : "none found among the actions checked."}</li>`;
  });
  // A plan's review page is the way in: a link to the newest plan while there is one. The clause about waiting for a
  // first plan is said only while no approver has passed a practice run, since a passed one shows the way exists.
  const passed = d.rows.some((r) => r.drilled !== null);
  const start =
    newestPlan !== null
      ? `Start one from <a href="/defend/plans/${escHtml(newestPlan)}">${escHtml(DEFEND_PAGE_WORDS.practice_start_link)}</a>.`
      : escHtml(passed ? DEFEND_PAGE_WORDS.practice_again : DEFEND_PAGE_WORDS.practice_start_none);
  return `<section class="card">${head}<p>${escHtml(DEFEND_PAGE_WORDS.practice(DEFEND_PAGE_WORDS.practice_path[d.path]))} ${start}</p><ul>${rows.join("")}</ul></section>`;
}

function plural(n: number, one: string): string {
  return `${n} ${one}${n === 1 ? "" : "s"}`;
}

function inForceWords(live: readonly LiveRow[]): string {
  const steps = live.filter((l) => l.plan !== undefined).length;
  const acts = live.length - steps;
  // A hand-started act is a block to the reader: what Defend put in the way and holds until it ends.
  if (steps === 0) return plural(acts, "block");
  return acts === 0 ? plural(steps, "step") : `${plural(acts, "block")} and ${plural(steps, "plan step")}`;
}

/** An item not in force: what it is instead, never a countdown or a revert it does not need. */
function notInForceHtml(live: readonly LiveRow[], nowMs: number, actionName: (a: string) => string): string {
  const rows = live
    .filter((l) => !inForce(l))
    .map((l) => {
      const head =
        l.plan === undefined
          ? actHead(l.act12, actionName(l.action), l.cls, l.origin, nowMs)
          : `<a href="/defend/plans/${escHtml(l.plan.plan_id)}"><b>${escHtml(actionName(l.action))}</b></a> <span class="muted">${escHtml(l.cls)}, action <code>${escHtml(l.act12)}</code></span>`;
      return `<li>${head}<br>${escHtml(ACT_STATE_WORDS[l.state ?? "unread"])}</li>`;
    });
  return rows.length === 0
    ? ""
    : `<h3>${escHtml(ACT_STATE_WORDS.not_in_force)}</h3><ul class="list">${rows.join("")}</ul>`;
}

/**
 * A single action's first lines: its name and target, then the finding and case it came from and who signed. Without
 * its stored request (a standing order's firing) it says its class and id, the most the head holds.
 */
function actHead(act12: string, name: string, cls: string, o: ActOrigin | undefined, nowMs: number): string {
  const link = `<a href="/defend/a/${escHtml(act12)}"><b>${escHtml(name)}</b></a>`;
  if (o === undefined)
    return cls === ""
      ? link
      : `${link} <span class="muted">${escHtml(cls)}, action <code>${escHtml(act12)}</code></span>`;
  const acct = o.account === null ? "" : ` <span class="muted">in account ${escHtml(accountWords(o.account))}</span>`;
  const finding =
    o.finding === null ? "" : `From finding <a href="/${escHtml(o.finding.id)}">${escHtml(o.finding.title)}</a>`;
  // A case's headline is a sentence with its own full stop; the line closes once, after the link.
  const kase =
    o.case === null
      ? ""
      : `${finding === "" ? "From" : ", in"} case <a href="/c/${escHtml(o.case.case_id)}">${o.case.headline_html.replace(/\.\s*$/, "")}</a>`;
  const from = finding === "" && kase === "" ? "" : `${finding}${kase}. `;
  const at = clockDayWords(o.signed_ms, nowMs);
  const who = o.signers.length === 0 ? "" : escHtml(DEFEND_PAGE_WORDS.signed_by(o.signers.join(" and "), at));
  // One sentence in its own span: its links are inside a sentence, so a phone keeps them on the line (a link that is a
  // list item's own child is set as a block there).
  const line = `${from}${who}`;
  return `${link} <code>${escHtml(o.target)}</code>${acct}${line === "" ? "" : `<br><span class="act-from">${line}</span>`}`;
}

/** The live items, a signed plan's steps as one row (its case, the steps, when they end), an act's items one by one. */
function liveHtml(all: readonly LiveRow[], nowMs: number, actionName: (a: string) => string): string {
  const live = all.filter(inForce);
  const plans = new Map<string, { plan: LivePlan; rows: LiveRow[] }>();
  for (const l of live) {
    if (l.plan === undefined) continue;
    const g = plans.get(l.plan.plan_id) ?? { plan: l.plan, rows: [] };
    g.rows.push(l);
    plans.set(l.plan.plan_id, g);
  }
  const planRows = [...plans.values()].map(
    ({ plan, rows }) =>
      `<li class="live-plan"><a href="/defend/plans/${escHtml(plan.plan_id)}"><b>${escHtml(DEFEND_PAGE_WORDS.plan_live(plural(rows.length, "step")))}</b></a> <span class="muted">for</span> <a href="/c/${escHtml(plan.case_id)}#response">${plan.headline_html}</a><br>${planCountdown(rows, nowMs)}</li>`,
  );
  const actRows = live
    .filter((l) => l.plan === undefined)
    .map(
      (l) =>
        `<li>${actHead(l.act12, actionName(l.action), l.cls, l.origin, nowMs)}<br>${countdown(l.expires_ms, nowMs, l.ending)}${endingSoon(l.expires_ms, nowMs, l.ending) ? ` <a class="button" href="/defend/a/${escHtml(l.act12)}">Renew</a>` : ""}</li>`,
    );
  const none =
    live.length === 0
      ? `<p class="muted">${escHtml(all.some((row) => row.state === "unread" || row.state === undefined) ? ACT_STATE_WORDS.unread : DEFEND_PAGE_WORDS.in_force_none)}</p>`
      : "";
  const list = live.length === 0 ? "" : `<ul class="list">${[...planRows, ...actRows].join("")}</ul>`;
  return `${none}${list}`;
}

const utc = (ms: number): string => dateTimeWords(ms);

const TICK_FRESH_MS = 3_600_000;

/** The tile: the worst state first. Fixed words with numbers; nothing attacker-written. */
export function defendTile(
  s: DefendStatus,
  nowMs: number,
): { readonly state: DefendTileState; readonly words: string } {
  if (!s.on) return s.chosen === true ? { state: "chosen", words: CW.head } : { state: "off", words: "Off" };
  // Only a verified effect has a deadline for undo.
  const live = s.live.filter(inForce);
  if (live.some((l) => nowMs > l.expires_ms + REVERT_OVERDUE_MS))
    return { state: "revert_overdue", words: "Revert overdue" };
  if (s.paused !== null) return { state: "paused", words: "Paused" };
  const acts = s.live.some((row) => row.state === "unread" || row.state === undefined)
    ? DEFEND_PAGE_WORDS.count_unread
    : `${inForceWords(live)} in force`;
  // the newest run's reading of the verifier's tick, when it is within the hour the probe covers; an older one says
  // nothing about now, so the probe decides.
  if (s.tick_ms !== null && nowMs - s.tick_ms <= TICK_FRESH_MS) {
    const ago = Math.max(0, Math.round((nowMs - s.tick_ms) / 1000));
    return { state: "on", words: DEFEND_PAGE_WORDS.self_check(acts, ago) };
  }
  if (s.probed) return { state: "on", words: DEFEND_PAGE_WORDS.self_check(acts) };
  // Defend is still being deployed: no report is missing yet, so nothing is marked failed.
  const due = s.first_due_ms ?? null;
  if (due !== null && nowMs < due)
    return { state: "starting", words: DEFEND_PAGE_WORDS.first_due(clockDayWords(due, nowMs)) };
  return { state: "silent", words: DEFEND_PAGE_WORDS.silent };
}

// Whole minutes left, counted down as Now counts them (floor, at least one), so the two pages never differ by one.
function leftWords_(expiresMs: number, nowMs: number): string {
  const minutes = Math.max(1, Math.floor((expiresMs - nowMs) / 60_000));
  return minutes < 120 ? plural(minutes, "minute") : durationWords(minutes * 60);
}

const endingSoon = (expiresMs: number, nowMs: number, ending = false): boolean =>
  nowMs < expiresMs && (ending || expiresMs - nowMs <= ENDING_SOON_MS);

// A time of day in UTC, with the day only when it is not today: the same words Now and the case use.
function countdown(expiresMs: number, nowMs: number, ending = false): string {
  if (nowMs > expiresMs + REVERT_OVERDUE_MS) {
    return `<span class="bad">Revert overdue since ${escHtml(clockDayWords(expiresMs, nowMs))}</span>`;
  }
  if (nowMs >= expiresMs) return `<span class="warn">Ending now</span>`;
  const at = `at ${escHtml(clockDayWords(expiresMs, nowMs))}`;
  if (endingSoon(expiresMs, nowMs, ending)) {
    const min = Math.max(1, Math.floor((expiresMs - nowMs) / 60_000));
    return `<span class="warn" data-ending>Ends in ${min} min</span>, ${at}. Renew it to keep it in force.`;
  }
  return `Ends by itself in ${escHtml(leftWords_(expiresMs, nowMs))}, ${at}`;
}

function planCountdown(rows: readonly LiveRow[], nowMs: number): string {
  const e = blockEndsOf(rows.map((r) => r.expires_ms));
  if (e === null) return "";
  if (nowMs >= e.first_ms) return countdown(e.first_ms, nowMs);
  const first = rows.find((r) => r.expires_ms === e.first_ms);
  if (endingSoon(e.first_ms, nowMs, first?.ending)) return countdown(e.first_ms, nowMs, first?.ending);
  return escHtml(BLOCKS_WORDS.steps_end(e, leftWords_(e.first_ms, nowMs), nowMs));
}

export type PreviewRow = {
  /** The verifier's plan id; absent for the scanner's locked preview, which has none. */
  readonly plan_id?: string;
  readonly case_id: string;
  readonly title_html: string;
} & ({ readonly steps: number } | { readonly summary: string });

/** Defend locked: the plans read from the live record. */
export interface DefendAccess {
  readonly previews: readonly PreviewRow[] | null;
}

/** The plans Defend would have prepared, each linking to its case's response, never to a signature. */
export function previewList(previews: readonly PreviewRow[] | null): string {
  if (previews === null) return `<p class="muted">${escHtml(UNREAD_WORDS)}</p>`;
  if (previews.length === 0) return `<p class="muted">${escHtml(AW.no_previews)}</p>`;
  return `<p>${escHtml(AW.preview_lede)}</p><ul class="list" data-defend-previews>${previews
    .map(
      (r) =>
        `<li><a href="/c/${escHtml(r.case_id)}#response"><b>${r.title_html}</b></a> <span class="muted">${escHtml("summary" in r ? r.summary : AW.plan_line(r.steps))}</span></li>`,
    )
    .join("")}</ul>`;
}

/** the strip a page shows when the licence in the ledger does not include Defend. */
export const DEFEND_UNLICENSED = AW.unlicensed;

function headHtml(state: DefendTileState, words: string, extra = ""): string {
  const tone =
    state === "on"
      ? "tile-ok"
      : state === "silent"
        ? "tile-look"
        : state === "off" || state === "starting" || state === "chosen"
          ? ""
          : "tile-fail";
  return pageHeader(
    "Defend",
    `${extra}<p class="sub tile ${tone}" data-tile-state="${state}"><span class="tile-name">Defend</span> <b class="tile-state">${escHtml(words)}</b></p>`,
    "defend-head",
  );
}

export const DEFEND_OFF_WORDS = "Defend is off on this install. Nothing here can change your accounts or clusters.";

const CHOSEN_CARD = `<section class="card" data-defend-chosen><p>${escHtml(CW.chosen)} ${escHtml(CW.not_set_up)}</p><p>${escHtml(CW.next)}</p><p>${terminalCommand(["defend", "on"], OPERATOR_SESSION)}</p></section>`;

/** Explicit Defend state badge and numbered activation steps (1. Verify license -> 2. Deploy -> 3. Sign). */
export function defendStateStepsCard(state: DefendCanonicalState, readAt?: string | null, chosen = false): string {
  const W = DEFEND_ACTIVATION_WORDS;
  const label = DEFEND_STATE_LABELS[state];
  const tone =
    state === "protecting" || state === "ready_no_orders" ? "tile-ok" : state === "not_included" ? "" : "tile-look";
  const when = readAt == null || readAt === "" ? "" : ` <span class="muted">${escHtml(readAt)}</span>`;
  const tile = `<div class="sub tile ${tone}" data-defend-canonical-state="${state}"><span class="tile-name">${escHtml(W.state_heading)}</span> <b class="tile-state">${escHtml(label)}</b>${when}</div>`;
  if (state === "protecting" || state === "ready_no_orders" || state === "not_included") {
    return tile;
  }
  const copyBox = `<p class="copyrow">${commandBlock(W.command, OPERATOR_SESSION)}</p>`;
  const steps = `<ol class="list defend-steps" data-defend-steps><li><b>${escHtml(W.step1_title)}</b> — ${escHtml(W.step1_body)} <a href="/settings#licence">${escHtml(W.settings_link)}</a></li><li><b>${escHtml(W.step2_title)}</b> — ${escHtml(chosen ? CW.next : W.step2_body)}${copyBox}</li><li><b>${escHtml(W.step3_title)}</b> — ${escHtml(W.step3_body)}</li></ol>`;
  return `${tile}<section class="card" data-defend-activation><h2>${escHtml(W.steps_heading)}</h2>${steps}</section>`;
}

/** An immediate plan step uses the plan floor. A new single action also needs the critical floor. */
export function defendApprovalCard({ planFloor, manual, critical }: DefendApproval): string {
  const A = DEFEND_APPROVAL_WORDS;
  const passkey = (floor: KeyClass) => KEY_CLASS_WORDS[floor] ?? A.passkey_unknown;
  const step = (label: string, rule: StepApproval) =>
    `<li>${escHtml(label)} ${escHtml(A.approvers(rule.approvers, rule.holdSeconds))}</li>`;
  const items = [
    `<li>${escHtml(A.plan(passkey(planFloor)))} · <a href="/settings#people">${escHtml(A.passkey_link)}</a></li>`,
    step(A.manual(passkey(manual.floor)), manual),
    step(A.critical(passkey(critical.floor)), critical),
    `<li>${escHtml(A.email)} · <a href="/settings#alerts">${escHtml(A.email_link)}</a></li>`,
  ].join("");
  return `<section class="card" data-defend-approval-needs><h2>${escHtml(A.title)}</h2><ul>${items}</ul></section>`;
}

/** Settings already shows the plan link. Both pages use the public form, without any install identifier. */
export function defendSetupIntro(primary: boolean): string {
  const review = primary ? ' Already have a license? <a href="/settings#licence">Review your license</a>.' : "";
  return `<p>${escHtml(AW.setup_intro)}</p>
<p>${escHtml(AW.setup_approval)}</p>
<p class="defend-access"><a class="button${primary ? " primary" : ""}" href="${escHtml(DEFEND_ACCESS_URL)}" rel="noopener">Get a Defend license</a> <a href="${escHtml(DEFEND_DEMO_URL)}" rel="noopener">${escHtml(AW.demo)}</a></p>
<p class="muted">${escHtml(AW.setup_link_note)}${review}</p>`;
}

function activationCard(): string {
  return `<section class="card" data-defend-locked><h2>${escHtml(AW.title)}</h2>${defendSetupIntro(true)}</section>`;
}

/**
 * Any Defend page while Defend is not on: the page head, then the locked card (no Defend licence: the tile says
 * Locked once and the card says why), the waiting setup choice, or the one sentence that Defend is off.
 */
export function defendNotOnBody(locked: boolean, chosen = false): string {
  if (locked)
    return `${headHtml("off", AW.tile)}<nav class="owned" aria-label="Defend"><a href="/defend">Back to Defend</a><a href="/settings#defend">Defend settings</a></nav>${activationCard()}`;
  return chosen
    ? `${headHtml("chosen", CW.head)}${CHOSEN_CARD}`
    : `${headHtml("off", "Off")}<section class="card"><p>${escHtml(DEFEND_OFF_WORDS)}</p></section>`;
}

/** One signed action not run yet: what it is, then what it waits for now, in the words of that state alone. */
function pendingHtml(p: PendingRow, nowMs: number, actionName: (a: string) => string): string {
  const W = DEFEND_PAGE_WORDS;
  const lead =
    p.drill === true
      ? W.practice_name
      : p.intent === "revert"
        ? W.intent_revert
        : p.intent === "renew"
          ? W.intent_renew
          : "";
  const name = `${lead === "" ? "" : `${lead}: `}${actionName(p.action)}`;
  const until = clockDayWords(p.not_after_ms, nowMs);
  let state: string;
  if (p.state === "held" && p.held_until_ms !== undefined) {
    const at = clockDayWords(p.held_until_ms, nowMs);
    state =
      nowMs < p.held_until_ms
        ? W.waiting_held(at, durationWords(p.hold_s ?? Math.round((p.held_until_ms - nowMs) / 1000)))
        : W.waiting_held_over(at);
  } else if (p.state === "confirm") {
    state = p.path === "terminal" ? W.waiting_confirm_terminal(until) : W.waiting_confirm_mail(until);
  } else state = W.waiting_signed;
  return `${actHead(p.act12, name, "", p.origin, nowMs)}<br>${escHtml(state)}`;
}

/** Single actions that took effect in the last 30 days, apart from the response plans' own figures. */
function singlesCard(x: DefendStatus["singles"]): string {
  if (x === undefined) return "";
  const W = DEFEND_PAGE_WORDS;
  const body =
    x === null
      ? `<p class="muted">${escHtml(W.singles_unread)}</p>`
      : `<p>${escHtml(W.singles(x.n, x.median_s === null ? "" : durationWords(x.median_s), x.complete))}</p>`;
  return `<section class="card" id="single-acts"><h2>${escHtml(W.singles_title)}</h2>${body}</section>`;
}

const hhmm = (ms: number): string => `${new Date(ms).toISOString().slice(11, 16)} UTC`;
/** The time left to sign as the live script's tick writes it: "14 min 5 s left". */
function leftWords(byMs: number, nowMs: number): string {
  return timeLeftWords((byMs - nowMs) / 1000);
}

/**
 * The plans waiting for a signature. The live script (client-plan.ts) redraws `data-waiting-plans` from /live.json, so
 * a plan drafted after the page loaded appears without a reload; its ids say which plans the server drew.
 */
function waitingPlans(plans: readonly WaitingPlan[] | null | undefined, nowMs: number, canSign: boolean): string {
  if (plans === undefined) return "";
  if (plans === null) return `<p class="muted">${escHtml(UNREAD_WORDS)}</p>`;
  const rows = plans
    .map(
      (p, index) =>
        `<li class="waiting-plan"><div class="waiting-plan-main"><p class="waiting-plan-case"><a href="/c/${escHtml(p.case_id)}#response">${p.headline_html}</a></p><p class="muted">Response plan, ${escHtml(plural(p.steps, "step"))}. Sign by ${escHtml(hhmm(p.sign_by_ms))}, <time data-countdown="${escHtml(new Date(p.sign_by_ms).toISOString())}">${escHtml(leftWords(p.sign_by_ms, nowMs))}</time>.</p></div>${button(`/defend/plans/${p.plan_id}`, canSign ? SIGN_PATH_WORDS.review_and_sign : "View plan", canSign && index === 0 ? "primary" : "secondary")}</li>`,
    )
    .join("");
  return `<ul class="waiting-plans"${canSign ? "" : " data-view-only"} data-waiting-plans data-k="${escHtml(plans.map((p) => p.plan_id).join(","))}"${plans.length === 0 ? " hidden" : ""}>${rows}</ul>`;
}

/** Why Defend is paused, each cause in its own line, and the way to Resume. */
function pausedHtml(lines: readonly string[] | undefined): string {
  if (lines === undefined) return "";
  const said = lines.map((l) => `<p>${escHtml(l)}</p>`).join("");
  return `<div data-defend-paused>${said}${button("/settings#s-defend", DEFEND_WORDS.resume_link, "secondary")}</div>`;
}

function coverageHtml(s: DefendStatus, orders: OrdersStatus | null, licensed: boolean, state: DefendTileState): string {
  const W = DEFEND_PAGE_WORDS;
  const orderCount = orders?.in_force;
  const rehearsal = orders?.rehearsing ?? 0;
  const coverage =
    !licensed || !s.on || s.paused !== null || orderCount === 0
      ? W.coverage_off
      : orderCount === undefined || state !== "on"
        ? W.coverage_unread
        : W.coverage_scoped(plural(orderCount, "signed standing order"), rehearsal);
  const c = s.cases;
  const attack =
    c?.firstAttack == null
      ? ""
      : `<p class="defend-open-case"${attackLicence("active_attack")}><span class="muted">${escHtml(W.attack_count(plural(c.attacks, "attack")))}</span> <a href="/c/${escHtml(c.firstAttack)}#response">Open the case</a></p>`;
  const cases =
    c === undefined
      ? ""
      : c === null
        ? ` ${escHtml(W.cases_unread)}`
        : ` ${escHtml(W.cases_waiting(plural(c.open, "open case"), c.waiting))}`;
  const observed = (c?.attacks ?? 0) > 0 ? attackLicence("active_attack") : "";
  if (attack !== "") {
    return `<p class="defend-coverage">${escHtml(coverage)}${cases}</p>${attack}`;
  }
  return `<p class="defend-coverage"${observed}>${escHtml(coverage)}${cases}</p>`;
}

export function renderDefendStatus(
  s: DefendStatus,
  nowMs: number,
  actionName: (a: string) => string,
  licensed = true,
  orders: OrdersStatus | null = null,
  access: DefendAccess | null = null,
  verdictHtml = "",
  canSign = true,
): string {
  if (!s.on && !licensed) {
    const previews = access?.previews;
    const plans =
      previews === undefined || previews?.length === 0
        ? ""
        : `<section class="card"><h2>${escHtml(AW.previews_title)}</h2>${previewList(previews)}</section>`;
    return `${verdictHtml}${headHtml("off", AW.tile)}${activationCard()}${plans}`;
  }
  const tile = defendTile(s, nowMs);
  const canonical: DefendCanonicalState = !licensed
    ? "not_included"
    : !s.on
      ? "licensed_not_deployed"
      : (orders?.in_force ?? 0) > 0
        ? "protecting"
        : "ready_no_orders";
  // Protecting / ready is already said by the Defend tile above; the canonical card adds steps only for other states.
  const canonicalHtml =
    canonical === "protecting" || canonical === "ready_no_orders"
      ? ""
      : defendStateStepsCard(canonical, null, s.chosen);
  const strip = headHtml(
    tile.state,
    tile.words,
    `${canonicalHtml}${coverageHtml(s, orders, licensed, tile.state)}${pausedHtml(s.paused?.lines)}${s.pause_incomplete ? `<p class="muted">${escHtml(DEFEND_WORDS.pause_unread)}</p>` : ""}${s.paused?.until_ms != null ? `<p class="muted">Paused until ${escHtml(utc(s.paused.until_ms))}.</p>` : ""}${
      licensed
        ? ""
        : `<p class="warn" data-licence-strip>${escHtml(DEFEND_UNLICENSED)} <a href="/settings#licence">See your plan</a></p>`
    }`,
  );
  if (!s.on) {
    return `${verdictHtml}${strip}${s.chosen === true ? `<p data-defend-chosen>${escHtml(CW.chosen)} ${escHtml(CW.not_set_up)}</p>` : `<section class="card"><p>${escHtml(DEFEND_OFF_WORDS)}</p></section>`}${defendApprovalCard(s.approval)}`;
  }
  const live =
    s.live.length === 0
      ? `<p class="muted">${escHtml(DEFEND_PAGE_WORDS.in_force_none)}</p>`
      : liveHtml(s.live, nowMs, actionName);
  const other = notInForceHtml(s.live, nowMs, actionName);
  const plans = waitingPlans(s.plans, nowMs, canSign);
  const drawn = s.plans !== undefined && s.plans !== null && s.plans.length > 0;
  const pending =
    s.pending.length === 0
      ? ""
      : `<ul class="list">${s.pending.map((p) => `<li>${pendingHtml(p, nowMs, actionName)}</li>`).join("")}</ul>`;
  const nothing =
    s.plans === null || !s.pending_complete
      ? ""
      : `<p class="muted" data-waiting-none${drawn || pending !== "" ? " hidden" : ""}>${escHtml(DEFEND_PAGE_WORDS.waiting_none)}</p>`;
  const more = s.pending_complete
    ? ""
    : `<p class="muted">Only the newest actions were checked, so more may be waiting.</p>`;
  const budget =
    s.budget === null
      ? `<p class="muted">${escHtml(DEFEND_PAGE_WORDS.limit_unread)}</p>`
      : `<p>${escHtml(DEFEND_PAGE_WORDS.limit(Math.max(0, s.budget.cap - s.budget.used), s.budget.cap))}</p>`;
  const plansToday =
    s.plans_today === undefined
      ? ""
      : s.plans_today === null
        ? `<p class="muted">${escHtml(DEFEND_PAGE_WORDS.plans_limit_unread)}</p>`
        : `<p>${escHtml(DEFEND_PAGE_WORDS.plans_limit(s.plans_today.used, s.plans_today.cap))}</p>`;
  const actsToday =
    s.acts_today === undefined
      ? ""
      : s.acts_today === null
        ? `<p class="muted">${escHtml(DEFEND_PAGE_WORDS.acts_today_unread)}</p>`
        : `<p>${escHtml(DEFEND_PAGE_WORDS.acts_today(s.acts_today.n, s.acts_today.complete))}</p>`;
  const attackOpen = (s.cases?.attacks ?? 0) > 0;
  const orderCard = ordersCard(attackOpen && orders !== null ? { ...orders, can_issue: false } : orders, !drawn);
  return `${verdictHtml}${strip}<section class="card" id="waiting"${pending === "" ? "" : " data-pending"}><h2>Waiting</h2>${plans}${pending}${nothing}${more}</section><section class="card"><h2>In force</h2>${live}</section>${other === "" ? "" : `<section class="card">${other}</section>`}${orderCard}${defendApprovalCard(s.approval)}<section class="card defend-limit"><h2>${escHtml(DEFEND_PAGE_WORDS.limits_title)}</h2>${plansToday}${actsToday}${budget}</section>${drillsCard(s.drills, s.plans?.[0]?.plan_id ?? s.live.find((l) => l.plan !== undefined)?.plan?.plan_id ?? null)}${singlesCard(s.singles)}`;
}
