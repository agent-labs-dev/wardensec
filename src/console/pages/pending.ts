import { authorityDraftForm } from "../authority/draft-form.js";
import { emptyState, noticeBox, supportFold } from "../components.js";
import { readFailures } from "../words/read-failures.js";
// The Pending page, and the approve, veto and countermand buttons it shares with Needs you. The page never decides
// whether a button would be admitted: the kernel in every folder does.

import { canon } from "../../authority/kernel/canon.js";
import { FLOORS } from "../../authority/kernel/classes.js";
import type { DecisionView, FoldState, StanddownView } from "../../authority/kernel/fold.js";
import { policyRow } from "../../authority/kernel/policykeys.js";
import { soloWithdrawalUntil } from "../../authority/kernel/standdown.js";
import { sha256Hex } from "../../model/primitives.js";
import { escHtml } from "../../render/escape.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { kindLabel, LEDGER_WORDS } from "../words/ledger.js";
import { notInReleaseWords } from "../words/not-in-release.js";
import { settingHeadline } from "../words/settings.js";
import {
  appliesAtWords,
  cancelDeadline,
  classInWords,
  keeperName,
  ledgerUnread,
  page,
  readFold,
  sealWords,
  whenInWords,
} from "./ledger.js";
import { type JournalEntry, rowState } from "./settings/state.js";

/** A keeper by display name; one the roster names nothing for reads "a keeper", never its id. */
function byName(state: Parameters<typeof keeperName>[0], id: string): string {
  const name = keeperName(state, id);
  return name === id || name.trim() === "FK" ? "an approver" : name;
}

export interface Signing {
  readonly keeper: string;
  readonly intent: string;
  /** Target bodies by hash, each already checked against its hash. */
  readonly bodies: ReadonlyMap<string, string>;
}

export function isWaiting(d: DecisionView): boolean {
  return d.status === "pending" || d.status === "locked";
}

/** The kernel's approve rule as the page can see it: still collecting, and not a regenesis claim. */
export function mayApprove(d: DecisionView, keeper: string): boolean {
  return d.status === "pending" && d.active_ms === null && d.cls !== "special" && !d.counted.includes(keeper);
}

/** A veto must precede the effective time. A required notice starts the lock for any quorum. */
export function vetoTooLate(d: DecisionView, nowMs: number, printed = false): boolean {
  if (d.status !== "locked" || d.notice_held === true || d.effective_at === undefined) return false;
  if (d.notice_sent === false) return false;
  // The routes keep the exact end the kernel compares against; a page closes at the minute it prints, so its words
  // and its button change together.
  const end = printed ? (cancelDeadline(d.effective_at) as number) : d.effective_at;
  return nowMs >= end;
}

export function mayVeto(d: DecisionView, nowMs?: number): boolean {
  if (!isWaiting(d)) return false;
  if (nowMs !== undefined && vetoTooLate(d, nowMs, true)) return false;
  if (d.kind === "regenesis") return true;
  if (d.cls === "special") return false;
  return FLOORS.classes[d.cls].veto;
}

/** The fuse: how much of the lock has burnt, 0 to 1, or null when it is not locked. */
export function fuse(d: DecisionView, nowMs: number): number | null {
  if (d.status !== "locked" || d.active_ms === null || d.apply_at === undefined) return null;
  const span = d.apply_at - d.active_ms;
  if (span <= 0) return 1;
  return Math.min(1, Math.max(0, (nowMs - d.active_ms) / span));
}

function fuseBar(d: DecisionView, nowMs: number): string {
  const f = fuse(d, nowMs);
  if (f === null) return "";
  const pct = Math.round(f * 100);
  return `<progress class="fuse" max="100" value="${pct}" aria-label="Lock burnt ${pct} percent"></progress>`;
}

function refFields(seq: number | null, body: string, sha: string): string {
  return canon({ ref: { seq: seq ?? 0, body_sha256: sha }, ref_body_c14n: body });
}

interface Button {
  readonly kind: "approve" | "veto" | "countermand" | "withdraw";
  readonly cls: string;
  readonly label: string;
  readonly primary: boolean;
  readonly prompt: string;
}

function form(b: Button, signing: Signing, seq: number | null, sha: string): string {
  const body = signing.bodies.get(sha);
  if (body === undefined) return "";
  const id = `${b.kind}-${sha.slice(0, 16)}`;
  return authorityDraftForm(
    b.kind,
    `<input type="hidden" name="intent" value="${escHtml(signing.intent)}"><input type="hidden" name="class" value="${escHtml(b.cls)}"><input type="hidden" name="fields" value="${escHtml(refFields(seq, body, sha))}"><label for="${id}">${escHtml(b.prompt)}</label><input type="text" id="${id}" name="note" maxlength="200" required><button type="submit"${b.primary ? ' class="primary"' : ""}>${escHtml(b.label)}</button>`,
  );
}

/** The way to stop one waiting decision: its author cancels it, another approver vetoes it; null when neither may. */
export function stopButton(d: DecisionView, signing: Signing, nowMs?: number): string | null {
  if (d.author === signing.keeper && isWaiting(d) && (nowMs === undefined || !vetoTooLate(d, nowMs, true)))
    return form(
      { kind: "withdraw", cls: "restraint", label: "Cancel", primary: false, prompt: "Why you cancel it" },
      signing,
      d.seq,
      d.body_sha256,
    );
  if (!mayVeto(d, nowMs)) return null;
  const cls = d.kind === "regenesis" ? "restraint" : "standdown";
  return form(
    { kind: "veto", cls, label: "Veto", primary: false, prompt: "Why you veto" },
    signing,
    d.seq,
    d.body_sha256,
  );
}

/** The approve and veto buttons for one waiting decision, for this keeper; empty when there are none. */
export function decisionButtons(d: DecisionView, signing: Signing | null, nowMs?: number): string {
  if (signing === null) return "";
  const out: string[] = [];
  // a decision of a kind nothing at launch acts on is never approved from here (the draft route refuses it too); Veto
  // stays, since it is the way out.
  if (mayApprove(d, signing.keeper) && notInReleaseWords(d.kind) === null) {
    out.push(
      form(
        { kind: "approve", cls: d.cls, label: "Approve", primary: true, prompt: "Why you approve" },
        signing,
        d.seq,
        d.body_sha256,
      ),
    );
  }
  const stop = stopButton(d, signing, nowMs);
  if (stop !== null) out.push(stop);
  const html = out.join("");
  if (html === "" && out.length > 0) {
    return `<p>${readFailures.decision("incomplete")}</p>`;
  }
  return html;
}

export function countermandButton(state: FoldState, s: StanddownView, signing: Signing | null): string {
  if (signing === null || !s.countermandable || s.countermanded_at !== null) return "";
  const seq = state.decisions.find((d) => d.body_sha256 === s.body_sha256)?.seq ?? null;
  const html = form(
    { kind: "countermand", cls: "countermand", label: "Countermand", primary: true, prompt: "Why you countermand" },
    signing,
    seq,
    s.body_sha256,
  );
  return html === "" ? `<p>${readFailures.standDown("incomplete")}</p>` : html;
}

/** The end of the lock, the last time a veto counts, or null once it has passed. */
function vetoBefore(d: DecisionView, nowMs: number): string | null {
  const ends = cancelDeadline(d.effective_at);
  return ends === null || vetoTooLate(d, nowMs, true) ? null : whenInWords(ends);
}

export function waitingItem(state: FoldState, d: DecisionView, nowMs: number, signing: Signing | null): string {
  const stands =
    d.status === "pending"
      ? `Pending: ${d.counted.length} of ${d.need} approvers.`
      : d.notice_sent === false
        ? LEDGER_WORDS.waiting_notice
        : LEDGER_WORDS.waiting_locked(appliesAtWords(d.apply_at), vetoBefore(d, nowMs), d.notice_held === true);
  return `<li class="waiting"><p>${escHtml(kindLabel(d.kind, true))} by ${escHtml(byName(state, d.author))}. ${escHtml(classInWords(d.cls))}</p><p>Check words <span class="mono">${escHtml(sealWords(d.body_sha256))}</span>. ${escHtml(stands)}</p>${fuseBar(d, nowMs)}${decisionButtons(d, signing, nowMs)}</li>`;
}

function pendingScopes(state: FoldState, now_ms: number, journal: readonly JournalEntry[] | null): string {
  if (state.degraded !== null) return "";
  return Object.keys(state.policy_changes)
    .flatMap((key) => {
      if (!key.startsWith("scope.")) return [];
      const row = policyRow(key);
      if (!row) return [];
      const { provenance, status } = rowState(row, { state, now_ms, journal, pendingKeys: new Map() });
      if (provenance.kind !== "signed" || status.kind === "applied") return [];
      const name = provenance.by.trim();
      const initial =
        provenance.body_sha256 != null &&
        (provenance.body_sha256 === state.install?.genesis_body_sha256 ||
          state.decisions.some((d) => d.kind === "genesis" && d.body_sha256 === provenance.body_sha256));
      const signer =
        name && name !== "FK" ? `Signed by ${escHtml(name)}` : initial ? "Initial setup" : "Signed by an approver";
      const why =
        status.kind === "could_not_apply"
          ? LEDGER_WORDS.parameter_refusal(status.refusal, { codeInDetails: true })
          : status.kind === "attempt_unknown"
            ? LEDGER_WORDS.pending_attempt
            : status.kind === "waits_gate"
              ? LEDGER_WORDS.pending_journal
              : LEDGER_WORDS.pending_apply;
      const details =
        status.kind === "could_not_apply"
          ? `<details><summary>Support details</summary><code>${escHtml(status.refusal)}</code></details>`
          : "";
      return [
        `<li><a href="/ledger/value/${escHtml(key)}">${escHtml(settingHeadline(key))}</a> · ${signer} at ${escHtml(whenInWords(provenance.on_ms))}. ${escHtml(why)} <a href="/settings/change/${escHtml(key)}">Review setting</a>${details}</li>`,
      ];
    })
    .join("");
}

function reversibleStops(state: FoldState, nowMs: number) {
  return state.standdowns.flatMap((s) => {
    const until = soloWithdrawalUntil(s);
    return until === null || nowMs < s.lm || nowMs >= until ? [] : [{ s, until }];
  });
}

export function pendingBody(
  state: FoldState,
  nowMs: number,
  signing: Signing | null,
  journal: readonly JournalEntry[] | null = null,
): string {
  const scopes = pendingScopes(state, nowMs, journal);
  const waiting = state.decisions.filter(isWaiting);
  const stops = reversibleStops(state, nowMs)
    .flatMap(({ s, until }) => {
      if (signing === null || s.author !== signing.keeper) return [];
      const d = state.decisions.find((x) => x.body_sha256 === s.body_sha256);
      if (d?.status !== "applied") return [];
      const cancel = form(
        { kind: "withdraw", cls: "restraint", label: "Cancel", primary: false, prompt: "Why you cancel it" },
        signing,
        d.seq,
        s.body_sha256,
      );
      const subject = s.kind === "defend.pause" ? "You paused Defend" : "You ended a standing order";
      return [
        `<li class="waiting"><p>${subject}. You can cancel before ${escHtml(whenInWords(until))}.</p><p>Check words <span class="mono">${escHtml(sealWords(s.body_sha256))}</span></p>${cancel || readFailures.decision("incomplete")}</li>`,
      ];
    })
    .join("");
  const degraded =
    state.degraded === null
      ? ""
      : `${noticeBox({
          tone: "warn",
          messageHtml: readFailures.ledgerPartial("incomplete"),
          next: { href: "/install#health", label: "Check Health" },
        })}${supportFold({ summary: "For support", code: state.degraded })}`;
  if (waiting.length === 0 && !stops && !scopes && !degraded) {
    return `<h1>Pending</h1>${degraded}${emptyState({
      what: "Nothing is waiting. Signed changes awaiting another approver or a waiting period appear here until they take effect.",
      next: { href: "/needs", label: "Open Needs you" },
      secondary: { href: "/ledger", label: "View Ledger" },
    })}`;
  }
  return `<h1>Pending</h1>${degraded}<ul class="waiting">${scopes}${stops}${waiting.map((d) => waitingItem(state, d, nowMs, signing)).join("")}</ul>`;
}

/**
 * The buttons' context for this request: only for an operator who is a keeper, with each named target's body read and
 * checked against its hash.
 */
export async function signingFor(
  ctx: RequestContext,
  state: FoldState,
  targets: readonly string[],
): Promise<Signing | null> {
  const a = ctx.deps.authority;
  if (a === undefined || ctx.role === "viewer" || state.status !== "folded" || state.degraded !== null) return null;
  const keeper = a.keeperOf(ctx.identity, state);
  if (keeper === null) return null;
  const bodies = new Map<string, string>();
  if (a.body !== undefined) {
    for (const sha of new Set(targets)) {
      let text: string | null = null;
      try {
        text = await a.body(sha);
      } catch {
        text = null;
      }
      if (text !== null && sha256Hex(text) === sha) bodies.set(sha, text);
    }
  }
  const intent = ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime());
  return { keeper, intent, bodies };
}

async function pendingRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Pending");
  const signing = await signingFor(ctx, state, [
    ...state.decisions.filter(isWaiting).map((d) => d.body_sha256),
    ...reversibleStops(state, ctx.now.getTime()).map(({ s }) => s.body_sha256),
  ]);
  const journal = Object.keys(state.policy_changes).some((key) => key.startsWith("scope."))
    ? await ctx.deps.gateJournal?.().catch(() => null)
    : null;
  return page(ctx, 200, "Pending", pendingBody(state, ctx.now.getTime(), signing, journal), "pending");
}

export const PENDING_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/pending$/, template: "/pending", role: "viewer", handle: pendingRoute },
];
