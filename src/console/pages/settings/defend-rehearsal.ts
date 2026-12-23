import { authorityDraftForm } from "../../authority/draft-form.js";
import type { HistoryLine } from "../../model/creator-history.js";
import { renderCreatorHistory } from "./creator-history.js";
// Settings › Defend › Standing orders › Rehearsal report (6.2 "Rehearsal"). A report the console could not read in full
// offers no review: the keeper must see every row before the order acts.

import { createHash } from "node:crypto";
import { canon } from "../../../authority/kernel/canon.js";
import type { DefendOrderView } from "../../../authority/kernel/fold.js";
import { escHtml } from "../../../render/html-escape.js";
import { orderReviewedAt } from "../../../verifier/authority.js";
import type { HoldReason } from "../../../verifier/standing/firing.js";
import { rehearsalEnd, rehearsing } from "../../../verifier/standing/night-watch.js";
import { DEFEND_FORM_FIELD } from "../../authority/defend-forms.js";
import { CREATOR_HISTORY_WORDS, REHEARSAL_WORDS as W } from "../../words/settings.js";
import { HOLD_WORDS } from "../defend-orders.js";
import { timeWords } from "./row.js";

/** One `rehearsal_match` ledger entry of this order: what it would have done for one target. */
export interface RehearsalRow {
  readonly seq: number;
  /** When the verifier recorded it. */
  readonly at: string;
  readonly account: string;
  readonly event_id: string;
  readonly event_time: string;
  /** Why it would have held this target; null when it would have acted. */
  readonly would_hold: HoldReason | null;
}

export interface RehearsalReport {
  /** The targets it would have acted on. */
  readonly would_fire: number;
  /** The distinct events those were for. */
  readonly events: number;
  /** SHA-256 of the canonical rows, oldest first: what a review names. */
  readonly sha256: string;
}

const byAge = (a: RehearsalRow, b: RehearsalRow): number => a.seq - b.seq;

/** The report's numbers and hash, over its rows in ledger order. */
export function reportDigest(orderHash: string, rows: readonly RehearsalRow[]): RehearsalReport {
  const sorted = [...rows].sort(byAge);
  const fired = sorted.filter((r) => r.would_hold === null);
  const text = canon({
    order: orderHash,
    rows: sorted.map((r) => ({
      seq: r.seq,
      at: r.at,
      account: r.account,
      event_id: r.event_id,
      event_time: r.event_time,
      would_hold: r.would_hold,
    })),
  });
  return {
    would_fire: fired.length,
    events: new Set(fired.map((r) => `${r.account}:${r.event_id}`)).size,
    sha256: createHash("sha256").update(text, "utf8").digest("hex"),
  };
}

export interface RehearsalView {
  readonly order: DefendOrderView;
  readonly history?: readonly HistoryLine[];
  readonly rows: readonly RehearsalRow[];
  /** Whether the ledger walk reached back past the order's start. */
  readonly complete: boolean;
  readonly now_ms: number;
  /** A keeper's authority draft intent; null for a viewer. */
  readonly intent: string | null;
}

/**
 * Whether the verifier would treat this order as live once its rehearsal is over: its report opened since, or a
 * managed order signed to act at once (the verifier's own `rehearsing`, asked past every time it could name).
 */
export function reportOpened(o: DefendOrderView): boolean {
  return !rehearsing(o.order, o.effective_at, orderReviewedAt(o), Number.MAX_SAFE_INTEGER);
}

/** The name a person reads for an order: night watch's own name, or a managed order's template and version. */
export function orderName(o: DefendOrderView): string {
  return o.order.subtype === "managed" ? `${o.order.template.id} v${o.order.template.version}` : o.order.name;
}

const p = (text: string): string => `<p>${escHtml(text)}</p>`;

function table(rows: readonly RehearsalRow[], managed: boolean): string {
  const body = [...rows]
    .sort(byAge)
    .map((r) => {
      const hold = r.would_hold;
      const reason =
        managed && hold === "creator_usual"
          ? CREATOR_HISTORY_WORDS.seen
          : hold === null
            ? W.held
            : (HOLD_WORDS[hold] ?? W.held);
      return `<tr><td>${escHtml(timeWords(Date.parse(r.event_time)))}</td><td><code>${escHtml(r.event_id)}</code></td><td>${escHtml(r.account)}</td><td>${escHtml(r.would_hold === null ? W.would_act : W.would_hold(reason))}</td></tr>`;
    })
    .join("");
  return `<div class="scroll"><table class="rehearsal"><thead><tr><th>${escHtml(W.when)}</th><th>${escHtml(W.event)}</th><th>${escHtml(W.account)}</th><th>${escHtml(W.outcome)}</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

/** The page body. */
export function renderRehearsalReport(v: RehearsalView): string {
  const o = v.order;
  const end = rehearsalEnd(o.order, o.effective_at);
  const report = reportDigest(o.body_sha256, v.rows);
  const parts = [`<h1>${escHtml(W.title(orderName(o)))}</h1>`];
  parts.push(p(W.lede));
  parts.push(renderCreatorHistory(v.history ?? []));
  parts.push(p(v.now_ms < end ? W.rehearsing(timeWords(end)) : W.rehearsed(timeWords(end))));
  if (!v.complete)
    parts.push(
      p(W.partial),
      `<p><a href="/defend/orders/rehearsal/${escHtml(o.body_sha256)}">Retry the report</a> · <a href="/runbooks/R-defend-audit">Check the Defend ledger</a></p>`,
    );
  parts.push(p(W.counts(report.would_fire, report.events, v.rows.length)));
  parts.push(v.rows.length === 0 ? p(W.none) : table(v.rows, o.order.subtype === "managed"));
  if (reportOpened(o)) {
    parts.push(p(W.opened(timeWords(orderReviewedAt(o) ?? end))));
  } else if (v.now_ms >= end) {
    parts.push(p(W.not_live));
  }
  if (v.intent !== null && v.complete && v.now_ms >= end && !reportOpened(o)) {
    parts.push(
      authorityDraftForm(
        "defend.order_review",
        `<input type="hidden" name="intent" value="${escHtml(v.intent)}"><input type="hidden" name="${DEFEND_FORM_FIELD}" value="1"><input type="hidden" name="order" value="${escHtml(o.body_sha256)}"><input type="hidden" name="would_fire" value="${report.would_fire}"><input type="hidden" name="report_sha256" value="${report.sha256}">${p(W.read_lede)}<label for="rehearsal-note">${escHtml(W.why)}</label><input type="text" id="rehearsal-note" name="note" maxlength="200" required><button type="submit" class="primary">${escHtml(W.read)}</button>`,
        "policy-form",
      ),
    );
  }
  parts.push(`<p><a href="/settings#s-defend">${escHtml(W.back)}</a></p>`);
  return parts.join("");
}
