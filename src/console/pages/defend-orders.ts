// Standing orders in the console (3.20; Amendments 03 and 04: every setting is a console form signed with a passkey,
// and the console never writes to AWS or Kubernetes). The one order this kernel judges is the night watch, issued from
// Settings › Defend (pages/settings/defend.ts); this page lists the orders and each firing that waited for a person.

import { escHtml } from "../../render/dashboard.js";
import { DEFAULT_LIMITS } from "../../verifier/judge/limits.js";
import type { HoldReason } from "../../verifier/standing/firing.js";
import { sharedOrderLimit } from "../words/orders.js";
import { ORDERS_CARD_WORDS } from "../words/proactive.js";
import { CREATOR_HISTORY_WORDS, MANAGED_HOLD_WORDS, NIGHT_WATCH_HOLD_WORDS } from "../words/settings.js";
import { isoDateTimeWords } from "../words/when.js";
import { templatesList } from "./settings/defend-templates.js";

/** where a standing order starts: Settings › Defend's night watch form (pages/settings/defend.ts). */
export const NIGHT_WATCH_START = "/settings#defend-order-issue";

const HOLD_WORDS: Readonly<Record<HoldReason, string>> = {
  not_in_may_contain: "the target is a role or a workload's user this order does not name",
  crown_jewel_account: "the account holds crown jewels",
  management_account: "the event is in the management account",
  node_may_be_reclaimed: "the plan may lose the node",
  partial: "the plan could act only in part",
  class_below_judge: "the firing needs a higher class than the order's",
  known_bad_not_reproved: "a list entry alone never acts",
  inventory_unavailable: "an address lookup failed",
  coverage_incomplete: "the latest full scan did not cover every region of this account",
  budget: "a standing order limit was reached",
  store_failed: "once-only could not be recorded",
  ...NIGHT_WATCH_HOLD_WORDS,
  ...MANAGED_HOLD_WORDS,
};

const e = escHtml;

export interface OrdersListView {
  readonly orders: readonly {
    readonly id: string;
    readonly active_hash?: string;
    readonly seq?: number | null;
    readonly status: string;
  }[];
  readonly held: readonly { readonly seq: number; readonly at: string; readonly event_id: string }[];
  readonly held_complete: boolean;
  readonly can_issue: boolean;
  readonly issue_reason?: string | null;
}

export function renderOrdersList(v: OrdersListView): string {
  const orders =
    v.orders.length === 0
      ? `<p class="muted">No standing order.</p>`
      : `<ul>${v.orders
          .map((o) => {
            const id = `<code>${e(o.id)}</code>`;
            const record = o.seq == null ? id : `<a href="/ledger/${o.seq}">${id}</a>`;
            const report = o.active_hash
              ? ` <a href="/defend/orders/rehearsal/${e(o.active_hash)}">Rehearsal report</a>`
              : "";
            const end =
              o.active_hash && v.can_issue ? ` <a href="/settings#defend-order-end-${e(o.id)}">End order</a>` : "";
            return `<li>Order ${record} · ${e(o.status)}${report}${end}</li>`;
          })
          .join("")}</ul>`;
  const held =
    v.held.length === 0
      ? `<p class="muted">Nothing waited for a person.</p>`
      : `<ul>${v.held.map((h) => `<li><a href="/defend/held/${h.seq}">Waited at ${e(h.at)}</a> (event ${e(h.event_id)})</li>`).join("")}</ul>`;
  return `<div class="page-title"><h1>Standing orders</h1><p>${e(sharedOrderLimit(DEFAULT_LIMITS.all_firings_per_hour))}</p></div><section class="card orders">${orders}${
    v.can_issue
      ? `<p><a class="button" href="${NIGHT_WATCH_START}">${escHtml(ORDERS_CARD_WORDS.create)}</a></p>`
      : v.issue_reason
        ? `<p class="muted">${e(v.issue_reason)}</p>`
        : ""
  }</section><section class="card">${templatesList(undefined, "h2")}</section><section class="card"><h2>When an order waited for a person</h2>${held}${v.held_complete ? "" : `<p class="muted">Older entries were not read. The activity list is incomplete. Review Ledger for earlier actions.</p>`}</section>`;
}

export interface HeldView {
  readonly seq: number;
  readonly order_name: string | null;
  readonly order_hash: string;
  readonly at: string;
  readonly event: {
    readonly account: string;
    readonly region: string;
    readonly event_id: string;
    readonly event_time: string;
  };
  readonly reason: HoldReason | null;
  readonly history_seen?: boolean;
  /** Where to contain it: the case's response plan, else the finding's Contain panel; null when neither is known. */
  readonly next: { readonly href: string; readonly label: string } | null;
}

export function holdReasonOf(v: unknown): HoldReason | null {
  return typeof v === "string" && Object.hasOwn(HOLD_WORDS, v) ? (v as HoldReason) : null;
}

export function renderHeldFiring(v: HeldView): string {
  const reason =
    v.reason === null
      ? "an approver must decide"
      : v.reason === "creator_usual" && v.history_seen === true
        ? CREATOR_HISTORY_WORDS.seen
        : HOLD_WORDS[v.reason];
  const next =
    v.next === null
      ? `<p>To contain it, open the finding the event belongs to and sign its plan; nothing acts without a signature.</p><p><a class="button" href="/findings">Open the findings</a></p>`
      : `<p>Nothing acts without a signature. Contain it from here:</p><p><a class="button primary" href="${e(v.next.href)}">${e(v.next.label)}</a></p>`;
  return `<div class="page-title"><h1>An order waited for a person</h1></div><section class="card held">
<p>Order ${e(v.order_name ?? v.order_hash.slice(0, 12))} matched event ${e(v.event.event_id)} at ${e(isoDateTimeWords(v.event.event_time))}. It waited because ${e(reason)}.</p>
<p>Account ${e(v.event.account)}, region ${e(v.event.region)}, recorded ${e(isoDateTimeWords(v.at))}.</p>
${next}</section>`;
}

export { HOLD_WORDS };
