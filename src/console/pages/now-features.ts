import type { FoldState } from "../../authority/kernel/fold.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { Feature, LiveSnapshot } from "../model/cases.js";
import { PROACTIVE_WORDS } from "../words/proactive.js";
import { advisorFeatureTable, advisorSection, money, type ScannedFindings, unadoptedPackRows } from "./insights.js";

export { effectiveWatchState, quietHealthHtml, quietScopeCells } from "./quiet-scope.js";

const FEATURE_STATE = { off: "Off", partial: "Partly on", on: "On" } as const;

export function featureRow(x: Feature): string {
  const price =
    x.usd_month === null
      ? "no figure we can stand behind"
      : x.usd_month.low === x.usd_month.high
        ? `${money(x.usd_month.low)} a month`
        : `${money(x.usd_month.low)} to ${money(x.usd_month.high)} a month`;
  return `<li class="feature f-${x.state}" data-key="${escHtml(x.feature_id)}"><p class="f-top"><span class="pill f-state">${FEATURE_STATE[x.state]}</span><b>${escHtml(x.title)}</b><span class="price">${escHtml(price)}</span></p><p>${escHtml(x.adds)}</p><details class="f-more"><summary>Details</summary><p class="muted">${escHtml(x.how)} <span>Price: ${escHtml(x.price_basis)}.</span></p></details></li>`;
}

/** The optional features as one table, a line each; what each adds sits once, folded under it. */
function orderedFeatures(s: LiveSnapshot) {
  const order = { off: 0, partial: 1, on: 2 };
  return [...s.features].sort((a, b) => order[a.state] - order[b.state]);
}

export function featureTable(
  s: LiveSnapshot,
  board: DashboardInput | null = null,
  installed = false,
  findings?: ScannedFindings,
  fold?: FoldState | null,
  adopted?: readonly string[] | null,
): string {
  if (installed || s.features.length === 0) return advisorFeatureTable(s, board, installed, findings, fold, adopted);
  const price = (x: Feature): string =>
    x.usd_month === null
      ? "no figure we can stand behind"
      : `${money(x.usd_month.low)}${x.usd_month.low === x.usd_month.high ? "" : ` to ${money(x.usd_month.high)}`} a month`;
  const rows = orderedFeatures(s)
    .map(
      (x) =>
        `<tr data-key="${escHtml(x.feature_id)}"><th scope="row">${escHtml(x.title)}</th><td>${FEATURE_STATE[x.state]}</td><td>${escHtml(price(x))}</td></tr>`,
    )
    .join("");
  const packRows = unadoptedPackRows(board, adopted);
  const adds = orderedFeatures(s)
    .map((x) => `<li><b>${escHtml(x.title)}</b> ${escHtml(x.adds)}</li>`)
    .join("");
  return `<section class="now-sect more-sect" data-sect="features" id="features"><h2>Make Warden better</h2>${packRows.length === 0 ? "" : `<ol class="features">${packRows.join("")}</ol>`}<div class="scroll"><table class="feature-table"><thead><tr><th scope="col">Feature</th><th scope="col">State</th><th scope="col">Price</th></tr></thead><tbody>${rows}</tbody></table></div><details class="fold"><summary>What each feature adds</summary><ul>${adds}</ul></details></section>`;
}

export function featureSection(
  s: LiveSnapshot,
  all = false,
  board: DashboardInput | null = null,
  installed = false,
  findings?: ScannedFindings,
  fold?: FoldState | null,
  adopted?: readonly string[] | null,
): string {
  // No feature read yet is not "everything is on": each row is what the last full scan read, or Not checked.
  if (installed || s.features.length === 0) return advisorSection(s, board, installed, findings, fold, adopted);
  const rows = orderedFeatures(s);
  const shown = all ? rows : rows.filter((x) => x.state !== "on");
  const on = rows.length - rows.filter((x) => x.state !== "on").length;
  const packRows = unadoptedPackRows(board, adopted);
  const items = [...packRows, ...shown.map(featureRow)];
  const body =
    items.length === 0
      ? `<p class="empty-line">Everything Warden can use is on.</p>`
      : `<ol class="features">${items.join("")}</ol>`;
  const tail =
    all || on === 0 ? "" : `<p class="more"><a href="/install/reference/footprint#features">${on} already on</a></p>`;
  return `<section class="now-sect more-sect" data-sect="features" id="features"><h2>Make Warden better</h2><p class="muted">${escHtml(PROACTIVE_WORDS.see_more)}</p>${body}${tail}</section>`;
}
