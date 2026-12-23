import type { FoldState } from "../../authority/kernel/fold.js";
import { inventoryPriceBasis } from "../../footprint/list-prices.js";
import type { InstallInventory } from "../../footprint/record.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { detailWords } from "../../state/optional-details.js";
import { type AdvisorRow, advise, boardFeatureStates } from "../home/advisor.js";
import { fixedWords, homeCosts, money, monthWords, spendWords } from "../home/costs.js";
import { discloseSentences } from "../html.js";
import { modelPreview } from "../words/agents.js";

export type ScannedFindings = Parameters<typeof boardFeatureStates>[1];

import type { Feature, LiveSnapshot } from "../model/cases.js";
import { quotedHtml } from "../model/cases.js";
import { PROACTIVE_WORDS } from "../words/proactive.js";
import { findingPath } from "./findings.js";

// ---- what Warden costs ----

/** Now's cost card, from the one cost function Footprint uses. */
export function costsSection(
  s: LiveSnapshot | null,
  inventory: InstallInventory["totals"] | null,
  installed = false,
): string {
  const c = homeCosts({
    inventory,
    footprint: s?.footprint ?? null,
    installed,
  });
  const head =
    !s?.label && c.total !== null
      ? `<p class="money" data-tour="cost"><b>${escHtml(money(c.total))}</b><span> a month, estimated</span></p>`
      : c.fixed !== null
        ? `<p class="money" data-tour="cost"><b>${escHtml(money(c.fixed.usd))}</b><span> a month for the install${installed || c.month !== null ? "" : "; no AI estimate yet"}</span></p>`
        : `<p class="money"><span>No estimate yet</span></p>`;
  const fixed = c.fixed === null ? PROACTIVE_WORDS.costs_unpriced : fixedWords(c.fixed);
  const basis =
    inventory === null
      ? installed
        ? (s?.footprint.usage_note ?? null)
        : (s?.footprint.price_source ?? null)
      : inventoryPriceBasis(inventory.usd_month_usage_note);
  const month = c.month === null ? PROACTIVE_WORDS.costs_ai_no_month : monthWords(c.month);
  const spend =
    s === null || installed ? "" : `<p>${escHtml(spendWords(s.footprint.models))}${modelPreview(s.label)}</p>`;
  const basisHtml =
    c.fixed === null || basis === null ? "" : discloseSentences(basis, "Pricing assumptions", { className: "muted" });
  return `<section class="now-sect costs" id="costs"><h2>What Warden costs</h2><div class="cost-head">${head}${basisHtml}<p>${escHtml(fixed)}</p>${installed ? "" : `<p>${escHtml(month)}${modelPreview(s?.label)}</p>`}</div>${spend}<p class="more"><a href="/install#footprint">Every line on Footprint</a></p></section>`;
}

// ---- make Warden better ----

const STATE_WORDS = { off: "Off", partial: "Partly on", unknown: "Not checked", on: "On" } as const;

function advisorRow(r: AdvisorRow, unchecked: boolean): string {
  const path = r.finding === undefined ? null : findingPath(r.finding.fid);
  const said =
    r.finding === undefined || path === null
      ? ""
      : `<p class="muted">${escHtml(r.state === "off" ? PROACTIVE_WORDS.feature_finding : PROACTIVE_WORDS.feature_fact)}: <a href="${escHtml(path)}">${escHtml(r.finding.title)}</a></p>`;
  const basis = `<p class="muted" data-basis>${escHtml(r.basis)}</p>`;
  const status = unchecked ? "" : `<span class="pill f-state">${STATE_WORDS[r.state]}</span>`;
  return `<li class="feature f-${r.state}" data-key="${escHtml(r.id)}"><p class="f-top">${status}<b>${escHtml(r.title)}</b> · ${escHtml(r.price)}</p><details class="f-more"><summary>${PROACTIVE_WORDS.feature_enable}</summary><p>${escHtml(r.adds)}</p>${said}${basis}<p class="muted">${escHtml(r.enable)}</p></details></li>`;
}

export function unadoptedPackRows(board: DashboardInput | null, adopted?: readonly string[] | null): string[] {
  const rows: string[] = board?.extras_unread
    ? [`<li>${escHtml(PROACTIVE_WORDS.pack_inputs_unread(detailWords(board.extras_reason ?? "read failed")))}</li>`]
    : [];
  if (board?.pack_inputs === undefined) return rows;
  const active = new Set(adopted ?? ["core"]);
  for (const row of board.pack_inputs) {
    if (row.pack === "crypto-signing" && row.kind === "kms.key" && row.observed > 0 && !active.has(row.pack)) {
      if (adopted === null) {
        rows.push(`<li data-key="pack-crypto-signing">${escHtml(PROACTIVE_WORDS.pack_adoption_unread)}</li>`);
        continue;
      }
      const text = PROACTIVE_WORDS.pack_signing_keys_gap(row.observed);
      rows.push(
        `<li class="feature f-off" data-key="pack-crypto-signing"><p class="f-top"><span class="pill f-state">Off</span><b>${escHtml(PROACTIVE_WORDS.pack_signing_keys_title)}</b></p><p>${escHtml(text)} <a href="/rules">${escHtml(PROACTIVE_WORDS.pack_signing_keys_link)}</a></p></li>`,
      );
    }
  }
  return rows;
}

export function homePackSection(board: DashboardInput | null, adopted?: readonly string[] | null): string {
  const rows = unadoptedPackRows(board, adopted);
  return rows.length === 0
    ? ""
    : `<section class="now-sect more-sect" data-sect="pack-inputs" id="pack-inputs"><h2>Make Warden better</h2><ol class="features">${rows.join("")}</ol></section>`;
}

function observedFeaturePrice(f: Feature, catalog: readonly AdvisorRow[]): string {
  if (f.usd_month !== null) {
    return `${money(f.usd_month.low)}${f.usd_month.low === f.usd_month.high ? "" : ` to ${money(f.usd_month.high)}`} a month`;
  }
  if (f.price_basis !== "") return f.price_basis;
  const fallbackId = f.feature_id.startsWith("eks-audit-") ? "eks-audit" : f.feature_id;
  return catalog.find((x) => x.id === fallbackId)?.price ?? "Included with AWS service pricing.";
}

export function featureStateCounts(rows: readonly Pick<AdvisorRow, "state">[]) {
  const counts = { on: 0, partial: 0, off: 0, unknown: 0 };
  for (const { state } of rows) counts[state]++;
  return counts;
}

function advisorPlan(
  s: LiveSnapshot | null,
  board: DashboardInput | null,
  installed: boolean,
  findings?: ScannedFindings,
  fold?: FoldState | null,
) {
  const scanned = boardFeatureStates(board, findings, fold);
  const settings = s?.features ?? [];
  const observed = installed
    ? settings.filter((f) => f.feature_id === "org-trail" || f.feature_id.startsWith("eks-audit-"))
    : [];
  const clusterReads = observed.filter((f) => f.feature_id.startsWith("eks-audit-")).length;
  const clusterTotal = board?.coverage.clusters[1] ?? 0;
  const missing =
    clusterTotal > clusterReads && clusterReads > 0
      ? `<p>${PROACTIVE_WORDS.clusterAuditUnread(clusterTotal - clusterReads)}</p>`
      : "";
  const catalog = advise(settings, scanned, installed);
  const rows = catalog.filter(
    (r) =>
      !(r.id === "org-trail" && observed.some((f) => f.feature_id === r.id)) &&
      !(r.id === "eks-audit" && clusterReads > 0),
  );
  const open = rows.filter((r) => r.state !== "on");
  const on = rows.length - open.length;
  const counts = featureStateCounts([...observed, ...rows]);
  const unchecked = counts.unknown > 0;
  const decided = counts.on + counts.partial + counts.off > 0;
  const lead = unchecked
    ? `<p class="muted">${escHtml(decided ? PROACTIVE_WORDS.features_from_scan : PROACTIVE_WORDS.features_unchecked)}</p>`
    : "";
  const guidance = open.some((r) => r.state === "off" || r.state === "partial")
    ? `<p class="muted">${escHtml(PROACTIVE_WORDS.see_more)}</p>`
    : "";
  return { observed, missing, catalog, rows, open, on, lead, guidance };
}

export function advisorSection(
  s: LiveSnapshot | null,
  board: DashboardInput | null = null,
  installed = false,
  findings?: ScannedFindings,
  fold?: FoldState | null,
  adopted?: readonly string[] | null,
): string {
  const { observed, missing, open, on, lead, guidance } = advisorPlan(s, board, installed, findings, fold);
  const readRows = observed.map(
    (f) =>
      `<li class="feature f-${f.state}"><p class="f-top"><span class="pill f-state">${STATE_WORDS[f.state]}</span><b>${quotedHtml(f.title)}</b></p><p>${escHtml(f.adds)}</p>${f.how === "" ? "" : `<p>${escHtml(f.how)}</p>`}</li>`,
  );
  const packRows = unadoptedPackRows(board, adopted);
  const allUnchecked =
    packRows.length === 0 &&
    readRows.length === 0 &&
    on === 0 &&
    open.length > 0 &&
    open.every((r) => r.state === "unknown");
  const entries = [...packRows, ...readRows, ...open.map((row) => advisorRow(row, allUnchecked))];
  const body =
    entries.length === 0
      ? `<p class="empty-line">Every feature Warden can use is on.</p>`
      : `<ol class="features">${entries.join("")}</ol>`;
  const tail = on === 0 ? "" : `<p class="more muted">${on} already on.</p>`;
  return `<section class="now-sect more-sect" data-sect="features" id="features"><h2>Make Warden better</h2>${lead}${missing}${body}${tail}${guidance}</section>`;
}

/** Optional features as one table for installed consoles or when no live feature list was read. */
export function advisorFeatureTable(
  s: LiveSnapshot | null,
  board: DashboardInput | null = null,
  installed = false,
  findings?: ScannedFindings,
  fold?: FoldState | null,
  adopted?: readonly string[] | null,
): string {
  const { observed, missing, catalog, rows, lead, guidance } = advisorPlan(s, board, installed, findings, fold);
  const packRows = unadoptedPackRows(board, adopted);
  const tableRows = [
    ...observed.map(
      (f) =>
        `<tr data-key="${escHtml(f.feature_id)}"><th scope="row">${quotedHtml(f.title)}</th><td>${STATE_WORDS[f.state]}</td><td>${escHtml(observedFeaturePrice(f, catalog))}</td></tr>`,
    ),
    ...rows.map(
      (r) =>
        `<tr data-key="${escHtml(r.id)}"><th scope="row">${escHtml(r.title)}</th><td>${STATE_WORDS[r.state]}</td><td>${escHtml(r.price)}</td></tr>`,
    ),
  ].join("");
  const adds = [
    ...observed.map(
      (f) => `<li><b>${quotedHtml(f.title)}</b> ${escHtml(f.adds)}${f.how === "" ? "" : ` ${escHtml(f.how)}`}</li>`,
    ),
    ...rows.map((r) => {
      const path = r.finding === undefined ? null : findingPath(r.finding.fid);
      const said =
        r.finding === undefined || path === null
          ? ""
          : ` ${escHtml(r.state === "off" ? PROACTIVE_WORDS.feature_finding : PROACTIVE_WORDS.feature_fact)}: <a href="${escHtml(path)}">${escHtml(r.finding.title)}</a>.`;
      return `<li><b>${escHtml(r.title)}</b> ${escHtml(r.adds)}${said} <span class="muted" data-basis>${escHtml(r.basis)}</span> ${escHtml(r.enable)}</li>`;
    }),
  ].join("");
  return `<section class="now-sect more-sect" data-sect="features" id="features"><h2>Make Warden better</h2>${lead}${missing}${packRows.length === 0 ? "" : `<ol class="features">${packRows.join("")}</ol>`}<div class="scroll"><table class="feature-table"><thead><tr><th scope="col">Feature</th><th scope="col">State</th><th scope="col">Price</th></tr></thead><tbody>${tableRows}</tbody></table></div><details class="fold"><summary>What each feature adds</summary><ul>${adds}</ul></details>${guidance}</section>`;
}

export { advise, boardFeatureStates, fixedWords, homeCosts, money, monthWords, spendWords };
