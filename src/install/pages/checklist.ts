import { type CheckResult, type RowId, recheckSeconds } from "../checks/types.js";
import { type ResponderSettings, SATISFIED } from "../context.js";
import { INSTALL_ROWS } from "../contract.js";
import { FIX_LABELS, linkLabel, PAGE, ROWS, STATUS_LABELS } from "../copy.js";
import type { EstateView } from "../estate.js";
import { linkAllowed } from "../links.js";
import { renderEstate } from "./estate.js";
import { escapeHtml, renderShell } from "./layout.js";

// The checklist page: a header naming the address, the account and how much is done; then one card per row with what it
// is for, what was observed, the evidence, and the fix with its one link and anything to copy.

export interface ChecklistView {
  settings: ResponderSettings;
  viewerEmail: string;
  results: readonly CheckResult[];
  openDays: number;
  onlyFinish: boolean;
  // What the estate screen found, rendered before any row (installer-v3 screen 1). null when the assembly itself could
  // not run: the page then shows the rows alone rather than an empty screen that reads like an empty estate.
  estate: EstateView | null;
}

export interface RenderedChecklist {
  html: string;
  // Seconds until the page reloads itself, or null when no row is waiting.
  refresh: number | null;
  withheldLinks: RowId[];
}

// One outbound link, or the sentence that says a link was withheld.
function renderLink(url: string, settings: ResponderSettings, id: RowId, withheld: RowId[]): string {
  if (!linkAllowed(url, settings.consoleHostname)) {
    withheld.push(id);
    return `<p class="meta">${escapeHtml(PAGE.linkRefused)}</p>`;
  }
  const label = linkLabel(url, settings.consoleHostname);
  return `<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`;
}

function renderRow(
  result: CheckResult,
  byId: ReadonlyMap<RowId, CheckResult>,
  settings: ResponderSettings,
  withheld: RowId[],
): string {
  const copy = ROWS[result.id];
  const meta = INSTALL_ROWS.find((row) => row.id === result.id);
  const unmet = (meta?.needs ?? []).filter((need) => {
    const dependency = byId.get(need);
    return dependency !== undefined && !SATISFIED.has(dependency.status);
  });
  const needsFirst =
    !SATISFIED.has(result.status) && unmet.length > 0
      ? `<p class="meta">${escapeHtml(PAGE.needsFirst(unmet.map((need) => ROWS[need].title)))}</p>`
      : "";
  const evidence =
    result.evidence.length === 0
      ? ""
      : `<dl>${result.evidence
          .map((e) => {
            const link = e.link === undefined ? "" : ` ${renderLink(e.link, settings, result.id, withheld)}`;
            return `<dt>${escapeHtml(e.label)}</dt><dd>${escapeHtml(e.value)}${link}</dd>`;
          })
          .join("")}</dl>`;
  let fix = "";
  if (result.fix !== undefined) {
    const link = result.fix.link === undefined ? "" : renderLink(result.fix.link, settings, result.id, withheld);
    const pasteable = result.fix.copy === undefined ? "" : `<pre>${escapeHtml(result.fix.copy)}</pre>`;
    fix = `<div class="fix"><p><span class="label">${escapeHtml(FIX_LABELS[result.status])}</span>${escapeHtml(result.fix.text)}</p>${link}${pasteable}</div>`;
  }
  const anchor = meta?.slug ?? result.id.toLowerCase();
  return [
    `<section class="row s-${escapeHtml(result.status)}" id="${escapeHtml(anchor)}">`,
    `<h2><span class="n">${escapeHtml(result.id)}</span>${escapeHtml(copy.title)}<span class="pill">${escapeHtml(STATUS_LABELS[result.status])}</span></h2>`,
    `<p class="purpose">${escapeHtml(copy.purpose)}</p>`,
    `<p class="summary">${escapeHtml(result.summary)}</p>`,
    evidence,
    fix,
    needsFirst,
    `<p class="meta">${escapeHtml(PAGE.checkedAt(new Date(result.observedAt)))}</p>`,
    "</section>",
  ].join("");
}

export function renderChecklist(view: ChecklistView, nonce: string): RenderedChecklist {
  const s = view.settings;
  const byId = new Map(view.results.map((r) => [r.id, r] as const));
  const done = view.results.filter((r) => SATISFIED.has(r.status)).length;
  // The shortest interval any waiting row asked for: one row waiting on a target group registering must not be held
  // back by another waiting on tomorrow's run.
  const asked = view.results.filter((r) => r.status === "waiting").map((r) => recheckSeconds(r.retryAfterSec));
  const refresh = asked.length === 0 ? null : Math.min(...asked);
  const withheld: RowId[] = [];
  const notes = [
    `<p class="note">${escapeHtml(PAGE.openDays(view.openDays))}</p>`,
    refresh === null ? "" : `<p class="note">${escapeHtml(PAGE.refreshing(refresh))}</p>`,
    // A screen that is not there says it is not there. Silence is the one thing this page may never mean.
    view.estate === null ? `<p class="note">${escapeHtml(PAGE.noEstate(view.onlyFinish))}</p>` : "",
  ].join("");
  const rows = view.results.map((r) => renderRow(r, byId, s, withheld)).join("");
  // The estate comes first, before any row: what it found, what it will cost and who else it needs are the two
  // questions the checklist alone never answered.
  const estate = view.estate === null ? "" : renderEstate(view.estate);
  const main = [
    `<header><h1>${escapeHtml(PAGE.header(s.consoleHostname, s.account, done, view.results.length))}</h1>`,
    `<p>${escapeHtml(PAGE.signedIn(view.viewerEmail, s.region))}</p></header>`,
    notes,
    estate,
    rows,
  ].join("");
  return { html: renderShell({ title: PAGE.title, nonce, main, refresh }), refresh, withheldLinks: withheld };
}
