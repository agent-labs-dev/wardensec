import { type CheckResult, type RowId, recheckSeconds } from "../checks/types.js";
import { type ResponderSettings, SATISFIED } from "../context.js";
import { INSTALL_ROWS } from "../contract.js";
import { FIX_LABELS, linkLabel, PAGE, ROWS, STATUS_LABELS } from "../copy.js";
import type { EstateView } from "../estate.js";
import { consolePageUrl, linkAllowed } from "../links.js";
import { renderEstate } from "./estate.js";
import { escapeHtml, renderShell } from "./layout.js";

// The checklist page: how much is done, the next step in full, then every step as one line that opens to what was
// observed, the evidence and the fix. What Warden found in the environment follows.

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

// The step to do now: the first one that needs a person and waits on no other step; failing that, the first one still
// open. A step that only waits is never put before one a person can act on.
export function nextStep(results: readonly CheckResult[]): CheckResult | null {
  const byId = new Map(results.map((r) => [r.id, r] as const));
  const open = results.filter((r) => !SATISFIED.has(r.status));
  const ready = open.filter((r) => unmetNeeds(r, byId).length === 0);
  const act = (r: CheckResult) => r.status === "needs_you" || r.status === "problem";
  return ready.find(act) ?? open.find(act) ?? ready[0] ?? open[0] ?? null;
}

function unmetNeeds(result: CheckResult, byId: ReadonlyMap<RowId, CheckResult>): RowId[] {
  const needs: readonly RowId[] = INSTALL_ROWS.find((row) => row.id === result.id)?.needs ?? [];
  return needs.filter((need) => {
    const dependency = byId.get(need);
    return dependency !== undefined && !SATISFIED.has(dependency.status);
  });
}

// A command a sentence quotes in backticks, as code.
function commands(text: string): string {
  return escapeHtml(text).replace(/`([^`]+)`/g, "<code>$1</code>");
}

function firstSentence(text: string): string {
  return /^.+?\.(?= [A-Z])/.exec(text)?.[0] ?? text;
}

function pill(result: CheckResult): string {
  return `<span class="pill">${escapeHtml(STATUS_LABELS[result.status])}</span>`;
}

// What a step says once it is open: its fix first, because that is what a person came for, then what was observed.
function renderBody(
  result: CheckResult,
  byId: ReadonlyMap<RowId, CheckResult>,
  settings: ResponderSettings,
  withheld: RowId[],
  evidenceFolded = false,
): string {
  const unmet = SATISFIED.has(result.status) ? [] : unmetNeeds(result, byId);
  const needsFirst =
    unmet.length > 0 ? `<p class="meta">${escapeHtml(PAGE.needsFirst(unmet.map((need) => ROWS[need].title)))}</p>` : "";
  const lines =
    result.evidence.length === 0
      ? ""
      : `<dl>${result.evidence
          .map((e) => {
            const link = e.link === undefined ? "" : ` ${renderLink(e.link, settings, result.id, withheld)}`;
            return `<dt>${escapeHtml(e.label)}</dt><dd>${escapeHtml(e.value)}${link}</dd>`;
          })
          .join("")}</dl>`;
  // The next step keeps its evidence one click away: the fix is what it is there for.
  const evidence =
    lines === "" || !evidenceFolded
      ? lines
      : `<details class="found"><summary>${escapeHtml(PAGE.evidence)}</summary>${lines}</details>`;
  let fix = "";
  if (result.fix !== undefined) {
    const link = result.fix.link === undefined ? "" : renderLink(result.fix.link, settings, result.id, withheld);
    const pasteable = result.fix.copy === undefined ? "" : `<pre>${escapeHtml(result.fix.copy)}</pre>`;
    fix = `<div class="fix"><p><span class="label">${escapeHtml(FIX_LABELS[result.status])}</span>${commands(result.fix.text)}</p>${link}${pasteable}</div>`;
  }
  return [
    fix,
    needsFirst,
    evidence,
    `<p class="meta">${escapeHtml(PAGE.checkedAt(new Date(result.observedAt)))}</p>`,
  ].join("");
}

// One step as one line. A finished step is its title and its state; an open one also says what was found.
function renderRow(
  result: CheckResult,
  byId: ReadonlyMap<RowId, CheckResult>,
  settings: ResponderSettings,
  withheld: RowId[],
  shownAbove: boolean,
): string {
  const copy = ROWS[result.id];
  const anchor = INSTALL_ROWS.find((row) => row.id === result.id)?.slug ?? result.id.toLowerCase();
  const open = `<section class="row s-${escapeHtml(result.status)}" id="${escapeHtml(anchor)}">`;
  const head = `<div class="head"><h3>${escapeHtml(copy.title)}</h3>${pill(result)}</div>`;
  if (shownAbove) return `${open}<div class="here">${head}<p>${escapeHtml(PAGE.shownAbove)}</p></div></section>`;
  const finished = SATISFIED.has(result.status);
  const lead = firstSentence(result.summary);
  const whole = finished || lead !== result.summary ? `<p>${escapeHtml(result.summary)}</p>` : "";
  return [
    open,
    `<details><summary>${head}${finished ? "" : `<p>${escapeHtml(lead)}</p>`}</summary>`,
    `<p class="purpose">${escapeHtml(copy.purpose)}</p>`,
    whole,
    renderBody(result, byId, settings, withheld),
    "</details></section>",
  ].join("");
}

// The next step, in full, before anything else on the page.
function renderNext(
  next: CheckResult | null,
  byId: ReadonlyMap<RowId, CheckResult>,
  settings: ResponderSettings,
  withheld: RowId[],
): string {
  if (next === null) {
    return `<div class="row next"><h2>${escapeHtml(PAGE.allDone)}</h2><p>${escapeHtml(PAGE.allDoneText)}</p><a class="button" href="${escapeHtml(consolePageUrl(settings.consoleHostname, "/"))}">${escapeHtml(PAGE.openConsole)}</a></div>`;
  }
  return [
    `<div class="row next s-${escapeHtml(next.status)}"><p class="eyebrow">${escapeHtml(PAGE.next)}</p>`,
    `<div class="head"><h2>${escapeHtml(ROWS[next.id].title)}</h2>${pill(next)}</div>`,
    `<p class="summary">${escapeHtml(next.summary)}</p>`,
    renderBody(next, byId, settings, withheld, true),
    "</div>",
  ].join("");
}

export function renderChecklist(view: ChecklistView, nonce: string): RenderedChecklist {
  const s = view.settings;
  const total = view.results.length;
  const byId = new Map(view.results.map((r) => [r.id, r] as const));
  const done = view.results.filter((r) => SATISFIED.has(r.status)).length;
  // The shortest interval any waiting row asked for: one row waiting on a target group registering must not be held
  // back by another waiting on tomorrow's run.
  const asked = view.results.filter((r) => r.status === "waiting").map((r) => recheckSeconds(r.retryAfterSec));
  const refresh = asked.length === 0 ? null : Math.min(...asked);
  const withheld: RowId[] = [];
  const next = nextStep(view.results);
  const counted = escapeHtml(PAGE.done(done, total));
  const progress =
    total === 0
      ? ""
      : `<p class="progress"><strong>${counted}</strong><progress max="${total}" value="${done}" aria-label="${counted}"></progress></p>`;
  const notes = [
    `<p class="note">${escapeHtml([PAGE.openDays(view.openDays), refresh === null ? "" : PAGE.refreshing(refresh)].filter((t) => t !== "").join(" "))}</p>`,
    // A screen that is not there says it is not there. Silence is the one thing this page may never mean.
    view.estate === null ? `<p class="note">${escapeHtml(PAGE.noEstate(view.onlyFinish))}</p>` : "",
  ].join("");
  const steps =
    total === 0
      ? ""
      : `${renderNext(next, byId, s, withheld)}<h2 class="group">${escapeHtml(PAGE.steps)}</h2>${view.results
          .map((r) => renderRow(r, byId, s, withheld, r === next))
          .join("")}`;
  const estate = view.estate === null ? "" : renderEstate(view.estate);
  const main = [
    `<header><h1>${escapeHtml(PAGE.title)}</h1>`,
    `<p>${escapeHtml(PAGE.signedIn(view.viewerEmail, s.region))}</p>${progress}</header>`,
    notes,
    steps,
    estate,
  ].join("");
  // The tab names the install, so two of them open side by side are told apart.
  const title = PAGE.header(s.consoleHostname, s.account, done, total);
  return { html: renderShell({ title, nonce, main, refresh }), refresh, withheldLinks: withheld };
}
