// A burst finding's times, each labelled by its stage: the activity itself, when it first stood on the board, and the
// run that read it, linked, so the finding, its case and the run speak of the same window.

import { escHtml } from "../../render/html-escape.js";
import type { EvidenceView } from "../../rules/evidence-view.js";
import { isoSecondWords } from "../words/when.js";

export const BURST_WHEN_WORDS = Object.freeze({
  heading: "When",
  activity: "Burst activity",
  window: (minutes: string) => `each burst counted within ${minutes} minutes`,
  first_seen: "First on the board",
  board_run: "Board from run",
});

const at = (iso: string) => `<time datetime="${escHtml(iso)}">${escHtml(isoSecondWords(iso))}</time>`;

/** Empty unless the finding counts bursts. */
export function burstWhen(view: EvidenceView, firstSeen: string, runId: string): string {
  const facts = new Map(view.facts.map((fact) => [fact.field, fact.value]));
  const first = facts.get("first_burst_at");
  const last = facts.get("last_burst_at");
  if (first === undefined || last === undefined) return "";
  const W = BURST_WHEN_WORDS;
  const minutes = facts.get("window_minutes");
  const rows = [
    [W.activity, `${at(first)} – ${at(last)}${minutes === undefined ? "" : `, ${escHtml(W.window(minutes))}`}`],
    [W.first_seen, at(firstSeen)],
    [W.board_run, `<a href="/runs/${encodeURIComponent(runId)}"><code>${escHtml(runId)}</code></a>`],
  ];
  return `<section class="card" data-burst-when><h2>${W.heading}</h2><dl class="facts">${rows
    .map(([label, value]) => `<div><dt>${label}</dt><dd>${value}</dd></div>`)
    .join("")}</dl></section>`;
}
