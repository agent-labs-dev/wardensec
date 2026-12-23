import { escHtml } from "../../../render/html-escape.js";
import { dayName } from "../../../rules/clauses/creation-history.js";
import type { HistoryLine } from "../../model/creator-history.js";
import { CREATOR_HISTORY_WORDS as W } from "../../words/settings.js";
import { dateTimeWords } from "../../words/when.js";

export function renderCreatorHistory(lines: readonly HistoryLine[]): string {
  if (lines.length === 0) return "";
  const rows = lines.map(({ account, source, state, readyThrough, missingDays, reason, listingWarnings }) => {
    const ready =
      readyThrough === null
        ? "No time is confirmed yet."
        : `${state === "ready" ? "Ready" : "Read"} through ${dateTimeWords(readyThrough)}.`;
    const coverage = source === "live intake" ? " Live intake coverage." : "";
    const dates = reason === "disagrees" ? "Disputed dates" : "Missing dates";
    const missing = missingDays.length === 0 ? "" : ` ${dates} (UTC): ${missingDays.map(dayName).join(", ")}.`;
    return `<li>${escHtml(`Account ${account} · ${source}.${coverage} ${ready}${reason === undefined ? W.status[state] : W.reason[reason]}${missing} ${listingWarnings?.join(" ") ?? ""}`.trimEnd())}</li>`;
  });
  const hold = lines.some((line) => line.state !== "ready") ? `<p>${escHtml(W.hold)}</p>` : "";
  const estimate = lines.some((line) => line.source === "AWS event history" && line.state === "loading")
    ? `<p>${escHtml(W.estimate)}</p>`
    : "";
  return `<h4>Creator history</h4><ul class="list">${rows.join("")}</ul>${hold}${estimate}`;
}
