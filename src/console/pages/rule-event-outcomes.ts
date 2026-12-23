import { EVENT_RETRY_BOUND_MS } from "../../lane/event-outcome.js";
import { escHtml } from "../../render/dashboard.js";
import { readFailureSentence, type readRulesEventOutcomes } from "../model/read-model.js";
import { BOOK_WORDS } from "../words/rules.js";
import { dateTimeWords } from "../words/when.js";

export function renderEventOutcomes(
  read: Awaited<ReturnType<typeof readRulesEventOutcomes>>,
  query: URLSearchParams,
): string {
  if (read.kind === "absent") return "";
  const words = BOOK_WORDS.eventOutcomes;
  const heading = `<h2 id="event-outcomes">${escHtml(words.title)}</h2>`;
  if (read.kind === "failed") {
    return `${heading}<p class="warn">${escHtml(readFailureSentence(read.source, read.cause))}</p>`;
  }
  const { rows, counts, oldestPendingMs, before } = read.value;
  const summary = words.summary(counts, oldestPendingMs);
  const older = new URLSearchParams(query);
  if (before !== null) older.set("events_before", before);
  const newest = new URLSearchParams(query);
  newest.delete("events_before");
  const navigation = [
    query.has("events_before")
      ? `<a href="/rules?${escHtml(newest.toString())}#event-outcomes">${escHtml(words.newest)}</a>`
      : "",
    before === null ? "" : `<a href="/rules?${escHtml(older.toString())}#event-outcomes">${escHtml(words.older)}</a>`,
  ]
    .filter(Boolean)
    .join(" · ");
  const events = rows
    .map((row) => {
      const outcome = row.outcome;
      const status = row.acceptedMs === null ? "historical" : (outcome?.status ?? "pending");
      const details =
        status === "historical"
          ? [words.historical]
          : outcome === null
            ? [row.ageMs >= EVENT_RETRY_BOUND_MS ? words.overdue : words.waiting]
            : [
                ...(outcome.hit_rules.length > 0 ? [words.hits(outcome.hit_rules.join(", "))] : []),
                ...(outcome.suppressed_rules.length > 0 ? [words.suppressed(outcome.suppressed_rules.join(", "))] : []),
                ...(outcome.failed_rules.length > 0 ? [words.faulted(outcome.failed_rules.join(", "))] : []),
                ...("cause" in outcome ? [words.causes[outcome.cause]] : []),
              ];
      const event =
        row.id.length > 12
          ? `<details class="fold"><summary>AWS event · ${escHtml(row.id.slice(0, 8))}…</summary><code>${escHtml(row.id)}</code></details>`
          : `AWS event · <code>${escHtml(row.id)}</code>`;
      return `<tr><th scope="row">${event}</th><td>${escHtml(row.account)}</td><td>${escHtml(row.acceptedMs === null ? words.timeUnknown : dateTimeWords(row.acceptedMs))}</td><td>${escHtml(words.status[status])}</td><td>${escHtml(details.join(" ") || "No matching rules.")}</td></tr>`;
    })
    .join("");
  const table =
    rows.length === 0
      ? `<p>${escHtml(words.empty)}</p>`
      : `<div class="scroll"><table><thead><tr>${words.columns.map((column) => `<th scope="col">${escHtml(column)}</th>`).join("")}</tr></thead><tbody>${events}</tbody></table></div>`;
  return `${heading}<p>${escHtml(summary)}</p>${table}${navigation ? `<p>${navigation}</p>` : ""}`;
}
