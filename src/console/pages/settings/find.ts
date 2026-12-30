import type { PolicyRow } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { escHtml } from "../../../render/html-escape.js";
import { SECTION_WORDS, SETTINGS_PAGE, settingHeadline, settingScreenValueWords } from "../../words/settings.js";
import { alertControls } from "./alerts.js";
import {
  calledSo,
  JOBS_ELSEWHERE,
  type LinesInput,
  lineValue,
  sectionHref,
  sectionTitle,
  settingLines,
  waitsFor,
} from "./lines.js";
import { changeHref } from "./row.js";
import type { SectionId } from "./state.js";

// Find a setting or section by its name across Settings, including rows folded under "More settings" or a run of
// defaults. A plain form that reloads Settings with `find`; when active, Settings renders only the matching results.

export const FIND_MAX = 80;

const FIND_WORDS = Object.freeze({
  label: "Find a setting by name",
  button: "Find",
  clear: "Clear",
  found: (n: number, q: string) => `${n === 1 ? "1 setting matches" : `${n} settings match`} "${q}"`,
  none: (q: string) => `No setting or section matches "${q}".`,
});

/** The words a person typed, trimmed and bounded; empty when there are none. */
export function findQuery(raw: string | null): string {
  return (raw ?? "").trim().slice(0, FIND_MAX);
}

/** Whether a name holds the typed words. Two or three letters must begin a word, so "AI" does not find "contain". */
const holds = (name: string, q: string): boolean => {
  const [text, want] = [name.toLowerCase(), q.toLowerCase()];
  return want.length > 3 ? text.includes(want) : text.split(/[^a-z0-9]+/).some((word) => word.startsWith(want));
};

/** The rows whose name on screen, key, or section description holds the words, in page order. */
export function findRows<T extends { readonly row: PolicyRow; readonly section?: SectionId }>(
  rows: readonly T[],
  q: string,
): readonly T[] {
  if (q === "") return [];
  return rows.filter(({ row, section }) => {
    const sec = section === undefined ? [] : [SECTION_WORDS[section].title, SECTION_WORDS[section].lede];
    return [settingHeadline(row.key), row.key, ...sec].some((name) => holds(name, q));
  });
}

/** Sections whose title or description matches the query. */
export function findSections(sections: readonly SectionId[], q: string): readonly SectionId[] {
  if (q === "") return [];
  return sections.filter((s) => [SECTION_WORDS[s].title, SECTION_WORDS[s].lede].some((text) => holds(text, q)));
}

/** The find form, and under it what matched: matching sections and settings formatted as "Section › Label: value". */
export function findHtml(
  q: string,
  rows: readonly { readonly row: PolicyRow; readonly section: SectionId }[],
  policy: Readonly<Record<string, Json>>,
  sections: readonly SectionId[] = [],
  canChange = false,
  lines: LinesInput | null = null,
): string {
  const form = `<form method="get" action="/settings" role="search" class="settings-find"><label for="settings-find">${FIND_WORDS.label}</label><input type="text" id="settings-find" name="find" maxlength="${FIND_MAX}" value="${escHtml(q)}"><button type="submit">${FIND_WORDS.button}</button></form>`;
  if (q === "") return form;
  const matchedSections = findSections(sections, q);
  const found = findRows(rows, q);
  const controls = sections.includes("alerts") ? alertControls(canChange).filter(({ label }) => holds(label, q)) : [];
  // The words people use for a setting come first (lines.ts), then the rows whose own name holds the words.
  const lineList = settingLines(lines?.installedScanner === true, lines?.state ?? null);
  const called = lineList.filter((line) => sections.includes(line.section) && calledSo(line, q));
  const jobs = JOBS_ELSEWHERE.filter((job) => calledSo(job, q));
  const calledItems = [
    ...called.map((line) => {
      const value = lines === null ? "" : [lineValue(line, lines), waitsFor(line, lines)].filter(Boolean).join(", ");
      return `<li data-found-line>${escHtml(sectionTitle(line.section))} › <a href="${escHtml(sectionHref(line.section, line.at))}">${escHtml(line.name)}</a>${value === "" ? "" : `: ${escHtml(value)}`}</li>`;
    }),
    ...jobs.map((job) => `<li data-found-line>Install › <a href="${escHtml(job.href)}">${escHtml(job.name)}</a></li>`),
  ].join("");
  const total = called.length + jobs.length + matchedSections.length + found.length + controls.length;
  const controlItems = controls
    .map(
      ({ id, label }) =>
        `<li>${escHtml(SECTION_WORDS.alerts.title)} › <a href="/settings?tab=alerts#${escHtml(id)}">${escHtml(label)}</a></li>`,
    )
    .join("");
  const sectionItems = matchedSections
    .map(
      (s) =>
        `<li data-found-section="${escHtml(s)}"><strong>${escHtml(SECTION_WORDS[s].title)} ›</strong> ${escHtml(SECTION_WORDS[s].lede)} <a href="${escHtml(sectionHref(s))}">${escHtml(SETTINGS_PAGE.find_open_section)}</a></li>`,
    )
    .join("");
  const rowItems = found
    .map(({ row, section }) => {
      const value = escHtml(settingScreenValueWords(row, policy[row.key] ?? null, policy));
      const change = canChange
        ? ` <a class="button secondary" href="${escHtml(changeHref(row.key))}">${escHtml(SETTINGS_PAGE.change)}</a>`
        : "";
      return `<li data-found="${escHtml(row.key)}">${escHtml(SECTION_WORDS[section].title)} › <a href="${escHtml(changeHref(row.key))}">${escHtml(settingHeadline(row.key))}</a>: ${value}${change}</li>`;
    })
    .join("");
  const heading =
    total === 0
      ? `<p>${escHtml(FIND_WORDS.none(q))}</p>`
      : `<p>${escHtml(SETTINGS_PAGE.find_count(total, q))}</p><ul>${calledItems}${sectionItems}${controlItems}${rowItems}</ul>`;
  return `${form}<div class="settings-found card" role="status" data-find-results>${heading}<p><a href="/settings">${FIND_WORDS.clear}</a></p></div>`;
}
