import type { CaseStatus, SentenceRef } from "../intel/casefile.js";
import { renderSentence } from "../intel/sentences.js";
import type { AttackSignal } from "../intel/status.js";
import type { Sev } from "../model/primitives.js";
import { escHtml } from "../render/dashboard.js";
import { type Confidence, estate, SEVERITIES, type Sentence, type SeverityShown, sentenceHtml } from "./model/cases.js";
import { CASE_PAGE_WORDS as PW } from "./words/case-response.js";
import { type AttackLicence, attackLicence } from "./words/plain.js";

// The one severity component. src/console/pages/severity.ts re-exports it for the pages.

const LABEL: Readonly<Record<SeverityShown["word"], string>> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

/** The closed word as its class and label. Anything outside the list is drawn as info, never as markup. */
function word(w: string): { cls: string; label: string } {
  const known = (SEVERITIES as readonly string[]).includes(w) ? (w as SeverityShown["word"]) : "info";
  return { cls: `sev-${known}`, label: LABEL[known] };
}

/** The reason sits beside the badge as a fragment: its closing full stop is dropped. */
function dropStop(s: Sentence): Sentence {
  const last = s[s.length - 1];
  if (typeof last !== "string" || !last.endsWith(".")) return s;
  return [...s.slice(0, -1), last.slice(0, -1)];
}

/**
 * The confidence as a busy reader takes it: High, Medium or Low. The precise word ("proven", "strong") and its basis
 * live in the Details (confidenceWhy), never at the top.
 */
export const CONFIDENCE_PLAIN: Readonly<Record<Confidence["level"], "High" | "Medium" | "Low">> = Object.freeze({
  proven: "High",
  strong: "High",
  partial: "Medium",
  weak: "Low",
});

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * The basis in plain words, on one scale: what was confirmed, from how many records and sources. It claims no
 * activity: a setting is confirmed in AWS records without anyone having used it.
 */
export function basisPlain(c: Confidence): string {
  const b = c.basis;
  const records = `(${count(b.evidence_records, "record", "records")}, ${count(b.independent_sources, "source", "sources")})`;
  const facts = count(b.statements_confirmed, "fact", "facts");
  const head =
    c.level === "proven" || c.level === "strong"
      ? `${facts}, each confirmed in AWS records ${records}`
      : c.level === "partial"
        ? `${facts} confirmed in AWS records ${records}, not yet the whole pattern`
        : `${facts} confirmed in AWS records ${records}, not yet corroborated`;
  return b.undecidable > 0 ? `${head}; ${b.undecidable} could not be checked` : head;
}

export function confidenceHtml(c: Confidence): string {
  return `<span class="conf conf-${c.level}" title="${escHtml(basisPlain(c))}">${CONFIDENCE_PLAIN[c.level]} confidence</span>`;
}

/** Why that confidence, for a Details disclosure: "High confidence: 4 facts, each confirmed in AWS records (…)." */
export function confidenceWhy(c: Confidence): string {
  return `${CONFIDENCE_PLAIN[c.level]} confidence: ${escHtml(basisPlain(c))}.`;
}

/**
 * The SeverityShown of a case or finding, from the code values decides (src/intel/severity.ts): the word is the code
 * severity, the reason is the code sentence (a handle in it stays an estate part, quarantined when drawn), and the
 * confidence its level and basis.
 */
export function severityShown(severity: Sev, because: SentenceRef, confidence: Confidence): SeverityShown {
  const parts = renderSentence(because.id, because.slots);
  const said: Sentence = parts.map((p) => ("text" in p ? p.text : estate(p.ref)));
  return { word: severity, because: said.length === 0 ? [""] : said, confidence };
}

/**
 * The licence for the attack words (src/console/words/plain.ts), from code values only: an `active_attack` case, the
 * Now page's Blinded state, or an ember or tamper finding (a tamper or an alert-cut).
 */
export function licenceFor(o: {
  readonly case_status?: CaseStatus;
  readonly blinded?: boolean;
  readonly signal?: AttackSignal;
}): AttackLicence | null {
  if (o.case_status === "active_attack") return "active_attack";
  if (o.blinded === true) return "blinded";
  if (o.signal === "ember_touched") return "ember";
  if (o.signal === "tamper" || o.signal === "alert_cut") return "tamper";
  return null;
}

export interface SeverityOptions {
  /** One line, for a row or a band: the badge, then the reason, then the confidence. Default: the block. */
  inline?: boolean;
  /** Leave the reason off where the same sentence is the row's own text (the badge and confidence stay). */
  noReason?: boolean;
  noConfidence?: boolean;
  /** What licenses the attack words beside this severity (licenceFor); none by default. */
  licence?: AttackLicence | null;
  /** Drawn inside a link: the finding is named, not linked. */
  inLink?: boolean;
}

/** The reason as a fragment: a finding it names by its title, linked unless `inLink`, its rule id in small print. */
export function becauseHtml(s: SeverityShown, inLink = false): string {
  const f = s.finding;
  if (f === undefined) return sentenceHtml(dropStop(s.because));
  const title = inLink ? escHtml(f.title) : `<a href="/${escHtml(f.id)}">${escHtml(f.title)}</a>`;
  return `${escHtml(PW.severity_finding)} ${title} <span class="mono muted">${escHtml(f.rule)}</span>`;
}

/** The severity as every page shows it: the word, its short reason, and High/Medium/Low confidence. */
export function severityHtml(s: SeverityShown, opts: SeverityOptions = {}): string {
  const w = word(s.word);
  const badge = `<span class="sev ${w.cls}">${w.label}</span>`;
  const because = opts.noReason === true ? "" : `<span class="because">${becauseHtml(s, opts.inLink === true)}</span>`;
  const conf = opts.noConfidence === true ? "" : confidenceHtml(s.confidence);
  const cls = opts.inline === true ? "sevshown inline" : "sevshown";
  const licence = opts.licence === undefined || opts.licence === null ? "" : attackLicence(opts.licence);
  return `<span class="${cls}" data-sev="${w.cls.slice(4)}"${licence}>${badge}${because}${conf}</span>`;
}

/** The badge alone, for a count or a legend where the reason sits on the row it summarises. */
export function severityBadge(w: string): string {
  const x = word(w);
  return `<span class="sev ${x.cls}">${x.label}</span>`;
}
