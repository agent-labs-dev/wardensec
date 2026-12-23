import { escHtml } from "../../render/escape.js";
import {
  CASE_FORM_FIELD,
  CASE_REASONS,
  type CaseFormRefusal,
  type CaseFormSource,
  type CaseKind,
  type CaseRefusalDetail,
  caseKindsFor,
  type EvidenceChange,
  TEACH_FORM_FIELD,
  type Teach,
} from "../authority/case-forms.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { shell } from "../html.js";
import { html } from "../http.js";
import { evidenceDirectory } from "../model/case-review.js";
import { type Case, type Evidence, sentenceText } from "../model/cases.js";
import type { RequestContext } from "../types.js";
import { CASE_DECIDE_REFUSAL_WORDS, CASE_DECIDE_WORDS, TEACH_WORDS } from "../words/case-decide.js";
import { evidenceAnchor, evidenceFieldsHtml } from "./case.js";
import { findingPath } from "./findings.js";
import { sectionsHtml } from "./review.js";

// The case page's Close and Downgrade, and a baseline finding's Teach this value. Each form posts what the page showed
// and the person's reason; the draft route reads the rest from what the last run wrote.

// No reason is chosen for the person: an empty first option is selected and cannot be picked back, so the form's
// `required` refuses to post until one is chosen.
function reasonOptions(kind: CaseKind): string {
  const words: Readonly<Record<string, string>> = CASE_DECIDE_WORDS.reasons;
  return `<option value="" selected disabled>${escHtml(CASE_DECIDE_WORDS.choose)}</option>${CASE_REASONS[kind]
    .map((r) => `<option value="${escHtml(r)}">${escHtml(words[r] ?? r)}</option>`)
    .join("")}`;
}

type FormCase = Pick<Case, "case_id" | "updated_at" | "status" | "evidence" | "evidence_review" | "findings">;

function caseFormHtml(kind: CaseKind, c: FormCase, intent: string, source: CaseFormSource, evidence: string): string {
  const W = CASE_DECIDE_WORDS;
  const id = kind === "case.close" ? "case-close" : "case-downgrade";
  return authorityDraftForm(
    kind,
    `
<input type="hidden" name="intent" value="${escHtml(intent)}">
<input type="hidden" name="${CASE_FORM_FIELD}" value="1">
<input type="hidden" name="case_id" value="${escHtml(c.case_id)}">
<input type="hidden" name="case_sha256" value="${escHtml(source.sha)}">
<input type="hidden" name="case_publication" value="${escHtml(source.publication)}">
<input type="hidden" name="case_previous" value="${escHtml(source.previous)}">
<input type="hidden" name="case_evidence" value="${escHtml(evidence)}">
<input type="hidden" name="case_seen" value="${escHtml(c.updated_at)}">
<input type="hidden" name="case_status" value="${escHtml(c.status)}">
<h3>${escHtml(kind === "case.close" ? W.close : W.downgrade)}</h3>
<label for="${id}-reason">${escHtml(W.reason_label)}</label><select id="${id}-reason" name="reason" required>${reasonOptions(kind)}</select>
<label for="${id}-note">${escHtml(W.note)}</label>
<input type="text" id="${id}-note" name="note" maxlength="200" required>
<p><button type="submit">${escHtml(W.review)}</button></p>
`,
  );
}

/** The case's decision forms for a keeper, by what its status allows; "" when it allows none. */
export function caseDecideForms(c: FormCase, intent: string, source: CaseFormSource): string {
  const kinds = caseKindsFor(c.status);
  if (kinds.length === 0) return "";
  const W = CASE_DECIDE_WORDS;
  const evidence = c.evidence_review?.digest;
  if (evidence === undefined) return caseDecideUnavailable("case_evidence_unread", c.findings);
  const forms = `<p>${escHtml(W.intro)} The signed decision appears in the <a href="/ledger">Ledger</a>.</p>${omittedEvidence(c, c.evidence.length)}${kinds.map((k) => caseFormHtml(k, c, intent, source, evidence)).join("")}`;
  // During a live attack nothing is contained yet: closing it is not the next step, so the forms wait behind a fold.
  const body =
    c.status === "active_attack"
      ? `<details class="fold"><summary>${escHtml(W.later)}</summary>${forms}</details>`
      : forms;
  return `<section class="card" id="decide"><h2>${escHtml(W.heading)}</h2>${body}</section>`;
}

export function caseDecideUnavailable(refusal: CaseFormRefusal, findings: readonly string[] = []): string {
  const links = findings.flatMap((id) => {
    const href = findingPath(id);
    return href === null ? [] : [`<li><a href="${href}">Open finding ${escHtml(id)}</a></li>`];
  });
  const related =
    links.length === 0
      ? ""
      : `<p>${escHtml(CASE_DECIDE_WORDS.related_while_unavailable)}</p><ul>${links.join("")}</ul>`;
  return `<section class="card" id="decide"><h2>${escHtml(CASE_DECIDE_WORDS.heading)}</h2><p>${escHtml(CASE_DECIDE_REFUSAL_WORDS[refusal])}${refusal === "case_evidence_unread" ? ` <a href="/runs">${escHtml(CASE_DECIDE_WORDS.scan_remedy)}</a>` : ""}</p>${related}</section>`;
}

function evidenceLink(id: string, evidence?: Evidence): string {
  return `/c/${id}#${evidence === undefined ? "evidence" : evidenceAnchor(evidence.id)}`;
}

function evidenceRow(e: Evidence): string {
  return `<time>${escHtml(e.at)}</time> · ${escHtml(e.name)}<div>${evidenceFieldsHtml(e)}</div>`;
}

function omittedEvidence(view: FormCase, shown: number): string {
  const review = view.evidence_review;
  if (review === undefined || review.count <= shown) return "";
  const location =
    review.count > view.evidence.length
      ? CASE_DECIDE_WORDS.archived(evidenceDirectory(review.digest))
      : CASE_DECIDE_WORDS.read_evidence;
  return `<p>${escHtml(CASE_DECIDE_WORDS.omitted(review.count - shown))} ${escHtml(location)}</p>`;
}

function reviewEvidence(view: Case, through: string): string {
  const records = view.evidence.filter((e) => Date.parse(e.at) <= Date.parse(through));
  const rows = records
    .map(
      (e) =>
        `<li>${evidenceRow(e)}<a href="${escHtml(evidenceLink(view.case_id, e))}">${escHtml(CASE_DECIDE_WORDS.open_evidence_row)}</a></li>`,
    )
    .join("");
  return `<section><h2>${escHtml(CASE_DECIDE_WORDS.evidence_through)}</h2><ul>${rows}</ul>${omittedEvidence(view, records.length)}<p><a href="${escHtml(evidenceLink(view.case_id))}">${escHtml(CASE_DECIDE_WORDS.read_evidence)}</a></p></section>`;
}

export function caseReviewDetail(view: Case, through: string): string {
  const identity = sectionsHtml([
    {
      heading: CASE_DECIDE_WORDS.case_and_evidence,
      rows: [
        [CASE_DECIDE_WORDS.case_label, `${sentenceText(view.headline)} (${view.case_id})`],
        [CASE_DECIDE_WORDS.cutoff, through],
      ],
    },
  ]);
  return `${identity}<p>${escHtml(CASE_DECIDE_WORDS.help)}</p>${reviewEvidence(view, through)}`;
}

function evidenceDiff(id: string, changes: readonly EvidenceChange[]): string {
  if (changes.length === 0) return "";
  const rows = changes
    .map((change) => {
      const anchor = evidenceAnchor(change.row.id);
      const href = change.kind === "removed" ? `#${anchor}` : evidenceLink(id, change.row);
      const label = CASE_DECIDE_WORDS.evidence[change.kind];
      const before =
        change.kind === "changed"
          ? `<p>${escHtml(CASE_DECIDE_WORDS.before)}</p>${evidenceRow(change.before)}<p>${escHtml(CASE_DECIDE_WORDS.now)}</p>`
          : "";
      return `<li id="${escHtml(anchor)}"><a href="${escHtml(href)}">${escHtml(label)}</a>${before}<div>${evidenceRow(change.row)}</div></li>`;
    })
    .join("");
  return `<section><h2>${escHtml(CASE_DECIDE_WORDS.evidence_changes)}</h2><ul>${rows}</ul></section>`;
}

export function caseRefusalPage(ctx: RequestContext, title: "Not drafted" | "Not recorded", detail: CaseRefusalDetail) {
  const { refusal, id, survivor, changes, through } = detail;
  const cutoff =
    through === undefined ? "" : `<p>${escHtml(CASE_DECIDE_WORDS.current_cutoff)} <time>${escHtml(through)}</time></p>`;
  const latest = detail.evidenceUnavailable
    ? `<p>${escHtml(CASE_DECIDE_WORDS.earlier_unread)}</p>`
    : id === undefined
      ? ""
      : evidenceDiff(id, changes ?? []);
  const href =
    survivor !== undefined
      ? `/c/${survivor}`
      : id === undefined || refusal === "case_gone"
        ? "/cases"
        : refusal === "case_closed" || refusal === "case_refreshing"
          ? `/c/${id}`
          : evidenceLink(id);
  const label =
    survivor !== undefined
      ? CASE_DECIDE_WORDS.open_survivor
      : href === "/cases"
        ? CASE_DECIDE_WORDS.back_to_cases
        : refusal === "case_closed" || refusal === "case_refreshing"
          ? CASE_DECIDE_WORDS.open_case
          : CASE_DECIDE_WORDS.review_current;
  const words = survivor === undefined ? CASE_DECIDE_REFUSAL_WORDS[refusal] : CASE_DECIDE_WORDS.merged;
  return html(
    422,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: null,
      body: `<div class="card"><h1>${title}</h1><p>${escHtml(words)}</p>${cutoff}${latest}<p><a href="${escHtml(href)}">${escHtml(label)}</a></p></div>`,
    }),
  );
}

/** A baseline finding's Teach this value form, for the one value it shows. */
export function teachFormHtml(fid: string, t: Teach, intent: string): string {
  const W = TEACH_WORDS;
  return `<section class="card" id="teach"><h2>${escHtml(W.heading)}</h2>${authorityDraftForm(
    "baseline.accept",
    `
<input type="hidden" name="intent" value="${escHtml(intent)}">
<input type="hidden" name="${TEACH_FORM_FIELD}" value="1">
<input type="hidden" name="finding" value="${escHtml(fid)}">
<input type="hidden" name="teach_value" value="${escHtml(t.value)}">
<p class="muted">${escHtml(W.help(W.dimensions[t.dimension], t.value))}</p>
<label for="teach-note">${escHtml(W.note)}</label>
<input type="text" id="teach-note" name="note" maxlength="200" required>
<p><button type="submit">${escHtml(W.review)}</button></p>
`,
  )}</section>`;
}
