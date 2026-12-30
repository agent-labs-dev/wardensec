import { schemeOf } from "../../advisories/format.js";
import { errorInfo } from "../../obs/errors.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";
import { messagePage, shell } from "../html.js";
import { html } from "../http.js";
import type { ChatAnswer, Sentence } from "../model/cases.js";
import { estate } from "../model/cases.js";
import { type AdvisoryPageModel, ANSWER_KINDS, type AnswerKind, type AnswerLine } from "../model/vuln-detail.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { ADVISORY_WORDS, answerWords, countLines, whenWords } from "../words/vuln-detail.js";
import { EXPLOITED_WORD, KIND_WORD, VULN_PAGE_WORDS } from "../words/vulns.js";
import { isDemoId } from "./vuln-links.js";
import { heldBy, readVulnState } from "./vuln-read.js";

// The advisory page and "are we affected?", /vulnerabilities/a/<id>.

const LIST_ROWS = 100;

/** The advisory-id grammars (advisories/format.ts), applied to a trimmed string; anything else is not an id. */
export function advisoryIdOf(raw: string): string | null {
  const t = raw.trim();
  if (t.length === 0 || t.length > 64) return null;
  if (isDemoId(t)) return t;
  for (const candidate of [t, t.toUpperCase(), ghsaCase(t)]) if (schemeOf(candidate) !== null) return candidate;
  return null;
}

// GHSA ids are `GHSA` then lower-case groups; people type them in capitals.
function ghsaCase(t: string): string {
  return t.toUpperCase().startsWith("GHSA") ? `GHSA${t.slice(4).toLowerCase()}` : t;
}

const OSV = (id: string): string => `https://osv.dev/vulnerability/${id}`;

/** Where the canonical record lives, computed from the id's scheme alone; null for an id with no public page. */
export function canonicalLink(id: string): string | null {
  switch (schemeOf(id)) {
    case "CVE":
      return `https://nvd.nist.gov/vuln/detail/${id}`;
    case "GHSA":
      return `https://github.com/advisories/${id}`;
    case "USN":
      return `https://ubuntu.com/security/notices/${id}`;
    case "RHSA":
      return `https://access.redhat.com/errata/${id}`;
    case "AWS":
      return `https://aws.amazon.com/security/security-bulletins/${id}/`;
    case "MAL":
    case "PYSEC":
    case "GO":
    case "RUSTSEC":
    case "OSV":
    case "DSA":
    case "ALAS":
    case "ALSA":
    case "RLSA":
      return OSV(id);
    default:
      return null;
  }
}

export type AdvisoryPageState =
  | { readonly kind: "model"; readonly model: AdvisoryPageModel }
  | { readonly kind: "not_found"; readonly at?: string }
  | { readonly kind: "first_run" }
  | { readonly kind: "unread"; readonly sentence?: string; readonly at?: string };

function resourceName(l: AnswerLine): string {
  const link =
    l.handle.startsWith("res-") || l.handle.startsWith("e/") ? `/vulnerabilities/r/${encodeURI(l.handle)}` : null;
  return link === null ? untrustedHtml(l.name) : `<a href="${escHtml(link)}">${untrustedHtml(l.name)}</a>`;
}

function groupBy<K>(rows: readonly AnswerLine[], key: (l: AnswerLine) => K): Map<K, AnswerLine[]> {
  const out = new Map<K, AnswerLine[]>();
  for (const l of rows) {
    const k = key(l);
    const had = out.get(k);
    if (had === undefined) out.set(k, [l]);
    else had.push(l);
  }
  return out;
}

/** The answers as one sentence for each reason, with the resources it covers listed once beneath it, by kind. */
export function answersByReason(rows: readonly AnswerLine[]): string {
  return [...groupBy(rows, (l) => answerWords(l.why))]
    .map(
      ([reason, same]) =>
        `<p>${escHtml(reason)}</p><dl class="kv">${[...groupBy(same, (l) => l.kind)]
          .map(
            ([kind, of]) =>
              `<dt>${escHtml(ADVISORY_WORDS.kind_count(KIND_WORD[kind], of.length))}</dt><dd>${of.map(resourceName).join(" ")}</dd>`,
          )
          .join("")}</dl>`,
    )
    .join("");
}

function answerSection(m: AdvisoryPageModel): string {
  const lines = countLines(m);
  const lists = (kind: AnswerKind): readonly AnswerLine[] | null =>
    m.answers.state === "computed" ? m.answers.lists[kind] : kind === "affected" ? m.answers.affected : null;
  const blocks: string[] = [];
  const none: string[] = [];
  for (const kind of ANSWER_KINDS) {
    const rows = lists(kind);
    const count = lines.find((l) => l.kind === kind)?.text ?? "";
    if (rows === null || rows.length === 0) {
      none.push(`<li data-answer="${kind}">${escHtml(count)}</li>`);
      continue;
    }
    const more =
      rows.length > LIST_ROWS ? `<p class="muted">${escHtml(ADVISORY_WORDS.more(rows.length - LIST_ROWS))}</p>` : "";
    blocks.push(
      `<div data-answer="${kind}"><h3>${escHtml(count)}</h3>${answersByReason(rows.slice(0, LIST_ROWS))}${more}</div>`,
    );
  }
  const rest = none.length === 0 ? "" : `<ul>${none.join("")}</ul>`;
  const basis =
    m.answers.state === "matches_only" ? `<p class="warn">${escHtml(ADVISORY_WORDS.answers_basis_matches)}</p>` : "";
  return `<section class="card" id="answers"><h2>${escHtml(ADVISORY_WORDS.answers)}</h2>${basis}${blocks.join("")}${rest}</section>`;
}

function datesSection(m: AdvisoryPageModel): string {
  const W = ADVISORY_WORDS;
  const lines: string[] = [];
  if (m.published !== null) lines.push(W.published(m.published));
  if (m.first_in_feed !== null) lines.push(W.first_feed(m.first_in_feed));
  if (m.kev !== null) {
    lines.push(m.kev.added === null ? W.kev_listed : W.kev_on(m.kev.added));
    if (m.kev.ransomware === true) lines.push(W.kev_ransom);
  }
  const body =
    lines.length === 0
      ? `<p class="muted">${escHtml(W.dates_none)}</p>`
      : `<ul>${lines.map((l) => `<li>${escHtml(l)}</li>`).join("")}</ul>`;
  return `<section class="card" id="dates"><h2>${escHtml(W.dates)}</h2>${body}</section>`;
}

function exploitSection(m: AdvisoryPageModel): string {
  const W = ADVISORY_WORDS;
  const lines: string[] = [];
  if (m.epss !== null) lines.push(W.epss(m.epss.score, m.epss.percentile, m.epss.date));
  else lines.push(W.epss_none);
  for (const r of m.exploit_refs) lines.push(W.exploit_ref(r.source, r.date));
  if (m.exploit_refs.length === 0) {
    lines.push(
      m.exploited === "public" || m.exploited === "wild"
        ? `Exploitation: ${EXPLOITED_WORD[m.exploited]}.`
        : W.exploit_none,
    );
  }
  return `<section class="card" id="exploitation"><h2>${escHtml(W.exploitation)}</h2><ul>${lines.map((l) => `<li>${escHtml(l)}</li>`).join("")}</ul></section>`;
}

function fixedSection(m: AdvisoryPageModel): string {
  const W = ADVISORY_WORDS;
  const body =
    m.fixed.length === 0
      ? `<p class="muted">${escHtml(W.fixed_none)}</p>`
      : `<ul>${m.fixed
          .map(
            (f) =>
              `<li><code>${escHtml(f.identity)}</code>: ${escHtml(W.fixed_line(f.version))}; ${escHtml(W.fixed_sources(f.sources))}.</li>`,
          )
          .join("")}</ul>`;
  return `<section class="card" id="fixed"><h2>${escHtml(W.fixed)}</h2>${body}</section>`;
}

const TITLE_MAX = 200;

// The title is a third party's text, so the heading keeps the quoted-name chip, its hidden fence marks and its bidi
// isolation (console/server.ts draws the same marks inside a code element). The span lets it take the heading's size.
function headingName(title: string): string {
  return untrustedHtml(title, { max: TITLE_MAX }).replace(
    /<code class="estate-name"([^>]*)>‹([^<]*)›<\/code>/u,
    '<span class="estate-name"$1><span class="nm"><span class="nm-q">‹</span>$2<span class="nm-q">›</span></span></span>',
  );
}

function headSection(m: AdvisoryPageModel): string {
  const W = ADVISORY_WORDS;
  const demo = m.demo || isDemoId(m.id) ? ` <span class="demo-label">${escHtml(W.demo)}</span>` : "";
  const link = canonicalLink(m.id);
  const canonical =
    link === null
      ? ""
      : ` · <a href="${escHtml(link)}" rel="noopener noreferrer" target="_blank">${escHtml(W.source_link)}</a>`;
  const id = `<code>${escHtml(m.id)}</code>${demo}`;
  return m.title === null
    ? `<h1>${id}</h1><p class="lede">${escHtml(W.title_none)}${canonical}</p>`
    : `<h1>${headingName(m.title)}</h1><p class="lede">${id}${canonical}</p>`;
}

function aboutSection(m: AdvisoryPageModel): string {
  const W = ADVISORY_WORDS;
  const aliases =
    m.aliases.length === 0
      ? escHtml(W.aliases_none)
      : m.aliases
          .map((a) => `<a href="/vulnerabilities/a/${escHtml(a.id)}"><code>${escHtml(a.id)}</code></a>`)
          .join(" ");
  const learned = m.learned_ms === null ? W.not_learned : W.learned_line(whenWords(m.learned_ms));
  const matched = m.first_matched_ms === null ? W.never_matched : W.matched_line(whenWords(m.first_matched_ms));
  return `<section class="card" id="about"><h2>${escHtml(W.aliases)}</h2><p>${aliases}</p><h2>${escHtml(W.learned)}</h2><p>${escHtml(learned)} ${escHtml(matched)}</p></section>`;
}

/** The page's body for the state the reader found. */
export function advisoryBody(state: AdvisoryPageState, id: string): string {
  const W = ADVISORY_WORDS;
  const head = `<h1><code>${escHtml(id)}</code></h1>`;
  const back = `<p><a href="/vulnerabilities#by-advisory">${escHtml(VULN_PAGE_WORDS.title)}</a></p>`;
  if (state.kind === "first_run")
    return `${head}<section class="card"><p class="empty-line">${escHtml(VULN_PAGE_WORDS.first_run)}</p></section>${back}`;
  if (state.kind === "unread")
    return `${head}<section class="card"><p class="warn">${escHtml(state.sentence ?? W.unread)}</p></section>${back}`;
  if (state.kind === "not_found")
    return `${head}<section class="card"><p class="empty-line">${escHtml(W.not_found)}</p></section>${back}`;
  const m = state.model;
  return [
    headSection(m),
    answerSection(m),
    fixedSection(m),
    exploitSection(m),
    datesSection(m),
    aboutSection(m),
    back,
  ].join("");
}

export async function advisoryState(ctx: Pick<RequestContext, "deps" | "now">, id: string): Promise<AdvisoryPageState> {
  // A scan that matched nothing, or a match that could not be read, is said in the state's own sentence before this
  // page's reader is asked: that reader cannot tell either from a failed read.
  try {
    const scan = await readVulnState(ctx);
    const held = scan === null ? null : heldBy(scan, ctx.now.getTime());
    if (held?.kind === "said") {
      const ms = scan?.kind === "unmatched" ? scan.scan_ms : scan?.kind === "unread" ? scan.since_ms : null;
      return { kind: "unread", sentence: held.sentence, ...(ms === null ? {} : { at: new Date(ms).toISOString() }) };
    }
    const reader = ctx.deps.vulnDetail;
    if (reader === undefined || held?.kind === "first_run") return { kind: "first_run" };
    const model = await reader.advisory(id);
    return model === null
      ? {
          kind: "not_found",
          ...(scan?.kind === "model" && scan.model.observed_at ? { at: scan.model.observed_at } : {}),
        }
      : { kind: "model", model };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "vuln_advisory", error: errorInfo(e) });
    return { kind: "unread" };
  }
}

async function route(ctx: RequestContext): Promise<ConsoleResponse> {
  const id = advisoryIdOf(ctx.params.id ?? "");
  // A string that is not an id never reaches the reader.
  if (id === null || id !== ctx.params.id)
    return messagePage(ctx, 404, `Advisory ${ctx.params.id} not found`, "That is not an address this page reads.", {
      href: "/vulnerabilities",
      label: "Vulnerabilities",
    });
  const state = await advisoryState(ctx, id);
  if (state.kind === "not_found")
    return messagePage(ctx, 404, `Advisory ${id} not found`, ADVISORY_WORDS.not_found, {
      href: "/vulnerabilities",
      label: "Vulnerabilities",
    });
  return html(
    200,
    shell({
      title: `${ADVISORY_WORDS.title} ${id}`,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "vulns",
      body: advisoryBody(state, id),
    }),
  );
}

export const ADVISORY_ROUTES: Route[] = [
  {
    method: "GET",
    pattern: /^\/vulnerabilities\/a\/(?<id>[A-Za-z0-9._:-]{1,64})$/,
    template: "/vulnerabilities/a/:id",
    role: "viewer",
    handle: route,
  },
];

// ---- the chat's answer (a validated advisory id is answered by code, with no model) ----

const ASKS_ABOUT = /\b(affect(?:ed|s)?|vulnerable|exposed|impact(?:ed)?|hit by|do we run|are we)\b/i;
const EDGE_PUNCT = /^[\s"'`([<]+|[\s"'`)\]>.,;:!?]+$/g;

/** The advisory id a question asks about, or null. The id is read by the grammar; no other word of the question is used. */
export function advisoryQuestionId(question: string): string | null {
  const tokens = question.split(/\s+/).map((t) => t.replace(EDGE_PUNCT, ""));
  const bare = tokens.filter((t) => t !== "").length === 1;
  if (!bare && !ASKS_ABOUT.test(question)) return null;
  for (const t of tokens) {
    const id = advisoryIdOf(t);
    if (id !== null) return id;
  }
  return null;
}

const CHAT_LINES = 16;

/**
 * The chat's answer for an advisory page's model: the page's own count lines and answer sentences, as product sentences
 * with each name as an estate part.
 */
export function advisoryChatAnswer(m: AdvisoryPageModel): ChatAnswer {
  const W = ADVISORY_WORDS;
  const answer: Sentence[] = [[`Are we affected by ${m.id}?${m.demo || isDemoId(m.id) ? ` (${W.demo})` : ""}`]];
  for (const l of countLines(m)) answer.push([l.text]);
  const lists: [AnswerKind, readonly AnswerLine[]][] = [];
  for (const kind of ANSWER_KINDS) {
    const rows =
      m.answers.state === "computed" ? m.answers.lists[kind] : kind === "affected" ? m.answers.affected : null;
    if (rows !== null) lists.push([kind, rows]);
  }
  let shown = 0;
  let hidden = 0;
  for (const [, rows] of lists) {
    for (const l of rows) {
      if (shown < CHAT_LINES) {
        answer.push([estate(l.name), `: ${answerWords(l.why)}`]);
        shown += 1;
      } else hidden += 1;
    }
  }
  if (hidden > 0) answer.push([W.more(hidden)]);
  answer.push([W.whole_answer(m.id)]);
  return {
    answer,
    cited: [],
    intent: "status",
    plan_id: null,
    could_not_check: m.answers.state === "matches_only" ? [[W.answers_basis_matches]] : [],
  };
}

/** The answer when the advisory could not be read, or the run kept no match: said, never an empty list. */
export function advisoryChatUnavailable(id: string, kind: "unread" | "not_found"): ChatAnswer {
  return {
    answer: [[`Are we affected by ${id}?`], [kind === "unread" ? ADVISORY_WORDS.unread : ADVISORY_WORDS.not_found]],
    cited: [],
    intent: "status",
    plan_id: null,
    could_not_check: [],
  };
}
