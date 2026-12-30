import { errorInfo } from "../../obs/errors.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";
import { agoWords } from "../freshness.js";
import { messagePage, shell } from "../html.js";
import { html } from "../http.js";
import type { ResourceHistoryRow, ResourcePageModel } from "../model/vuln-detail.js";
import { severityBadge } from "../severity.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { lifeWords, RESOURCE_WORDS, updateWords, whenWords } from "../words/vuln-detail.js";
import {
  ACCEPTED_REASON_WORD,
  ACCEPTED_WORDS,
  BAND_NAME,
  CARD_WORDS,
  CONFIDENCE_WORD,
  ECOSYSTEM_WORD,
  EXPLOITED_WORD,
  KIND_WORD,
  SOURCE_WORD,
  VERSION_UNREAD,
  VULN_PAGE_WORDS,
} from "../words/vulns.js";
import { refWords } from "./findings.js";
import { advLink, isHandle, shortSubject, subjectHtml } from "./vuln-links.js";
import { vulnHeld } from "./vuln-read.js";

// The resource page, /vulnerabilities/r/<handle>: what it is and where; what is known about its software, from which
// source and when, and which kinds of software that source can answer for; its exposure and power with a link to the
// Risks page; the changes that fix it and its matches; its end of support and pending AWS updates; its history (first
// seen, last seen affected, fixed and by what evidence); and its exceptions.

export type ResourcePageState =
  | { readonly kind: "model"; readonly model: ResourcePageModel }
  | { readonly kind: "not_found" }
  | { readonly kind: "first_run" }
  | { readonly kind: "unread"; readonly sentence?: string };

const list = (items: readonly string[], empty: string): string =>
  items.length === 0
    ? `<p class="muted">${escHtml(empty)}</p>`
    : `<ul>${items.map((i) => `<li>${i}</li>`).join("")}</ul>`;

function knowledgeSection(m: ResourcePageModel, now: number): string {
  const W = RESOURCE_WORDS;
  const k = m.knowledge;
  const lines = [`<p>${escHtml(W.state[k.state])}</p>`];
  if (k.reported_by !== null) lines.push(`<p class="muted">${escHtml(W.reported_by[k.reported_by])}</p>`);
  if (k.source !== null) {
    const src = SOURCE_WORD[k.source] ?? "another source";
    lines.push(
      `<p>${escHtml(k.as_of_ms === null ? W.source_only(src) : W.source_at(src, `${whenWords(k.as_of_ms)}, ${agoWords(Math.max(0, now - k.as_of_ms))}`))}</p>`,
    );
  }
  if (k.reason !== null) lines.push(`<p class="warn">${escHtml(W.reason(k.reason.split("_").join(" ")))}</p>`);
  const can = list(
    m.can_answer.map((c) => {
      const name =
        c.ecosystem === "platform" ? "the platform it runs on" : (ECOSYSTEM_WORD[c.ecosystem] ?? "other software");
      return escHtml(c.authoritative ? W.can_authoritative(name) : W.can_reports(name));
    }),
    W.can_none,
  );
  return `<section class="card" id="knowledge"><h2>${escHtml(W.knowledge)}</h2>${lines.join("")}<h3>${escHtml(W.can_answer)}</h3>${can}</section>`;
}

function exposureSection(m: ResourcePageModel): string {
  const W = RESOURCE_WORDS;
  if (m.exposure === null && m.power === null) {
    return `<section class="card" id="exposure"><h2>${escHtml(W.exposure)}</h2><p class="muted">${escHtml(W.exposure_none)}</p></section>`;
  }
  const lines: string[] = [];
  if (m.exposure !== null) {
    const { kind, reason } = m.exposure;
    const why = reason === null ? "" : ` ${escHtml(kind === "internet" ? VERSION_UNREAD : W.exposure_reason[reason])}`;
    lines.push(`<li>${escHtml(W.exposure_kind[kind])}${why}</li>`);
  }
  if (m.power !== null) lines.push(`<li>${escHtml(W.power[m.power])}</li>`);
  const graph =
    m.graph.length === 0
      ? ""
      : `<p>${escHtml(W.graph_link)}: ${m.graph.map((g) => `<span class="mono" title="${escHtml(g)}">${escHtml(refWords(g))}</span>`).join(", ")}.</p>`;
  return `<section class="card" id="exposure"><h2>${escHtml(W.exposure)}</h2><ul>${lines.join("")}</ul>${graph}</section>`;
}

function unitsAndMatches(m: ResourcePageModel): string {
  const W = RESOURCE_WORDS;
  const units = list(
    m.units.map(
      (u) =>
        `${severityBadge(u.severity)} <a href="/vulnerabilities?unit=${escHtml(u.id)}#u-${escHtml(u.id)}">${escHtml(BAND_NAME[u.band])}</a>`,
    ),
    W.units_none,
  );
  const rows = m.matches
    .map(
      (x) =>
        `<tr><td data-label="Advisory">${advLink(x.advisory)}</td><td data-label="Band">${escHtml(BAND_NAME[x.band])}</td><td data-label="Confidence">${escHtml(CONFIDENCE_WORD[x.confidence])}</td><td data-label="Runs">${x.installed === null ? "" : untrustedHtml(x.installed)}</td><td data-label="Fixed in">${x.fixed === null ? "" : untrustedHtml(x.fixed)}</td><td data-label="Exploited">${escHtml(EXPLOITED_WORD[x.exploited])}</td></tr>`,
    )
    .join("");
  const matches =
    rows === ""
      ? `<p class="muted">${escHtml(W.matches_none)}</p>`
      : `<table class="vtbl"><thead><tr><th>Advisory</th><th>Band</th><th>Confidence</th><th>Runs</th><th>Fixed in</th><th>Exploited</th></tr></thead><tbody>${rows}</tbody></table>`;
  return `<section class="card" id="matches"><h2>${escHtml(W.units)}</h2>${units}<h2>${escHtml(W.matches)}</h2>${matches}</section>`;
}

function lifeSection(m: ResourcePageModel): string {
  const W = RESOURCE_WORDS;
  return `<section class="card" id="support"><h2>${escHtml(W.lifecycle)}</h2>${list(
    m.lifecycle.map((l) => escHtml(lifeWords(l))),
    W.lifecycle_none,
  )}<h2>${escHtml(W.updates)}</h2>${list(
    m.updates.map((u) => escHtml(updateWords(u))),
    W.updates_none,
  )}</section>`;
}

function historyRow(h: ResourceHistoryRow): string {
  const W = RESOURCE_WORDS;
  const at = (iso: string): string => {
    const t = Date.parse(iso);
    return Number.isNaN(t) ? "an unknown time" : whenWords(t);
  };
  const parts: string[] = [escHtml(W.first_seen(at(h.first_seen)))];
  if (h.state === "open") parts.push(escHtml(W.still));
  if (h.state === "lost_sight") {
    parts.push(escHtml(W.last_seen(h.last_seen_affected === null ? "at an unknown time" : at(h.last_seen_affected))));
    parts.push(escHtml(W.lost((h.lost_reason ?? "unknown").split("_").join(" "))));
  }
  if (h.state === "closed" && h.closed !== null) {
    parts.push(escHtml(W.last_seen(at(h.last_seen_affected ?? h.first_seen))));
    parts.push(escHtml(W.closed_line(at(h.closed.at), W.closed_by[h.closed.by])));
    const now = h.closed.now_runs === null ? "" : `; it now runs ${untrustedHtml(h.closed.now_runs)}`;
    parts.push(`It ran ${untrustedHtml(h.closed.was)}${now}.`);
  }
  if (parts.length > 3) {
    return `<li>${advLink(h.advisory)}: ${parts[0]}<details class="fold"><summary>Resolution details</summary><p>${parts.slice(1).join(" ")}</p></details></li>`;
  }
  return `<li>${advLink(h.advisory)}: ${parts.join(" ")}</li>`;
}

function historySection(m: ResourcePageModel): string {
  const W = RESOURCE_WORDS;
  const body =
    m.history.length === 0
      ? `<p class="muted">${escHtml(W.history_none)}</p>`
      : `<ul>${m.history.map(historyRow).join("")}</ul>`;
  return `<section class="card" id="history"><h2>${escHtml(W.history)}</h2>${body}</section>`;
}

function exceptionsSection(m: ResourcePageModel, now: number): string {
  const W = RESOURCE_WORDS;
  const rows = m.exceptions
    .map((r) => {
      const reason = ACCEPTED_REASON_WORD[r.source === "scanner" ? "scanner" : r.reason] ?? r.reason;
      const left =
        r.ends_ms === null ? ACCEPTED_WORDS.open_ended : ACCEPTED_WORDS.left(Math.ceil((r.ends_ms - now) / 86_400_000));
      const by = r.source === "scanner" || r.signer === null ? ACCEPTED_WORDS.by_scanner : r.signer;
      const adv = r.advisory === null ? "" : ` ${advLink(r.advisory)}`;
      return `<li>${escHtml(reason)}${adv}; ${untrustedHtml(by)}; ${escHtml(left)}</li>`;
    })
    .join("");
  const notice = m.exceptions_unread
    ? `<p class="warn">${escHtml(ACCEPTED_WORDS.unread)}</p>`
    : rows
      ? ""
      : `<p class="muted">${escHtml(W.exceptions_none)}</p>`;
  return `<section class="card" id="exceptions"><h2>${escHtml(W.exceptions)}</h2>${notice}${rows ? `<ul>${rows}</ul>` : ""}<p><a href="/settings?tab=waits#exceptions">${escHtml(ACCEPTED_WORDS.verify)}</a></p></section>`;
}

/** The page's body for the state the reader found. */
export function resourceBody(state: ResourcePageState, handle: string, now_ms: number): string {
  const W = RESOURCE_WORDS;
  const back = `<p><a href="/vulnerabilities#by-resource">${escHtml(VULN_PAGE_WORDS.title)}</a></p>`;
  const head = `<h1>${escHtml(W.title)} <code>${escHtml(handle)}</code></h1>`;
  if (state.kind === "first_run")
    return `${head}<section class="card"><p class="empty-line">${escHtml(VULN_PAGE_WORDS.first_run)}</p></section>${back}`;
  if (state.kind === "unread")
    return `${head}<section class="card"><p class="warn">${escHtml(state.sentence ?? W.unread)}</p></section>${back}`;
  if (state.kind === "not_found")
    return `${head}<section class="card"><p class="empty-line">${escHtml(W.not_found)}</p></section>${back}`;
  const m = state.model;
  return [
    `<h1>${escHtml(W.title)}: ${subjectHtml(m.name)}</h1><p class="lede">${escHtml(W.lede)}</p>`,
    `<section class="card" id="what"><h2>${escHtml(W.where)}</h2><p>${escHtml(W.kind_in(KIND_WORD[m.kind], m.account, m.region))}</p>${
      shortSubject(m.name).name === m.name
        ? ""
        : `<details class="fold"><summary>${escHtml(CARD_WORDS.full_name)}</summary><p class="mono">${untrustedHtml(m.name, { max: 400 })}</p></details>`
    }</section>`,
    knowledgeSection(m, now_ms),
    exposureSection(m),
    unitsAndMatches(m),
    lifeSection(m),
    historySection(m),
    exceptionsSection(m, now_ms),
    back,
  ].join("");
}

async function stateOf(ctx: RequestContext, handle: string): Promise<ResourcePageState> {
  // A scan that matched nothing, or a match that could not be read, is said in the state's own sentence before this
  // page's reader is asked: that reader cannot tell either from a failed read.
  const held = await vulnHeld(ctx);
  if (held !== null) return { kind: "unread", sentence: held.sentence };
  const reader = ctx.deps.vulnDetail;
  if (reader === undefined) return { kind: "first_run" };
  try {
    const model = await reader.resource(handle);
    return model === null ? { kind: "not_found" } : { kind: "model", model };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "vuln_resource", error: errorInfo(e) });
    return { kind: "unread" };
  }
}

async function route(ctx: RequestContext): Promise<ConsoleResponse> {
  const handle = ctx.params.handle ?? "";
  if (!isHandle(handle))
    return messagePage(ctx, 404, "Not found", "That is not an address this page reads.", {
      href: "/vulnerabilities",
      label: "Vulnerabilities",
    });
  const state = await stateOf(ctx, handle);
  return html(
    200,
    shell({
      title: RESOURCE_WORDS.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "vulns",
      body: resourceBody(state, handle, ctx.now.getTime()),
    }),
  );
}

export const RESOURCE_ROUTES: Route[] = [
  {
    method: "GET",
    pattern: /^\/vulnerabilities\/r\/(?<handle>e\/[1-9A-HJ-NP-Za-km-z]{12}|res-[A-Za-z0-9]{1,16})$/,
    template: "/vulnerabilities/r/:handle",
    role: "viewer",
    handle: route,
  },
];
