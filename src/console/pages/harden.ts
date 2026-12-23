import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import { escHtml } from "../../render/escape.js";
import { agentFacts, agentStateWords } from "../agent-state.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { emptyState, noticeBox } from "../components.js";
import { readFold } from "../display-reads.js";
import { shell } from "../html.js";
import { html } from "../http.js";
import { readLive } from "../live-read.js";
import { type HardenView, type LiveSnapshot, sentenceHtml } from "../model/cases.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import {
  COUNTER_NOTE,
  COUNTER_TICK,
  COUNTER_WORDS,
  FINDINGS_HEAD,
  HARDEN_LEDE,
  HARDEN_TITLE,
  KIND_HEADINGS,
  MORE_FINDINGS,
  NO_PROPOSALS,
  NO_WHY,
  NOT_CROSS_CHECKED,
  NOT_READ,
  NOT_RUNNING,
  REFUTER_WORDS,
  replayWords,
  SIGN_REASON,
  SIGN_REVIEW,
  SIGNATURE_DOES,
  suppressWords,
  tightenWords,
  WHY_HEAD,
} from "../words/harden.js";
import { SHELL_EMPTY_WORDS } from "../words/rail.js";
import { findingPath } from "./findings.js";

// (item 5; A3.4): the Harden page. This page never signs and never writes.

/** The findings of one suppression row that get their own signature form; the rest are counted. */
export const SIGN_FORMS_PER_ROW = 5;

/** A proposal row's anchor on this page: other pages link to `/harden#<anchor>`. */
export const hardenAnchor = (id: string): string => `h-${id.slice(0, 16)}`;
const anchor = hardenAnchor;

function refuterOf(r: HardenView, snap: LiveSnapshot): { state: HardenView["refuter"]; words: string } {
  // A3.4: with the second model down, nothing that was not contested is "Checked" any more.
  if (snap.agent.state === "refuter_unavailable" && r.refuter !== "contested") {
    return { state: "not_checked", words: NOT_CROSS_CHECKED };
  }
  const words = REFUTER_WORDS[r.refuter];
  return { state: r.refuter, words: r.refuter === "contested" ? `${words} ${COUNTER_WORDS(r.counter)}` : words };
}

function whyBlock(r: HardenView, heading: "h3" | "h4"): string {
  if (r.why.length === 0) return `<p class="muted">${escHtml(NO_WHY)}</p>`;
  return `<${heading}>${escHtml(WHY_HEAD)}</${heading}><ul class="why">${r.why.map((s) => `<li>${sentenceHtml(s)}</li>`).join("")}</ul>`;
}

function counterBlock(r: HardenView): string {
  if (r.refuter !== "contested") return "";
  const kinds = [...new Set(r.counter)].map((k) => `<span class="mono">${escHtml(k)}</span>`).join(", ");
  return `<p class="contested">Counter-evidence: ${kinds}.</p>`;
}

const hidden = (name: string, value: string): string =>
  `<input type="hidden" name="${escHtml(name)}" value="${escHtml(value)}">`;

function suppressionForms(r: HardenView, intent: string, heading: "h3" | "h4"): string {
  const days = r.expires_days ?? 1;
  const shown = r.findings.slice(0, SIGN_FORMS_PER_ROW);
  const forms = shown.map((fid, i) => {
    const id = `${anchor(r.id)}-${i}`;
    const tick = r.requires_counter_ack
      ? `<p class="tick"><label><input type="checkbox" name="read_counter_evidence" value="1" required> ${escHtml(COUNTER_TICK)}</label></p><p class="muted">${escHtml(COUNTER_NOTE)}</p>`
      : "";
    const link = findingPath(fid);
    const open = link === null ? escHtml(fid) : `<a href="${escHtml(link)}">${escHtml(fid)}</a>`;
    return `<li>${authorityDraftForm("suppress", `${hidden("intent", intent)}${hidden("finding", fid)}${hidden("proposal", r.id)}${hidden("days", String(days))}<p>${open}. ${escHtml(suppressWords(days))}</p><label for="${id}-note">${escHtml(SIGN_REASON)}</label><input type="text" id="${id}-note" name="note" maxlength="200" required autocomplete="off">${tick}<p><button type="submit" class="primary">${escHtml(SIGN_REVIEW)}</button></p>`)}</li>`;
  });
  const more = r.findings.length - shown.length;
  return `<${heading}>${escHtml(FINDINGS_HEAD)}</${heading}><ul class="sign-list">${forms.join("")}</ul>${more > 0 ? `<p class="muted">${escHtml(MORE_FINDINGS(more))}</p>` : ""}`;
}

function tightenForm(r: HardenView, intent: string): string {
  if (r.setting === null || r.value === null) return "";
  const id = `${anchor(r.id)}-note`;
  return authorityDraftForm(
    "policy.change",
    `${hidden("intent", intent)}${hidden("key", r.setting)}${hidden("op", "set")}${hidden("v", String(r.value))}<p>${escHtml(tightenWords(r.setting, r.value))}</p><label for="${id}">${escHtml(SIGN_REASON)}</label><input type="text" id="${id}" name="note" maxlength="200" required autocomplete="off"><p><button type="submit" class="primary">${escHtml(SIGN_REVIEW)}</button></p>`,
  );
}

/** One proposal row. `intent` is null for a reader: no form is drawn, and the row says what a signature would do. */
export function hardenRowHtml(
  r: HardenView,
  snap: LiveSnapshot,
  intent: string | null,
  heading: "h2" | "h3" = "h3",
): string {
  const subheading = heading === "h2" ? "h3" : "h4";
  const ref = refuterOf(r, snap);
  const rule = r.rule === null ? "" : ` <span class="mono">${escHtml(r.rule)}</span>`;
  const subject = r.subject === null ? "" : ` <span class="subject">${sentenceHtml([r.subject])}</span>`;
  const replay =
    r.kind === "rule.tighten" && r.replay_count !== null ? `<p>${escHtml(replayWords(r.replay_count))}</p>` : "";
  const fix = r.fix === null ? "" : `<p class="fix">${sentenceHtml(r.fix)}</p>`;
  let act = "";
  if (intent !== null) {
    if (r.kind === "suppression") act = suppressionForms(r, intent, subheading);
    else if (r.kind === "rule.tighten") act = tightenForm(r, intent);
    else if (r.kind === "rule.draft") act = `<a href="/rules/new?draft=${escHtml(r.id)}">Review draft rule</a>`;
  }
  return `<li class="proposal harden-row${ref.state === "contested" ? " contested" : ""}" id="${anchor(r.id)}" data-kind="${r.kind}" data-refuter="${ref.state}"><${heading}>${escHtml(KIND_HEADINGS[r.kind])}${rule}${subject}</${heading}><p class="does">${escHtml(SIGNATURE_DOES[r.kind])}</p>${fix}${replay}${whyBlock(r, subheading)}<p class="refuter" data-state="${ref.state}">${escHtml(ref.words)}</p>${counterBlock(r)}${act}</li>`;
}

/** The page's body from a snapshot. `intent` is null for a viewer. */
export function hardenBody(snap: LiveSnapshot, intent: string | null): string {
  const head = `<div class="page-title"><h1>${escHtml(HARDEN_TITLE)}</h1></div><p class="lede">${escHtml(HARDEN_LEDE)}</p>`;
  const state = agentStateWords("harden", snap.agent.state, agentFacts(snap));
  const line = state === null ? "" : `<p class="agent-state">${escHtml(state)}</p>`;
  if (snap.agent.state === "rules_only" && !snap.agent.lanes?.length) return `${head}${line}`;
  const rows = snap.harden;
  if (rows === undefined || rows.length === 0)
    return `${head}${line}<p class="empty-line">${escHtml(NO_PROPOSALS)}</p>`;
  return `${head}${line}<ul class="proposals harden-list">${rows.map((r) => hardenRowHtml(r, snap, intent, "h2")).join("")}</ul>`;
}

async function hardenPage(ctx: RequestContext): Promise<ConsoleResponse> {
  const read = await readLive(ctx);
  const intent =
    ctx.role === "viewer" ? null : ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime());
  let body: string;
  const state = ctx.deps.config.installedScanner ? await readFold(ctx) : null;
  if (ctx.deps.config.installedScanner && !installedInvestigationLanes(state)) {
    const fixes = read.kind === "ok" ? (read.snap.harden ?? []) : [];
    body = `<h1>${escHtml(HARDEN_TITLE)}</h1><p><a href="/agents">Review investigation lanes</a></p>`;
    if (read.kind === "unread") {
      body += noticeBox({
        tone: "warn",
        messageHtml: escHtml(NOT_READ),
        next: { href: "/install#health", label: "Check Health" },
      });
    }
    if (fixes.length > 0) {
      body += `<ul class="proposals harden-list">${fixes.map((r) => `<li id="${anchor(r.id)}">${sentenceHtml(r.fix ?? [])}</li>`).join("")}</ul>`;
    } else if (read.kind !== "unread") {
      body += emptyState({
        what: SHELL_EMPTY_WORDS.harden_empty,
        next: { href: "/posture", label: "Open Risks" },
        secondary: { href: "/findings", label: "Open Findings" },
      });
    }
  } else if (read.kind === "ok") body = hardenBody(read.snap, intent);
  else {
    const head = `<div class="page-title"><h1>${escHtml(HARDEN_TITLE)}</h1></div>`;
    body =
      read.kind === "unread"
        ? `${head}${noticeBox({ tone: "warn", messageHtml: escHtml(NOT_READ), next: { href: "/install#health", label: "Check Health" } })}`
        : `${head}${emptyState({ what: NOT_RUNNING, next: { href: "/posture", label: "Open Risks" } })}`;
  }
  return html(
    200,
    shell({
      title: HARDEN_TITLE,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "harden",
      body,
    }),
  );
}

export const HARDEN_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/harden$/, template: "/harden", role: "viewer", handle: hardenPage },
];
