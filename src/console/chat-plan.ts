import { escHtml } from "../render/dashboard.js";
import { planLabel, planSeal } from "../verifier/plan/challenge.js";
import type { HardenView, LiveSnapshot, PlanView } from "./model/cases.js";
import { planReadPath } from "./pages/case-response.js";
import { hardenRowHtml } from "./pages/harden.js";
import type { ConsoleRole } from "./types.js";
import { CASE_RESPONSE_WORDS } from "./words/case-response.js";
import { CHAT_PLAN_WORDS as W } from "./words/chat-plan.js";
import { SIGN_PATH_WORDS } from "./words/sign-path.js";

// what the chat draws beside an answer that is an intercept or a patch.

/** How many drafted rows a turn shows inline; the rest are counted. drafts at most three per question. */
export const CHAT_PROPOSALS_MAX = 3;

const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

/** The plan's own page, where its Sign hands the verifier's bytes to the signer. Null for an id of any other shape. */
export function chatSignHref(planId: string): string | null {
  return ULID_RE.test(planId) ? planReadPath(planId) : null;
}

/** The six seal words of a plan_hash, or null when it is not a SHA-256 hex digest. */
function sealOf(planSha256: string): string | null {
  if (!HEX64_RE.test(planSha256)) return null;
  try {
    return planSeal(planSha256).words.join(" ");
  } catch {
    return null;
  }
}

/** Sign as the chat draws it: for a keeper, a drafted, unsigned, unexpired plan, the one primary link and the seal. */
export function chatSignControlHtml(role: ConsoleRole, p: PlanView, nowMs: number): string {
  if (p.execution.state !== "drafted" || p.execution.signed_at !== null) return "";
  const href = chatSignHref(p.plan_id);
  const seal = sealOf(p.plan_sha256);
  if (href === null || seal === null) return "";
  if (Date.parse(p.plan.expires_at) <= nowMs) return `<p class="plan-sign-note">${escHtml(W.expired)}</p>`;
  if (role === "viewer") return `<p class="plan-sign-note">${escHtml(W.viewer_signs)}</p>`;
  return `<div class="plan-sign" data-plan-sign="${escHtml(p.plan_id)}"><a class="button primary" href="${escHtml(href)}">${escHtml(SIGN_PATH_WORDS.review)}</a><p class="plan-seal" title="${escHtml(`plan ${planLabel(p.plan_sha256)}`)}">${escHtml(CASE_RESPONSE_WORDS.seal_lead)} <span class="mono">${escHtml(seal)}</span>.</p></div>`;
}

/** The unsigned HARDEN rows over this case's own findings, in code's order. Empty when the record holds none. */
export function proposalsForCase(s: LiveSnapshot, caseId: string): HardenView[] {
  const c = s.cases.find((x) => x.case_id === caseId);
  if (c === undefined || s.harden === undefined) return [];
  const mine = new Set<string>(c.findings);
  return s.harden.filter((r) => r.findings.some((f) => mine.has(f)));
}

/** The rows inline under a patch answer, each linked to its place on Harden. "" when the case has none. */
export function proposalsHtml(s: LiveSnapshot, caseId: string): string {
  if (!s.cases.some((x) => x.case_id === caseId)) return "";
  if (s.harden === undefined) return `<p class="chat-proposals-none">${escHtml(W.proposals_none_written)}</p>`;
  const rows = proposalsForCase(s, caseId);
  if (rows.length === 0) return "";
  const shown = rows.slice(0, CHAT_PROPOSALS_MAX);
  const items = shown
    .map(
      (r) =>
        `${hardenRowHtml(r, s, null)
          .replace(/ id="h-[0-9a-f]{16}"/, "")
          .replace(
            /<\/li>$/,
            "",
          )}<p><a href="/harden#h-${escHtml(r.id.slice(0, 16))}">${escHtml(W.proposals_review)}</a></p></li>`,
    )
    .join("");
  const more = rows.length - shown.length;
  return `<section class="chat-proposals"><span class="label">${escHtml(W.proposals_head)}</span><ul class="proposals">${items}</ul>${more > 0 ? `<p class="muted">${escHtml(W.proposals_more(more))}</p>` : ""}</section>`;
}
