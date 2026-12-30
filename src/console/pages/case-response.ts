import { MAX_LINKED_ASKED } from "../../defend/contain.js";
import { displayWords } from "../../defend/display-words.js";
import { actionWords, PLAN_REFUSAL_WORDS, targetWords } from "../../defend/plan-words.js";
import { REFUSAL_WORDS } from "../../defend/words.js";
import { escHtml } from "../../render/dashboard.js";
import type { PlanRefusal, Step } from "../../verifier/plan/records.js";
import { draftPostForm } from "../authority/draft-form.js";
import { DEFEND_ACCESS_URL } from "../defend-access.js";
import { button } from "../html.js";
import { type CaseResponseFacts, caseCreationOffers, casePlansOf, caseResponseIn } from "../model/case-response.js";
import {
  type Actor,
  type Case,
  estateHtml,
  type LiveSnapshot,
  type PlanView,
  PREVIEW_CHECK_WORDS,
  quotedHtml,
  sentenceHtml,
} from "../model/cases.js";
import { testRunPreviewLine } from "../plan/words.js";
import { planAskFormId } from "../routes/defend.js";
import { boxWhy } from "../words/blocks.js";
import { CASE_RESPONSE_WORDS as W } from "../words/case-response.js";
import { DEFEND_ACCESS_WORDS as AW } from "../words/defend-access.js";
import { SIGN_PATH_WORDS as SW, timeLeftWords } from "../words/sign-path.js";
import { agoHtml, clockWords, responseWords } from "./case-words.js";
import { whyText } from "./why.js";

// The case page's Response section: where the response stands, the plan's preview words
// verbatim (the words the keeper signs, planWords of the body), then each step with its exact target, tranche, dry-run
// result, time box and undo, and its live state as Defend's executor reports it.

const STEP_WORDS: Readonly<Record<string, string>> = Object.freeze({
  pending: "waiting",
  running: "running",
  done: "done",
  failed: "failed",
  undone: "undone",
  stopped: "stopped",
});

const DRY_METHOD: Readonly<Record<Step["dry_run"]["method"], string>> = Object.freeze({
  aws_dryrun: "AWS dry run",
  k8s_dryrun: "Kubernetes dry run",
  live_reread: "live re-read",
});

/** What the section may offer: an intent issuer for a keeper who can ask Defend to act. Absent: nothing is offered. */
export interface ResponseOptions {
  readonly intent?: (formId: string) => string;
  /** no Defend licence. The plan is shown to read; Sign becomes Unlock, and nothing asks for a plan. */
  readonly locked?: { readonly license_id: string | null };
}

function refusalWords(code: PlanRefusal): string {
  return displayWords(
    (REFUSAL_WORDS as Readonly<Record<string, string>>)[code] ?? PLAN_REFUSAL_WORDS[code as never] ?? code,
  );
}

function boxWords(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0 && m > 0) return `${h} h ${m} min`;
  return h > 0 ? `${h} h` : `${m} min`;
}

function dryRunWords(s: Step): string {
  const how = `${DRY_METHOD[s.dry_run.method]} at ${clockWords(s.dry_run.at)}`;
  if (s.dry_run.outcome === "already") return `${how}: already in place.`;
  if (s.dry_run.outcome === "would_fail") {
    return `${how}: would fail. ${s.dry_run.code === undefined ? "" : refusalWords(s.dry_run.code)}`.trim();
  }
  return `${how}: would succeed.`;
}

/** The exact target: the identifier AWS or the API server holds, in full (the words carry it quarantined). */
function exactTarget(s: Step): string {
  const t = s.target;
  return t.cloud === "aws" ? String(t.arn) : `${String(t.cluster_arn)} ${String(t.kind)} ${String(t.name)}`;
}

function stepHtml(p: PlanView, s: Step): string {
  const run = p.execution.steps.find((r) => r.n === s.n);
  const status = run?.status ?? "pending";
  const w = actionWords(s.act);
  const tranche =
    s.tranche === "now"
      ? `<span class="tag tranche-now">runs when you sign</span>`
      : `<span class="tag tranche-held">${W.tranche_held}</span>`;
  const critical = s.class === "critical" ? `<span class="tag tag-critical">critical</span>` : "";
  const linked =
    s.entry === "linked" ? `<span class="tag tag-linked">linked by behavior, added by an approver</span>` : "";
  const result = run?.result ? `<p class="step-result">${sentenceHtml(run.result)}</p>` : "";
  return `<li class="step step-${status}" data-k="${escHtml(`${p.plan_id}-${s.n}`)}" data-s="${status}"><span class="step-n">${s.n}</span><div class="step-main"><p class="step-head"><b data-signed>${escHtml(displayWords(w.name))}</b> ${tranche}${critical}${linked}</p><p class="step-does" data-signed>${escHtml(displayWords(w.does))}</p><p class="step-target">${escHtml(targetWords(s.target))}</p><p class="step-exact mono">${escHtml(exactTarget(s))}</p><ul class="step-facts"><li class="step-dry">Tested: ${escHtml(dryRunWords(s))}</li><li class="step-box">${escHtml(SW.lasts_short(boxWords(s.time_box_s)))}${whyText(SW.lasts_why(boxWhy(s.act)))}</li><li class="step-undo" data-signed>Undo: ${escHtml(displayWords(s.undo.preview))}</li></ul>${result}</div><span class="step-status" data-step-status>${STEP_WORDS[status] ?? "waiting"}</span></li>`;
}

function signedLine(p: PlanView, nowMs: number): string {
  if (p.execution.signed_at !== null) {
    return `<p class="plan-meta">Signed ${agoHtml(p.execution.signed_at, nowMs)}${p.execution.signed_by === null ? "" : ` by ${escHtml(p.execution.signed_by)}`}.</p>`;
  }
  if (p.execution.state === "signed") return "";
  if (Date.parse(p.plan.expires_at) <= nowMs) {
    return `<p class="plan-meta">${escHtml(W.expired_unsigned(clockWords(p.plan.expires_at)))}</p>`;
  }
  return `<p class="plan-meta">Not signed yet. Sign by ${escHtml(clockWords(p.plan.expires_at))}.</p>`;
}

/** The plan's sign hand-off: it opens the signer over the verifier's bytes (routes/defend.ts signHandoffRoute). */
export const planSignPath = (planId: string): string => `/defend/plans/${planId}/sign`;
/** The plan's own page: every step in full, and the one sign button beside the six check words. */
export const planReadPath = (planId: string): string => `/defend/plans/${planId}`;

/**
 * The case's one primary action for a drafted, unexpired plan: Review the plan, straight into the signer, which shows
 * the plan and its six check words itself; then the plan's own page as Full plan. No check words here, so the case
 * never repeats the plan page's sign block.
 */
export function reviewActionHtml(
  p: Pick<PlanView, "plan_id" | "plan">,
  nowMs: number,
  field = "",
  options: { primary?: boolean; decision?: string; fullPlan?: boolean } = {},
): string {
  const left = timeLeftWords((Date.parse(p.plan.expires_at) - nowMs) / 1000);
  const decision = options.decision === undefined ? "" : `<p class="case-decision">${quotedHtml(options.decision)}</p>`;
  const fullPlan =
    options.fullPlan === false ? "" : `<a href="${escHtml(planReadPath(p.plan_id))}">${escHtml(SW.review)}</a>`;
  return `<div class="plan-review"${field}><a class="button${options.primary === false ? "" : " primary"}" href="${escHtml(planSignPath(p.plan_id))}">${escHtml(SW.review_and_sign)}</a>${decision}${fullPlan}<p class="plan-review-note"><time data-countdown="${escHtml(p.plan.expires_at)}">${escHtml(left)}</time> ${escHtml(SW.to_sign)}</p></div>`;
}

function signAction(p: PlanView, nowMs: number, o: ResponseOptions): string {
  if (p.execution.state !== "drafted" || p.execution.signed_at !== null) return "";
  if (Date.parse(p.plan.expires_at) <= nowMs) return "";
  if (o.locked !== undefined) {
    return `<div class="plan-sign" data-defend-locked><a class="button primary" href="${escHtml(DEFEND_ACCESS_URL)}" rel="noopener">${escHtml(AW.unlock)}</a><p class="plan-why">${escHtml(AW.unlock_note)}</p></div>`;
  }
  if (o.intent === undefined) return `<p class="plan-why">An approver signs the response.</p>`;
  return reviewActionHtml(p, nowMs);
}

function followLine(p: PlanView): string {
  const e = p.execution.follow;
  if (e === null) return "";
  return `<p class="plan-meta">${escHtml(W.follow_line(e.armed, e.contained, e.max))}</p>`;
}

function planBlock(p: PlanView, nowMs: number, o: ResponseOptions): string {
  // The plan's signed preview uses the same reading words as the passkey page.
  const words = `<ol class="plan-preview" aria-label="The words you sign" data-signed>${p.plan.preview.map((l) => `<li>${escHtml(testRunPreviewLine(l))}</li>`).join("")}</ol>`;
  const steps = p.plan.steps.map((s) => stepHtml(p, s)).join("");
  return `<div class="plan plan-${p.execution.state}" data-plan="${escHtml(p.plan_id)}"><h3>${sentenceHtml(p.title)}</h3>${signedLine(p, nowMs)}${signAction(p, nowMs, o)}${words}<ol class="steps">${steps}</ol>${followLine(p)}</div>`;
}

/** Linked actors no plan step serves yet: the ones a keeper may add. */
export function linkedOffered(c: Case, plan: PlanView | null): Actor[] {
  const served = new Set<string>(plan?.plan.steps.flatMap((s) => s.actor_ids) ?? []);
  return c.actors.filter((a) => a.entry === "linked" && !served.has(a.actor_id)).slice(0, MAX_LINKED_ASKED);
}

/** The linked actors, each with its own tick box. */
export function linkedActorsForm(c: Case, plan: PlanView | null, o: ResponseOptions): string {
  const offered = linkedOffered(c, plan);
  if (offered.length === 0) return "";
  const head = `<h3 class="linked-head">${W.linked_head}</h3>`;
  const rows = offered
    .map(
      (a) =>
        `<li><label><input type="checkbox" name="linked" value="${escHtml(a.actor_id)}"> ${estateHtml(a.value)} <span class="muted">${escHtml(a.what)}</span></label></li>`,
    )
    .join("");
  if (o.intent === undefined || plan === null) {
    const why = plan === null ? W.linked_none_yet : W.linked_always_held;
    return `<div class="linked-offer">${head}<p class="cc-note">${escHtml(why)}</p><ul class="linked-list">${offered.map((a) => `<li>${estateHtml(a.value)} <span class="muted">${escHtml(a.what)}</span></li>`).join("")}</ul></div>`;
  }
  return `<form method="post" action="/defend/plan-request" class="linked-offer">${head}<p class="cc-note">${escHtml(W.linked_ask)}</p><input type="hidden" name="intent" value="${escHtml(o.intent(planAskFormId(c.case_id)))}"><input type="hidden" name="case_id" value="${escHtml(c.case_id)}"><input type="hidden" name="case_sha256" value="${escHtml(plan.plan.case_sha256)}"><ul class="linked-list">${rows}</ul><button type="submit" class="secondary">Add the ticked actors to the response</button></form>`;
}

/** "Plan the remainder": after a step failed, a stop, or an expiry, a new plan of the steps not done. */
function remainderForm(c: Case, p: PlanView, o: ResponseOptions): string {
  if (o.intent === undefined) return "";
  const short =
    p.execution.state === "partly_failed" || p.execution.state === "stopped" || p.execution.state === "expired";
  if (!short) return "";
  return `<form method="post" action="/defend/plan-request" class="plan-remainder"><input type="hidden" name="intent" value="${escHtml(o.intent(planAskFormId(c.case_id)))}"><input type="hidden" name="case_id" value="${escHtml(c.case_id)}"><input type="hidden" name="case_sha256" value="${escHtml(p.plan.case_sha256)}"><input type="hidden" name="remainder_of" value="${escHtml(p.plan_id)}"><button type="submit" class="secondary">Plan the remainder</button></form>`;
}

export function previewBlock(
  preview: Extract<CaseResponseFacts, { mode: "watch" }>,
  lock: { readonly license_id: string | null } | null,
  primary: boolean,
): string {
  if (preview.parts.length === 0) return "";
  const parts = preview.parts
    .map((p) => {
      const steps = p.steps
        .map((x) => {
          const w = actionWords(x.act);
          const when = x.tranche === "now" ? AW.preview_now : AW.preview_held;
          return `<li class="step step-preview" data-preview-step="${x.n}"><span class="step-n">${x.n}</span><div class="step-main"><p class="step-head"><b data-signed>${escHtml(displayWords(w.name))}</b> <span class="tag">${escHtml(when)}</span></p><p class="step-target">${estateHtml(x.target)} <span class="muted">in ${escHtml(x.account)}</span></p><ul class="step-facts"><li class="step-dry">${escHtml(AW.preview_dry)} ${escHtml(PREVIEW_CHECK_WORDS)}</li><li class="step-box">${escHtml(AW.preview_box(boxWords(x.time_box_s)))}</li></ul></div></li>`;
        })
        .join("");
      return `<div class="plan plan-preview" data-defend-preview="${escHtml(p.case_id)}" data-part="${p.part}"><h3>${sentenceHtml(p.title)}</h3><ol class="steps">${steps}</ol></div>`;
    })
    .join("");
  const access =
    lock === null
      ? ""
      : `<div class="plan-sign" data-defend-locked><a class="button ${primary ? "primary" : "secondary"}" href="${escHtml(DEFEND_ACCESS_URL)}" rel="noopener">${escHtml(AW.request)}</a></div>`;
  return `<section class="defend-preview">${parts}${access}</section>`;
}

export function responseLead(
  s: LiveSnapshot,
  c: Case,
  facts: CaseResponseFacts,
  state = responseWords(s, c, facts),
): string {
  const manual =
    c.status === "active_attack" && (facts.mode !== "defend" || facts.state === "preparing" || facts.state === "none");
  const preparing = facts.mode === "defend" && facts.state === "preparing";
  const seen = c.response.scan?.at;
  const observation = seen === undefined ? "" : `${escHtml(W.preparing_seen(clockWords(seen)))} `;
  const check = preparing ? ` ${observation}<a href="/defend#waiting">${escHtml(W.preparing_link)}</a>.` : "";
  return `<p class="response-state" data-case-field="response"><span>${escHtml(state)}</span>${check}</p>${
    manual ? `<p>${button("#actors", W.manual_action, "primary")}</p><p>${escHtml(W.manual_steps)}</p>` : ""
  }`;
}

/** The section body; the case page wraps it in `<section id="response">`. */
export function responseSection(s: LiveSnapshot, c: Case, nowMs: number, given: ResponseOptions = {}): string {
  // locked, nothing that would file a plan request is offered.
  const o: ResponseOptions = given.locked === undefined ? given : { locked: given.locked };
  const facts = caseResponseIn(s, c, nowMs);
  const state = responseLead(s, c, facts);
  if (facts.mode === "watch") return `${state}${previewBlock(facts, o.locked ?? null, c.status !== "active_attack")}`;
  const plans = casePlansOf(s, c);
  const contain = plans.find((p) => p.stage === "contain") ?? null;
  const blocks = plans.map((p) => `${planBlock(p, nowMs, o)}${remainderForm(c, p, o)}`).join("");
  return `${state}${blocks}${linkedActorsForm(c, contain, o)}`;
}

/** The form sends the selected record and the current case version. The verifier chooses and pins the target. */
export function createdResourceOffer(c: Case, sha: string | null, intent: string | null): string {
  const offers = caseCreationOffers(c);
  if (offers.length === 0) return "";
  const consequences = offers
    .map(({ act, creator, event, event_id }, i) => {
      const kind = event.name === "CreateRole" ? W.created_role : W.created_user;
      const words = actionWords(act);
      const name = event.fields.find(({ field }) => field === (event.name === "CreateRole" ? "roleName" : "userName"));
      const named = name === undefined ? "" : ` ${estateHtml(name.value)}`;
      const select =
        intent === null || sha === null
          ? `<p><strong>${escHtml(kind)}${named}</strong></p>`
          : `<label><input type="radio" name="creation_event" value="${escHtml(event_id)}" required${i === 0 ? " checked" : ""}> ${escHtml(kind)}${named}</label>`;
      const source = `<a href="#${escHtml(event.id.replace("ev/", "ev-"))}">${escHtml(event.name)}</a>`;
      return `<li>${select}<p>${escHtml(displayWords(words.does))}</p><details><summary>${escHtml(W.creation_support)}</summary><p>${estateHtml(creator.value)} · <time datetime="${escHtml(event.at)}">${escHtml(event.at)}</time> · ${source}</p></details></li>`;
    })
    .join("");
  const list = `<ul>${consequences}</ul>`;
  const form =
    intent === null || sha === null
      ? list
      : draftPostForm(
          "/defend/plan-request",
          `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="case_id" value="${escHtml(c.case_id)}"><input type="hidden" name="case_sha256" value="${escHtml(sha)}">${list}<button type="submit" class="secondary">${escHtml(W.plan_resource)}</button>`,
        );
  return `<section class="linked-offer"><h3>${escHtml(W.created_resources)}</h3>${form}${sha === null ? `<p>${escHtml(W.creation_case_unread)}</p>` : ""}</section>`;
}
