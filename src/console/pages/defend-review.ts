import type { Json } from "../../authority/kernel/strictjson.js";
import { type ContainOption, isListenerPolicyPlan } from "../../defend/contain.js";
import { displayWords } from "../../defend/display-words.js";
import { DRILL_WORDS, type DrillPath, drillSecondWords } from "../../defend/drill.js";
import {
  ACTION_WORDS,
  BLAST_LABELS,
  CAVEAT_WORDS,
  earlyUndoWords,
  INVERSE_RULE_WORDS,
  REFUSAL_WORDS,
  STEP_WORDS,
} from "../../defend/words.js";
import { escHtml } from "../../render/dashboard.js";
import type { Caveat, DefendActionId, InverseRule, RefusalCode, StepOp } from "../../verifier/actions/table.js";
import { listenerConfig } from "../../verifier/actions/table.js";
import type { BLAST_KEYS } from "../../verifier/parse.js";
import { actionAdminHtml } from "../plan/action-impact.js";
import { clockDayWords } from "../words/blocks.js";
import { REFUSED_PLAN_WORDS, CONTAIN_PANEL_WORDS as W } from "../words/defend-page.js";
import { dateTimeWords } from "../words/when.js";

// The Contain panel and the Defend review (steps 1 and 3).

type Obj = { readonly [key: string]: Json };

const s = (v: Json | undefined): string => (typeof v === "string" ? v : "");

/** "1 hour", "4 hours", "90 minutes", "3 days". */
export function durationWords(seconds: number): string {
  const plural = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (seconds % 86400 === 0 && seconds >= 2 * 86400) return plural(seconds / 86400, "day");
  if (seconds % 3600 === 0) return plural(seconds / 3600, "hour");
  return plural(Math.ceil(seconds / 60), "minute");
}

export function actionName(action: string): string {
  return Object.hasOwn(ACTION_WORDS, action) ? displayWords(ACTION_WORDS[action as DefendActionId].name) : action;
}

export function targetLine(t: Obj): string {
  if (t.cloud === "k8s") {
    const ns = typeof t.namespace === "string" ? `${t.namespace}/` : "";
    return `<code>${escHtml(`${s(t.kind)} ${ns}${s(t.name)}`)}</code> <span class="muted">uid ${escHtml(s(t.uid))}</span>`;
  }
  return `<code>${escHtml(s(t.arn))}</code>`;
}

/** A target as a person names it, without the account: "role/ci-deployer", "Pod prod/web-1". Plain text. */
export function targetText(t: Obj): string {
  return t.cloud === "k8s"
    ? `${s(t.kind)} ${typeof t.namespace === "string" ? `${t.namespace}/` : ""}${s(t.name)}`
    : s(t.arn).split(":").slice(5).join(":");
}

/**
 * What a target is, whichever pins name it: the verifier also binds a role or user to its unique id, so targets compare
 * by kind and ARN (a cluster object by its uid).
 */
export function targetKey(t: Obj): string {
  return t.cloud === "k8s" ? `k8s ${s(t.cluster_arn)} ${s(t.uid)}` : `aws ${s(t.type)} ${s(t.arn)}`;
}

/** "4444 5555 6666": an account id in groups of four, as the review shows it. */
export const accountWords = (account: string): string => account.replace(/(\d{4})(?=\d)/g, "$1 ");

// ---- The Contain panel (step 1)

export interface ContainPanelInput {
  readonly path: string;
  readonly options: readonly ContainOption[];
  /** The intent for POST <path>/defend/plan; null when the reader may not ask for a plan. */
  readonly intent: string | null;
  /** Why no form is offered, when none is. */
  readonly why: string | null;
  /** The open case this finding belongs to: its response plan is the primary way to contain it. */
  readonly caseId?: string | null;
  /** The finding belongs to an open case that has no response plan to point to. */
  readonly caseNoPlan?: boolean;
  /** What a single action planned from here waits for after its signature (singleActionWait), when known. */
  readonly wait?: string | null;
  /**
   * The targets a single action in force contains (targetKey), each with when it ends and the words of an undo signed
   * for it: no plan is offered for them again.
   */
  readonly held?: readonly { readonly target_key: string; readonly ends_ms: number; readonly undo?: string | null }[];
  /** The console's clock: an end today is said by its time alone. */
  readonly now_ms?: number;
  readonly gone?: readonly string[];
}

/** What one action planned from a finding waits for after its signature, counted as the verifier counts. */
export function singleActionWait(need: {
  readonly keepers: number;
  readonly confirmation: boolean;
  readonly hold_s: number;
}): string {
  if (!need.confirmation) return W.applies;
  if (need.keepers >= 2) return W.waits_second;
  return W.waits_solo(durationWords(need.hold_s));
}

/** The panel: one card per option, its items, its class and its default box, and one button each. */
export function renderContainPanel(p: ContainPanelInput): string {
  const head = `<h2 id="contain">Contain</h2>`;
  const gone = (p.gone ?? []).map((g) => `<p>${escHtml(g)}</p>`).join("");
  if (p.options.length === 0) {
    if (gone !== "") return `<section class="card" aria-labelledby="contain">${head}${gone}</section>`;
    return `<section class="card" aria-labelledby="contain">${head}<p>${escHtml(
      p.why ??
        "This finding's records name no target Warden can pin to an id AWS or the cluster wrote, so no containment is offered.",
    )}</p></section>`;
  }
  const inCase = typeof p.caseId === "string" && p.caseId !== "";
  const wait = typeof p.wait === "string" ? ` <span class="muted">${escHtml(p.wait)}</span>` : "";
  const heldOf = (o: ContainOption) => {
    const found = o.items.map((it) => p.held?.find((h) => h.target_key === targetKey(it.target as Obj)));
    const held = found.filter((h) => h !== undefined);
    if (held.length === 0 || held.length !== found.length) return null;
    const first = held.reduce((a, b) => (b.ends_ms < a.ends_ms ? b : a));
    return { until: first.ends_ms, undo: held.map((h) => h.undo ?? "").find((u) => u !== "") ?? "" };
  };
  const when = (ms: number) => (p.now_ms === undefined ? dateTimeWords(ms) : clockDayWords(ms, p.now_ms));
  const cards = p.options.map((o) => {
    const items = o.items
      .map(
        (it, n) =>
          `<li>${n === 0 ? "" : "With it: "}<b>${escHtml(actionName(it.action))}</b> ${targetLine(it.target as Obj)}<br><span class="muted">Ends by itself after ${escHtml(durationWords(it.time_box_s))}.</span></li>`,
      )
      .join("");
    const held = heldOf(o);
    const form =
      held !== null
        ? `<p class="contain-held">${escHtml(W.held_until(when(held.until)))}${held.undo === "" ? "" : ` ${escHtml(held.undo)}`}</p>`
        : p.intent === null
          ? ""
          : `<form method="post" action="${escHtml(p.path)}/defend/plan"><input type="hidden" name="intent" value="${escHtml(p.intent)}"><input type="hidden" name="option" value="${escHtml(o.key)}"><button class="button${inCase ? "" : " primary"}" type="submit">${escHtml(W.plan_one)}</button>${wait}</form>`;
    return `<div class="contain-opt"><ul>${items}</ul><p class="muted">Class: ${escHtml(o.base_class)}, unless the plan finds a reason to raise it.</p>${form}</div>`;
  });
  const why = p.intent === null && p.why !== null ? `<p class="muted">${escHtml(p.why)}</p>` : "";
  // "Or plan one action" only while one is left to plan.
  const open = p.options.some((o) => heldOf(o) === null);
  const primary = inCase
    ? `<p>${escHtml(W.in_case)}</p><p><a class="button primary" href="/c/${escHtml(p.caseId as string)}#response">${escHtml(W.open_case)}</a></p>${open ? `<p class="muted">${escHtml(W.or_single)}</p>` : ""}`
    : p.caseNoPlan === true
      ? `<p>${escHtml(W.in_case_no_plan)}</p>`
      : "";
  return `<section class="card" aria-labelledby="contain">${head}${primary}<p>Planning changes nothing: the verifier reads the target and shows you exactly what would happen before anyone signs.</p>${gone}${why}${cards.join("")}</section>`;
}

// ---- Who must sign

/**
 * The "Who must sign" line, from the plan's class and quorum alone. Two approvers: "You, then another approver confirms".
 */
export function whoMustSign(
  need: { readonly keepers: number; readonly confirmation: boolean; readonly hold_s: number; readonly why: string },
  terminal: boolean,
): string {
  // the same count check 8 applies (quorum.ts signingNeed), so the page never promises less than the verifier will ask
  // for.
  if (!need.confirmation) return "You: one passkey signature, and it applies.";
  if (terminal) return "You, then another approver signs in the terminal.";
  if (need.keepers >= 2) {
    return "You, then another approver confirms.";
  }
  if (need.hold_s === 0) return W.solo_confirm;
  return W.solo_sign(durationWords(need.hold_s));
}

// ---- The review (step 3)

export interface ReviewInput {
  readonly planId: string;
  /** The plan result as the verifier wrote it and readPlanResult read it. */
  readonly plan: Obj;
  /** The plan request's evidence, as the console wrote it. */
  readonly evidence: Obj;
  readonly note: string;
  readonly who: string;
  /** The intent for POST /defend/p/<id>/sign; null when the reader may not sign. */
  readonly intent: string | null;
  readonly why: string | null;
  /** One approver in the census: an early undo waits out the kernel's early-undo hold (earlyUndoWords). */
  readonly solo: boolean;
  /**
   * the drill beside the signature, with the intent for POST /defend/p/<id>/drill (null when the reader may not sign)
   * and the second reading it goes through. Absent: no drill is offered.
   */
  readonly drill?: { readonly intent: string | null; readonly path: DrillPath };
}

function list(items: readonly string[], empty: string): string {
  return items.length === 0 ? `<p class="muted">${escHtml(empty)}</p>` : `<ul>${items.join("")}</ul>`;
}

function itemsOf(plan: Obj): Obj[] {
  return Array.isArray(plan.items) ? (plan.items as Obj[]) : [];
}

function happens(it: Obj): string {
  const action = s(it.action);
  const words = Object.hasOwn(ACTION_WORDS, action) ? ACTION_WORDS[action as DefendActionId] : null;
  const t = it.target as Obj;
  const binding = it.binding as Obj;
  const steps = (Array.isArray(binding.forward) ? (binding.forward as Obj[]) : []).map(
    (st) =>
      `<li>${escHtml(STEP_WORDS[s(st.op) as StepOp] ?? s(st.op))} <code>${escHtml(s(st.resource_arn))}</code></li>`,
  );
  const acct =
    t.cloud === "aws" ? `<p class="muted">Account ${escHtml(s(t.account).replace(/(\d{4})(?=\d)/g, "$1 "))}</p>` : "";
  const tls = t.type === "elbv2.listener" ? listenerConfig(t) : null;
  const settings =
    tls === null
      ? ""
      : `<p>Current policy <code>${escHtml(tls.before)}</code></p><p>Proposed policy <code>${escHtml(tls.after)}</code></p>`;
  return `<div class="contain-opt"><h3>${escHtml(words === null ? action : displayWords(words.name))}</h3><p>${escHtml(words === null ? "" : displayWords(words.does))}</p><p>${targetLine(t)}</p>${acct}${settings}<ol>${steps.join("")}</ol>${it.effective === "partial" ? `<p class="warn">Only part of this can be done; the verifier says which steps.</p>` : ""}</div>`;
}

function mayBreak(it: Obj): string[] {
  const info = it.info as Obj;
  const caveats = (Array.isArray(info.caveats) ? (info.caveats as string[]) : []).map(
    (c) => `<li>${escHtml(displayWords(CAVEAT_WORDS[c as Caveat] ?? c))}</li>`,
  );
  const blast = info.blast as Obj;
  const figures = Object.keys(blast).map(
    (k) =>
      `<li>${escHtml(BLAST_LABELS[k as (typeof BLAST_KEYS)[number]] ?? k)}: ${escHtml(String(blast[k] as number))}</li>`,
  );
  return [...caveats, ...figures];
}

function undone(it: Obj, at: string): string {
  const binding = it.binding as Obj;
  const info = it.info as Obj;
  const rule = INVERSE_RULE_WORDS[s(binding.inverse_rule) as InverseRule] ?? s(binding.inverse_rule);
  const preview = (Array.isArray(info.inverse_preview) ? (info.inverse_preview as Obj[]) : []).map(
    (st) => `<li>${escHtml(STEP_WORDS[s(st.op) as StepOp] ?? s(st.op))}</li>`,
  );
  return `<li>${escHtml(rule)}${preview.length === 0 ? "" : ` As of ${escHtml(at)}, that is:<ol>${preview.join("")}</ol>`}</li>`;
}

export const REVIEW_CLASS_WORDS: Readonly<Record<string, string>> = Object.freeze({
  standard: "standard (one signature)",
  critical: "critical (needs a second reading)",
});

function summaryLine(items: readonly Obj[], who: string): string {
  const parts = items.map((it) => {
    const t = it.target as Obj;
    const target = targetText(t);
    const acct = t.cloud === "aws" ? ` in account ${accountWords(s(t.account))}` : "";
    return `<b>${escHtml(actionName(s(it.action)))}</b> <code>${escHtml(target)}</code>${escHtml(acct)}, for ${escHtml(durationWords(it.time_box_s as number))}`;
  });
  return `<p class="review-summary">${parts.join("; ")}. <span class="muted">Who must sign:</span> ${escHtml(who)}</p>`;
}

/** The review page's body: a one-line summary, every step 3 names, the dry run, then one button. */
export function renderReview(r: ReviewInput): string {
  const items = itemsOf(r.plan);
  const at = s(r.plan.at);
  const ends = items.map(
    (it) =>
      `<li>${escHtml(actionName(s(it.action)))}: ${escHtml(durationWords(it.time_box_s as number))} after it is applied, unless an approver renews it. ${escHtml(earlyUndoWords(r.solo))}</li>`,
  );
  const ev = r.evidence;
  const rests =
    ev.kind === "finding"
      ? [
          `<li>Finding <a href="/${escHtml(s(ev.finding_id))}"><code>${escHtml(s(ev.finding_id))}</code></a>, rule <code>${escHtml(s(ev.rule_id))}</code>, run <code>${escHtml(s(ev.run_id))}</code></li>`,
          `<li class="muted">As the console describes it: ${escHtml(s(ev.title))}</li>`,
        ]
      : [`<li>An approver's statement.</li>`];
  rests.push(
    `<li>Plan <code>${escHtml(r.planId)}</code> from verifier build <code>${escHtml(s(r.plan.verifier_build).slice(0, 12))}</code>, evidence ${escHtml(s(r.plan.evidence_check))}</li>`,
  );
  const button =
    r.intent === null
      ? `<p class="muted">${escHtml(r.why ?? "Only an approver can sign this.")}</p>`
      : `<form method="post" action="/defend/p/${escHtml(r.planId)}/sign"><input type="hidden" name="intent" value="${escHtml(r.intent)}"><button class="button primary" type="submit">Sign with your passkey</button></form>`;
  const drill =
    r.drill === undefined || isListenerPolicyPlan(r.plan)
      ? ""
      : `<section class="card"><h2>Test run</h2><p>${escHtml(DRILL_WORDS.lead)}</p><p>${escHtml(drillSecondWords(r.drill.path))}</p>${
          r.drill.intent === null
            ? ""
            : `<form method="post" action="/defend/p/${escHtml(r.planId)}/drill"><input type="hidden" name="intent" value="${escHtml(r.drill.intent)}"><button class="button" type="submit">${escHtml(DRILL_WORDS.button)}</button></form>`
        }</section>`;
  const cls = s(r.plan.class);
  return [
    `<h1>Review before you sign</h1>`,
    `<div class="card">${summaryLine(items, r.who)}<p>Signing asks Warden's verifier to make this change to your accounts for the time shown, records who signed, and can be undone.</p><p class="muted">Class: ${escHtml(REVIEW_CLASS_WORDS[cls] ?? cls)}. Note: ${escHtml(r.note)}</p></div>`,
    `<section class="card"><h2>What will happen</h2>${items.map(happens).join("")}</section>`,
    `<section class="card"><h2>What may break</h2>${list(items.flatMap(mayBreak), "The plan names nothing this may break.")}</section>`,
    `<section class="card"><h2>How it is undone</h2><ul>${items.map((it) => undone(it, at)).join("")}</ul></section>`,
    `<section class="card"><h2>When it ends by itself</h2><ul>${ends.join("")}</ul></section>`,
    `<section class="card"><h2>Who must sign</h2><p>${escHtml(r.who)}</p></section>`,
    `<details class="card"><summary><h2>What it rests on</h2></summary><ul>${rests.join("")}</ul></details>`,
    drill,
    actionAdminHtml(items),
    `<div class="card">${button}</div>`,
  ].join("\n");
}

/** The review of an undo or a renewal: what it covers, for how long, who must sign, and the approver's words. */
export function renderRefReview(
  r: ReviewInput & { readonly act12: string; readonly steps?: readonly number[] },
): string {
  const items = itemsOf(r.plan);
  const undo = r.plan.intent === "revert";
  const box = Math.min(...items.map((it) => Number(it.time_box_s ?? 0)));
  const lead = `${undo ? "Undo" : "Renew"} <code>${escHtml(r.act12)}</code>: ${escHtml(undo ? W.undo_lead : W.renew_lead(durationWords(box)))}`;
  // A plan's answer carries one step's item; the signed act covers every step in effect, each to the one new end.
  const steps = r.steps ?? [];
  const covers =
    steps.length > 0
      ? [
          ...steps.map((n) => `<li>Step ${escHtml(String(n))} of the plan</li>`),
          `<li class="muted">${escHtml(undo ? W.plan_undo_covers : W.plan_renew_covers(durationWords(box)))}</li>`,
        ]
      : items.map((it) => `<li>${targetLine(it.target as Obj)}: ${escHtml(actionName(s(it.action)))}</li>`);
  const button =
    r.intent === null
      ? `<p class="muted">${escHtml(r.why ?? "Only an approver can sign this.")}</p>`
      : `<form method="post" action="/defend/p/${escHtml(r.planId)}/sign"><input type="hidden" name="intent" value="${escHtml(r.intent)}"><button class="button primary" type="submit">Sign with your passkey</button></form>`;
  const cls = s(r.plan.class);
  return [
    `<h1>Review before you sign</h1>`,
    `<div class="card"><p class="review-summary">${lead} <span class="muted">Who must sign:</span> ${escHtml(r.who)}</p><p class="muted">Class: ${escHtml(REVIEW_CLASS_WORDS[cls] ?? cls)}. Why: ${escHtml(r.note)}</p></div>`,
    undo ? "" : actionAdminHtml(items, (r.steps ?? []).length === 0),
    `<section class="card"><h2>What it covers</h2><ul>${covers.join("")}</ul></section>`,
    `<section class="card"><h2>Who must sign</h2><p>${escHtml(r.who)}</p></section>`,
    `<details class="card"><summary><h2>What it rests on</h2></summary><ul><li>An approver's statement.</li><li>Plan <code>${escHtml(r.planId)}</code> from verifier build <code>${escHtml(s(r.plan.verifier_build).slice(0, 12))}</code>, evidence ${escHtml(s(r.plan.evidence_check))}</li></ul></details>`,
    `<div class="card">${button}</div>`,
  ].join("\n");
}

/** The verifier has not answered yet: nothing to sign, and the page reloads itself. */
export function renderPlanning(planId: string): string {
  return `<div class="card"><h1>Planning</h1><p>The verifier is reading the target for plan <code>${escHtml(planId)}</code>. This usually takes a few seconds; reload this page to see the plan.</p></div>`;
}

/** The verifier refused to plan: its reason in words, and nothing to sign. */
export function renderPlanRefused(planId: string, code: string, own?: string, field: string | null = null): string {
  const words =
    own ??
    (Object.hasOwn(REFUSAL_WORDS, code) ? displayWords(REFUSAL_WORDS[code as RefusalCode]) : "The verifier refused.");
  return `<div class="card"><h1>Not planned</h1><p>${escHtml(words)}</p><p>${escHtml(REFUSED_PLAN_WORDS.code(code, field))}</p><p class="muted">Plan <code>${escHtml(planId)}</code>. Nothing was changed and nothing can be signed.</p></div>`;
}

/** After "Sign with your passkey": the act's seal, and the signer that shows the same seal. */
export function renderSignHandoff(input: {
  readonly seal: string;
  readonly act12: string;
  readonly link: string;
  /** a drill says so first. */
  readonly drill?: boolean;
}): string {
  const title = input.drill === true ? DRILL_WORDS.handoff : "Sign with your passkey";
  const lead = input.drill === true ? `<p>${escHtml(DRILL_WORDS.lead)}</p>` : "";
  return `<div class="card"><h1>${escHtml(title)}</h1>${lead}<p>The signing page shows this action in its own words and these check words. Sign only if the check words there are the same.</p><p><b>${escHtml(input.seal)}</b></p><p class="muted">Action <code>${escHtml(input.act12)}</code>. This request expires if it is not signed in time.</p><p><a class="button primary" href="${escHtml(input.link)}">Open the signing page</a></p></div>`;
}
