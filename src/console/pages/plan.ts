import { PLAN_REFUSAL_WORDS } from "../../defend/plan-words.js";
import { RECOVERY_WARNING, REFUSAL_WORDS } from "../../defend/words.js";
import { escHtml } from "../../render/escape.js";
import { planLabel, planSeal } from "../../verifier/plan/challenge.js";
import type { PlanRefusal, ResponsePlan, Step } from "../../verifier/plan/records.js";
import { currentCase } from "../authority/case-forms.js";
import { PLAN_JS } from "../client-plan.js";
import { DEFEND_ACCESS_URL } from "../defend-access.js";
import { deploymentOf, deploymentText } from "../defend-deployment.js";
import { messagePage, shell } from "../html.js";
import { html, redirect } from "../http.js";
import { DEFEND_INTENT_TTL_MS } from "../intent.js";
import { readLive, snapOf, UNREAD_WORDS } from "../live-read.js";
import { caseCreationOffers, caseResponseIn } from "../model/case-response.js";
import {
  type Actor,
  type Case,
  caseIn,
  estateHtml,
  type LiveSnapshot,
  NOT_RUNNING_WORDS,
  type PlanView,
  planIn,
  quotedHtml,
  sentenceHtml,
  sentenceText,
} from "../model/cases.js";
import { type DefendLock, defendLock, PLAN_ID, type SignReadiness, signReadiness } from "../plan/sign.js";
import {
  type AliasOf,
  accountWords,
  displayWords,
  originHandle,
  PLAN_STATE_WORDS,
  planBlocks,
  previewLines,
  STEP_STATUS_WORDS,
  type StepBlock,
  targetAccount,
  targetDisplay,
} from "../plan/words.js";
import { canSignCasePlan, planAskFormId } from "../routes/defend.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { boxWhy } from "../words/blocks.js";
import { DEFEND_ACCESS_WORDS } from "../words/defend-access.js";
import { attackLicence } from "../words/plain.js";
import { SIGN_PATH_WORDS as SW, timeLeftWords } from "../words/sign-path.js";
import { CASE_STATUS_WORDS } from "../words/status.js";
import {
  createdResourceOffer,
  linkedActorsForm,
  planReadPath,
  planSignPath,
  previewBlock,
  responseLead,
  reviewActionHtml,
} from "./case-response.js";
import { severityHtml } from "./severity.js";
import { actorAnchor } from "./swarm-svg.js";
import { whyText } from "./why.js";

// ("Response"): the response panel and the plan page.

const pad2 = (n: number) => String(n).padStart(2, "0");
function clockOf(iso: string | null): string {
  if (iso === null) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} UTC`;
}
/**
 * The live record's own clock for the words drawn from it (deadlines, countdowns): the snapshot's `at`, which is what
 * the client's poll keeps time against, so the first paint and the first tick agree.
 */
function recordNow(snap: LiveSnapshot, fallback: Date): Date {
  const at = Date.parse(snap.at);
  return Number.isFinite(at) ? new Date(at) : fallback;
}

function countdown(iso: string, now: Date): string {
  const left = (Date.parse(iso) - now.getTime()) / 1000;
  return Number.isNaN(left) ? "" : timeLeftWords(left);
}
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

const DRY_METHOD: Readonly<Record<Step["dry_run"]["method"], string>> = {
  aws_dryrun: "AWS dry run",
  k8s_dryrun: "Kubernetes dry run",
  live_reread: "live re-read",
};

function refusalWords(code: PlanRefusal): string {
  return displayWords(
    (REFUSAL_WORDS as Readonly<Record<string, string>>)[code] ?? PLAN_REFUSAL_WORDS[code as never] ?? code,
  );
}

function dryRunWords(s: Step): string {
  const how = `${DRY_METHOD[s.dry_run.method]} at ${clockOf(s.dry_run.at)}`;
  if (s.dry_run.outcome === "already") return `${how}: already in place.`;
  if (s.dry_run.outcome === "would_fail") {
    return `${how}: would fail. ${s.dry_run.code === undefined ? "" : refusalWords(s.dry_run.code)}`.trim();
  }
  return `${how}: would succeed.`;
}

interface Controls {
  readonly recording?: boolean;
  readonly ready: SignReadiness;
  /** no Defend licence; the plan is shown to read, and Sign becomes Unlock. */
  readonly lock: DefendLock | null;
  /** A keeper (not a viewer): the sign link is offered; the plan's own page says what else is missing. */
  readonly signer: boolean;
  /** The install's account aliases, from the newest board: accounts read `alias (4444…6666)`. */
  readonly aliasOf?: AliasOf;
  /**
   * The plan page's own sign box (/defend/plans/:id): the signer link it builds from the verifier's bytes, or the reason
   * this keeper cannot sign. Absent on the case's response, whose button opens that page.
   */
  readonly signHtml?: string;
  readonly waitingForApproval?: boolean;
  /** The case's actors, so each step names the tree node it contains as the case's tree names it. */
  readonly actors?: readonly Actor[];
  /** The case is an active attack, which licenses the attack words in the plan's part name. */
  readonly attack?: boolean;
  /** What containment does not fix (the case's Still exposed): each is also a task the person does themselves. */
  readonly exposed?: Case["still_exposed"];
}

function controlsFor(
  ctx: RequestContext,
  ready: SignReadiness,
  lock: DefendLock | null,
  aliasOf?: AliasOf,
  kase?: Case | null,
): Controls {
  return {
    ready,
    lock,
    recording: ctx.deps.live?.recording === true,
    signer: ctx.role !== "viewer",
    ...(aliasOf === undefined ? {} : { aliasOf }),
    ...(kase === undefined || kase === null
      ? {}
      : { actors: kase.actors, attack: kase.status === "active_attack", exposed: kase.still_exposed }),
  };
}

/**
 * The install's account aliases, as the newest board names them, so a plan reads `prod (4444…6666)`. A board that
 * cannot be read leaves every account as its id: the words never wait on it.
 */
export async function accountAliases(ctx: RequestContext): Promise<AliasOf> {
  try {
    const board = await ctx.deps.store.dashboard();
    const accounts = (board as { accounts?: readonly { id: string; alias?: string }[] } | null)?.accounts ?? [];
    const map = new Map(accounts.map((a) => [a.id, a.alias]));
    return (id) => map.get(id);
  } catch {
    return () => undefined;
  }
}

/** The plan's id above its six words, in the face and size the signer draws them in. */
export function planIdLine(plan: string): string {
  return `<p class="plan-id"><span class="plan-id-label">Plan</span><span class="plan-id-value mono">${escHtml(plan)}</span></p>`;
}

/** The seal's sigil as the signer draws it: eight rows of eight cells as one picture, an E lit and any other plain. */
export function sigilHtml(sigil: readonly string[]): string {
  const d = sigil.map((row, y) => [...row].map((c, x) => (c === "E" ? `M${x} ${y}h1v1h-1z` : "")).join("")).join("");
  return `<svg class="sigil-svg" viewBox="0 0 8 8" role="img" aria-label="Check sigil" shape-rendering="crispEdges" data-sigil="${escHtml(sigil.join("/"))}"><path d="${d}"/></svg>`;
}

export function checkChips(words: readonly string[]): string {
  return `<ol class="check-words" aria-label="Check words">${words.map((w) => `<li class="mono">${escHtml(w)}</li>`).join("")}</ol>`;
}

/**
 * The sign box: the primary button beside the six check words, and the time left. One shape for the case's response
 * and the plan page, so the words a keeper compares sit next to the one button that signs.
 */
export function signBoxHtml(o: {
  readonly href: string;
  readonly label: string;
  readonly seal: readonly string[];
  /** The plan's id as people compare it: planLabel(hash). The signer computes and shows its own beside the six words. */
  readonly plan: string;
  readonly steps: number;
  readonly expires_at: string;
  readonly now: Date;
  readonly field?: boolean;
}): string {
  const field = o.field === false ? "" : ' data-plan-field="sign"';
  return `<div class="plan-sign"${field} data-tour="words"><a class="button primary" href="${escHtml(o.href)}">${escHtml(o.label)}</a><div class="plan-seal"><p class="plan-seal-lede">${escHtml(SW.seal_lede)}</p>${planIdLine(o.plan)}${checkChips(o.seal)}<p class="plan-seal-note">${escHtml(plural(o.steps, "step", "steps"))} · one signature · <time data-countdown="${escHtml(o.expires_at)}">${escHtml(countdown(o.expires_at, o.now))}</time> (until ${escHtml(clockOf(o.expires_at))})</p></div></div>`;
}

export { planReadPath, planSignPath };

function signAction(c: Controls, plan: PlanView, now: Date, onCase: boolean, primary: boolean): string {
  const drafted = plan.execution.state === "drafted" && plan.execution.signed_at === null;
  const seal = planSeal(plan.plan_sha256).words;
  const expires = Date.parse(plan.plan.expires_at);
  const expired = drafted && expires <= now.getTime();
  const signedLine = `<p class="plan-signed" data-plan-field="signed"${plan.execution.signed_at === null ? " hidden" : ""}>${
    plan.execution.signed_at === null
      ? ""
      : escHtml(`Signed by ${plan.execution.signed_by ?? "an approver"} at ${clockOf(plan.execution.signed_at)}.`)
  }</p>`;
  if (expired) {
    return `${signedLine}<p class="plan-why">This version expired unsigned at ${escHtml(clockOf(plan.plan.expires_at))}, so nothing in it will run. The next version is built from the case as it is now.</p>`;
  }
  let sign = "";
  if (drafted && c.lock !== null) {
    // Unlock leads to the request for access.
    sign = `<div class="plan-sign" data-plan-field="sign" data-defend-locked><a class="button${primary ? " primary" : ""}" href="${escHtml(DEFEND_ACCESS_URL)}" rel="noopener">${escHtml(DEFEND_ACCESS_WORDS.unlock)}</a><p class="plan-why">${escHtml(DEFEND_ACCESS_WORDS.unlock_note)}</p></div>`;
  } else if (drafted && c.signHtml !== undefined) {
    sign = c.signHtml;
  } else if (drafted) {
    if (c.signer && onCase) {
      // The case goes straight into the signer, which shows the check words; the plan page keeps the sign box.
      sign = reviewActionHtml(plan, now.getTime(), ' data-plan-field="sign"', {
        primary,
        recovery: !plan.plan.drill,
        fullPlan: false,
      });
    } else if (c.signer && !onCase) {
      sign = signBoxHtml({
        href: planSignPath(plan.plan_id),
        label: SW.sign,
        seal,
        plan: planLabel(plan.plan_sha256),
        steps: plan.plan.steps.length,
        expires_at: plan.plan.expires_at,
        now,
      });
    } else if (!onCase || (!c.ready.ok && c.ready.why === "viewer")) {
      sign = `<p class="plan-why" data-plan-field="sign">${escHtml(c.ready.ok ? "" : c.ready.text)}</p>`;
    }
  }
  const recovery = !onCase && drafted && !plan.plan.drill ? `<p class="warn">${escHtml(RECOVERY_WARNING)}</p>` : "";
  return `${recovery}${sign}${signedLine}`;
}

function stepTime(run: PlanView["execution"]["steps"][number] | undefined): string {
  if (run === undefined) return "";
  if (run.status === "running" && run.started_at !== null) return `started ${clockOf(run.started_at)}`;
  if ((run.status === "done" || run.status === "undone" || run.status === "failed") && run.finished_at !== null) {
    return `finished ${clockOf(run.finished_at)}`;
  }
  return "";
}

/** The case's tree nodes a step contains: its actors as the tree names them. "" when the case is not at hand. */
function nodesHtml(c: Controls, plan: PlanView, s: Step): string {
  const mine = (c.actors ?? []).filter((a) => s.actor_ids.includes(a.actor_id as Step["actor_ids"][number]));
  if (mine.length === 0) return "";
  const names = mine.map(
    (a) =>
      `<a href="/c/${escHtml(plan.case_id)}#${actorAnchor(a.actor_id)}" class="mono">${estateHtml(a.value)}</a> <span class="muted">${escHtml(a.what)}</span>`,
  );
  return `<p class="step-node">${escHtml(SW.contains)} ${names.join(", ")}</p>`;
}

/** A step's notes: one muted paragraph per note, outside any fold. A quoted name is drawn as the name chip, which never breaks inside the name (at a hyphen, on a phone). */
export function stepNotesHtml(notes: readonly string[]): string {
  return notes.map((n) => `<p class="step-note muted">${quotedHtml(n)}</p>`).join("");
}

function stepHtml(
  c: Controls,
  plan: PlanView,
  s: Step,
  b: StepBlock,
  onCase: boolean,
  sharedAccount: string | undefined,
): string {
  const run = plan.execution.steps.find((r) => r.n === s.n);
  const status = run?.status ?? "pending";
  // "Held" is the plan's second tranche: it waits for a second keeper. The plain tag says that; the term is in Details.
  const held =
    b.held && status === "pending" && c.waitingForApproval !== false
      ? `<span class="tag" title="Waits for a second approver's signature or your mailed confirmation; you can cancel it before it runs.">waits for a second approver</span>`
      : "";
  const critical = b.critical ? `<span class="tag tag-critical">critical</span>` : "";
  const stage = b.secure ? `<span class="tag">closes the way in</span>` : "";
  const undoUntil =
    run?.finished_at === null || run?.finished_at === undefined
      ? `Undo for ${b.box} after it runs.`
      : `Undo until ${clockOf(new Date(Date.parse(run.finished_at) + s.time_box_s * 1000).toISOString())}.`;
  const result = run?.result ?? null;
  const notes = stepNotesHtml(b.notes);
  const tranche =
    held !== ""
      ? "<li>Second waiting step (held): it runs only after a second approver signs or you confirm by mail.</li>"
      : "";
  const row = `<li class="step" data-step="${s.n}" data-status="${status}" data-k="${plan.plan_id}-${s.n}" data-s="${status}"><div class="step-n mono">${s.n}</div>`;
  const outcome = `<p class="step-result" data-step-field="result"${result === null ? " hidden" : ""}>${result === null ? "" : sentenceHtml(result)}</p>`;
  const controls = `<div class="step-side"><span class="step-status" data-step-field="status">${escHtml(STEP_STATUS_WORDS[status])}</span><span class="step-time mono" data-step-field="time"${run?.started_at === null || run?.started_at === undefined ? "" : ` data-started="${escHtml(run.started_at)}"`}>${escHtml(stepTime(run))}</span></div>`;
  if (onCase) {
    const failed =
      s.dry_run.outcome === "would_fail" ? `<p class="step-warn">Tested: ${escHtml(dryRunWords(s))}</p>` : "";
    const target = targetDisplay(s.target, c.aliasOf, sharedAccount).replace(
      /^(access key|instance|role|user) /,
      (prefix, kind: string) => (` ${b.verb.toLowerCase()} `.includes(` ${kind} `) ? "" : prefix),
    );
    // Each warning the step carries is one muted line under it, never in a fold: it is read before signing.
    const warningsRaw = notes;
    const warnings =
      s.facts.look_alike_of !== undefined && warningsRaw !== ""
        ? `<div class="step-attention">${warningsRaw}</div>`
        : warningsRaw;
    return `${row}<div class="step-main"><p class="case-step-line"><span><b class="step-verb">${escHtml(b.verb)}</b> <span class="case-step-target">${quotedHtml(target)}</span>${held}${critical}</span> <span class="case-step-duration">${escHtml(b.box)}</span></p>${warnings}${failed}${outcome}</div>${controls}</li>`;
  }
  // What the step does, to which node, and for how long and why, read without opening anything; the dry run's call and
  // the undo call stay in the step's technical details.
  const notesWrapped =
    s.facts.look_alike_of !== undefined && notes !== "" ? `<div class="step-attention">${notes}</div>` : notes;
  return `${row}<div class="step-main"><p class="step-head"><b class="step-verb" data-signed>${escHtml(b.verb)}</b> ${held}${critical}${stage}</p><p class="step-does" data-signed>${escHtml(b.does)}</p><p class="step-target mono">${escHtml(b.target)}</p>${nodesHtml(c, plan, s)}${notesWrapped}${s.dry_run.outcome === "would_fail" ? `<p class="step-warn">Tested: ${escHtml(dryRunWords(s))}</p>` : ""}<p class="step-meta">${escHtml(SW.lasts_short(b.box))}</p>${whyText(SW.lasts_why(boxWhy(s.act)))}${outcome}<details class="step-more"><summary>${escHtml(SW.technical)}</summary><ul class="step-facts"><li>Tested: ${escHtml(dryRunWords(s))}</li><li>Lasts ${escHtml(b.box)} (its time box). <span data-step-field="undo-until">${escHtml(undoUntil)}</span></li><li data-signed>Undo: ${escHtml(b.undo)}</li>${tranche}</ul></details></div>${controls}</li>`;
}

function followHtml(plan: PlanView, blocks: ReturnType<typeof planBlocks>, onCase: boolean): string {
  const f = plan.plan.follow;
  if (f === null) return "";
  const e = plan.execution.follow;
  const origin = originHandle(plan.plan.steps);
  const signed = onCase ? plan.plan.preview.find((line) => line.startsWith("Follow until ")) : undefined;
  const state =
    e === null
      ? signed === undefined
        ? (blocks.follow ?? "")
        : displayWords(signed)
      : `${e.armed ? "On" : "Off"}: anything new ${origin} or what it created makes is contained as it appears. ${e.contained} so far, up to ${e.max}, until ${clockOf(e.until)}.`;
  const from =
    (signed !== undefined && e === null) || blocks.follow_from === null
      ? ""
      : ` <span class="muted">${escHtml(blocks.follow_from)}</span>`;
  return `<p class="plan-follow"><span data-plan-field="follow" data-origin="${escHtml(origin)}">${escHtml(state)}</span>${from}</p>`;
}

// What you do yourself: the plan's own tasks, then, on the plan that stops the attack, each thing containment does not
// fix (a key copied outside AWS, data already read), so the list holds every manual step the case asks for.
function tasksHtml(
  blocks: ReturnType<typeof planBlocks>,
  exposed: Case["still_exposed"],
  heading: "h2" | "h3" | "h4",
): string {
  const items = [
    ...blocks.tasks.map((t) => escHtml(t)),
    ...exposed.map((e) => `${sentenceHtml(e.what)} ${sentenceHtml(e.do)}`),
  ];
  if (items.length === 0) return "";
  return `<div class="plan-tasks"><${heading}>You do these yourself (${items.length})</${heading}><ul>${items.map((t) => `<li>${t}</li>`).join("")}</ul></div>`;
}

function progressWords(plan: PlanView): string {
  const steps = plan.execution.steps;
  const done = steps.filter((s) => s.status === "done").length;
  const total = plan.plan.steps.length;
  if (plan.execution.signed_at === null) {
    const held = plan.plan.steps.filter((s) => s.tranche === "held").length;
    // With nothing held, the sign box says "13 steps · one signature"; the count is said once.
    return held === 0 ? "" : SW.counts(total - held, held);
  }
  return `${done} of ${total} done`;
}

function caseStepDetails(plan: PlanView, steps: readonly StepBlock[]): string {
  const kinds = new Map<Step["act"], StepBlock>();
  for (const [i, step] of plan.plan.steps.entries()) {
    const block = steps[i];
    if (block !== undefined) kinds.set(step.act, block);
  }
  const explanations = [...kinds].map(
    ([act, b]) => `<li><b>${escHtml(b.verb)}</b> ${escHtml(b.does)} ${escHtml(SW.lasts_why(boxWhy(act)))}</li>`,
  );
  const waiting = steps.some((b) => b.held) ? `<p>${escHtml(SW.case_waiting)}</p>` : "";
  return `<details class="fold case-step-details" id="step-details-${plan.plan_id}"><summary>What these steps do</summary>${waiting}<ul>${explanations.join("")}</ul><p>${escHtml(SW.steps_end)}</p></details>`;
}

export function planHtml(
  c: Controls,
  plan: PlanView,
  now: Date,
  opts: { heading: "h1" | "h2" | "h3"; primary?: boolean },
): string {
  const h = opts.heading;
  const onCase = h === "h3";
  const stageWord = (c.attack === true ? SW.part : SW.part_quiet)[plan.stage];
  const stageLic = c.attack === true ? attackLicence("active_attack") : "";
  const stagePhrase = stageWord.slice(stageWord.indexOf(": ") + 2).toLowerCase();
  const eyebrow = sentenceText(plan.title).toLowerCase().startsWith(stagePhrase)
    ? ""
    : `<p class="label"${stageLic}>${escHtml(stageWord)}</p>`;
  const words = previewLines(plan.plan).map(escHtml).join("\n");
  const signedYet = plan.execution.signed_at !== null;
  const blocks = planBlocks(plan.plan, c.aliasOf);
  const byN = new Map(blocks.steps.map((b) => [b.n, b]));
  const accounts = new Set(plan.plan.steps.map((s) => targetAccount(s.target)));
  const sharedAccount = onCase && accounts.size === 1 ? [...accounts][0] : undefined;
  const steps = plan.plan.steps
    .map((s) => {
      const b = byN.get(s.n);
      return b === undefined ? "" : stepHtml(c, plan, s, b, onCase, sharedAccount);
    })
    .join("");
  const status = `<p class="plan-meta"><span class="plan-state" data-plan-field="state">${escHtml(PLAN_STATE_WORDS[plan.execution.state])}</span><span class="mono" data-plan-field="progress">${c.waitingForApproval === false && !signedYet ? "" : escHtml(progressWords(plan))}</span></p><p class="plan-gone" data-plan-field="gone" hidden>The case changed, so this version can no longer be signed. Loading the current one.</p>`;
  const title = `${eyebrow}<${h} class="plan-title">${sentenceHtml(plan.title)}</${h}>`;
  const head = `<header class="plan-head">${title}${status}</header>`;
  const sign = signAction(c, plan, now, onCase, opts.primary ?? true);
  const list = `<ol class="steps" aria-label="The steps, in order">${steps}</ol>`;
  const tasks = tasksHtml(
    blocks,
    plan.stage === "contain" ? (c.exposed ?? []) : [],
    h === "h1" ? "h2" : h === "h2" ? "h3" : "h4",
  );
  const follow = followHtml(plan, blocks, onCase);
  const summary = `Plan as signed (text) · names and UTC times expanded · ${escHtml(planLabel(plan.plan_sha256))}`;
  const original =
    c.recording || onCase
      ? ""
      : `<details class="fold"><summary>Compare the exact words on the passkey page</summary><pre>${plan.plan.preview.map(escHtml).join("\n")}</pre></details>`;
  const text = `<details class="plan-words" id="words-${plan.plan_id}"${!signedYet && h === "h2" ? " open" : ""}><summary>${onCase ? "Plan as signed (text)" : summary}</summary>${onCase ? "<p>Names and UTC times expanded.</p>" : ""}<pre data-signed>${words}</pre>${onCase ? `<p><a href="${escHtml(planReadPath(plan.plan_id))}">Full plan</a></p>` : ""}</details>${original}`;
  const account =
    sharedAccount === undefined
      ? ""
      : `<span class="case-plan-account">Account ${escHtml(accountWords(sharedAccount, c.aliasOf?.(sharedAccount)))}</span>`;
  const secure = plan.stage === "secure";
  const body = onCase
    ? // On the case the button leads, with the plan's state and the case-changed notice beside it; the follow sentence
      // is part of what is signed, so it sits directly under the steps.
      `${secure ? `<header class="plan-head">${title}</header>` : ""}<div class="case-plan-act">${sign}${status}</div><div class="plan-body" data-tour="plan"><div class="case-step-intro">${account}${caseStepDetails(plan, blocks.steps)}</div>${list}${follow}${text}</div>${secure ? "" : `<header class="plan-head">${title}</header>`}${tasks}`
    : `${head}${sign}${follow}<div class="plan-body" data-tour="plan">${list}<p class="plan-ends">${escHtml(SW.steps_end)}</p>${tasks}</div>${text}`;
  return `<section class="plan${onCase ? " case-plan" : ""}" id="plan-${plan.plan_id}" data-plan-id="${plan.plan_id}" data-case-id="${plan.case_id}" data-stage="${plan.stage}" data-plan-state="${plan.execution.state}" aria-live="polite">${body}</section>`;
}

export async function responsePanel(ctx: RequestContext, snap: LiveSnapshot, c: Case): Promise<string> {
  const deployment = await deploymentOf(ctx);
  const facts = caseResponseIn(snap, c, ctx.now.getTime(), deployment);
  const ready = await signReadiness(ctx);
  const lock = await defendLock(ctx);
  const r = c.response;
  const contain = r.contain_plan_id === null ? null : planIn(snap, r.contain_plan_id);
  const secure = r.secure_plan_id === null ? null : planIn(snap, r.secure_plan_id);
  const signer =
    lock === null && facts.mode === "defend" && (contain !== null || secure !== null) && (await canSignCasePlan(ctx));
  const ctl = { ...controlsFor(ctx, ready, lock, await accountAliases(ctx), c), signer };
  const noResponse = facts.mode === "unknown" || (facts.mode === "defend" && facts.state === "none");
  const observation =
    (noResponse || facts.mode === "watch") && deployment?.kind !== "active"
      ? `<p>${escHtml(deployment == null ? "Defend deployment could not be confirmed. Check Install." : deploymentText(deployment))}</p>`
      : "";
  const containDraft =
    contain?.execution.state === "drafted" &&
    contain.execution.signed_at === null &&
    Date.parse(contain.plan.expires_at) > ctx.now.getTime();
  const body =
    facts.mode === "watch"
      ? previewBlock(facts, ctl.lock, c.status !== "active_attack")
      : [
          contain === null ? "" : planHtml(ctl, contain, ctx.now, { heading: "h3" }),
          secure !== null
            ? planHtml(ctl, secure, ctx.now, { heading: "h3", primary: !containDraft })
            : contain === null
              ? ""
              : `<p class="secure-offer" data-secure-offer hidden>Everything is contained. The fix for how they got in is ready: <a data-secure-link href="/c/${c.case_id}#response">open the fix</a>.</p>`,
          deployment?.kind === "active" && r.not_suggested !== null ? `<p>${sentenceHtml(r.not_suggested)}</p>` : "",
        ].join("");
  const head = `<header class="response-head"><h2>Response</h2></header>${observation}${responseLead(snap, c, facts)}`;
  // the linked actors, each with its tick box, under the plans; asking rebuilds the plan with them held.
  const issue = (formId: string) =>
    ctx.deps.intents.issue(ctx.identity.key, formId, ctx.now.getTime(), DEFEND_INTENT_TTL_MS);
  const ask = !signer ? {} : { intent: issue };
  const linked = facts.mode === "watch" ? "" : linkedActorsForm(c, contain, ask);
  const resource =
    (deployment === null || deployment.kind === "active") && facts.mode === "defend" && caseCreationOffers(c).length > 0
      ? await currentCase(ctx, c.case_id)
      : null;
  const resourceForm =
    resource === null
      ? ""
      : createdResourceOffer(
          c,
          resource.ok ? resource.sha : null,
          lock === null && resource.ok && (await canSignCasePlan(ctx)) ? issue(planAskFormId(c.case_id)) : null,
        );
  return `<section class="response" id="response" data-response-case="${c.case_id}">${head}${body}${linked}${resourceForm}</section>`;
}

export function planScript(nonce: string): string {
  return `<script nonce="${escHtml(nonce)}">${PLAN_JS}</script>`;
}

function caseLine(c: Case): string {
  const sev = c.severity;
  const status = CASE_STATUS_WORDS[c.status];
  const attack = c.status === "active_attack" ? " case-attack" : "";
  // "Attack in progress" stands only beside an active_attack case, which licenses the line.
  const lic = c.status === "active_attack" ? attackLicence("active_attack") : "";
  return `<div class="case-line${attack}" data-case-status="${c.status}"${lic}><p class="case-state"><span class="label" data-case-field="status">${escHtml(status)}</span> ${severityHtml(sev, { inline: true })}</p></div>`;
}

function livePage(
  ctx: RequestContext,
  title: string,
  crumb: string,
  body: string,
  at: string,
  more: { readonly active?: "defend"; readonly caseId?: string } = {},
): ConsoleResponse {
  const clock = `<span class="live-clock mono" data-live-clock>${escHtml(clockOf(at))}</span><span class="live-beat mono" data-live-field="last_event"></span>`;
  return html(
    200,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: more.active ?? null,
      crumb,
      headRight: clock,
      body: `${body}${planScript(ctx.nonce)}`,
      // a page about one case: the shell's attack strip leaves it out here.
      ...(more.caseId === undefined ? {} : { attackCaseId: more.caseId }),
    }),
  );
}

async function planPage(ctx: RequestContext): Promise<ConsoleResponse> {
  const id = ctx.params.id ?? "";
  const read = await readLive(ctx);
  if (read.kind !== "ok") {
    return livePage(
      ctx,
      "Response plan",
      "Response plan",
      `<div class="card"><h1>Response plan</h1><p>${escHtml(read.kind === "unread" ? UNREAD_WORDS : NOT_RUNNING_WORDS)}</p></div>`,
      ctx.now.toISOString(),
    );
  }
  const snap = read.snap;
  const plan = planIn(snap, id);
  const owner = plan === null ? null : caseIn(snap, plan.case_id);
  // A stage is replaced only by its own stage's current plan: a completed contain never replaces a secure draft.
  const stageCurrent =
    plan === null || owner === null
      ? null
      : plan.stage === "secure"
        ? owner.response.secure_plan_id
        : owner.response.contain_plan_id;
  const newer =
    (plan === null ? snap.plans.find((p) => p.supersedes === id) : undefined) ??
    (plan !== null &&
    plan.execution.state === "drafted" &&
    plan.execution.signed_at === null &&
    stageCurrent !== null &&
    stageCurrent !== id
      ? snap.plans.find((p) => p.plan_id === stageCurrent && p.case_id === plan.case_id && p.stage === plan.stage)
      : undefined);
  if (newer !== undefined) return redirect(planReadPath(newer.plan_id));
  if (plan === null) {
    return messagePage(
      ctx,
      404,
      "No such plan",
      "This plan is not in the live record: a newer draft may have replaced it. Open the case for the current plan.",
      { href: "/", label: "Back to Home" },
    );
  }
  const c = caseIn(snap, plan.case_id);
  const ready = await signReadiness(ctx);
  const ctl = controlsFor(ctx, ready, await defendLock(ctx), await accountAliases(ctx), c);
  const next =
    plan.stage === "contain" && c !== null
      ? (() => {
          const sec = c.response.secure_plan_id === null ? null : planIn(snap, c.response.secure_plan_id);
          return sec === null
            ? `<p class="secure-offer" data-secure-offer hidden>Everything is contained. The fix for how they got in is ready: <a data-secure-link href="/c/${c.case_id}#response">open the fix</a>.</p>`
            : `<p class="secure-offer" data-secure-offer>Everything is contained. The fix closes the way they got in: <a href="${planReadPath(sec.plan_id)}">open the fix</a>.</p>`;
        })()
      : "";
  // The case and plan references are detail: the plan's Details carries its hash, the case page its reference.
  const crumb = `<a href="/c/${plan.case_id}">The case</a> › Response plan`;
  const body = `<div class="response" data-response-case="${plan.case_id}">${c === null ? "" : caseLine(c)}${next}${planHtml(ctl, plan, recordNow(snap, ctx.now), { heading: "h1" })}<p class="live-off" data-live-off hidden>The live record stopped answering. What is shown is as of the last update.</p></div>`;
  return livePage(ctx, "Response plan", crumb, body, snap.at, { caseId: plan.case_id });
}

/** What the sign page draws, read and checked by the Defend route (routes/defend.ts responsePlanRoute). */
export interface SignPageInput {
  readonly plan: ResponsePlan;
  readonly plan_hash: string;
  readonly sign: string;
  /** What the ledger and the verifier say about this plan now: a recorded signature, its end, a newer plan, tasks. */
  readonly notes: string;
  readonly second: string;
  readonly waitingForApproval: boolean;
}

function draftedView(plan: ResponsePlan, hash: string, expired: boolean): PlanView {
  const secure = plan.steps.length > 0 && plan.steps.every((s) => s.stage === "secure");
  return {
    plan_id: plan.plan_id,
    plan_sha256: hash,
    case_id: plan.case_id,
    stage: secure ? "secure" : "contain",
    title: [secure ? "Close the way in" : "Contain what this case found"],
    plan,
    execution: {
      state: expired ? "expired" : "drafted",
      signed_at: null,
      signed_by: null,
      steps: plan.steps.map((s) => ({
        n: s.n,
        status: "pending",
        started_at: null,
        finished_at: null,
        result: null,
        evidence: [],
      })),
      follow: null,
    },
    supersedes: null,
  };
}

/** The plan's one sign path: the sign box sits above the steps, so the button and the check words are above the fold. */
export async function signPlanPage(ctx: RequestContext, input: SignPageInput): Promise<ConsoleResponse> {
  const read = await readLive(ctx).catch(() => null);
  const snap = read === null ? null : snapOf(read);
  const live = snap === null ? null : planIn(snap, input.plan.plan_id);
  const kase = snap === null ? null : caseIn(snap, input.plan.case_id);
  const expired = ctx.now.getTime() > Date.parse(input.plan.expires_at);
  // The live record's execution and title when it holds this plan; the verifier's bytes are what is drawn and signed.
  const view: PlanView =
    live === null
      ? draftedView(input.plan, input.plan_hash, expired)
      : { ...live, plan: input.plan, plan_sha256: input.plan_hash };
  const ready = await signReadiness(ctx);
  const ctl: Controls = {
    ...controlsFor(ctx, ready, await defendLock(ctx), await accountAliases(ctx), kase),
    signHtml: input.sign,
    waitingForApproval: input.waitingForApproval,
  };
  const at = snap?.at ?? ctx.now.toISOString();
  const body = `<div class="response sign-page" data-response-case="${escHtml(input.plan.case_id)}">${kase === null ? "" : caseLine(kase)}${planHtml(ctl, view, snap === null ? ctx.now : recordNow(snap, ctx.now), { heading: "h1" })}${input.second}${input.notes}<p class="live-off" data-live-off hidden>The live record stopped answering. What is shown is as of the last update.</p></div>`;
  const crumb = `<a href="/c/${escHtml(input.plan.case_id)}">The case</a> › Response plan`;
  return livePage(ctx, "Response plan", crumb, body, at, { active: "defend", caseId: input.plan.case_id });
}

const ID = `(?<id>${PLAN_ID.source.slice(1, -1)})`;

export const PLAN_ROUTES: Route[] = [
  { method: "GET", pattern: new RegExp(`^/plans/${ID}$`), template: "/plans/:id", role: "viewer", handle: planPage },
];
