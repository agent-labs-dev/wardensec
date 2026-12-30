import { createHash, randomBytes } from "node:crypto";
import { meetsFloor } from "../../authority/kernel/assurance.js";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { defendConfig, defendOn } from "../../authority/kernel/defend-on.js";
import type { DefendOrderView, FoldState } from "../../authority/kernel/fold.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import { entitlementsOf } from "../../authority/kernel/licstate.js";
import { census } from "../../authority/kernel/quorum.js";
import { SEAL_WORDS } from "../../authority/kernel/seal.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { wholeSecondNow } from "../../authority/time.js";
import { type CaseResourceAsk, MAX_CASE_ACTORS, scanTarget } from "../../defend/case-input.js";
import {
  actBodyText,
  actNote,
  type ContainFacts,
  casePlanAskText,
  containOptions,
  draftPlanRequest,
  offersContain,
  type PlanDraftCode,
  type PlanReply,
  readCasePlanAsk,
  readPlanReply,
  scopeForProof,
  signedPlanText,
} from "../../defend/contain.js";
import { displayWords } from "../../defend/display-words.js";
import { DRILL_WORDS, drillPath, drillTally, type PassedDrill } from "../../defend/drill.js";
import {
  PLAN_REFUSAL_WORDS,
  PROTECTION_REASONS,
  planWords,
  planWordsMismatch,
  stepOutcomeWords,
  targetWords,
} from "../../defend/plan-words.js";
import { proofScopeCheck } from "../../defend/proof-scope.js";
import { ACT_MAIL_WORDS, ACTION_WORDS, STEP_WORDS } from "../../defend/words.js";
import type { ConfirmRun } from "../../gate/journal.js";
import { isEcsHosting } from "../../model/hosting-words.js";
import { statePrefix } from "../../model/manifest.js";
import { ulid } from "../../model/ulid.js";
import { errorInfo } from "../../obs/errors.js";
import { logId } from "../../obs/fields.js";
import { escHtml } from "../../render/dashboard.js";
import { StateError } from "../../state/errors.js";
import { listingFailureWords, ulidTimeMs } from "../../state/s3.js";
import { familySwitchedOff } from "../../verifier/actions/family.js";
import { DEFEND_ACTIONS } from "../../verifier/actions/table.js";
import { defendCensus, ordersInForce, pauseStands, readerOf, rosterOf } from "../../verifier/authority.js";
import { ACT_TAG, act12, actHash, actSeal, CONFIRM_TAG, confirmHash } from "../../verifier/challenge.js";
import {
  CONFIRM_ATTEMPTS,
  CONFIRM_REQUESTS_PREFIX,
  CONFIRM_SLOTS_PREFIX,
  confirmFilingsDir,
  confirmRequestKey,
} from "../../verifier/confirm.js";
import { HEARTBEAT_MAX_BYTES, HEARTBEAT_REL, isHeartbeat } from "../../verifier/heartbeat.js";
import {
  CANCEL_MAX_SPAN_S,
  cancelDir,
  cancelKey,
  HOLD_SETTLE_S,
  holdKey,
  readHeldRecord,
} from "../../verifier/hold.js";
import { ECS_NO_CLUSTER } from "../../verifier/inputs.js";
import { PERIMETER_ACTION, PERIMETER_WITHHELD } from "../../verifier/judge/actor-acts.js";
import { effectiveLimits } from "../../verifier/judge/limits.js";
import {
  floorFor,
  heldRanOut,
  holdFor,
  judgeSignatures,
  verifyDefendSig,
  verifyTerminalPasteSig,
} from "../../verifier/judge/quorum.js";
import { soloKeeperHold } from "../../verifier/judge/suggest.js";
import {
  DECIDING_KINDS,
  MAX_SPAN_S,
  type PlanStepOutcome,
  type PlanStepWhy,
  parseActRequest,
  parseStored,
  readActBody,
  readCancel,
  readConfirm,
  readEntry,
  readHead,
  readPlanRequest,
  readPlanResult,
  readSignature,
  readTarget,
  readVerdict,
} from "../../verifier/parse.js";
import { plan12, planHash, planLabel, planSeal } from "../../verifier/plan/challenge.js";
import { casePointer, planDifferences } from "../../verifier/plan/rebuild.js";
import { parsePlan, type ResponsePlan } from "../../verifier/plan/records.js";
import { readTerminalNotice, type TerminalNotice, terminalNoticeKey } from "../../verifier/plan/terminal.js";
import { planRefKey, type RefusalField, refAnswerStale } from "../../verifier/plan-refs.js";
import { removalInForce } from "../../verifier/removal.js";
import { rehearsalEnd } from "../../verifier/standing/night-watch.js";
import { usesEventHistory } from "../../verifier/standing/templates.js";
import { SLOTS_PREFIX } from "../../verifier/store/slots.js";
import { HEAD_KEY, ledgerKey } from "../../verifier/store.js";
import { probeKey } from "../../verifier/tick.js";
import { actRequestText } from "../authority/defend-forms.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import {
  bundledTemplate,
  managedOrderFields,
  ORDER_TEMPLATE_FIELD,
  orderRegion,
  releaseOf,
} from "../authority/managed-order-form.js";
import { HANDOFF_JS, WAITING_JS } from "../client-plan.js";
import { defendLocked } from "../defend-access.js";
import { deploymentLine, deploymentOf, deploymentText } from "../defend-deployment.js";
import { defendFirstDue, runTickMs, stateReports } from "../defend-first-due.js";
import {
  readFold as foldOf,
  noteDisplayReadCause,
  noteDisplayReadFailure,
  takeDisplayReadFailure,
} from "../display-reads.js";
import { messagePage, type NavKey, shell } from "../html.js";
import { formValue, html, redirect } from "../http.js";
import { DEFEND_INTENT_TTL_MS } from "../intent.js";
import { readLive, snapOf } from "../live-read.js";
import {
  type CaseSincePlan,
  caseResponseAsk,
  caseResponseIn,
  caseSincePlan,
  defendCaseCoverage,
  isCreatedResourcePlan,
} from "../model/case-response.js";
import { type PlanStepRun, type PlanStepStatus, sentenceHtml } from "../model/cases.js";
import { creatorHistoryLines, creatorHistorySource } from "../model/creator-history.js";
import { readCauseOf } from "../model/read-model.js";
import { type SinglesTaken, type SingleTaken, singlesSince } from "../model/singles.js";
import { type SingleHeld, type SinglePast, singlesFrom, singlesHeld, undoWords } from "../model/singles-held.js";
import { stateOrUnknown } from "../model/verdict-read.js";
import { caseShort } from "../now.js";
import { CASE_ID } from "../pages/case-words.js";
import {
  type ActOrigin,
  type DefendAccess,
  type DefendStatus,
  type DrillStatus,
  defendNotOnBody,
  type LivePlan,
  type LiveRow,
  type PendingRow,
  renderDefendStatus,
} from "../pages/defend.js";
import {
  type ActState,
  type ActView,
  actStateOf,
  renderActPage,
  renderFiringPage,
  renderSharedReview,
  type StateEntry,
} from "../pages/defend-act.js";
import { holdReasonOf, type OrdersListView, renderHeldFiring, renderOrdersList } from "../pages/defend-orders.js";
import {
  actionName,
  renderContainPanel,
  renderPlanning,
  renderPlanRefused,
  renderRefReview,
  renderReview,
  renderSignHandoff,
  singleActionWait,
  targetKey,
  targetText,
  whoMustSign,
} from "../pages/defend-review.js";
import { validDetail } from "../pages/health.js";
import { statusWords } from "../pages/ledger.js";
import { readLicense } from "../pages/license.js";
import { containRolling } from "../pages/now.js";
import {
  accountAliases,
  checkChips,
  type PlanCheck,
  type PlanCheckInput,
  type PlanProgress,
  planConfirmHandoff,
  planIdLine,
  planScript,
  signBoxHtml,
  signPlanPage,
} from "../pages/plan.js";
import {
  defendChosenNotRun,
  defendNow,
  orderAccess,
  type VerifierPause,
  verifierPauseNow,
} from "../pages/settings/defend.js";
import { type RehearsalRow, renderRehearsalReport } from "../pages/settings/defend-rehearsal.js";
import { managedReview, type OrderActivity, renderTemplatePage } from "../pages/settings/defend-templates.js";
import { timeWords } from "../pages/settings/row.js";
import { verdictBanner } from "../pages/verdict-banner.js";
import { listenerPolicyRoutes } from "../plan/listener-policy.js";
import { verifyKeeperReply } from "../plan/sign.js";
import { type AliasOf, leakedKeySteps } from "../plan/words.js";
import { LISTENER_POLICY_ROUTE } from "../route-registry.js";
import { signingNeed } from "../signing-need.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { clockDayWords } from "../words/blocks.js";
import { CASE_PLAN_REFUSED_WORDS, POD_REFUSED_WORDS } from "../words/case-response.js";
import { caseHeadline, readContain } from "../words/contain.js";
import { DEFEND_ACCESS_WORDS } from "../words/defend-access.js";
import { ACT_STATE_WORDS, ACT_TIMELINE_WORDS, DEFEND_PAGE_WORDS } from "../words/defend-page.js";
import { DEFEND_CHOSEN_WORDS, DEFEND_SETUP_WORDS } from "../words/defend-setup.js";
import { containGoneWords } from "../words/finding.js";
import { ORDERS_TEMPLATES_WORDS } from "../words/orders.js";
import { PLAN_CHECK_WORDS } from "../words/plan-check.js";
import { readFailures } from "../words/read-failures.js";
import { responseSummary } from "../words/response-summary.js";
import { MEMBER_CUTOFF_WORDS } from "../words/session-cutoff.js";
import { DEFEND_FORM_WORDS } from "../words/settings.js";
import { SIGN_PATH_WORDS } from "../words/sign-path.js";
import { STATUS_WORDS } from "../words/status.js";
import { dateTimeWords } from "../words/when.js";
import { practiceCard } from "./defend-practice.js";
import { recoveryHtml, signedOrdersNow, waitingPlans } from "./defend-status.js";

// Defend's console routes, part 1: the plan request from a finding's Contain panel, the review, the hand-off to the
// signer, and the signer's return.

type Obj = { readonly [key: string]: Json };

const FINDING = "(?<id>[1-9A-HJ-NP-Za-km-z]{10})";
const PLAN = "(?<plan>[0-9A-HJKMNP-TV-Z]{26})";
const PLAN_ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const RESPONSE_PLAN = "(?<id>[0-9A-HJKMNP-TV-Z]{26})";
const MAX_RECORD_CHARS = 96 * 1024;
function defendIntent(ctx: RequestContext, formId: string, ttl = DEFEND_INTENT_TTL_MS): string {
  return ctx.deps.intents.issue(ctx.identity.key, formId, ctx.now.getTime(), ttl);
}

const MAX_CREDENTIAL_KEY_CHARS = 512;

export const planFormId = (fid: string): string => `defend:plan:${fid}`;
export const signFormId = (planId: string): string => `defend:sign:${planId}`;
export const actFormId = (hash: string): string => `defend:act:${hash}`;
export const pasteFormId = (a12: string): string => `defend:paste:${a12}`;
export const confirmFormId = (a12: string): string => `defend:confirm:${a12}`;
export const drillFormId = (planId: string): string => `defend:drill:${planId}`;
const confirmedFormId = (confirmHashHex: string): string => `defend:confirmed:${confirmHashHex}`;
export const planConfirmFormId = (planId: string): string => `defend:plan-confirm:${planId}`;
export const undoFormId = (a12: string): string => `defend:undo:${a12}`;
export const renewFormId = (a12: string): string => `defend:renew:${a12}`;
export const UNDO_ALL_FORM = "defend:undo-all";
export const planUndoFormId = (planId: string): string => `defend:plan-undo:${planId}`;
export const planRenewFormId = (planId: string): string => `defend:plan-renew:${planId}`;

export function hourOf(ms: number): string {
  return new Date(ms).toISOString().slice(0, 13).replace(/[-T]/g, "");
}

function prefix(ctx: RequestContext): string {
  return `${statePrefix(ctx.deps.store.state.scope)}/`;
}

export const defendKeys = {
  planRequest: (id: string) => `console/defend/plans/${hourOf(ulidTimeMs(id))}/${id}.json`,
  planResult: (id: string) => `defend/plans/${id}.json`,
  act: (hash: string, createdMs: number) => `console/defend/acts/${hourOf(createdMs)}/${hash}.json`,
  sig: (hash: string, credentialId: string) => `console/defend/sigs/${hash}/${credentialId}.json`,
};

const planRequestKey = (ctx: RequestContext, id: string): string => prefix(ctx) + defendKeys.planRequest(id);
const sha256Hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

// Whether Defend is on: the one predicate the gate and the verifier's judge use too.
export { defendOn };

interface Gate {
  readonly state: FoldState;
  readonly keeper: string | null;
}

// The fold, read once per request. Null when the console has no authority ledger or cannot read it.

async function gate(ctx: RequestContext, allowDisabled = false): Promise<Gate | ConsoleResponse> {
  const state = await foldOf(ctx);
  if (state === null || ctx.deps.authority === undefined) {
    return messagePage(
      ctx,
      503,
      "Defend is not reachable",
      takeDisplayReadFailure("ledger", readFailures.defendWrite) ?? readFailures.defendWrite("unavailable"),
    );
  }
  if (!allowDisabled) {
    const deployment = await deploymentOf(ctx, state);
    if (deployment !== null && deployment.kind !== "active" && (deployment.kind !== "absent" || defendOn(state))) {
      if (ctx.req.method === "POST") return messagePage(ctx, 409, "Defend", deploymentText(deployment));
      return page(ctx, 200, "Defend", `<h1>Defend</h1>${deploymentLine(deployment)}`, "defend");
    }
  }
  if (!defendOn(state) && !(allowDisabled && state.defend.off_by !== null)) return defendNotOnPage(ctx, state);
  return { state, keeper: ctx.deps.authority.keeperOf(ctx.identity, state) };
}

/**
 * A Defend page while Defend is not on. A read answers 200 with what the Defend page itself says: the locked card
 * where the licence holds no Defend, else the waiting setup choice, else that Defend is off. A write is refused, and
 * says nothing was written.
 */
function defendNotOnPage(ctx: RequestContext, state: FoldState): ConsoleResponse {
  const chosen = defendChosenNotRun(state);
  const locked = defendLocked(state.license);
  if (ctx.req.method === "POST") {
    return locked
      ? messagePage(ctx, 403, DEFEND_ACCESS_WORDS.refused_title, DEFEND_ACCESS_WORDS.refused)
      : chosen
        ? messagePage(
            ctx,
            404,
            "Defend",
            `${DEFEND_CHOSEN_WORDS.chosen} ${DEFEND_CHOSEN_WORDS.not_set_up} Nothing was written.`,
          )
        : messagePage(ctx, 404, "Defend is off", "Defend is not enabled on this install. Nothing was written.");
  }
  const body = defendNotOnBody(locked, chosen);
  return page(ctx, 200, locked ? DEFEND_ACCESS_WORDS.title : chosen ? "Defend" : "Defend is off", body, "defend");
}

async function keeperGate(
  ctx: RequestContext,
  allowDisabled = false,
): Promise<(Gate & { keeper: string }) | ConsoleResponse> {
  const g = await gate(ctx, allowDisabled);
  if (!("state" in g)) return g;
  if (g.keeper === null || ctx.role === "viewer") {
    return messagePage(ctx, 403, "Only an approver", "Only an approver can ask Defend to act. Nothing was written.");
  }
  return { state: g.state, keeper: g.keeper };
}

/**
 * new Defend work (an act drafted from a finding, a drill, a case plan asked for or signed) needs a Defend licence now.
 * Undo, renew and every revert never ask: what Defend holds ends at its own time, and can be undone.
 */
function lockedPage(ctx: RequestContext, state: FoldState): ConsoleResponse | null {
  if (!defendLocked(state.license)) return null;
  return messagePage(ctx, 403, DEFEND_ACCESS_WORDS.refused_title, DEFEND_ACCESS_WORDS.refused);
}

/** The finding's facts, scoped to a live Proof run's manifest when its actor is one of the run's (PROOF_SCOPE). */
async function factsOf(ctx: RequestContext, fid: string, state: FoldState): Promise<ContainFacts | null> {
  const reads = ctx.deps.defend;
  if (reads === undefined) return null;
  try {
    const f = await reads.facts(fid);
    if (f === null || f.finding_id !== fid) return null;
    const manifestOf =
      reads.proofManifest === undefined
        ? undefined
        : (run: string) => reads.proofManifest?.(run) ?? Promise.resolve(null);
    return await scopeForProof(f, state.proof_records, ctx.now.getTime(), manifestOf);
  } catch {
    return null;
  }
}

/**
 * The Contain panel for a finding page (step 1), or "" when the finding offers none: Defend off, no reader, or no row
 * in CONTAIN_OPTIONS for the board's `rule_id::title`. The options come from the run's records, never the board's text.
 */
export async function containPanel(
  ctx: RequestContext,
  finding: { readonly fid: string; readonly rule_id: string; readonly title: string },
): Promise<string> {
  const hosting = isEcsHosting(ctx.deps.config) ? "ecs" : "eks";
  if (ctx.deps.defend === undefined || !offersContain(finding.rule_id, finding.title, hosting)) return "";
  const state = await foldOf(ctx);
  if (state === null || !defendOn(state)) return "";
  const deployment = await deploymentOf(ctx, state);
  if (deployment !== null && deployment.kind !== "active") return "";
  const path = `/${finding.fid}`;
  const facts = await factsOf(ctx, finding.fid, state);
  if (facts === null) {
    return renderContainPanel({
      path,
      options: [],
      intent: null,
      why: "This run's records for the finding could not be read, so no containment is offered. The findings request failed. Open the scan in Runs.",
    });
  }
  const keeper = ctx.role === "viewer" ? null : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null);
  const live = snapOf(await readLive(ctx));
  const kase =
    live?.cases.find((c) => c.status !== "closed" && (c.findings as readonly string[]).includes(finding.fid)) ?? null;
  const need = signingNeed({ cls: "standard", intent: "apply" }, Math.max(1, defendCensus(state)), readerOf(state));
  // A target a single action from this finding already contains is said as contained, never offered again.
  const now = ctx.now.getTime();
  const held = singlesFrom((await singlesInForce(ctx)) ?? [], [finding.fid]).map((x) => ({
    target_key: x.origin.target_key,
    ends_ms: x.ends_ms,
    undo: x.undo === null ? null : undoWords(x.undo, now),
  }));
  // The case's response plan is offered as the way to contain the finding only when the case has one, or is preparing
  // one: a case with nothing to suggest is said as such, never pointed to.
  const planned = kase !== null && (kase.response.contain_plan_id !== null || kase.response.state === "preparing");
  return renderContainPanel({
    path,
    held,
    now_ms: now,
    caseId: kase === null || !planned || !CASE_ID.test(kase.case_id) ? null : kase.case_id,
    caseNoPlan: kase !== null && !planned,
    wait: singleActionWait(need),
    gone: (facts.gone ?? []).map((g) =>
      containGoneWords(g, g.at === undefined ? null : clockDayWords(Date.parse(g.at), now)),
    ),
    options: containOptions(facts, hosting),
    intent: keeper === null ? null : defendIntent(ctx, planFormId(finding.fid)),
    why: keeper === null ? "Only an approver can ask for a plan." : null,
  });
}

function page(
  ctx: RequestContext,
  status: number,
  title: string,
  body: string,
  active: NavKey | null = null,
  attackCaseId?: string,
): ConsoleResponse {
  return html(
    status,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active,
      ...(attackCaseId === undefined ? {} : { attackCaseId }),
      body,
    }),
  );
}

// ---- POST /f/:id/defend/plan

/** What the refusal page says for each closed code; the code itself is printed with it, as the console log names it. */
const PLAN_REFUSED_WORDS: Readonly<Record<PlanDraftCode, string>> = {
  PLAN_OUT_OF_PROOF_SCOPE:
    "Not drafted (PLAN_OUT_OF_PROOF_SCOPE): the option names something a live Proof run did not make. Nothing was written.",
  PLAN_ACT_NOT_BUILT:
    "Not drafted (PLAN_ACT_NOT_BUILT): the option holds a step no hand executes. Nothing was written.",
  PLAN_REQUEST_REFUSED:
    "Not drafted (PLAN_REQUEST_REFUSED): the verifier's own reader refused the request built from this finding's records. Nothing was written.",
};

function fieldWords(field: string | null): string {
  return field === null ? "" : ` Field: ${field}.`;
}

async function planRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx);
  if (!("state" in g)) return g;
  const locked = lockedPage(ctx, g.state);
  if (locked !== null) return locked;
  const fid = `f/${ctx.params.id ?? ""}`;
  const facts = await factsOf(ctx, fid, g.state);
  if (facts === null)
    return messagePage(
      ctx,
      404,
      "Not planned",
      "This finding's records could not be read. Nothing was written. The findings request failed. Open the scan in Runs.",
    );
  const want = formValue(ctx.req.form, "option", 64) ?? "";
  const hosting = isEcsHosting(ctx.deps.config) ? "ecs" : "eks";
  const option = containOptions(facts, hosting).find((o) => o.key === want);
  if (option === undefined) {
    return messagePage(ctx, 422, "Not planned", "That option is not one this finding offers. Nothing was written.");
  }
  // PROOF_SCOPE, again on the server side: a live Proof run's own finding plans only against what the run made.
  if (
    facts.proof !== undefined &&
    facts.proof !== null &&
    !proofScopeCheck(
      facts.proof,
      option.items.map((i) => i.target),
    ).ok
  ) {
    return messagePage(
      ctx,
      422,
      "Not planned",
      "A Proof run's own principal caused this finding, and the option names something the run did not make. Nothing was written.",
    );
  }
  const now = ctx.now.getTime();
  const draft = draftPlanRequest({
    hosting,
    instance_id: ctx.deps.config.config.instance_id,
    created_ms: now,
    actor_sub: ctx.identity.key,
    facts,
    option,
  });
  if (!draft.ok) {
    // The parser's field path is a closed id of the format (field_path), never a value.
    const field = draft.field === null ? null : logId("field_path", draft.field);
    ctx.deps.log.warn("console.defend.plan_refused", { code: draft.code, field });
    return messagePage(ctx, 422, "Not planned", `${PLAN_REFUSED_WORDS[draft.code]}${fieldWords(draft.field)}`);
  }
  const text = draft.text;
  const id = ulid(now);
  try {
    await ctx.deps.store.state.putBytesConditional(
      planRequestKey(ctx, id),
      Buffer.from(text, "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
  } catch {
    return messagePage(ctx, 503, "Not planned", "The request could not be written to the state bucket. Try again.");
  }
  return redirect(`/defend/p/${id}`);
}

// ---- the plan, read back and held to its request

type Loaded =
  | { readonly kind: "planning" }
  | {
      readonly kind: "refused";
      readonly code: string;
      readonly intent: string;
      readonly field: string | null;
      readonly detail?: string;
    }
  | { readonly kind: "plan"; readonly request: Obj; readonly plan: Obj };

function protectedRefusal(text: string, binding: Obj): string | null {
  const parsed = parseCanonical(text);
  if (!parsed.ok) return null;
  const o = parsed.value as Obj | null;
  if (o?.why !== "protected_target") return null;
  try {
    const target = readTarget(o.target);
    const protection = o.protection;
    if (typeof protection !== "string" || !Object.hasOwn(PROTECTION_REASONS, protection)) return null;
    if (canon({ ...binding, v: 1, why: "protected_target", target, protection }) !== text) return null;
    return `Defend will leave ${targetWords(target)} alone because ${PROTECTION_REASONS[protection]}.`;
  } catch {
    return null;
  }
}

/**
 * The verifier's recorded refusal of a request: `{field?, plan_id, request_sha256, v, why}`, canonical; its code and
 * the request field it names (closed: plan-refs.ts REFUSAL_FIELDS), or null.
 */
export function refusalFor(
  text: string | null,
  id: string,
  requestSha: string,
): { readonly code: string; readonly field: RefusalField | null; readonly detail?: string } | null {
  if (text === null) return null;
  const detail = protectedRefusal(text, { field: "target", plan_id: id, request_sha256: requestSha });
  if (detail !== null) return { code: "protected_target", field: "target", detail };
  const parsed = parseCanonical(text);
  if (parsed.ok && parsed.value !== null && typeof parsed.value === "object" && !Array.isArray(parsed.value)) {
    const o = parsed.value as Obj;
    const action = DEFEND_ACTIONS.find(
      (a) =>
        a.id === o.action_id && (a.id === PERIMETER_ACTION || a.cloud === "k8s" || a.target === "eks.access_entry"),
    );
    const reason = action?.id === PERIMETER_ACTION ? PERIMETER_WITHHELD : ECS_NO_CLUSTER;
    if (
      action !== undefined &&
      canon({
        v: 1,
        plan_id: id,
        request_sha256: requestSha,
        why: "not_allowed",
        field: "action",
        action_id: action.id,
        action_name: ACTION_WORDS[action.id].name,
        reason,
      }) === text
    )
      return {
        code: "not_allowed",
        field: "action",
        detail: `${ACTION_WORDS[action.id].name} (${action.id}) was refused because ${reason}.`,
      };
  }
  const m =
    /^\{(?:"field":"(action|target|time_box_s)",)?"plan_id":"([0-9A-Z]{26})","request_sha256":"([0-9a-f]{64})","v":1,"why":"([a-z_]{1,48})"\}$/.exec(
      text,
    );
  if (m === null || m[2] !== id || m[3] !== requestSha || m[4] === undefined) return null;
  return { code: m[4], field: (m[1] as RefusalField | undefined) ?? null };
}

async function loadPlan(ctx: RequestContext, id: string): Promise<Loaded | ConsoleResponse> {
  if (!PLAN_ID.test(id)) return messagePage(ctx, 404, "No such plan", "There is no plan with that id.");
  const state = ctx.deps.store.state;
  let requestBytes: Uint8Array | null;
  let planBytes: Uint8Array | null;
  try {
    requestBytes = await state.getBytes(planRequestKey(ctx, id), 64 * 1024);
    planBytes = requestBytes === null ? null : await state.getBytes(prefix(ctx) + defendKeys.planResult(id), 64 * 1024);
  } catch (error) {
    return messagePage(ctx, 503, "Not readable", readFailures.stateChange(readCauseOf(error)));
  }
  if (requestBytes === null) return messagePage(ctx, 404, "No such plan", "There is no plan request with that id.");
  const request = parseStored(Buffer.from(requestBytes).toString("utf8"), readPlanRequest, "request");
  if (!request.ok) return messagePage(ctx, 422, "Not readable", "The plan request is not one this console wrote.");
  const intent = String(request.value.intent);
  if (planBytes === null) {
    let refused: string | null;
    try {
      refused = await readText(ctx, `defend/plans/refused/${id}.json`, 1024);
    } catch (error) {
      return messagePage(ctx, 503, "Not readable", readFailures.stateChange(readCauseOf(error)));
    }
    const r = refusalFor(refused, id, sha256Hex(requestBytes));
    if (r !== null) return { kind: "refused", ...r, intent };
    // The verifier lists the requests of the current UTC hour and the two before it: one older is never answered now.
    const listedUntil = (Math.floor(ulidTimeMs(id) / 3_600_000) + 3) * 3_600_000;
    return ctx.now.getTime() >= listedUntil
      ? { kind: "refused", code: "unread", field: null, intent }
      : { kind: "planning" };
  }
  const plan = parseStored(Buffer.from(planBytes).toString("utf8"), readPlanResult, "plan");
  const p = plan.ok ? plan.value : null;
  const same =
    p !== null &&
    p.plan_id === id &&
    p.request_sha256 === sha256Hex(requestBytes) &&
    p.intent === request.value.intent &&
    canon(itemsKey(p.items, request.value.items)) === canon(itemsKey(request.value.items));
  if (!same) {
    return messagePage(
      ctx,
      409,
      "The plan does not match",
      "The verifier's plan does not answer this request, so it cannot be signed. Nothing was changed.",
    );
  }
  if (typeof p.refusal === "string") return { kind: "refused", code: p.refusal, field: null, intent };
  return { kind: "plan", request: request.value, plan: p };
}

// What the request asked for, item by item: the plan must answer exactly that. A role or user the request named by ARN
// alone is answered pinned to the unique id the verifier read live (identityOf): that pin is the plan's, not a change.
function itemsKey(items: Json | undefined, asked?: Json): Json {
  return Array.isArray(items)
    ? items.map((x, i) => {
        const o = x as Obj;
        const want = (Array.isArray(asked) ? asked[i] : undefined) as Obj | undefined;
        return { action: o.action ?? null, target: unpinned(o.target, want?.target), time_box_s: o.time_box_s ?? null };
      })
    : [];
}

function unpinned(target: Json | undefined, asked: Json | undefined): Json {
  const t = target as Obj | undefined;
  const a = asked as Obj | undefined;
  if (t === undefined || t === null || a === undefined || a === null) return t ?? null;
  // Recompute the scan's full owner-bound reference from the exact key in the answer before offering a signature.
  if (t.type === "iam.access_key" && a.type === t.type && Object.hasOwn(a, "key_ref")) return scanTarget(readTarget(t));
  if (Object.hasOwn(a, "unique_id")) return t;
  if (t.type !== "iam.role" && t.type !== "iam.user") return t;
  const { unique_id: _pin, ...rest } = t;
  return rest;
}

/** A signature for a reference follows what is still in effect, including after a stand-down. */
async function signingBlock(
  ctx: RequestContext,
  state: FoldState,
  plan: Obj,
  ref: Json | undefined,
): Promise<string | null> {
  const cfg = defendConfig(state);
  if (plan.intent === "renew" || plan.intent === "revert") {
    if (cfg === null && state.defend.off_by === null) return ACT_TIMELINE_WORDS.never_on;
    const holds = await liveHolds(ctx);
    if (holds === null) return ACT_TIMELINE_WORDS.holds_unread;
    return typeof ref === "string" && holds.some((a) => a.act12 === act12(ref))
      ? null
      : ACT_TIMELINE_WORDS.reference_ended;
  }
  if (cfg === null) return ACT_TIMELINE_WORDS.disabled;
  const now = ctx.now.getTime();
  if (state.defend_paused_by_recovery || pauseStands(state, wholeSecondNow(now))) return ACT_TIMELINE_WORDS.paused;
  // The verifier refuses a new act while a signed removal is in force: nobody is asked to sign one it will refuse.
  const removal = removalInForce(state);
  if (removal !== undefined) return ACT_TIMELINE_WORDS.removal(timeWords(removal.until_ms ?? now));
  return familySwitchedOff(cfg.classes, plan.items) ? ACT_TIMELINE_WORDS.class_off : null;
}

function bodyBlock(ctx: RequestContext, state: FoldState, body: Obj): Promise<string | null> {
  return signingBlock(ctx, state, body.plan as Obj, body.act_ref);
}

// ---- GET /defend/p/:plan

async function reviewRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const id = ctx.params.plan ?? "";
  const loaded = await loadPlan(ctx, id);
  if (!("kind" in loaded)) return loaded;
  if (loaded.kind === "planning") return page(ctx, 200, "Planning", renderPlanning(id));
  if (loaded.kind === "refused") {
    // The verifier's own code and the request field it names, never a general pointer elsewhere.
    const pod = POD_REFUSED_WORDS[loaded.code];
    const words = loaded.detail ?? (loaded.code === "unread" ? REQUEST_UNREAD_WORDS : pod);
    // The pod was found, so the target field's hint to check that it still exists would mislead.
    const field = pod === undefined ? loaded.field : null;
    return page(ctx, 200, "Not planned", renderPlanRefused(id, loaded.code, words, field));
  }
  const evidence = loaded.request.evidence as Obj;
  const ref = loaded.plan.intent !== "apply";
  const note = actNote(loaded.plan, evidence);
  const state = await foldOf(ctx);
  const keeper =
    state !== null && ctx.role !== "viewer" ? (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null) : null;
  let why =
    state === null
      ? (takeDisplayReadFailure("ledger", readFailures.defendRead) ?? readFailures.defendRead("unavailable"))
      : await signingBlock(ctx, state, loaded.plan, loaded.request.act_ref);
  if (why === null && keeper === null) why = "Only an approver can sign this.";
  if (why === null && note === null)
    why = "This finding's rule has no note template, so no action can be drafted from it.";
  const canSign = why === null;
  const signIntent = canSign ? defendIntent(ctx, signFormId(id)) : null;
  if (ref) {
    const act12 = String(loaded.request.act_ref ?? "").slice(0, 12);
    const r = { planId: id, plan: loaded.plan, evidence, note: note ?? "", solo: soloOf(state), intent: signIntent };
    const who = whoMustSignFor(loaded.plan, state);
    const steps = await refStepsOf(ctx, id).catch(() => []);
    return page(ctx, 200, "Review before you sign", renderRefReview({ ...r, who, why, act12, steps }));
  }
  const body = renderReview({
    planId: id,
    plan: loaded.plan,
    evidence,
    note: note ?? "",
    who: whoMustSignFor(loaded.plan, state),
    solo: soloOf(state),
    intent: signIntent,
    why,
    // the same act as a drill, through the second reading the policy names.
    drill: {
      intent: canSign ? defendIntent(ctx, drillFormId(id)) : null,
      path: drillPath(state?.policy["assurance.second_path"]),
    },
  });
  return page(ctx, 200, "Review before you sign", body);
}

/** The plan steps a plan undo or renewal covers, as the verifier recorded them with its answer; none for an act. */
async function refStepsOf(ctx: RequestContext, id: string): Promise<readonly number[]> {
  const t = await readText(ctx, planRefKey(id), 4096);
  const steps = t === null ? null : (JSON.parse(t) as { steps?: unknown }).steps;
  return Array.isArray(steps) ? steps.filter((n): n is number => Number.isInteger(n)) : [];
}

/** One approver, or a census not read: the review and the act page state the solo waits from this one test. */
const soloOf = (state: FoldState | null): boolean => state === null || defendCensus(state) <= 1;

// "Who must sign", counted by the verifier's own rule over the census and the signed policy.
function whoMustSignFor(plan: Obj, state: FoldState | null): string {
  const cls = plan.class === "critical" ? "critical" : "standard";
  const k = state === null ? (plan.quorum === 2 ? 2 : 1) : Math.max(1, defendCensus(state));
  const read = state === null ? () => null : readerOf(state);
  const intent = plan.intent === "revert" || plan.intent === "renew" ? plan.intent : "apply";
  const need = signingNeed({ cls, intent }, k, read);
  return whoMustSign(need, plan.terminal_required === true || read("assurance.second_path") === "terminal");
}

// ---- POST /defend/p/:plan/sign, and POST /defend/p/:plan/drill: the same act with `drill: true`, its own
// intent, its own hash.

function signRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  return draftRoute(ctx, false);
}

function drillRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  return draftRoute(ctx, true);
}

async function draftRoute(ctx: RequestContext, drill: boolean): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  const id = ctx.params.plan ?? "";
  const loaded = await loadPlan(ctx, id);
  const locked = lockedPage(ctx, g.state);
  if (locked !== null && !("kind" in loaded && loaded.kind === "plan" && typeof loaded.request.act_ref === "string")) {
    return locked;
  }
  if (!("kind" in loaded)) return loaded;
  if (loaded.kind !== "plan") return messagePage(ctx, 409, "Nothing to sign", "This plan has no action to sign.");
  const ref = typeof loaded.request.act_ref === "string" ? loaded.request.act_ref : undefined;
  const block = await signingBlock(ctx, g.state, loaded.plan, ref);
  if (block !== null) return messagePage(ctx, 409, "Nothing to sign", block);
  // An undo or a renewal is signed for real or not at all: a dry run of one proves nothing the act itself does not.
  if (drill && ref !== undefined)
    return messagePage(ctx, 409, "Undo and renewal require a real approval", DRILL_WORDS.reference_refused);
  if (ref !== undefined && refAnswerStale(loaded.plan.at, ctx.now.getTime()))
    return messagePage(ctx, 409, "Ask again", REF_STALE_WORDS);
  const install = g.state.install;
  if (install === null)
    return messagePage(ctx, 503, "Not drafted", "The ledger names no install. Nothing was drafted.");
  const body = actBodyText({
    instance_id: ctx.deps.config.config.instance_id,
    hub_account_id: install.hub_account_id,
    created_ms: ctx.now.getTime(),
    plan: loaded.plan,
    evidence: loaded.request.evidence as Obj,
    drill,
    ...(ref === undefined ? {} : { act_ref: ref }),
  });
  if (body === null)
    return messagePage(ctx, 422, "Not drafted", "This plan cannot be drafted as an action. Nothing was drafted.");
  const keeper = g.state.roster.keepers.find((k) => k.keeper_id === g.keeper);
  const frozen = new Set(g.state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  const keys = (keeper?.credentials ?? []).filter((c) => c.state === "live" && !frozen.has(c.credential_id));
  if (keys.length === 0)
    return messagePage(ctx, 403, "No passkey", "You hold no live passkey, so you cannot sign this.");
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (typeof signing !== "string" || signing === "") {
    return messagePage(ctx, 503, "No signing page", "This console has no signing hostname, so nothing can be signed.");
  }
  const hash = actHash(body);
  const intent = defendIntent(ctx, actFormId(hash));
  const classes = new Set(keys.map((c) => c.key_class));
  const link = {
    v: 2,
    body,
    facts: {
      install_sha256: install.genesis_hash,
      signer_key_class: classes.size === 1 ? (keys[0]?.key_class ?? null) : null,
    },
    credentials: keys.map((c) => ({ id: c.credential_id, key_class: c.key_class })),
    return: "/defend/decide",
    intent,
  };
  const href = `https://${signing}/warrant#${Buffer.from(JSON.stringify(link), "utf8").toString("base64url")}`;
  return page(
    ctx,
    200,
    drill ? "Dry run with your passkey" : "Sign with your passkey",
    renderSignHandoff({ seal: actSeal(hash).words.join(" "), act12: act12(hash), link: href, drill }),
  );
}

// ---- POST /defend/decide

interface Posted {
  readonly body: Obj;
  readonly body_c14n: string;
  readonly sigs: readonly Obj[];
  readonly hash: string;
}

// The signer's reply `{v:1, body_c14n, sigs}`, read as the verifier reads the act request it becomes. Null for anything
// else, which then fails its intent check before anything reads further.
export function readPosted(record: string): Posted | null {
  if (record.length === 0 || record.length > MAX_RECORD_CHARS) return null;
  const parsed = parseCanonical(record);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
    return null;
  const r = parsed.value as Obj;
  const keys = Object.keys(r).sort();
  if (keys.join(",") !== "body_c14n,sigs,v" || r.v !== 1 || typeof r.body_c14n !== "string" || !Array.isArray(r.sigs)) {
    return null;
  }
  const body = parseStored(r.body_c14n, readActBody, "body");
  if (!body.ok) return null;
  const stored = parseActRequest(canon({ body: body.value, sigs: r.sigs }));
  if (!stored.ok || stored.value.body_c14n !== r.body_c14n) return null;
  return { body: body.value, body_c14n: r.body_c14n, sigs: stored.value.sigs, hash: actHash(r.body_c14n) };
}

function decideFormId(form: URLSearchParams | null): string {
  const posted = readPosted(formValue(form, "record", MAX_RECORD_CHARS) ?? "");
  // No token is ever issued for this id, so a reply with no readable act fails its intent check.
  return posted === null ? "defend:unreadable" : actFormId(posted.hash);
}

function isPrecondition(e: unknown): boolean {
  return e instanceof StateError && e.code === "STATE_PRECONDITION_FAILED";
}

/**
 * What was just recorded for a plan, and one button to where the plan stands now. The plan's six check words stand
 * here only when nothing is typed next: beside "type the four words of the mail" they are the wrong words to read.
 */
function planRecorded(
  ctx: RequestContext,
  x: { readonly plan_id: string; readonly hash: string },
  title: string,
  text: string,
  o: { readonly button?: string; readonly seal?: boolean } = {},
): ConsoleResponse {
  const seal = o.seal === true ? `<p><b>${escHtml(planSeal(x.hash).words.join(" "))}</b></p>` : "";
  return page(
    ctx,
    200,
    title,
    `<div class="card"><h1>${escHtml(title)}</h1><p>${escHtml(text)}</p>${seal}<p><a class="button primary" href="/defend/plans/${escHtml(x.plan_id)}">${escHtml(o.button ?? PLAN_CHECK_WORDS.open_plan)}</a></p><p class="muted">Plan <code>${escHtml(planLabel(x.hash))}</code></p></div>`,
    "defend",
  );
}

function recorded(ctx: RequestContext, hash: string, title: string, text: string): ConsoleResponse {
  const a12 = act12(hash);
  return page(
    ctx,
    200,
    title,
    `<div class="card"><h1>${escHtml(title)}</h1><p>${escHtml(text)}</p><p><b>${escHtml(actSeal(hash).words.join(" "))}</b></p><p class="muted">Action <code>${escHtml(a12)}</code>. The verifier judges it next; its page is <a href="/defend/a/${escHtml(a12)}">/defend/a/${escHtml(a12)}</a>.</p></div>`,
  );
}

async function decideRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const posted = readPosted(formValue(ctx.req.form, "record", MAX_RECORD_CHARS) ?? "");
  if (posted === null)
    return messagePage(ctx, 400, "Not recorded", "The signer's reply is not a Defend act. Nothing was written.");
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  const block = await bodyBlock(ctx, g.state, posted.body);
  if (block !== null) return messagePage(ctx, 409, "Not recorded", block);
  if (posted.body.instance_id !== ctx.deps.config.config.instance_id) {
    return messagePage(ctx, 422, "Not recorded", "This action names another install. Nothing was written.");
  }
  const created = Date.parse(String(posted.body.created));
  if (ctx.now.getTime() > Date.parse(String(posted.body.not_after))) {
    return messagePage(
      ctx,
      422,
      "Not recorded",
      "This action expired before it was signed. Plan it again. Nothing was written.",
    );
  }
  const renew = posted.body.intent === "renew";
  const cls = posted.body.class === "critical" ? "critical" : "standard";
  // Every signature must be by a live passkey of the keeper who is signed in: the console records nobody else's,
  // and never accepts a revoked, distrusted, or (for non-renewals) frozen credential.
  const own = new Set(ownCredentials(g.state, g.keeper, renew));
  if (
    posted.sigs.some(
      (s) => !own.has(String(s.credential_id)) || String(s.credential_id).length > MAX_CREDENTIAL_KEY_CHARS,
    )
  ) {
    return messagePage(ctx, 403, "Not recorded", "A signature is not by one of your passkeys. Nothing was written.");
  }
  // Cryptographically verify every assertion before any write-once S3 put so a malformed or forged signature can
  // never occupy the write-once act or sig slot and fail closed the whole act at the verifier.
  if (g.state.install === null) {
    return messagePage(ctx, 403, "Not recorded", "A signature is not by one of your passkeys. Nothing was written.");
  }
  const judged = judgeSignatures(
    {
      tag: ACT_TAG,
      body_c14n: posted.body_c14n,
      created_ms: created,
      last_modified_ms: ctx.now.getTime(),
      cls,
      renew,
    },
    posted.sigs,
    rosterOf(g.state, new Map()),
  );
  if (!judged.ok) {
    return messagePage(
      ctx,
      422,
      "Not recorded",
      "The signature does not verify against your passkey for this action. Nothing was written.",
    );
  }
  const state = ctx.deps.store.state;
  const stored = canon({ body: posted.body, sigs: posted.sigs });
  try {
    await state.putBytesConditional(
      prefix(ctx) + defendKeys.act(posted.hash, created),
      Buffer.from(stored, "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
    return recorded(ctx, posted.hash, "Signed and recorded", "Your signature and the action are recorded.");
  } catch (e) {
    if (!isPrecondition(e)) {
      return messagePage(ctx, 503, "Not recorded", "The action could not be written to the state bucket. Try again.");
    }
  }
  // The act is already there: this is a further signature, unless every one of these is already in it.
  let existing: readonly Obj[];
  try {
    const bytes = await state.getBytes(prefix(ctx) + defendKeys.act(posted.hash, created), 128 * 1024);
    const parsed = bytes === null ? null : parseActRequest(Buffer.from(bytes).toString("utf8"));
    if (parsed === null || !parsed.ok || parsed.value.body_c14n !== posted.body_c14n) throw new Error("unreadable");
    existing = parsed.value.sigs;
  } catch (error) {
    return messagePage(ctx, 503, "Not recorded", readFailures.actionReadback(readCauseOf(error)));
  }
  const have = new Set(existing.map((s) => String(s.credential_id)));
  let wrote = 0;
  for (const sig of posted.sigs) {
    const cred = String(sig.credential_id);
    if (have.has(cred)) continue;
    try {
      await state.putBytesConditional(
        prefix(ctx) + defendKeys.sig(posted.hash, cred),
        Buffer.from(canon(sig), "utf8"),
        "application/json",
        { ifNoneMatch: true },
      );
      wrote += 1;
    } catch (e) {
      if (!isPrecondition(e)) {
        return messagePage(
          ctx,
          503,
          "Not recorded",
          "The signature could not be written to the state bucket. Try again.",
        );
      }
    }
  }
  return wrote === 0
    ? recorded(ctx, posted.hash, "Already recorded", "This signature was already recorded. Nothing new was written.")
    : recorded(ctx, posted.hash, "Signature recorded", "Your signature is recorded beside the action.");
}

// The verifier's objects, read back. Never trusted: every key is checked against its grammar and every
// object is read with the verifier's own strict reader; anything else is skipped as unreadable.

const ACT12 = "(?<act>[0-9a-f]{12})";
const ACT_KEY = /\/console\/defend\/acts\/[0-9]{10}\/([0-9a-f]{64})\.json$/;
const ACTS_DIR = "console/defend/acts/";
/** At most this many ledger entries an act page reads, newest first, before it says its timeline may be short. */
const LEDGER_TAIL = 100;
/** Entries past the head an act page still reads: the head is swapped after each entry is written. */
const LEDGER_AHEAD = 3;
/** How far a ledger entry may predate its act's signature (the console's and verifier's clocks) and still be its. */
const CLOCK_SLACK_MS = 5 * 60_000;
/** At most this many act requests `/defend` reads for acts still waiting, newest first. */
const PENDING_SCAN = 20;
/**
 * The hours an open act can be filed under: the longest `not_after - created` (critical, 60 minutes) and as long again
 * for clocks. An act request is filed under its creation hour, and the console refuses one past its `not_after`.
 */
const LIVE_WINDOW_MS = MAX_SPAN_S.critical * 1000 * 2;

async function readText(ctx: RequestContext, rel: string, max = 128 * 1024): Promise<string | null> {
  const bytes = await ctx.deps.store.state.getBytes(prefix(ctx) + rel, max);
  return bytes === null ? null : Buffer.from(bytes).toString("utf8");
}

async function listDir(ctx: RequestContext, rel: string): Promise<string[]> {
  const listing = await ctx.deps.store.state.listKeys(prefix(ctx) + rel, { maxPages: 10, keepPartial: true });
  if (!listing.complete) throw new Error("Incomplete Defend directory listing");
  return listing.keys;
}

const ms = (v: Json | undefined): number => Date.parse(String(v));

interface ActKey {
  readonly key: string;
  readonly hash: string;
}

async function actKeys(ctx: RequestContext, sinceMs?: number): Promise<{ acts: ActKey[]; complete: boolean }> {
  const dir = prefix(ctx) + ACTS_DIR;
  const listing = await ctx.deps.store.state.listKeys(dir, {
    maxPages: 10,
    keepPartial: true,
    ...(sinceMs === undefined ? {} : { startAfter: `${dir}${hourOf(sinceMs)}` }),
  });
  if (!listing.complete)
    ctx.listingNotes?.add(
      listing.failure
        ? `Action requests incomplete. ${listingFailureWords(listing.failure)}`
        : "Read 10 pages of action requests. Newer requests may be missing.",
    );
  const acts: ActKey[] = [];
  for (const k of listing.keys) {
    const m = ACT_KEY.exec(k);
    if (m !== null) acts.push({ key: k.slice(prefix(ctx).length), hash: m[1] as string });
  }
  return { acts, complete: listing.complete };
}

async function findAct(ctx: RequestContext, a12: string): Promise<ActKey | "none" | "beyond"> {
  if (!/^[0-9a-f]{12}$/.test(a12)) return "none";
  const recent = await actKeys(ctx, ctx.now.getTime() - LIVE_WINDOW_MS);
  const hit = recent.acts.find((k) => k.hash.startsWith(a12));
  if (hit !== undefined) return hit;
  const all = await actKeys(ctx);
  const old = all.acts.find((k) => k.hash.startsWith(a12));
  if (old !== undefined) return old;
  return recent.complete && all.complete ? "none" : "beyond";
}

function notFound(ctx: RequestContext, why: "none" | "beyond", none: string): ConsoleResponse {
  return why === "none"
    ? messagePage(ctx, 404, "No such action", none)
    : messagePage(
        ctx,
        404,
        "Not found",
        "This action is not among the actions the console can search, so it cannot be shown here. Nothing was changed.",
      );
}

/** How many of the newest ledger entries /defend reads for the verifier's ENDING notices. */
export const ENDING_READS = 100;

/** The item, step and op an entry's call names, for the act's state (pages/defend-act.ts actStateOf). */
function callOf(e: Obj): { item?: number; step?: number; op?: string; outcome?: string; mode?: string } {
  if (typeof e.call !== "object" || e.call === null || Array.isArray(e.call)) return {};
  const c = e.call as Obj;
  const mode = (c.session as Obj | undefined)?.mode;
  return {
    ...(typeof mode === "string" ? { mode } : {}),
    ...(typeof c.item === "number" ? { item: c.item } : {}),
    ...(typeof c.step === "number" ? { step: c.step } : {}),
    ...(typeof c.op === "string" ? { op: c.op } : {}),
    ...(typeof c.outcome === "string" ? { outcome: c.outcome } : {}),
  };
}

function decidedRequest(e: Obj): string | null {
  if (typeof e.request_hash === "string") return e.request_hash;
  return typeof e.act_hash === "string" && (DECIDING_KINDS as readonly string[]).includes(String(e.kind))
    ? e.act_hash
    : null;
}

/**
 * From the newest ENDING_READS entries: the box ends the verifier sent ENDING for (`act12@expires_at`), and what each
 * live item (`act12.n`) is now, for an item whose start (`accepted`, `plan_cursor`) the walk reached.
 */
async function ledgerMarks(
  ctx: RequestContext,
  head: Obj,
  waiting: ReadonlySet<string>,
  includeRecent: boolean,
): Promise<{
  readonly ending: ReadonlySet<string>;
  readonly states: ReadonlyMap<string, ActState>;
  readonly quorum: ReadonlySet<string>;
  readonly decided: ReadonlySet<string>;
  readonly checkedSince: number;
  readonly recent: readonly LiveRow[];
  /** When each live item's effect was first read back, epoch ms, by `act12.n`. */
  readonly applied: ReadonlyMap<string, number>;
  /** Whether the verifier's own pause stands, by the entries that prove it; undefined leaves it to the head. */
  readonly paused: boolean | undefined;
  /** That pause's times, each null when an entry that could change it was not read. */
  readonly pause: VerifierPause;
  /** An entry not read could hold a newer pause or resume, or this pause's times. */
  readonly pause_incomplete: boolean;
}> {
  const ending = new Set<string>();
  const states = new Map<string, ActState>();
  // The waiting acts the verifier judged short of their confirmation: their `pending_quorum` entry, by act hash.
  const quorum = new Set<string>();
  const applied = new Map<string, number>();
  const decided = new Set<string>();
  let checkedSince = Infinity;
  let gap = false;
  const headSeq = Number(head.seq);
  let read = false;
  let paused: boolean | undefined;
  let pause: VerifierPause = { paused_ms: null, wrong_ms: null };
  let pause_incomplete = false;
  const recent: LiveRow[] = [];
  const active = Array.isArray(head.active) ? head.active.length : 0;
  if (!includeRecent && active === 0 && waiting.size === 0)
    return { ending, states, quorum, decided, checkedSince, applied, recent, paused, pause, pause_incomplete };
  const live = new Map(
    ((Array.isArray(head.active) ? head.active : []) as Obj[]).map((a) => [`${String(a.act12)}.${String(a.item)}`, a]),
  );
  const seen = new Map<string, (StateEntry & { at: number })[]>();

  for (let seq = headSeq + LEDGER_AHEAD, reads = 0; seq >= 0 && reads < ENDING_READS; seq--, reads++) {
    const t = await readText(ctx, ledgerKey(seq)).catch(() => {
      gap = true;
      return null;
    });
    const e = t === null ? null : parseStored(t, readEntry, "entry");
    if (e?.ok !== true) {
      // An absent entry past the head is the ledger's end, unless one after it was read.
      if (t !== null || seq <= headSeq || read) gap = true;
      if (gap && seq > headSeq) {
        // Only entries that follow the head without a hole supersede it.
        paused = undefined;
        pause = { paused_ms: null, wrong_ms: null };
        pause_incomplete = true;
      } else if (gap && paused !== false && head.paused != null && pause.paused_ms === null) pause_incomplete = true;
      continue;
    }
    read = true;
    const { kind: was } = e.value;
    const at = gap ? null : ms(e.value.at);
    if (was === "paused" || was === "deviation") pause = { ...pause, wrong_ms: pause.wrong_ms ?? at };
    // Behind a hole the head's own word stands for every entry through its sequence.
    if (paused === undefined && (!gap || seq > headSeq) && (was === "paused" || was === "resumed")) {
      paused = was === "paused";
      if (paused) pause = { ...pause, paused_ms: at };
    }
    if (!gap) checkedSince = seq === 0 ? -Infinity : ms(e.value.at);
    const decision = decidedRequest(e.value);
    if (decision !== null) decided.add(decision);
    const a12 = String(e.value.act_hash).slice(0, 12);
    if (e.value.kind === "pending_quorum" && waiting.has(String(e.value.act_hash)))
      quorum.add(String(e.value.act_hash));
    if (e.value.kind === "expiring") ending.add(`${a12}@${String(e.value.expires_at)}`);
    if (typeof e.value.act_hash !== "string") continue;
    const kind = String(e.value.kind);
    const entry = { ...callOf(e.value), kind, seq, at: ms(e.value.at) };
    const history = seen.get(a12) ?? [];
    history.push(entry);
    seen.set(a12, history);
    if (kind !== "standing_fired" && kind !== "accepted" && kind !== "plan_cursor") continue;
    const firing = e.value.firing as Obj | undefined;
    if (includeRecent && firing !== undefined && !live.has(`${a12}.0`)) {
      const item = ((firing.plan as Obj).items as Obj[])[0];
      if (item !== undefined)
        recent.push({
          act12: a12,
          action: String(item.action),
          cls: String(firing.class),
          expires_ms: ms(e.value.expires_at),
          state: gap ? "unread" : actStateOf(history).state,
        });
    }
    const cursor = (e.value.cursor as Obj | undefined)?.n;
    for (const [key, row] of live) {
      if (row.act12 !== a12 || (cursor !== undefined && row.item !== cursor)) continue;
      if (gap) continue;
      const item = actStateOf(history.filter((e) => e.item === undefined || e.item === row.item));
      states.set(key, item.state);
      if (item.firstReadBack) applied.set(key, item.firstReadBack.at);
    }
  }
  return { ending, states, quorum, decided, checkedSince, applied, recent, paused, pause, pause_incomplete };
}

async function readHeadObj(ctx: RequestContext): Promise<Obj | null> {
  const t = await readText(ctx, HEAD_KEY);
  if (t === null) return null;
  const h = parseStored(t, readHead, "head");
  if (!h.ok) throw new Error("Invalid Defend head");
  return h.value;
}

/** The newest thing the ledger says of one step of a plan. */
interface StepEnd {
  readonly seq: number;
  readonly at_ms: number;
  readonly outcome: PlanStepOutcome;
  readonly why?: PlanStepWhy;
  readonly code?: string;
}

/**
 * The act's ledger entries, read by sequence number from the head down (and the few the head may lag), until an entry
 * predates the act's signature. For a plan also the newest outcome of each step.
 */
async function actEntries(
  ctx: RequestContext,
  hash: string,
  signedMs: number,
): Promise<{ entries: ActView["entries"]; complete: boolean; steps: ReadonlyMap<number, StepEnd> }> {
  const entries: ActView["entries"][number][] = [];
  const steps = new Map<number, StepEnd>();
  let complete = true;
  const read = async (seq: number): Promise<Obj | "missing" | "unreadable"> => {
    const t = await readText(ctx, ledgerKey(seq));
    if (t === null) return "missing";
    const e = parseStored(t, readEntry, "entry");
    return e.ok ? e.value : "unreadable";
  };
  const take = (e: Obj): void => {
    if (e.act_hash !== hash && e.request_hash !== hash) return;
    const step = e.kind === "plan_step_outcome" ? (e.step as Obj) : undefined;
    if (step !== undefined && (steps.get(Number(step.n))?.seq ?? -1) < Number(e.seq))
      steps.set(Number(step.n), {
        seq: Number(e.seq),
        at_ms: ms(e.at),
        outcome: step.outcome as PlanStepOutcome,
        ...(typeof step.why === "string" ? { why: step.why as PlanStepWhy } : {}),
        ...(typeof step.code === "string" ? { code: step.code } : {}),
      });
    // a keeper task a revert left names the op left to a person (a closed step op).
    const t = e.kind === "keeper_task" ? (e.task as Obj | undefined) : undefined;
    entries.push({
      ...callOf(e),
      kind: String(e.kind),
      at_ms: ms(e.at),
      ...(typeof e.seq === "number" ? { seq: e.seq } : {}),
      ...((e.plan as Obj | undefined)?.tranche === "held" || (e.done as Obj | undefined)?.tranche === "held"
        ? { heldTranche: true as const }
        : {}),
      ...(decidedRequest(e) === hash
        ? { decision: true as const, refusal: typeof e.refusal === "string" ? e.refusal : null }
        : {}),
      ...(t === undefined ? {} : { task: String(t.op) }),
      ...(e.bridge === true ? { bridge: true } : {}),
    });
  };
  const ht = await readText(ctx, HEAD_KEY);
  let top = -1;
  if (ht !== null) {
    const h = parseStored(ht, readHead, "head");
    if (h.ok) top = Number(h.value.seq);
    else complete = false;
  }
  for (let n = 1; n <= LEDGER_AHEAD; n += 1) {
    const e = await read(top + n);
    if (e === "missing") break;
    if (e === "unreadable") complete = false;
    else take(e);
  }
  let seq = top;
  let reads = 0;
  for (; seq >= 0 && reads < LEDGER_TAIL; seq -= 1, reads += 1) {
    const e = await read(seq);
    if (e === "missing" || e === "unreadable") {
      complete = false;
      continue;
    }
    if (ms(e.at) < signedMs - CLOCK_SLACK_MS) break;
    take(e);
  }
  if (seq >= 0 && reads >= LEDGER_TAIL) complete = false;
  return { entries, complete, steps };
}

function secondOf(state: FoldState, body: Obj): ActView["second"] {
  // At launch no incident suggests a target, so every new act needs its second reading; a renewal or a revert of a
  // standard act does not.
  if (body.class !== "critical" && body.intent !== "apply") return "none";
  return state.policy["assurance.second_path"] === "terminal" ? "terminal" : "mail";
}

async function loadAct(
  ctx: RequestContext,
  a12: string,
  state: FoldState,
): Promise<{ view: ActView; hash: string } | "none" | "beyond"> {
  const found = await findAct(ctx, a12);
  if (typeof found === "string") return found;
  const text = await readText(ctx, found.key);
  const req = text === null ? null : parseActRequest(text);
  if (req === null || !req.ok || actHash(req.value.body_c14n) !== found.hash) return "none";
  const hash = found.hash;
  const body = req.value.body;
  const vt = await readText(ctx, `defend/verdicts/${hash}.json`);
  const vp = vt === null ? null : parseStored(vt, readVerdict, "verdict");
  const { entries, complete } = await actEntries(ctx, hash, ms(body.created));
  const decision = entries.find((e) => e.decision);
  const verdict =
    vp?.ok === true && vp.value.act_hash === hash
      ? {
          verdict: String(vp.value.verdict),
          why: typeof vp.value.why === "string" ? vp.value.why : null,
          at_ms: ms(vp.value.at),
        }
      : decision === undefined
        ? null
        : {
            verdict: decision.kind === "refused" || decision.kind === "drill_passed" ? decision.kind : "accepted",
            why: decision.refusal ?? null,
            at_ms: decision.at_ms,
          };
  const further = (await listDir(ctx, `console/defend/sigs/${hash}/`)).length;
  const head = await readHeadObj(ctx);
  const mine = ((head?.active ?? []) as Obj[]).filter((a) => a.act12 === a12).map((a) => ms(a.expires_at));
  const ht = verdict === null ? await readText(ctx, holdKey(hash)).catch(() => null) : null;
  const held = ht === null ? null : readHeldRecord(ht);
  const view: ActView = {
    act12: a12,
    seal: actSeal(hash).words.join(" "),
    body,
    signatures: req.value.sigs.length + further,
    signed_ms: ms(body.created),
    not_after_ms: ms(body.not_after),
    verdict,
    entries,
    timeline_complete: complete,
    expires_ms: mine.length === 0 ? null : Math.min(...mine),
    second: secondOf(state, body),
    solo: soloOf(state),
    ...(held !== null && held.act_hash === hash
      ? { held: { until_ms: ms(held.hold_until), hold_s: held.hold_s } }
      : {}),
  };
  return { view, hash };
}

// whether the four words reached this approver, never an address. "Sent" needs a run at or before the verifier's
// mail that read the subscription confirmed: a later confirm does not reach back to a mail already published.
async function confirmMailOf(
  ctx: RequestContext,
  keeper: string | null,
  v: Pick<ActView, "entries">,
): Promise<Pick<ActView, "mail">> {
  if (keeper === null || ctx.deps.gateConfirm === undefined) return {};
  const runs = (await ctx.deps.gateConfirm().catch(() => null)) ?? [];
  const stateIn = (run: ConfirmRun | undefined) => run?.rows.find((r) => r.keeper_id === keeper)?.state;
  const now = stateIn(runs[0]);
  const sends = v.entries.filter((e) => e.kind === "pending_quorum").map((e) => e.at_ms);
  const mailed = sends.length === 0 ? undefined : Math.max(...sends);
  if (mailed === undefined) return now === undefined ? {} : { mail: now === "confirmed" ? "coming" : now };
  const then = stateIn(runs.find((r) => r.at_ms <= mailed));
  if (then === "confirmed") return { mail: "confirmed" };
  if (now === "confirmed") return { mail: then === undefined || then === "unread" ? "unsure" : "late" };
  return now === undefined ? {} : { mail: now };
}

async function viewGate(ctx: RequestContext): Promise<FoldState | ConsoleResponse> {
  const state = await foldOf(ctx);
  if (state === null) {
    return messagePage(
      ctx,
      503,
      "Defend is not reachable",
      takeDisplayReadFailure("ledger", readFailures.defendRead) ?? readFailures.defendRead("unavailable"),
    );
  }
  return state;
}

// ---- GET /defend/a/:act and GET /defend/r/:act

async function actRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await viewGate(ctx);
  if (!("roster" in state)) return state;
  let loaded: Awaited<ReturnType<typeof loadAct>>;
  try {
    loaded = await loadAct(ctx, ctx.params.act ?? "", state);
  } catch (error) {
    return messagePage(ctx, 503, "Not readable", readFailures.stateChange(readCauseOf(error)));
  }
  if (typeof loaded === "string") {
    try {
      const id = ctx.params.act ?? "";
      const found = await firingActs(ctx, id);
      if (found.plan !== null) return redirect(`/defend/plans/${found.plan}`);
      const firing = found.acts.get(id);
      if (firing !== undefined) {
        const status = found.complete ? actStateOf(found.entries).state : "unread";
        const keeper = ctx.role !== "viewer" && ctx.deps.authority?.keeperOf(ctx.identity, state) != null;
        const forms =
          found.liveUntil > ctx.now.getTime() && status === "in_force" && keeper
            ? {
                undo: defendIntent(ctx, undoFormId(id)),
                renew: defendIntent(ctx, renewFormId(id)),
              }
            : null;
        return page(ctx, 200, `Action ${id}`, renderFiringPage(id, firing.body, status, forms), "defend");
      }
      if (!found.complete) loaded = "beyond";
    } catch (error) {
      return messagePage(ctx, 503, "Not readable", readFailures.stateChange(readCauseOf(error)));
    }
    return notFound(ctx, loaded, "No action with that id was recorded on this install.");
  }
  const keeper =
    ctx.role !== "viewer" && (await bodyBlock(ctx, state, loaded.view.body)) === null
      ? (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null)
      : null;
  const v = { ...loaded.view, ...(await confirmMailOf(ctx, keeper, loaded.view)) };
  const confirm = keeper === null ? null : { intent: defendIntent(ctx, confirmFormId(v.act12)) };
  const live = v.expires_ms !== null && ctx.now.getTime() < v.expires_ms;
  const ending =
    ctx.role === "viewer" || ctx.deps.authority?.keeperOf(ctx.identity, state) == null || !live
      ? null
      : {
          undo: defendIntent(ctx, undoFormId(v.act12)),
          renew: defendIntent(ctx, renewFormId(v.act12)),
        };
  return page(ctx, 200, `Action ${v.act12}`, renderActPage(v, ctx.now.getTime(), confirm, ending), "defend");
}

function ownCredentials(state: FoldState, keeper: string, allowFrozen = false): string[] {
  const frozen = allowFrozen
    ? new Set<string>()
    : new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  return (state.roster.keepers.find((k) => k.keeper_id === keeper)?.credentials ?? [])
    .filter((c) => c.state === "live" && !frozen.has(c.credential_id))
    .map((c) => c.credential_id);
}

async function sharedRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await viewGate(ctx);
  if (!("roster" in state)) return state;
  let loaded: Awaited<ReturnType<typeof loadAct>>;
  try {
    loaded = await loadAct(ctx, ctx.params.act ?? "", state);
  } catch (error) {
    return messagePage(ctx, 503, "Not readable", readFailures.stateChange(readCauseOf(error)));
  }
  if (typeof loaded === "string") return notFound(ctx, loaded, "No action with that id was recorded on this install.");
  const v = loaded.view;
  const keeper =
    ctx.role !== "viewer" && (await bodyBlock(ctx, state, loaded.view.body)) === null
      ? (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null)
      : null;
  const paste =
    keeper === null || v.second !== "terminal"
      ? null
      : {
          intent: defendIntent(ctx, pasteFormId(v.act12)),
          credentials: ownCredentials(state, keeper),
        };
  return page(ctx, 200, `Review action ${v.act12}`, renderSharedReview(v, paste, ctx.now.getTime()), "defend");
}

async function readFilingAct(
  ctx: RequestContext,
  state: FoldState,
  found: ActKey,
): Promise<{ readonly body: Obj; readonly body_c14n: string; readonly sigs: readonly Obj[] } | ConsoleResponse> {
  const bytes = await readText(ctx, found.key);
  const request = bytes === null ? null : parseActRequest(bytes);
  if (!request?.ok || actHash(request.value.body_c14n) !== found.hash)
    return messagePage(
      ctx,
      409,
      "Not recorded",
      "The action could not be read. The action history is incomplete. Check Defend and Ledger.",
    );
  const block = await bodyBlock(ctx, state, request.value.body);
  return block === null
    ? { body: request.value.body, body_c14n: request.value.body_c14n, sigs: request.value.sigs }
    : messagePage(ctx, 409, "Not recorded", block);
}

// ---- POST /defend/r/:act/paste: a terminal signature, only under `second_path: terminal`

const MAX_SSHSIG_CHARS = 2048;

async function pasteRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  const a12 = ctx.params.act ?? "";
  let found: Awaited<ReturnType<typeof findAct>>;
  try {
    found = await findAct(ctx, a12);
  } catch (error) {
    return messagePage(ctx, 503, "Not readable", readFailures.stateWrite(readCauseOf(error)));
  }
  if (typeof found === "string") return notFound(ctx, found, "No action with that id. Nothing was written.");
  const act = await readFilingAct(ctx, g.state, found);
  if ("status" in act) return act;
  if (g.state.policy["assurance.second_path"] !== "terminal") {
    return messagePage(
      ctx,
      409,
      "Not recorded",
      "This install's second reading is the email confirmation, so no terminal signature is taken. Nothing was written.",
    );
  }
  const renew = act.body.intent === "renew";
  const cls = act.body.class === "critical" ? "critical" : "standard";
  const credential = formValue(ctx.req.form, "credential", MAX_CREDENTIAL_KEY_CHARS) ?? "";
  if (!ownCredentials(g.state, g.keeper, renew).includes(credential)) {
    return messagePage(ctx, 403, "Not recorded", "That key is not one of yours. Nothing was written.");
  }
  const armored = (formValue(ctx.req.form, "sshsig", MAX_SSHSIG_CHARS) ?? "").replace(/\r\n/g, "\n").trim();
  const sig = parseStored(canon({ kind: "sshsig", credential_id: credential, sshsig: armored }), readSignature, "sig");
  if (!sig.ok) {
    return messagePage(ctx, 422, "Not recorded", "That is not a terminal signature. Nothing was written.");
  }
  // Cryptographically verify the pasted sshsig against the keeper's key and the act's canonical body before writing
  // the write-once slot so a bad paste cannot poison the act.
  const roster = g.state.install === null ? null : rosterOf(g.state, new Map());
  const judgeCred = roster?.keepers
    .find((k) => k.keeper_id === g.keeper)
    ?.credentials.find((c) => c.credential_id === credential);
  if (
    roster === null ||
    judgeCred === undefined ||
    !meetsFloor(judgeCred.key_class, floorFor(cls, roster.read)) ||
    !verifyTerminalPasteSig(
      {
        tag: ACT_TAG,
        body_c14n: act.body_c14n,
        created_ms: Date.parse(String(act.body.created)),
        last_modified_ms: ctx.now.getTime(),
      },
      sig.value,
      judgeCred,
      roster,
    ).ok
  ) {
    return messagePage(
      ctx,
      422,
      "Not recorded",
      "The terminal signature does not verify against your key for this action. Nothing was written.",
    );
  }
  try {
    await ctx.deps.store.state.putBytesConditional(
      prefix(ctx) + defendKeys.sig(found.hash, credential),
      Buffer.from(canon(sig.value), "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
  } catch (e) {
    if (isPrecondition(e)) return recorded(ctx, found.hash, "Already recorded", "This key already signed this action.");
    return messagePage(ctx, 503, "Not recorded", "The signature could not be written to the state bucket. Try again.");
  }
  return recorded(ctx, found.hash, "Signature recorded", "Your terminal signature is recorded beside the action.");
}

const DRILL_SCAN = 20;

/** How many live single actions /defend reads the stored request of, for their target, finding and signers. */
const ORIGIN_READS = 10;

async function drillStatus(ctx: RequestContext, state: FoldState, you: string | null): Promise<DrillStatus> {
  const keepers = state.roster.keepers.filter((k) => k.state === "confirmed").map((k) => k.keeper_id);
  const owner = new Map(state.roster.keepers.flatMap((k) => k.credentials.map((c) => [c.credential_id, k.keeper_id])));
  const { acts, complete } = await actKeys(ctx);
  const passed: PassedDrill[] = [];
  const all = () => drillTally(keepers, passed).every((r) => r.drilled !== null);
  let checked = 0;
  for (const k of acts) {
    if (checked >= DRILL_SCAN || all()) break;
    checked += 1;
    const vt = await readText(ctx, `defend/verdicts/${k.hash}.json`);
    const vp = vt === null ? null : parseStored(vt, readVerdict, "verdict");
    if (vp?.ok !== true || vp.value.act_hash !== k.hash || vp.value.verdict !== "drill_passed") continue;
    const t = await readText(ctx, k.key);
    const r = t === null ? null : parseActRequest(t);
    if (r === null || !r.ok || actHash(r.value.body_c14n) !== k.hash || r.value.body.drill !== true) continue;
    const signers = r.value.sigs.map((x) => owner.get(String(x.credential_id))).filter((x) => x !== undefined);
    passed.push({ act12: act12(k.hash), at_ms: ms(vp.value.at), keepers: [...new Set(signers)] });
  }
  const names: Record<string, string> = {};
  for (const k of state.roster.keepers)
    if (typeof k.display === "string" && k.display !== "") names[k.keeper_id] = k.display;
  return {
    path: drillPath(state.policy["assurance.second_path"]),
    rows: drillTally(keepers, passed),
    you,
    complete: all() || (complete && checked === acts.length),
    names,
  };
}

// ---- GET /defend

type LiveRead = Awaited<ReturnType<typeof readLive>> | null;

/** The response plan each live plan step belongs to, by its item prefix (`plan12.n`); empty when the record is unread. */
function livePlans(read: LiveRead): Map<string, LivePlan> {
  const out = new Map<string, LivePlan>();
  const snap = read === null || read.kind === "unread" ? null : snapOf(read);
  for (const p of snap?.plans ?? []) {
    const c = snap?.cases.find((x) => x.case_id === p.case_id);
    out.set(plan12(p.plan_sha256), {
      plan_id: p.plan_id,
      case_id: p.case_id,
      headline_html: sentenceHtml(c === undefined ? p.title : caseHeadline(c)),
    });
  }
  return out;
}

/**
 * The verifier's own fresh word that it is running: the heartbeat it rewrites after every healthy sweep, the
 * object the signer reads (heartbeat.ts). Its time is S3's LastModified, never a body field; an object off its fixed
 * shape, or one this store cannot date, is null and the run's reading or the probe decides.
 */
async function heartbeatTick(ctx: RequestContext): Promise<number | null> {
  try {
    const state = ctx.deps.store.state;
    const key = prefix(ctx) + HEARTBEAT_REL;
    const body = await state.getBytes(key, HEARTBEAT_MAX_BYTES);
    if (body === null || !isHeartbeat(body)) return null;
    const at = await state.headLastModified(key);
    return at !== null && Number.isFinite(at) ? at : null;
  } catch {
    return null;
  }
}

/**
 * When Defend's first self-check is due, while it is not due yet; null once it is, or when that cannot be told: the
 * one rule (defend-first-due.ts), read through this request's store and authority.
 */
export async function firstReportDue(ctx: RequestContext, state: FoldState, now: number): Promise<number | null> {
  try {
    return await defendFirstDue(
      state,
      stateReports(ctx.deps.store.state, async (sha) => (await ctx.deps.authority?.body?.(sha)) ?? null),
      now,
    );
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "defend_heartbeat", error: errorInfo(e) });
    return null;
  }
}

/**
 * the verifier's last healthy tick as the newest full run's anchor read it (`tick_age_s`, the same figure Health
 * shows): the run's start less that age. The anchor is read after the start, so the tick is at least this old; never
 * fresher than it was.
 */
async function newestTick(ctx: RequestContext): Promise<number | null> {
  try {
    return runTickMs(validDetail((await ctx.deps.healthDetail?.()) ?? null)?.runs[0]);
  } catch {
    return null;
  }
}

/** Each signer's name for "Signed by": "You" for the reader, the roster's name, else "An approver"; never an id. */
function signerNames(state: FoldState, you: string | null): (sigs: readonly Json[]) => string[] {
  const owner = new Map(state.roster.keepers.flatMap((k) => k.credentials.map((c) => [c.credential_id, k.keeper_id])));
  const names = new Map(
    state.roster.keepers.map((k) => [k.keeper_id, typeof k.display === "string" ? k.display.trim() : ""]),
  );
  return (sigs) => {
    const keepers = new Set<string>();
    for (const x of sigs) {
      const k = owner.get(String((x as Obj | null)?.credential_id ?? ""));
      if (k !== undefined) keepers.add(k);
    }
    return [...keepers].map((k) => (k === you ? "You" : names.get(k) || "An approver"));
  };
}

/**
 * Where a single action came from, from its signed body: item `item`'s target, the finding its evidence names and the
 * open case holding that finding in the live record, and who signed.
 */
function originOf(body: Obj, item: number, signers: readonly string[], read: LiveRead): ActOrigin {
  const items = (((body.plan as Obj | undefined)?.items ?? []) as Obj[]).filter((x) => typeof x === "object");
  const t = ((items[item] ?? items[0])?.target ?? {}) as Obj;
  const ev = (body.evidence ?? {}) as Obj;
  const fid =
    ev.kind === "finding" && typeof ev.finding_id === "string" && FINDING_ID.test(ev.finding_id) ? ev.finding_id : null;
  const snap = read === null || read.kind === "unread" ? null : snapOf(read);
  const kase =
    fid === null
      ? undefined
      : snap?.cases.find(
          (c) => c.status !== "closed" && CASE_ID.test(c.case_id) && (c.findings as readonly string[]).includes(fid),
        );
  return {
    target: targetText(t),
    target_key: targetKey(t),
    ...(body.intent === "apply" && body.drill !== true ? { apply: true } : {}),
    account: t.cloud === "aws" && typeof t.account === "string" ? t.account : null,
    finding: fid === null ? null : { id: fid, title: typeof ev.title === "string" && ev.title !== "" ? ev.title : fid },
    case: kase === undefined ? null : { case_id: kase.case_id, headline_html: sentenceHtml(caseHeadline(kase)) },
    signers,
    signed_ms: ms(body.created),
  };
}

const FINDING_ID = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;

/** A stored act request read whole: its hash, body and signatures, or null when it is not one. */
async function readAct(ctx: RequestContext, k: ActKey): Promise<{ body: Obj; sigs: readonly Json[] } | null> {
  const t = await readText(ctx, k.key);
  const r = t === null ? null : parseActRequest(t);
  if (r === null || !r.ok || actHash(r.value.body_c14n) !== k.hash) return null;
  return { body: r.value.body, sigs: r.value.sigs as unknown as readonly Json[] };
}

/** The single actions in force, from the Defend page's own read; null when it could not be read. */
export async function singlesInForce(ctx: RequestContext): Promise<SingleHeld[] | null> {
  const held = await defendHeld(ctx, "singles");
  return held === null ? null : singlesHeld(held, ctx.now.getTime());
}

/** The ledger entries that end an item of an act. */
const END_KINDS: ReadonlySet<string> = new Set(["reverted", "moot", "undone_externally", "compensated"]);
/** An end this close before the box end is the box end: the sweep reverts at its next pass. */
const BOX_END_SLACK_MS = 60_000;

/**
 * The single actions that took effect and have ended, from the Defend page's 30-day ledger walk: undone when a signed
 * undo names one, else reversed by Warden. Null when Defend's record cannot be read.
 */
export async function singlesEnded(ctx: RequestContext): Promise<SinglePast[] | null> {
  try {
    const state = await foldOf(ctx);
    const head = await readHeadObj(ctx);
    if (state === null) return null;
    if (head === null) return [];
    const now = ctx.now.getTime();
    const since = now - 30 * DAY_MS;
    const { actions } = await verifiedSingles(ctx, head, since);
    const you = ctx.role === "viewer" ? null : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null);
    const names = signerNames(state, you);
    const record: LiveRead = await readLive(ctx).catch(() => null);
    const out: SinglePast[] = [];
    const requests = actions.some((a) => a.undo !== undefined)
      ? await actKeys(ctx, since - LIVE_WINDOW_MS)
          .then((list) => list.acts)
          .catch(() => [])
      : [];
    for (const a of actions) {
      const { hash, end, undo, expires: boxEnd } = a;
      if (!end || end.at < since || (a.state !== "undone" && a.state !== "ended")) continue;
      const atEnd = end.at;
      let how: SinglePast["end"];
      if (end.kind === "reverted" && undo !== undefined) {
        const key = requests.find((k) => k.hash === undo);
        const request = key === undefined ? null : await readAct(ctx, key).catch(() => null);
        how = {
          how: "undone",
          at_ms: atEnd,
          by: request?.body.intent === "revert" && request.body.act_ref === hash ? names(request.sigs) : [],
        };
      } else if (end.kind !== "undone_externally" && end.kind !== "moot" && atEnd >= boxEnd - BOX_END_SLACK_MS)
        how = { how: "expired", at_ms: atEnd };
      else if (end.kind === "undone_externally") how = { how: "external", at_ms: atEnd };
      else if (end.kind === "moot") how = { how: "moot", at_ms: atEnd };
      else how = { how: "early", at_ms: atEnd };
      const first = ((((a.req.body.plan as Obj | undefined)?.items ?? []) as Obj[])[0] ?? {}) as Obj;
      out.push({
        act12: act12(hash),
        action: String(first.action),
        origin: originOf(a.req.body, 0, names(a.req.sigs), record),
        applied_ms: a.verified,
        end: how,
      });
    }
    return out.sort((x, y) => y.end.at_ms - x.end.at_ms);
  } catch {
    return null;
  }
}

/** What Defend holds and what waits to change it: the Defend page's own read, which every page that says so reuses. */
export interface DefendHeld {
  readonly recent?: readonly LiveRow[];
  readonly live: readonly LiveRow[];
  readonly pending: readonly PendingRow[];
  /** False when not every recent act request was read. */
  readonly pending_complete: boolean;
  /** The verifier's own pause: its ledger's entries past its head first, since that can lag; null when none stands. */
  readonly verifier_pause?: VerifierPause | null;
  /** An entry that could change it, or its times, was not read. */
  readonly pause_incomplete?: boolean;
}

/**
 * The head's live items, where each came from and what it is now, and the signed acts not decided yet with what each
 * waits for. `pending`: "all" every open act; "singles" only while a single action is live; "none" none.
 */
async function heldFrom(
  ctx: RequestContext,
  state: FoldState,
  head: Obj | null,
  record: LiveRead,
  pendingOf: "all" | "singles" | "none",
): Promise<DefendHeld> {
  const now = ctx.now.getTime();
  const plansOf = livePlans(record);
  const you = ctx.role === "viewer" ? null : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null);
  const names = signerNames(state, you);
  const singleLive = ((head?.active ?? []) as Obj[]).some((a) => !plansOf.has(String(a.act12)));
  // The acts signed and not decided yet: no verdict, inside their signed life. What each waits for is read after.
  const open: { hash: string; body: Obj; sigs: readonly Json[] }[] = [];
  let pendingComplete = true;
  if (pendingOf === "all" || (pendingOf === "singles" && singleLive)) {
    // Only the hours an open act can be filed under, newest first: an older request is past its not_after.
    const recent = await actKeys(ctx, now - LIVE_WINDOW_MS);
    pendingComplete = recent.complete && recent.acts.length <= PENDING_SCAN;
    for (const k of [...recent.acts].reverse().slice(0, PENDING_SCAN)) {
      if ((await readText(ctx, `defend/verdicts/${k.hash}.json`)) !== null) continue;
      const a = await readAct(ctx, k);
      if (a === null || ms(a.body.not_after) < now) continue;
      open.push({ hash: k.hash, ...a });
    }
  }
  const marks =
    head === null ? null : await ledgerMarks(ctx, head, new Set(open.map((o) => o.hash)), pendingOf === "all");
  const second = state.policy["assurance.second_path"] === "terminal" ? "terminal" : "mail";
  const pending: PendingRow[] = [];
  for (const o of open) {
    if (marks?.decided.has(o.hash)) continue;
    if (marks !== null && marks.checkedSince >= ms(o.body.created)) {
      pendingComplete = false;
      continue;
    }
    const first = (((o.body.plan as Obj).items as Obj[])[0] ?? {}) as Obj;
    // Confirmed and waiting out its hold: the verifier wrote its held record. Short of its confirmation: the verifier
    // wrote its pending_quorum entry. Neither: the verifier has not judged it yet.
    const ht = await readText(ctx, holdKey(o.hash)).catch(() => null);
    const held = ht === null ? null : readHeldRecord(ht);
    const intent = o.body.intent === "revert" || o.body.intent === "renew" ? o.body.intent : null;
    pending.push({
      act12: act12(o.hash),
      action: String(first.action),
      not_after_ms: ms(o.body.not_after),
      state:
        held !== null && held.act_hash === o.hash ? "held" : marks?.quorum.has(o.hash) === true ? "confirm" : "signed",
      path: second,
      ...(held !== null && held.act_hash === o.hash ? { held_until_ms: ms(held.hold_until), hold_s: held.hold_s } : {}),
      ...(intent === null ? {} : { intent, ref12: String(o.body.act_ref ?? "").slice(0, 12) }),
      ...(o.body.drill === true ? { drill: true } : {}),
      ...(intent === null ? { origin: originOf(o.body, 0, names(o.sigs), record) } : {}),
    });
  }
  const live: LiveRow[] = [];
  // A single action's own request names its target, finding and signers; a plan step or a firing has none.
  const origins = new Map<string, { body: Obj; sigs: readonly Json[] } | null>();
  for (const a of (head?.active ?? []) as Obj[]) {
    const a12 = String(a.act12);
    const plan = plansOf.get(a12);
    const itemKey = `${a12}.${String(a.item)}`;
    const itemState = marks?.states.get(itemKey);
    const applied = marks?.applied.get(itemKey);
    if (plan === undefined && !origins.has(a12) && origins.size < ORIGIN_READS) {
      const found = await findAct(ctx, a12).catch(() => "none" as const);
      origins.set(a12, typeof found === "string" ? null : await readAct(ctx, found));
    }
    const req = plan === undefined ? origins.get(a12) : undefined;
    live.push({
      act12: a12,
      action: String(a.action),
      cls: String(a.class),
      expires_ms: ms(a.expires_at),
      ...(marks?.ending.has(`${a12}@${String(a.expires_at)}`) === true ? { ending: true } : {}),
      ...(plan === undefined ? {} : { plan }),
      state: itemState ?? "unread",
      ...(applied === undefined ? {} : { applied_ms: applied }),
      ...(req === undefined || req === null
        ? {}
        : { origin: originOf(req.body, Number(a.item), names(req.sigs), record) }),
    });
  }
  const stands = marks?.paused ?? head?.paused != null;
  return {
    live,
    recent: marks?.recent ?? [],
    pending,
    pending_complete: pendingComplete,
    verifier_pause: stands ? (marks?.pause ?? { paused_ms: null, wrong_ms: null }) : null,
    pause_incomplete: marks?.pause_incomplete === true,
  };
}

/**
 * What Defend holds and what waits, read for a page other than Defend's own: the same read, from the fold, the head and
 * the live record. Null when any of them cannot be read.
 */
export async function defendHeld(
  ctx: RequestContext,
  pendingOf: "all" | "singles" | "none" = "singles",
): Promise<DefendHeld | null> {
  try {
    const state = await foldOf(ctx);
    if (state === null) return null;
    // No head written: Defend holds nothing yet. A head that does not parse is not read.
    const text = await readText(ctx, HEAD_KEY);
    if (text === null) return { live: [], pending: [], pending_complete: true };
    const parsed = parseStored(text, readHead, "head");
    if (!parsed.ok) {
      noteDisplayReadCause("defendHolds", "unreadable");
      return null;
    }
    const head = parsed.value;
    const record: LiveRead = await readLive(ctx).catch(() => null);
    return await heldFrom(ctx, state, head, record, pendingOf);
  } catch (error) {
    noteDisplayReadFailure("defendHolds", error);
    return null;
  }
}

/** How many act requests the day's count reads; past it the page says "at least". */
const TODAY_SCAN = 60;
/** How many of the newest ledger entries the 30 days' single actions are read from. */
const SINGLES_READS = 400;
const DAY_MS = 86_400_000;

/** New single actions signed on the console's UTC day, practice runs, undos and renewals aside. */
async function actsToday(ctx: RequestContext, now: number): Promise<{ n: number; complete: boolean }> {
  const day = new Date(now).toISOString().slice(0, 10);
  const listed = await actKeys(ctx, Date.parse(`${day}T00:00:00Z`));
  const keys = [...listed.acts].reverse();
  let n = 0;
  for (const k of keys.slice(0, TODAY_SCAN)) {
    const a = await readAct(ctx, k);
    if (a === null || a.body.intent !== "apply" || a.body.drill === true) continue;
    if (String(a.body.created).slice(0, 10) === day) n += 1;
  }
  return { n, complete: listed.complete && keys.length <= TODAY_SCAN };
}

interface VerifiedSingle {
  hash: string;
  req: { body: Obj; sigs: readonly Json[] };
  verified: number;
  expires: number;
  state: ActState;
  end?: { kind: string; at: number };
  undo?: string;
}

/** Join each signed apply to its own ledger history, walking back to the acceptance even across the window's start. */
async function verifiedSingles(ctx: RequestContext, head: Obj, since: number) {
  const actions: VerifiedSingle[] = [];
  const histories = new Map<
    string,
    (StateEntry & { seq: number; at: number; expires: number; requestHash?: string })[]
  >();
  const top = Number(head.seq);
  let seq = top + LEDGER_AHEAD;
  for (let reads = 0; seq >= 0 && reads < SINGLES_READS; seq--, reads++) {
    const t = await readText(ctx, ledgerKey(seq));
    if (t === null && seq > top) continue;
    const parsed = t === null ? null : parseStored(t, readEntry, "entry");
    if (!parsed?.ok) break;
    const e = parsed.value;
    const at = ms(e.at);
    if (at < since && histories.size === 0) return { actions, complete: true };
    const hash = String(e.act_hash);
    const kind = String(e.kind);
    const history = histories.get(hash) ?? [];
    if (kind !== "accepted") {
      if (kind === "standing_fired") histories.delete(hash);
      else if (typeof e.act_hash === "string" && (at >= since || history.length > 0)) {
        history.push({
          ...callOf(e),
          kind,
          seq,
          at,
          expires: ms(e.expires_at),
          ...(typeof e.request_hash === "string" ? { requestHash: e.request_hash } : {}),
        });
        histories.set(hash, history);
      }
      continue;
    }
    histories.delete(hash);
    const req = parseActRequest(canon(e.request ?? null));
    if (!req?.ok || req.value.body.intent !== "apply" || req.value.body.drill === true) continue;
    const { state, firstReadBack } = actStateOf(history);
    if (!firstReadBack) continue;
    const end = history.find((row) => END_KINDS.has(row.kind));
    const undo = end && history.find((row) => row.kind === "revert_accepted" && row.seq < end.seq)?.requestHash;
    actions.push({
      hash,
      req: { body: req.value.body, sigs: req.value.sigs as unknown as readonly Json[] },
      verified: firstReadBack.at,
      state,
      expires: history.find((row) => row.kind === "renewed")?.expires ?? ms(e.expires_at),
      ...(end ? { end } : {}),
      ...(undo ? { undo } : {}),
    });
  }
  return { actions, complete: seq < 0 };
}

async function singlesTakenFrom(ctx: RequestContext, head: Obj | null, now: number): Promise<SinglesTaken> {
  if (head === null) return { taken: [], complete: true };
  const since = now - 30 * DAY_MS;
  const { actions, complete } = await verifiedSingles(ctx, head, since);
  const taken: SingleTaken[] = actions
    .filter((a) => a.verified >= since)
    .map((a) => ({
      at_ms: a.verified,
      span_s: Math.max(0, Math.round((a.verified - ms(a.req.body.created)) / 1000)),
    }));
  return { taken, complete };
}

async function singlesOf(ctx: RequestContext, head: Obj | null, now: number): Promise<DefendStatus["singles"]> {
  return singlesSince(await singlesTakenFrom(ctx, head, now), now - 30 * DAY_MS);
}

/** The single actions taken in the last 30 days, for Now and Cases; null when Defend's record cannot be read. */
export async function singlesTaken(ctx: RequestContext): Promise<SinglesTaken | null> {
  try {
    const head = await readHeadObj(ctx);
    return await singlesTakenFrom(ctx, head, ctx.now.getTime());
  } catch {
    return null;
  }
}

async function statusRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await viewGate(ctx);
  if (!("roster" in state)) return state;
  const now = ctx.now.getTime();
  const deployment = await deploymentOf(ctx, state);
  const consoleVerdict = await stateOrUnknown(ctx, { fold: state, deployment });
  const verdictHtml = verdictBanner(consoleVerdict);
  const { keepers, read } = rosterOf(state, new Map());
  const approvalFor = (cls: "critical" | "standard") => {
    const step = { cls, intent: "apply" as const };
    const floor = floorFor(cls, read, soloKeeperHold(step));
    return { floor, approvers: census(keepers, null, floor), holdSeconds: holdFor(step, read) };
  };
  const approval = {
    planFloor: floorFor("standard", read),
    manual: approvalFor("standard"),
    critical: approvalFor("critical"),
  };
  if (deployment !== null && deployment.kind !== "active" && (deployment.kind !== "absent" || defendOn(state)))
    return page(ctx, 200, "Defend", await recoveryHtml(deployment, approval, practiceCard(ctx), verdictHtml), "defend");
  const on = defendOn(state);
  let status: DefendStatus;
  try {
    const head = on ? await readHeadObj(ctx) : null;
    const record: LiveRead = on ? await readLive(ctx).catch(() => null) : null;
    const snap = record === null ? null : snapOf(record);
    const you = !on || ctx.role === "viewer" ? null : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null);
    const {
      live,
      pending,
      pending_complete: pendingComplete,
      recent = [],
      verifier_pause: ownPause = null,
      pause_incomplete = false,
    } = on
      ? await heldFrom(ctx, state, head, record, "all")
      : { live: [], pending: [], pending_complete: true, recent: [] };
    const until = (head?.paused as Obj | null | undefined)?.until;
    let budget: DefendStatus["budget"] = null;
    let plansToday: DefendStatus["plans_today"] = null;
    let probed = false;
    let drills: DrillStatus | null = null;
    let today: DefendStatus["acts_today"] = null;
    let singles: DefendStatus["singles"] = null;
    if (on) {
      // the caps in effect come from the fold's one Defend reading, never genesis's carry alone.
      const limits = effectiveLimits(defendConfig(state)?.settings.limits);
      const cap = limits.ok ? limits.limits.manual_acts_per_day : 0;
      // The day's slot directory, as slots.ts names it (a UTC day of the console's clock: a read, never a claim).
      const dir = `${SLOTS_PREFIX}manual_acts_per_day/${new Date(now).toISOString().slice(0, 10)}/`;
      budget = { cap, used: (await listDir(ctx, dir)).filter((k) => /\/[0-9]{2,3}\.json$/.test(k)).length };
      // A signed response plan claims the plans' own daily slots, never a hand-started act's (slots.ts slotsFor).
      const plansDir = `${SLOTS_PREFIX}plans_per_day/${new Date(now).toISOString().slice(0, 10)}/`;
      plansToday = {
        cap: limits.ok ? limits.limits.plans_per_day : 0,
        used: (await listDir(ctx, plansDir)).filter((k) => /\/[0-9]{2,3}\.json$/.test(k)).length,
      };
      const probe = await readText(ctx, probeKey(now), 1024);
      probed = probe !== null && probe === canon({ v: 1, kind: "probe", key: probeKey(now) });
      drills = await drillStatus(ctx, state, you);
      today = await actsToday(ctx, now).catch(() => null);
      singles = await singlesOf(ctx, head, now).catch(() => null);
    }
    const tick = on ? (deployment?.heartbeat ?? (await heartbeatTick(ctx)) ?? (await newestTick(ctx))) : null;
    if (ctx.deps.config.installedScanner && on && tick === null && !probed) {
      return page(ctx, 200, "Defend", `<h1>Defend</h1><p>${escHtml(DEFEND_SETUP_WORDS.unread)}</p>`, "defend");
    }
    const signedPause = defendNow(state, now);
    status = {
      on,
      approval,
      ...(on
        ? {
            plans: waitingPlans(record, now),
            cases: defendCaseCoverage(snap, now),
          }
        : { chosen: defendChosenNotRun(state) }),
      paused:
        ownPause === null && !signedPause.paused
          ? null
          : {
              until_ms: ownPause !== null && typeof until === "string" ? ms(until) : null,
              lines: [
                ...(ownPause === null ? [] : verifierPauseNow(state, ownPause, now).lines),
                ...signedPause.pause_lines,
              ],
            },
      pause_incomplete,
      tick_ms: tick,
      probed,
      first_due_ms: on && tick === null && !probed ? await firstReportDue(ctx, state, now) : null,
      live: [...live, ...recent],
      pending,
      pending_complete: pendingComplete,
      budget,
      ...(on ? { plans_today: plansToday } : {}),
      ...(on ? { drills, acts_today: today, singles } : {}),
    };
  } catch (error) {
    return messagePage(ctx, 503, "Not readable", readFailures.stateChange(readCauseOf(error)));
  }
  // the licence as Settings › Licence and every CLI boot line judge it (deps.license reads the same fold); the fold's
  // own verdict when that read is not wired or not read.
  const licensed = entitlementsOf((await readLicense(ctx))?.status ?? state.license).defend;
  // The verifier's own reading, as Settings > Defend uses it: an order past its expiry or 30 days, ended by a standing
  // defend.order_end, or under Defend off stays "applied" as a decision but fires nothing, so is not counted.
  const orders = {
    ...signedOrdersNow(state, now),
    ...orderAccess(
      state,
      ctx.role !== "viewer" && (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null) !== null,
      deployment === null ? on : deployment.kind === "active",
      licensed,
    ),
  };
  // Defend locked. The plans Defend would have prepared for this install's cases, read from the live record.
  let access: DefendAccess | null = null;
  if (!licensed && !on) {
    const read = await readLive(ctx);
    const snap = snapOf(read);
    access = {
      previews:
        read.kind === "unread"
          ? null
          : [
              ...(snap?.plans ?? []).map((p) => ({
                plan_id: p.plan_id,
                case_id: p.case_id,
                title_html: sentenceHtml(p.title),
                steps: p.plan.steps.length,
              })),
              ...(snap === null
                ? []
                : snap.cases.flatMap((c) => {
                    const facts = caseResponseIn(snap, c);
                    return facts.mode === "watch" && facts.actions > 0
                      ? [{ case_id: c.case_id, title_html: escHtml(caseShort(c)), summary: responseSummary(facts) }]
                      : [];
                  })),
            ],
    };
  }
  const checks = status.on ? await planCheckCards(ctx, state).catch(() => "") : "";
  const rolling = status.on ? containRolling(await readContain(ctx)) : "";
  const memberCutoffs = status.on ? ((await ctx.deps.gateMemberFences?.().catch(() => undefined)) ?? []) : [];
  const coverage =
    memberCutoffs.length === 0
      ? ""
      : `<ul>${memberCutoffs
          .map((r) => `<li>${escHtml(MEMBER_CUTOFF_WORDS[r.policy](r.account))}</li>`)
          .join("")}</ul>`;
  return page(
    ctx,
    200,
    "Defend",
    // the live script redraws Waiting from /live.json, so a plan drafted after this render appears without a reload.
    `${renderDefendStatus(status, now, actionName, licensed, orders, access, `${checks}${verdictHtml}`, ctx.role !== "viewer")}${deploymentLine(deployment)}${coverage}${ctx.role === "keeper" && status.on && licensed ? `<p><a href="${LISTENER_POLICY_ROUTE.path}">${LISTENER_POLICY_ROUTE.name}</a></p>` : ""}${await practiceCard(ctx)}${rolling}${status.on ? `${planScript(ctx.nonce)}<script nonce="${escHtml(ctx.nonce)}">${WAITING_JS}</script>` : ""}`,
    "defend",
  );
}

// POST /defend/a/:act/confirm, the confirmation warrant; POST /defend/confirm/decide, the signer's return

const MAX_WORDS_CHARS = 128;

/** Four words of the seal list, as typed: any case, any spacing. Null for anything else. */
export function readTypedWords(typed: string): string[] | null {
  const words = typed.trim().toLowerCase().split(/\s+/);
  return words.length === 4 && words.every((x) => SEAL_WORDS.includes(x)) ? words : null;
}

async function confirmRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  let loaded: Awaited<ReturnType<typeof loadAct>>;
  try {
    loaded = await loadAct(ctx, ctx.params.act ?? "", g.state);
  } catch (error) {
    return messagePage(ctx, 503, "Not readable", readFailures.stateWrite(readCauseOf(error)));
  }
  if (typeof loaded === "string")
    return notFound(ctx, loaded, "No action with that id was recorded. Nothing was drafted.");
  const { view: v, hash } = loaded;
  const block = await bodyBlock(ctx, g.state, v.body);
  if (block !== null) return messagePage(ctx, 409, "Nothing to confirm", block);
  if (v.second !== "mail" || v.verdict !== null || ctx.now.getTime() > v.not_after_ms) {
    return messagePage(ctx, 409, "Nothing to confirm", "This action is not waiting for the email confirmation.");
  }
  const words = readTypedWords(formValue(ctx.req.form, "words", MAX_WORDS_CHARS) ?? "");
  if (words === null) {
    return messagePage(
      ctx,
      422,
      "Not drafted",
      "Type the four words from the Warden email, as they appear there. Nothing was drafted.",
    );
  }
  const body = {
    v: 1,
    kind: "defend.confirm",
    hub_account: String(v.body.hub_account_id),
    instance: String(v.body.instance_id),
    act_hash: hash,
    words,
    not_after: String(v.body.not_after),
  };
  return confirmHandoff(ctx, g, body, (seal, link) => renderSignHandoff({ seal, act12: act12(hash), link }));
}

/** The passkey page's link over a `defend.confirm` body, for this approver's own passkeys, on the page `draw` makes. */
function confirmHandoff(
  ctx: RequestContext,
  g: Gate & { keeper: string },
  body: Obj,
  draw: (seal: string, link: string) => string,
): ConsoleResponse {
  const c14n = canon(body);
  if (!parseStored(c14n, (x, p) => readConfirm(x, p, SEAL_WORDS), "confirm").ok) {
    return messagePage(ctx, 422, "Not drafted", "This confirmation could not be drafted. Nothing was drafted.");
  }
  const install = g.state.install;
  const signing = ctx.deps.config.config.console.signing_hostname;
  const keys = ownCredentials(g.state, g.keeper);
  if (install === null || typeof signing !== "string" || signing === "" || keys.length === 0) {
    return messagePage(ctx, 503, "No signing page", "Nothing can be signed here now. Nothing was drafted.");
  }
  const classes = new Map(
    (g.state.roster.keepers.find((k) => k.keeper_id === g.keeper)?.credentials ?? []).map((c) => [
      c.credential_id,
      c.key_class,
    ]),
  );
  const kc = new Set(keys.map((id) => classes.get(id)));
  const link = {
    v: 2,
    body: c14n,
    facts: {
      install_sha256: install.genesis_hash,
      signer_key_class: kc.size === 1 ? (classes.get(keys[0] as string) ?? null) : null,
    },
    credentials: keys.map((id) => ({ id, key_class: classes.get(id) })),
    return: "/defend/confirm/decide",
    intent: defendIntent(ctx, confirmedFormId(confirmHash(c14n))),
  };
  const href = `https://${signing}/warrant#${Buffer.from(JSON.stringify(link), "utf8").toString("base64url")}`;
  return page(
    ctx,
    200,
    "Confirm with your passkey",
    draw(actSeal(String(body.act_hash)).words.join(" "), href),
    "defend",
  );
}

interface PostedConfirm {
  readonly body: Obj;
  readonly body_c14n: string;
  readonly sig: Obj;
}

/** The signer's reply `{v:1, body_c14n, sigs:[one webauthn signature]}` over a `defend.confirm` body, or null. */
export function readPostedConfirm(record: string): PostedConfirm | null {
  if (record.length === 0 || record.length > MAX_RECORD_CHARS) return null;
  const parsed = parseCanonical(record);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
    return null;
  const r = parsed.value as Obj;
  if (Object.keys(r).sort().join(",") !== "body_c14n,sigs,v" || r.v !== 1 || typeof r.body_c14n !== "string")
    return null;
  if (!Array.isArray(r.sigs) || r.sigs.length !== 1) return null;
  const body = parseStored(r.body_c14n, (x, p) => readConfirm(x, p, SEAL_WORDS), "confirm");
  if (!body.ok || canon(body.value) !== r.body_c14n) return null;
  const sig = parseStored(canon(r.sigs[0] as Json), readSignature, "sig");
  if (!sig.ok || sig.value.kind !== "webauthn") return null;
  return { body: body.value, body_c14n: r.body_c14n, sig: sig.value };
}

function confirmDecideFormId(form: URLSearchParams | null): string {
  const posted = readPostedConfirm(formValue(form, "record", MAX_RECORD_CHARS) ?? "");
  return posted === null ? "defend:unreadable" : confirmedFormId(confirmHash(posted.body_c14n));
}

async function confirmDecideRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const posted = readPostedConfirm(formValue(ctx.req.form, "record", MAX_RECORD_CHARS) ?? "");
  if (posted === null) {
    return messagePage(
      ctx,
      400,
      "Not recorded",
      "The signer's reply is not a Defend confirmation. Nothing was written.",
    );
  }
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  if (posted.body.instance !== ctx.deps.config.config.instance_id) {
    return messagePage(ctx, 422, "Not recorded", "This confirmation names another install. Nothing was written.");
  }
  const hash = String(posted.body.act_hash);
  let plan: SignedPlan | null;
  try {
    plan = await signedPlanByHash(ctx, hash, Date.parse(String(posted.body.not_after)));
  } catch (error) {
    return messagePage(ctx, 503, "Not recorded", readFailures.stateWrite(readCauseOf(error)));
  }
  let act: { readonly body: Obj; readonly sigs: readonly Obj[] };
  if (plan !== null) {
    if (!confirmsPlans(g.state, g.keeper))
      return messagePage(ctx, 403, "Not recorded", PLAN_CHECK_WORDS.not_yours, {
        href: `/defend/plans/${plan.plan.plan_id}`,
        label: PLAN_CHECK_WORDS.open_plan,
      });
    let block: string | null;
    try {
      block = await planConfirmBlock(ctx, g.state, plan, String(posted.body.not_after));
    } catch (error) {
      return messagePage(ctx, 503, "Not recorded", readFailures.stateWrite(readCauseOf(error)));
    }
    if (block !== null)
      return messagePage(ctx, 409, "Not recorded", block, {
        href: `/defend/plans/${plan.plan.plan_id}`,
        label: PLAN_CHECK_WORDS.open_plan,
      });
    act = { body: { intent: "apply" }, sigs: plan.sigs };
  } else {
    const found = await findAct(ctx, act12(hash));
    if (typeof found === "string" || found.hash !== hash)
      return messagePage(
        ctx,
        409,
        "Not recorded",
        "The action could not be read. The action history is incomplete. Check Defend and Ledger.",
      );
    const read = await readFilingAct(ctx, g.state, found);
    if ("status" in read) return read;
    act = read;
  }
  const renew = act.body.intent === "renew";
  const cred = String(posted.sig.credential_id);
  if (!ownCredentials(g.state, g.keeper, renew).includes(cred)) {
    return messagePage(ctx, 403, "Not recorded", "The signature is not by one of your passkeys. Nothing was written.");
  }
  // Cryptographically verify the WebAuthn confirmation assertion before writing so an invalid payload cannot burn
  // confirmation attempt slots.
  if (g.state.install === null) {
    return messagePage(ctx, 403, "Not recorded", "The signature is not by one of your passkeys. Nothing was written.");
  }
  const roster = rosterOf(g.state, new Map());
  const judged = judgeSignatures(
    {
      tag: CONFIRM_TAG,
      body_c14n: posted.body_c14n,
      created_ms: 0,
      last_modified_ms: ctx.now.getTime(),
      cls: "critical",
      renew,
    },
    [posted.sig],
    roster,
  );
  if (!judged.ok) {
    return messagePage(
      ctx,
      422,
      "Not recorded",
      "The signature does not verify against your passkey for this confirmation. Nothing was written.",
    );
  }
  // A keeper can have several passkeys. The verifier counts people at the critical floor, including
  // a solo keeper whose own confirmation starts the hold.
  const keeper = roster.keepers.find((k) => k.keeper_id === g.keeper);
  const signed = act.sigs.some((s) => keeper?.credentials.some((c) => c.credential_id === s.credential_id));
  const receipt = (duplicate: boolean) => {
    const alone = !signed || census(roster.keepers, null, floorFor("critical", roster.read)) <= 1;
    if (plan !== null)
      return planRecorded(
        ctx,
        { plan_id: plan.plan.plan_id, hash },
        !alone
          ? DEFEND_PAGE_WORDS.second_approver
          : duplicate
            ? PLAN_CHECK_WORDS.receipt_again
            : PLAN_CHECK_WORDS.receipt,
        alone ? PLAN_CHECK_WORDS.receipt_next : PLAN_CHECK_WORDS.means_two,
      );
    if (!alone) return recorded(ctx, hash, DEFEND_PAGE_WORDS.second_approver, DEFEND_PAGE_WORDS.own_confirmation);
    return duplicate
      ? recorded(ctx, hash, "Already recorded", "This confirmation was already recorded.")
      : recorded(
          ctx,
          hash,
          "Confirmation recorded",
          "Your confirmation is recorded. The verifier checks the words next.",
        );
  };
  const filing = confirmRequestKey(hash, cred, confirmHash(posted.body_c14n));
  // One filing per typed set of words, so a keeper who mistyped can retype; the verifier counts wrong words in its
  // attempt slots, and the console stops at as many filings per passkey as there are slots.
  let filed: string[];
  try {
    filed = await listDir(ctx, confirmFilingsDir(hash, cred));
  } catch (error) {
    return messagePage(ctx, 503, "Not recorded", readFailures.stateWrite(readCauseOf(error)));
  }
  if (filed.includes(prefix(ctx) + filing)) return receipt(true);
  if (filed.filter((k) => /\/[0-9a-f]{64}\.json$/.test(k)).length >= CONFIRM_ATTEMPTS) {
    return messagePage(
      ctx,
      409,
      "Not recorded",
      `This passkey has already confirmed this action ${CONFIRM_ATTEMPTS} times. Nothing was written.`,
    );
  }
  try {
    await ctx.deps.store.state.putBytesConditional(
      prefix(ctx) + filing,
      Buffer.from(canon({ body: posted.body, sig: posted.sig }), "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
  } catch (e) {
    if (isPrecondition(e)) return receipt(true);
    return messagePage(
      ctx,
      503,
      "Not recorded",
      "The confirmation could not be written to the state bucket. Try again.",
    );
  }
  return receipt(false);
}

// Standing orders (Amendments 03 and 04). The form builds a `defend.order` body the verifier's own parser accepts and
// hands it to the authority draft, which carries it to the signer: the console signs nothing and writes nothing to AWS.

const ORDERS_TAIL = 200;
/** The held firings in the ledger's newest entries, newest first; `complete` false when the walk stopped short. */
async function heldFirings(ctx: RequestContext): Promise<{ held: OrdersListView["held"]; complete: boolean }> {
  const head = await readHeadObj(ctx);
  if (head === null) return { held: [], complete: true };
  const top = Number(head.seq);
  const held: { seq: number; at: string; event_id: string }[] = [];
  let seq = top;
  for (let reads = 0; seq >= 0 && reads < ORDERS_TAIL; seq -= 1, reads += 1) {
    const t = await readText(ctx, ledgerKey(seq));
    const e = t === null ? null : parseStored(t, readEntry, "entry");
    if (e === null || !e.ok || e.value.kind !== "held_firing") continue;
    const ev = e.value.event as Obj;
    held.push({ seq, at: String(e.value.at), event_id: String(ev.event_id) });
  }
  return { held, complete: seq < 0 };
}

/** The most ledger entries a rehearsal report reads, newest first, before it says it may be short. */
export const REHEARSAL_READS_MAX = 20_000;

/**
 * every `rehearsal_match` entry of one order, newest first down to the entries recorded before the order took effect.
 */
async function rehearsalRows(
  ctx: RequestContext,
  orderHash: string,
  sinceMs: number,
  endMs: number,
): Promise<{ rows: RehearsalRow[]; complete: boolean }> {
  const head = await readHeadObj(ctx);
  if (head === null) return { rows: [], complete: false };
  const rows: RehearsalRow[] = [];
  let reads = 0;
  for (let seq = Number(head.seq); seq >= 0; seq -= 1) {
    const t = await readText(ctx, ledgerKey(seq));
    const e = t === null ? null : parseStored(t, readEntry, "entry");
    if (e === null || !e.ok) return { rows, complete: false };
    const at = Date.parse(String(e.value.at));
    if (at > endMs) continue;
    if (at < sinceMs) return { rows, complete: true };
    if (++reads > REHEARSAL_READS_MAX) return { rows, complete: false };
    if (e.value.kind !== "rehearsal_match" || e.value.order !== orderHash) continue;
    const ev = e.value.event as Obj;
    rows.push({
      seq,
      at: String(e.value.at),
      account: String(ev.account),
      event_id: String(ev.event_id),
      event_time: String(ev.event_time),
      would_hold: typeof e.value.hold === "string" ? (e.value.hold as RehearsalRow["would_hold"]) : null,
    });
  }
  return { rows, complete: true };
}

async function rehearsalRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await gate(ctx);
  if (!("state" in g)) return g;
  const now = ctx.now.getTime();
  const hash = ctx.params.order ?? "";
  const o = ordersInForce(g.state, wholeSecondNow(now)).find((x) => x.body_sha256 === hash);
  if (o === undefined) return messagePage(ctx, 404, "No such order", "No standing order with that hash is in force.");
  const source = creatorHistorySource(o.order);
  const [found, history] = await Promise.all([
    rehearsalRows(ctx, o.body_sha256, o.effective_at, rehearsalEnd(o.order, o.effective_at)).catch(() => ({
      rows: [],
      complete: false,
    })),
    source === null ? [] : creatorHistoryLines(ctx, g.state, o.order.scope.accounts, source),
  ]);
  const keeper = g.keeper !== null && ctx.role !== "viewer";
  const body = renderRehearsalReport({
    order: o,
    history,
    rows: found.rows,
    complete: found.complete,
    now_ms: now,
    intent: keeper ? defendIntent(ctx, AUTHORITY_DRAFT_FORM) : null,
  });
  return page(ctx, 200, "Rehearsal report", body, "defend");
}

/** The most ledger entries the activity of the orders in force reads, newest first, before it says it may be short. */
export const ACTIVITY_READS_MAX = 400;
/** Entries read at once: Settings waits for the whole walk, so it asks for a run of them together. */
const ACTIVITY_CHUNK = 25;

/**
 * What each order in force did, from the verifier's ledger, newest entry first, down to the entries recorded before
 * the earliest of them took effect: how many times it acted, how many matches waited for a person, and how many it
 * recorded in rehearsal. Null when the ledger's head could not be read.
 */
export async function orderActivity(
  ctx: RequestContext,
  orders: readonly Pick<DefendOrderView, "body_sha256" | "effective_at">[],
): Promise<ReadonlyMap<string, OrderActivity> | null> {
  const outcomes = new Map<string, StateEntry[]>();
  const tally = new Map<
    string,
    { acted: number; held: number; would: number; applying: number; failed: number; never_started: number }
  >();
  for (const o of orders)
    tally.set(o.body_sha256, { acted: 0, held: 0, would: 0, applying: 0, failed: 0, never_started: 0 });
  if (orders.length === 0) return new Map();
  const since = Math.min(...orders.map((o) => o.effective_at));
  let complete = false;
  try {
    const head = await readHeadObj(ctx);
    const top = head === null ? -1 : Number(head.seq);
    const oldest = Math.max(0, top - ACTIVITY_READS_MAX + 1);
    walk: for (let from = top + LEDGER_AHEAD; from >= oldest; from -= ACTIVITY_CHUNK) {
      const seqs = Array.from({ length: Math.min(ACTIVITY_CHUNK, from - oldest + 1) }, (_, i) => from - i);
      const texts = await Promise.all(seqs.map((seq) => readText(ctx, ledgerKey(seq))));
      for (const [i, t] of texts.entries()) {
        if (t === null && from - i > top) continue;
        const e = t === null ? null : parseStored(t, readEntry, "entry");
        if (e === null || !e.ok) break walk;
        if (Date.parse(String(e.value.at)) < since) {
          complete = true;
          break walk;
        }
        const kind = e.value.kind;
        const hash = String(e.value.act_hash);
        if (kind !== "standing_fired" && kind !== "held_firing" && kind !== "rehearsal_match") {
          if (typeof e.value.act_hash === "string") {
            const history = outcomes.get(hash) ?? [];
            history.push({ ...callOf(e.value), kind: String(kind), seq: Number(e.value.seq) });
            outcomes.set(hash, history);
          }
          continue;
        }
        const fired = (e.value.firing as Obj | undefined)?.order;
        const row = tally.get(
          typeof e.value.order === "string" ? e.value.order : typeof fired === "string" ? fired : "",
        );
        if (row === undefined) continue;
        if (kind === "standing_fired") {
          const history = outcomes.get(hash) ?? [];
          const { state: status, firstReadBack } = actStateOf(history);
          if (firstReadBack) row.acted++;
          else if (status === "never_started") row.never_started++;
          else if (status === "applying" || status === "undoing") row.applying++;
          else row.failed++;
        } else if (kind === "held_firing") row.held += 1;
        else row.would += 1;
      }
      if (from - ACTIVITY_CHUNK < 0) complete = true;
    }
  } catch {
    return null;
  }
  return new Map([...tally].map(([hash, c]) => [hash, { ...c, complete }]));
}

/** The page of one managed template: its choices, and the review of what its defaults would sign. */
async function templateRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await gate(ctx);
  if (!("state" in g)) return g;
  const bundled = bundledTemplate(ctx.params.id ?? "");
  if (bundled === null) {
    return messagePage(ctx, 404, ORDERS_TEMPLATES_WORDS.no_such_title, ORDERS_TEMPLATES_WORDS.no_such);
  }
  const keeper = g.keeper !== null && ctx.role !== "viewer";
  const asked = new URLSearchParams([[ORDER_TEMPLATE_FIELD, bundled.template.id]]);
  const regions = orderRegion(g.state, ctx.deps.homeRegion);
  asked.set("order_regions", regions);
  const built = managedOrderFields(g.state, asked, ctx.now.getTime(), releaseOf(ctx.deps.authority?.release, g.state));
  const refused = built.ok ? null : (DEFEND_FORM_WORDS[built.refusal] ?? ORDERS_TEMPLATES_WORDS.review_unavailable);
  const history = usesEventHistory(bundled.template)
    ? await creatorHistoryLines(
        ctx,
        g.state,
        built.ok ? built.order.scope.accounts : (defendConfig(g.state)?.scope.accounts ?? []),
        "AWS event history",
      )
    : [];
  const dash =
    typeof ctx.deps.store.dashboard === "function" ? await ctx.deps.store.dashboard().catch(() => null) : null;
  const orgRole = dash?.coverage.organization?.role;
  const body = renderTemplatePage({
    history,
    template: bundled.template,
    review: built.ok ? managedReview(built.order, built.template, null, orgRole) : null,
    refused,
    intent: keeper && built.ok ? defendIntent(ctx, AUTHORITY_DRAFT_FORM) : null,
    regions,
  });
  return page(ctx, 200, bundled.template.title, body, "defend");
}

async function ordersRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await gate(ctx);
  if (!("state" in g)) return g;
  let found: Awaited<ReturnType<typeof heldFirings>>;
  try {
    found = await heldFirings(ctx);
  } catch {
    found = { held: [], complete: false };
  }
  const now = ctx.now.getTime();
  const current = new Map(
    ordersInForce(g.state, wholeSecondNow(now)).map((order) => [order.body_sha256, order.effective_at]),
  );
  const orders = g.state.decisions
    .filter((d) => d.kind === "defend.order")
    .map((d) => {
      const since = current.get(d.body_sha256);
      const status =
        since !== undefined
          ? `In force since ${new Date(since).toISOString()}`
          : d.status === "applied"
            ? "No longer in force"
            : statusWords(d, now);
      return {
        id: d.body_sha256.slice(0, 12),
        ...(since === undefined ? {} : { active_hash: d.body_sha256 }),
        seq: d.seq,
        status: `${status}. Signed ledger read at ${ctx.now.toISOString()}.`,
      };
    });
  const body = renderOrdersList({
    orders,
    held: found.held,
    held_complete: found.complete,
    // gate() has already checked the deployment and the signed Defend state.
    ...orderAccess(
      g.state,
      g.keeper !== null && ctx.role !== "viewer",
      true,
      entitlementsOf((await readLicense(ctx))?.status ?? g.state.license).defend,
    ),
  });
  return page(ctx, 200, "Standing orders", body, "defend");
}

/** Where a held firing is contained: the open case citing its event, else the board's finding citing it, else null. */
async function heldNext(
  ctx: RequestContext,
  eventId: string,
): Promise<{ readonly href: string; readonly label: string } | null> {
  const live = snapOf(await readLive(ctx));
  const kase = live?.cases.find((c) => c.status !== "closed" && c.evidence.some((x) => x.event_id === eventId));
  if (kase !== undefined && CASE_ID.test(kase.case_id))
    return { href: `/c/${kase.case_id}#response`, label: "Open the case's response plan" };
  try {
    const board = await ctx.deps.store.dashboard();
    const ref = `t/${eventId}`;
    const f = (board?.findings ?? []).find((x) =>
      ((x as { evidence?: readonly { ref?: string }[] }).evidence ?? []).some((c) => c.ref === ref),
    );
    if (f !== undefined && /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/.test(f.fid))
      return { href: `/${f.fid}#contain`, label: "Open the finding to contain it" };
  } catch {
    // no board: the firing still shows, with no link.
  }
  return null;
}

async function heldRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await gate(ctx);
  if (!("state" in g)) return g;
  const seq = Number(ctx.params.seq);
  const notFound = () => messagePage(ctx, 404, "No held firing", "The ledger holds no held firing at that position.");
  if (!Number.isSafeInteger(seq) || seq < 0) return notFound();
  let entry: Obj | null = null;
  try {
    const t = await readText(ctx, ledgerKey(seq));
    const e = t === null ? null : parseStored(t, readEntry, "entry");
    entry = e?.ok ? e.value : null;
  } catch {
    entry = null;
  }
  if (entry === null || entry.kind !== "held_firing") return notFound();
  const ev = entry.event as Obj;
  const orderHash = typeof entry.order === "string" ? entry.order : "";
  const order = g.state.decisions.find((d) => d.kind === "defend.order" && d.body_sha256 === orderHash);
  const body = renderHeldFiring({
    seq,
    order_name: order?.subject ?? null,
    order_hash: orderHash,
    at: String(entry.at),
    event: {
      account: String(ev.account),
      region: String(ev.region),
      event_id: String(ev.event_id),
      event_time: String(ev.event_time),
    },
    reason: holdReasonOf(entry.hold),
    history_seen: isObject(ev.history) && ev.history.reason === "seen",
    next: await heldNext(ctx, String(ev.event_id)),
  });
  return page(ctx, 200, "Held firing", body, "defend");
}

// Undo, Renew and Undo all, each a plan request for a live act.

/**
 * What Defend holds now, from the verifier's head: one row per live item. No head object yet (Defend has never acted)
 * holds nothing: []. Null only when the head could not be read: a throw, or an object that is not a head.
 */
/** Whether Defend has written its head object yet; a read that fails throws. */
export async function defendHeadWritten(ctx: RequestContext): Promise<boolean> {
  return (await readText(ctx, HEAD_KEY)) !== null;
}

export async function liveHolds(ctx: RequestContext): Promise<readonly LiveRow[] | null> {
  try {
    const text = await readText(ctx, HEAD_KEY);
    if (text === null) return [];
    const parsed = parseStored(text, readHead, "head");
    if (!parsed.ok) return null;
    const head = parsed.value;
    return ((head.active ?? []) as Obj[]).map((a) => ({
      act12: String(a.act12),
      action: String(a.action),
      cls: String(a.class),
      expires_ms: ms(a.expires_at),
    }));
  } catch {
    return null;
  }
}

/**
 * What Defend holds, for a change that must not leave a hold behind: null also while the ledger runs past its head,
 * because a sweep that stopped part way may have applied something the head does not list yet.
 */
export async function settledHolds(ctx: RequestContext): Promise<readonly LiveRow[] | null> {
  try {
    const head = await readHeadObj(ctx);
    const next = head === null ? 0 : Number(head.seq) + 1;
    if ((await readText(ctx, ledgerKey(next))) !== null) return null;
  } catch {
    return null;
  }
  return await liveHolds(ctx);
}

/** A keeper of this install, Defend on or off: what Defend holds still ends when a keeper undoes it. */
async function holdsGate(ctx: RequestContext): Promise<{ readonly state: FoldState } | ConsoleResponse> {
  const state = await foldOf(ctx);
  const keeper = state === null ? null : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null);
  if (state === null) {
    return messagePage(
      ctx,
      503,
      "Defend is not reachable",
      takeDisplayReadFailure("ledger", readFailures.defendRead) ?? readFailures.defendRead("unavailable"),
    );
  }
  if (keeper === null || ctx.role === "viewer") {
    return messagePage(ctx, 403, "Only an approver", "Only an approver can undo or renew what Defend holds.");
  }
  return { state };
}

/** A night watch firing's act as its `standing_fired` entry carries it: hash, items, order and night. */
export interface FiringActRow {
  readonly hash: string;
  readonly items: readonly Json[];
  readonly order: string;
  readonly night: string;
  readonly body: Obj;
}

/** At most this many ledger entries a firing lookup reads, newest first: a live firing's box is at most 12 hours. */
export const FIRING_READS_MAX = 2_000;

export async function firingActs(
  ctx: RequestContext,
  id?: string,
): Promise<{
  readonly acts: ReadonlyMap<string, FiringActRow>;
  readonly complete: boolean;
  readonly entries: StateEntry[];
  readonly plan: string | null;
  readonly liveUntil: number;
}> {
  const entries: StateEntry[] = [];
  const acts = new Map<string, FiringActRow>();
  const head = await readHeadObj(ctx);
  let plan: string | null = null;
  const active = ((head?.active ?? []) as Obj[]).filter((item) => item.act12 === id);
  const liveUntil = Math.max(...active.map((item) => ms(item.expires_at)));
  const top = Number(head?.seq ?? -1);
  let complete = true;
  let seq = top + LEDGER_AHEAD;
  for (let reads = 0; seq >= 0; seq -= 1, reads += 1) {
    if (reads >= FIRING_READS_MAX) {
      complete = false;
      break;
    }
    const t = await readText(ctx, ledgerKey(seq));
    if (t === null) {
      if (seq <= top) complete = false;
      continue;
    }
    const e = parseStored(t, readEntry, "entry");
    if (!e.ok) {
      complete = false;
      continue;
    }
    if (id !== undefined) {
      if (String(e.value.act_hash).slice(0, 12) !== id) continue;
      if (active.length > 0 && e.value.kind === "plan_accepted") {
        plan = String((e.value.plan as Obj).plan_id);
        break;
      }
      entries.push({ ...callOf(e.value), kind: String(e.value.kind), seq });
    }
    const f = e.value.firing as Obj | undefined;
    if (e.value.kind !== "standing_fired" || f === undefined) continue;
    const hash = String(e.value.act_hash);
    acts.set(hash.slice(0, 12), {
      hash,
      items: ((f.plan as Obj).items ?? []) as readonly Json[],
      order: String(f.order),
      night: String(f.night),
      body: f,
    });
    if (id !== undefined) break;
  }
  return { acts, entries, complete, plan, liveUntil };
}

async function actItems(
  ctx: RequestContext,
  a12: string,
  firings?: ReadonlyMap<string, FiringActRow>,
): Promise<{ readonly hash: string; readonly items: readonly Json[] } | "none" | "beyond"> {
  // a night watch firing's act has no stored request; its body is on its ledger entry.
  const known = firings?.get(a12);
  if (known !== undefined) return { hash: known.hash, items: known.items };
  const found = await findAct(ctx, a12);
  if (typeof found === "string") {
    const fired = firings === undefined ? (await firingActs(ctx)).acts.get(a12) : undefined;
    return fired === undefined ? found : { hash: fired.hash, items: fired.items };
  }
  const text = await readText(ctx, found.key);
  const req = text === null ? null : parseActRequest(text);
  if (req === null || !req.ok || actHash(req.value.body_c14n) !== found.hash) return "none";
  const items = ((req.value.body.plan as Obj | undefined)?.items ?? []) as readonly Json[];
  return { hash: found.hash, items };
}

type FileRefusal = "unread" | "none" | "beyond" | "plan_step" | "undrafted" | "unwritten";

/**
 * Files one plan request for this act and intent; its id, or why not. A hold with no stored act request that the
 * verifier's head lists live is a step of a response plan (its act12 is the plan's): "plan_step", never "none".
 */
async function fileActRequestFor(
  ctx: RequestContext,
  a12: string,
  intent: "revert" | "renew",
  statement: string,
  holds: readonly LiveRow[] | null,
  firings?: ReadonlyMap<string, FiringActRow>,
): Promise<
  | { readonly id: string }
  | { readonly refused: FileRefusal; readonly cause?: import("../words/read-failures.js").ReadCause }
> {
  let act: Awaited<ReturnType<typeof actItems>>;
  try {
    act = await actItems(ctx, a12, firings);
  } catch (error) {
    return { refused: "unread", cause: readCauseOf(error) };
  }
  if (typeof act === "string") {
    const live = holds ?? (await liveHolds(ctx));
    if (live?.some((h) => h.act12 === a12) === true) return { refused: "plan_step" };
    return { refused: act };
  }
  return writeRefRequest(ctx, intent, act.hash, act.items, statement);
}

/** Writes one undo or renew request naming `hash` (an act's, or a signed plan's) write-once; its id, or why not. */
async function writeRefRequest(
  ctx: RequestContext,
  intent: "revert" | "renew",
  hash: string,
  items: readonly Json[],
  statement: string,
): Promise<{ readonly id: string } | { readonly refused: FileRefusal }> {
  const now = ctx.now.getTime();
  const text = actRequestText({
    instance_id: ctx.deps.config.config.instance_id,
    created_ms: now,
    actor_sub: ctx.identity.key,
    intent,
    act_hash: hash,
    items,
    statement,
  });
  if (text === null) {
    ctx.deps.log.warn("console.defend.plan_refused", { code: "PLAN_REQUEST_REFUSED", intent });
    return { refused: "undrafted" };
  }
  const id = ulid(now);
  try {
    await ctx.deps.store.state.putBytesConditional(
      planRequestKey(ctx, id),
      Buffer.from(text, "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
  } catch {
    return { refused: "unwritten" };
  }
  return { id };
}

const REQUEST_UNREAD_WORDS =
  "Warden's verifier did not answer this request in time. Ask again from the same page. Nothing was changed.";

const REF_STALE_WORDS =
  "Warden answered this request more than an hour ago, so it is no longer signed as it stands. Ask again from the same page. Nothing was drafted.";

const PLAN_STEP_WORDS =
  "This hold is a step of a response plan, not an action on its own. A plan is undone or renewed as a whole, from its plan's page. Nothing was written.";

const REFUSAL_WORDS = {
  get unread() {
    return readFailures.stateRequest("incomplete");
  },
  none: "No action with that id. Nothing was written.",
  beyond: "This action is not among the actions the console can search. Nothing was written.",
  plan_step: PLAN_STEP_WORDS,
  undrafted:
    "Not drafted (PLAN_REQUEST_REFUSED): the verifier's own reader refused the undo or renewal request. Nothing was written.",
  unwritten: "The request could not be written to the state bucket. Nothing was written.",
};

async function fileActRequest(
  ctx: RequestContext,
  a12: string,
  intent: "revert" | "renew",
  statement: string,
): Promise<string | ConsoleResponse> {
  const r = await fileActRequestFor(ctx, a12, intent, statement, null);
  if ("id" in r) return r.id;
  switch (r.refused) {
    case "unread":
      return messagePage(ctx, 503, "Not readable", readFailures.stateRequest(r.cause ?? "incomplete"));
    case "none":
    case "beyond":
      return notFound(ctx, r.refused, REFUSAL_WORDS.none);
    case "plan_step":
      return messagePage(ctx, 409, "A plan step", PLAN_STEP_WORDS);
    case "undrafted":
      return messagePage(ctx, 422, "Not planned", REFUSAL_WORDS.undrafted);
    case "unwritten":
      return messagePage(ctx, 503, "Not planned", "The request could not be written to the state bucket. Try again.");
  }
}

function statementOf(ctx: RequestContext): string | null {
  const note = (formValue(ctx.req.form, "note", 1024) ?? "").trim();
  const n = [...note].length;
  return n >= 1 && n <= 200 ? note : null;
}

const NO_STATEMENT = "Say why in a few words, at most 200 characters. Nothing was written.";

function actIntentRoute(intent: "revert" | "renew") {
  return async (ctx: RequestContext): Promise<ConsoleResponse> => {
    const g = await holdsGate(ctx);
    if (!("state" in g)) return g;
    const statement = statementOf(ctx);
    if (statement === null) return messagePage(ctx, 422, "Not planned", NO_STATEMENT);
    const filed = await fileActRequest(ctx, ctx.params.act ?? "", intent, statement);
    return typeof filed === "string" ? redirect(`/defend/p/${filed}`) : filed;
  };
}

/** POST /defend/plans/:id/undo and /renew: the request names the plan and its longest-box live step (plan-refs.ts). */
function planIntentRoute(intent: "revert" | "renew") {
  return async (ctx: RequestContext): Promise<ConsoleResponse> => {
    const g = await holdsGate(ctx);
    if (!("state" in g)) return g;
    const statement = statementOf(ctx);
    if (statement === null) return messagePage(ctx, 422, "Not planned", NO_STATEMENT);
    const id = ctx.params.id ?? "";
    let r: PlanRead;
    let head: Obj | null;
    try {
      r = await readPlanFor(ctx, id, g.state.install?.hub_account_id ?? null);
      head = await readHeadObj(ctx);
    } catch (error) {
      return messagePage(ctx, 503, "Not readable", readFailures.stateRequest(readCauseOf(error)));
    }
    if (r.state !== "ready") return messagePage(ctx, 404, "No such plan", "No signed plan with that id is in effect.");
    const step = longestLiveStep(r.read.plan, r.read.plan_hash, head);
    if (step === null)
      return messagePage(ctx, 409, "Nothing in effect", "No step of this plan is in effect. Nothing was written.");
    const item = { action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s };
    const filed = await writeRefRequest(ctx, intent, r.read.plan_hash, [item], statement);
    if ("id" in filed) return redirect(`/defend/p/${filed.id}`);
    return messagePage(ctx, filed.refused === "unwritten" ? 503 : 422, "Not planned", REFUSAL_WORDS[filed.refused]);
  };
}

/** The plan's live step with the longest signed box, ties to the lowest step; null when none is live in `head`. */
export function longestLiveStep(plan: ResponsePlan, plan_hash: string, head: Obj | null) {
  const p12 = plan12(plan_hash);
  const live = new Set(((head?.active ?? []) as Obj[]).filter((a) => a.act12 === p12).map((a) => Number(a.item)));
  let best: ResponsePlan["steps"][number] | null = null;
  for (const s of plan.steps) if (live.has(s.n) && (best === null || s.time_box_s > best.time_box_s)) best = s;
  return best;
}

/** Undo all: one undo request per act Defend holds now, at most this many in one go. */
export const UNDO_ALL_MAX = 25;

const NIGHT_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const ORDER_RE = /^[0-9a-f]{12}(?:[0-9a-f]{52})?$/;

/**
 * "Undo all from last night" names one order and one night (the morning report's `undo_all`); given both, Undo all
 * drafts an undo only for that order's firings of that night.
 */
function undoAllFilter(ctx: RequestContext): { order: string; night: string } | null | "bad" {
  const order = (formValue(ctx.req.form, "order", 64) ?? "").trim();
  const night = (formValue(ctx.req.form, "night", 10) ?? "").trim();
  if (order === "" && night === "") return null;
  return ORDER_RE.test(order) && NIGHT_RE.test(night) ? { order, night } : "bad";
}

async function undoAllRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await holdsGate(ctx);
  if (!("state" in g)) return g;
  const statement = statementOf(ctx);
  if (statement === null) return messagePage(ctx, 422, "Not planned", NO_STATEMENT);
  const filter = undoAllFilter(ctx);
  if (filter === "bad") {
    return messagePage(ctx, 422, "Not planned", "Name both the order and the night, or neither. Nothing was written.");
  }
  const read = await defendHeld(ctx, "none");
  const holds = read?.live.filter((row) => row.state === "in_force") ?? null;
  if (holds === null || read?.live.some((row) => row.state === "unread"))
    return messagePage(
      ctx,
      503,
      "Not readable",
      "What Defend holds could not be read. Nothing was written. The action history is incomplete. Check Defend and Ledger.",
    );
  const fired = await firingActs(ctx);
  const mine = (a12: string): boolean => {
    if (filter === null) return true;
    const f = fired.acts.get(a12);
    return f?.order.startsWith(filter.order) === true && f.night === filter.night;
  };
  const wanted = [...new Set(holds.map((h) => h.act12))].filter(mine);
  const acts = wanted.slice(0, UNDO_ALL_MAX);
  const short =
    filter !== null && !fired.complete
      ? `<p class="muted">Not every action Defend holds could be checked against that night; undo the rest one by one.</p>`
      : "";
  if (acts.length === 0)
    return messagePage(
      ctx,
      200,
      "Nothing to undo",
      filter === null ? "Defend holds nothing right now." : "Defend holds nothing that order did that night.",
    );
  // Every hold gets its own result: one that cannot be filed never hides the links already filed before it.
  const results: { act12: string; r: Awaited<ReturnType<typeof fileActRequestFor>> }[] = [];
  for (const a12 of acts)
    results.push({ act12: a12, r: await fileActRequestFor(ctx, a12, "revert", statement, holds, fired.acts) });
  const items = results
    .map(({ act12: a, r }) =>
      "id" in r
        ? `<li><a href="/defend/p/${escHtml(r.id)}">Review and sign the undo of action <code>${escHtml(a)}</code></a></li>`
        : `<li data-undo-refused="${escHtml(r.refused)}">Act <code>${escHtml(a)}</code>: ${escHtml(displayWords(REFUSAL_WORDS[r.refused]))}</li>`,
    )
    .join("");
  const refused = results.filter(({ r }) => !("id" in r)).length;
  const more = wanted.length > acts.length;
  return page(
    ctx,
    200,
    "Undo all",
    `<section class="card"><h1 class="page-title">Undo all</h1><p>One undo is drafted for each action Defend holds. Each is checked and signed like any action.</p>${
      refused > 0
        ? `<p class="muted">${refused} of ${results.length} could not be drafted; each says why below.</p>`
        : ""
    }<ul class="list">${items}</ul>${
      more ? `<p class="muted">More actions are held than one go drafts; undo all again for the rest.</p>` : ""
    }${short}</section>`,
    "defend",
  );
}

// The response plan. The case page's response panel and the chat call these:
//
// POST /defend/plan-request the proposal: an ask for a plan for one case (the linked actors a keeper ticked, or the
// remainder of an earlier plan), filed write-once for the verifier; GET /defend/plans/:id the plan read: the verifier's
// ResponsePlan, shown in planWords only when its preview is exactly those words, with the signer link for a keeper;
// POST /defend/plans/:id/sign the signature write: the signer's reply names the plan by id and the hash it computed;
// the console re-reads the verifier's bytes, recomputes plan_hash, and files `{plan, sigs}` from those bytes, never
// from the browser's.

export const planAskFormId = (caseId: string): string => `defend:plan-request:${caseId}`;
export const planSignFormId = (planId: string, planHashHex: string): string =>
  `defend:plan-sign:${planId}:${planHashHex}`;
export const cancelFormId = (actHashHex: string): string => `defend:cancel:${actHashHex}`;

const HEX64_RE = /^[0-9a-f]{64}$/;
const MAX_PLAN_REPLY_CHARS = 16 * 1024;
const MAX_STORED_PLAN_BYTES = 200 * 1024;

const planSigDir = (hash: string) => `console/defend/plan-sigs/${hash}/`;

export const planKeys = {
  ask: (id: string) => `console/defend/case-plans/${hourOf(ulidTimeMs(id))}/${id}.json`,
  plan: (id: string) => `defend/plans/${id}.json`,
  signed: (planHashHex: string, createdMs: number) =>
    `console/defend/signed-plans/${hourOf(createdMs)}/${planHashHex}.json`,
  sig: (planHashHex: string, credentialId: string) => `${planSigDir(planHashHex)}${credentialId}.json`,
};

export interface PlanAskInput {
  readonly case_id: string;
  readonly case_sha256: string;
  readonly linked: readonly string[];
  readonly remainder_of: string | null;
  readonly resource?: CaseResourceAsk;
}

export type PlanCallResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly status: number; readonly text: string; readonly expired?: ExpiredRace };

/** (item 1): a signature that arrived for a plan that expired seconds earlier is not applied. */
export interface ExpiredRace {
  readonly expired_s: number;
  /** The case's current plan, ready to sign; null while the verifier is still building it. */
  readonly current: ReadPlan | null;
  readonly differences: readonly string[];
}

const callFail = <T>(status: number, text: string): PlanCallResult<T> => ({ ok: false, status, text });

/** The proposal write: files the ask write-once and returns the plan id the verifier answers under. */
export async function requestPlan(ctx: RequestContext, ask: PlanAskInput): Promise<PlanCallResult<string>> {
  const g = await keeperGate(ctx);
  if (!("state" in g))
    return callFail(g.status, "Only an approver with Defend on can ask for a plan. Nothing was written.");
  if (defendLocked(g.state.license)) return callFail(403, DEFEND_ACCESS_WORDS.refused);
  const id = ulid(ctx.now.getTime());
  const text = casePlanAskText({
    instance_id: ctx.deps.config.config.instance_id,
    created_ms: ctx.now.getTime(),
    actor_sub: ctx.identity.key,
    case_id: ask.case_id,
    case_sha256: ask.case_sha256,
    linked: ask.linked,
    remainder_of: ask.remainder_of,
    ...(ask.resource === undefined ? {} : { resource: ask.resource }),
  });
  if (text === null)
    return callFail(
      422,
      "This ask names a case, an actor or a plan in a shape Warden does not read. Nothing was written.",
    );
  try {
    await ctx.deps.store.state.putBytesConditional(
      prefix(ctx) + planKeys.ask(id),
      Buffer.from(text, "utf8"),
      "application/json",
      {
        ifNoneMatch: true,
      },
    );
  } catch {
    return callFail(503, "The ask could not be written to the state bucket. Try again.");
  }
  return { ok: true, value: id };
}

/** A response plan read back from the verifier, checked: its own reader, its words, this install. */
export interface ReadPlan {
  readonly plan: ResponsePlan;
  readonly c14n: string;
  readonly plan_hash: string;
  readonly words: readonly string[];
}

export type PlanRead =
  | { readonly state: "ready"; readonly read: ReadPlan }
  /** `remainder_of` is the earlier plan that the ask follows; null for any other ask, or one that does not parse. */
  | { readonly state: "preparing"; readonly remainder_of: string | null }
  /** the verifier answered the ask without a plan, for a closed reason (verifier/steps-plans.ts). */
  | {
      readonly state: "refused";
      readonly why: string;
      readonly detail?: string;
      readonly remainder_of: string | null;
    }
  | { readonly state: "none" }
  | { readonly state: "unreadable" }
  | { readonly state: "words_differ"; readonly plan_hash: string }
  | { readonly state: "unreachable" };

/** The plan read: the verifier's bytes, read with the verifier's own reader; never trusted further than that. */
export async function readPlanFor(ctx: RequestContext, id: string, hub: string | null): Promise<PlanRead> {
  if (!PLAN_ID.test(id)) return { state: "none" };
  let stored: string | null;
  let asked: string | null;
  try {
    stored = await readText(ctx, planKeys.plan(id), MAX_STORED_PLAN_BYTES);
    asked = stored === null ? await readText(ctx, planKeys.ask(id), 8 * 1024) : null;
  } catch {
    return { state: "unreachable" };
  }
  if (stored === null && asked !== null) {
    const ask = parseCanonical(asked);
    const followed = ask.ok ? readCasePlanAsk(ask.value)?.remainder_of : null;
    const remainder_of = typeof followed === "string" ? followed : null;
    let refused: string | null;
    try {
      refused = await readText(ctx, `defend/plans/refused/${id}.json`, 1024);
    } catch {
      return { state: "unreachable" };
    }
    if (refused !== null) {
      const parsed = parseCanonical(refused);
      const caseId = parsed.ok ? (parsed.value as Obj | null)?.case_id : null;
      if (typeof caseId === "string" && HEX64_RE.test(caseId)) {
        const detail = protectedRefusal(refused, { case_id: caseId, plan_id: id });
        if (detail !== null) return { state: "refused", why: "protected_target", detail, remainder_of };
      }
    }
    const why =
      refused === null
        ? null
        : (/^\{"case_id":"[0-9a-f]{64}",(?:"field":"(?:action|target|time_box_s)",)?"plan_id":"[0-9A-Z]{26}","v":1,"why":"([a-z_]{1,20})"\}$/.exec(
            refused,
          )?.[1] ?? "unreadable");
    if (why !== null) return { state: "refused", why, remainder_of };
    // The verifier lists the asks of the current UTC hour and the two before it: one older is never answered now.
    const hour = 3_600_000;
    const listedUntil = (Math.floor(ulidTimeMs(id) / hour) + 3) * hour;
    return ctx.now.getTime() >= listedUntil
      ? { state: "refused", why: "unread", remainder_of }
      : { state: "preparing", remainder_of };
  }
  if (stored === null) return { state: "none" };
  const parsed = parsePlan(stored);
  if (!parsed.ok) return { state: "unreadable" };
  const plan = parsed.value;
  const c14n = canon(plan as unknown as Json);
  if (c14n !== stored || plan.plan_id !== id) return { state: "unreadable" };
  if (plan.instance_id !== ctx.deps.config.config.instance_id || (hub !== null && plan.hub_account_id !== hub)) {
    return { state: "unreadable" };
  }
  const plan_hash = planHash(c14n);
  // Proof or silence: a preview that is not exactly planWords() is never shown as the plan, nor offered for signing.
  if (planWordsMismatch(plan) !== null) return { state: "words_differ", plan_hash };
  return { state: "ready", read: { plan, c14n, plan_hash, words: planWords(plan) } };
}

/** The signature write: the verifier's own plan bytes and the keeper's one signature, filed write-once. */
export async function fileSignedPlan(
  ctx: RequestContext,
  reply: PlanReply,
): Promise<PlanCallResult<"recorded" | "already" | "added">> {
  const g = await keeperGate(ctx);
  if (!("state" in g))
    return callFail(g.status, "Only an approver with Defend on can sign a plan. Nothing was written.");
  if (defendLocked(g.state.license)) return callFail(403, DEFEND_ACCESS_WORDS.refused);
  const r = await readPlanFor(ctx, reply.plan_id, g.state.install?.hub_account_id ?? null);
  if (r.state === "unreachable")
    return callFail(
      503,
      "The plan could not be read back. Nothing was written. The plan read is incomplete. Check Ledger before acting.",
    );
  if (r.state !== "ready") return callFail(409, "There is no plan here that can be signed. Nothing was written.");
  const { plan, c14n, plan_hash } = r.read;
  if (plan_hash !== reply.plan_hash) {
    return callFail(409, "The signer signed a plan other than the one the verifier holds. Nothing was written.");
  }
  if (ctx.now.getTime() > Date.parse(plan.expires_at)) {
    if (isCreatedResourcePlan(plan)) return callFail(422, "This plan expired. Prepare the action again from the case.");
    const expired = await expiredRace(ctx, plan, g.state.install?.hub_account_id ?? null);
    return {
      ok: false,
      status: 422,
      text: `This plan expired ${expired.expired_s} s ago, so your signature is not applied.`,
      expired,
    };
  }
  const cred = String(reply.sig.credential_id);
  if (!ownCredentials(g.state, g.keeper).includes(cred) || cred.length > MAX_CREDENTIAL_KEY_CHARS) {
    return callFail(403, "The signature is not by one of your passkeys. Nothing was written.");
  }
  // The assertion itself, before the write-once put, judged by the verifier's own signature check (verifyKeeperReply):
  // a reply the verifier would refuse would hold the slot, and the verifier would then refuse the whole plan for it.
  if (g.state.install === null) {
    return callFail(403, "The signature is not by one of your passkeys. Nothing was written.");
  }
  const verified = verifyKeeperReply(
    reply.sig,
    g.state,
    { c14n, created_ms: Date.parse(plan.created) },
    ctx.now.getTime(),
  );
  if (!verified.ok) return callFail(verified.status, verified.text);
  const state = ctx.deps.store.state;
  const signedKey = prefix(ctx) + planKeys.signed(plan_hash, Date.parse(plan.created));
  const put = (key: string, text: string) =>
    state.putBytesConditional(key, Buffer.from(text, "utf8"), "application/json", { ifNoneMatch: true });
  try {
    await put(signedKey, signedPlanText(parseCanonicalOrThrow(c14n), [reply.sig]));
    return { ok: true, value: "recorded" };
  } catch (e) {
    if (!isPrecondition(e))
      return callFail(503, "The signed plan could not be written to the state bucket. Try again.");
  }
  // The plan is already signed: this is a further keeper's signature (the held tranche's second), or the same again.
  let existing: string | null;
  try {
    existing = await readText(ctx, planKeys.signed(plan_hash, Date.parse(plan.created)), MAX_STORED_PLAN_BYTES);
  } catch {
    existing = null;
  }
  const first = existing === null ? null : parseCanonical(existing);
  const sigs = first?.ok ? ((first.value as Obj).sigs as readonly Obj[] | undefined) : undefined;
  if (!Array.isArray(sigs))
    return callFail(
      503,
      "The signed plan could not be read back. Nothing more was written. The plan read is incomplete. Check Ledger before acting.",
    );
  if (sigs.some((s) => String(s.credential_id) === cred)) return { ok: true, value: "already" };
  try {
    await put(prefix(ctx) + planKeys.sig(plan_hash, cred), canon(reply.sig));
    return { ok: true, value: "added" };
  } catch (e) {
    if (isPrecondition(e)) return { ok: true, value: "already" };
    return callFail(503, "The signature could not be written to the state bucket. Try again.");
  }
}

/**
 * The case's current plan when a newer, unexpired, readable plan supersedes this expired one (from the
 * write-once plan objects, never the first-plan pointer); otherwise an ask is filed so verifier-plan rebuilds it now.
 */
async function expiredRace(ctx: RequestContext, plan: ResponsePlan, hub: string | null): Promise<ExpiredRace> {
  const expired_s = Math.max(0, Math.floor((ctx.now.getTime() - Date.parse(plan.expires_at)) / 1000));
  const sup = await supersessionOf(ctx, plan, hub);
  if (sup.kind === "superseded" && ctx.now.getTime() < Date.parse(sup.read.plan.expires_at)) {
    return { expired_s, current: sup.read, differences: planDifferences(plan, sup.read.plan) };
  }
  await requestPlan(ctx, { case_id: plan.case_id, case_sha256: plan.case_sha256, linked: [], remainder_of: null });
  return { expired_s, current: null, differences: [] };
}

/**
 * the keeper tasks the ledger holds for an act or a plan, in fixed words: the op left to a person, never a target name.
 * Empty when there are none and the walk read everything; a short walk says it may be missing some.
 */
export function keeperTasksHtml(
  entries: readonly { readonly kind: string; readonly at_ms: number; readonly task?: string }[],
  complete: boolean,
): string {
  const tasks = entries.filter((e) => e.kind === "keeper_task" && e.task !== undefined);
  if (tasks.length === 0) {
    return complete
      ? ""
      : `<p class="muted">Part of this plan's history could not be read, so a task left to you may be missing here. The plan read is incomplete. Check Ledger before acting.</p>`;
  }
  const items = tasks.map(
    (t) =>
      `<li>${escHtml((STEP_WORDS as Readonly<Record<string, string>>)[t.task as string] ?? "A step Warden does not run by itself.")} <span class="muted">${escHtml(dateTimeWords(t.at_ms))}</span></li>`,
  );
  return `<section class="card keeper-tasks"><h2>Left to you</h2><p>${escHtml(ACT_MAIL_WORDS.keeper_task)}</p><ul class="list">${items.join("")}</ul></section>`;
}

/** a signed plan's one terminal notice, as the plan page shows it: the verifier's record, line for line. */
export function terminalNoticeHtml(n: TerminalNotice): string {
  return `<section class="card plan-terminal"><h2>How this plan ended</h2>${n.lines.map((l) => `<p>${escHtml(l)}</p>`).join("")}</section>`;
}

type Supersession =
  | { readonly kind: "current" }
  | { readonly kind: "superseded"; readonly by: string; readonly read: ReadPlan }
  | { readonly kind: "unknown" };

const ULID_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function planPartId(askId: string, k: number): string {
  if (k === 1) return askId;
  const h = createHash("sha256").update(`${askId}\n${k}`).digest();
  return askId.slice(0, 10) + Array.from(h.subarray(0, 16), (b) => ULID_CROCKFORD[b & 31]).join("");
}

/** Only part one publishes a pointer. The other parts share its instant and deterministic ids. */
function isPartOf(plan: ResponsePlan, first: ResponsePlan): boolean {
  if (
    plan.created !== first.created ||
    plan.case_sha256 !== first.case_sha256 ||
    plan.plan_id.slice(0, 10) !== first.plan_id.slice(0, 10)
  )
    return false;
  for (let k = 2; k <= MAX_CASE_ACTORS; k++) if (planPartId(first.plan_id, k) === plan.plan_id) return true;
  return false;
}

/** Publication commits with a case pointer. An incomplete comparison never authorizes a signature. */
async function supersessionOf(ctx: RequestContext, plan: ResponsePlan, hub: string | null): Promise<Supersession> {
  if (isCreatedResourcePlan(plan)) return { kind: "current" };
  try {
    const state = ctx.deps.store.state;
    const root = prefix(ctx);
    const pointer = await casePointer(
      plan.case_id,
      root,
      (dir) => state.listKeys(dir, { maxPages: 20, keepPartial: true }),
      (key, limit) => state.getBytes(root + key, limit),
    );
    if (!pointer) return { kind: "unknown" };
    if (pointer.matches(plan)) return { kind: "current" };
    const candidate = await readPlanFor(ctx, pointer.id, hub);
    if (candidate.state !== "ready" || !pointer.matches(candidate.read.plan)) return { kind: "unknown" };
    const latest = candidate.read.plan;
    if (Date.parse(latest.created) > ctx.now.getTime()) return { kind: "unknown" };
    if (isPartOf(plan, latest)) return { kind: "current" };
    return latest.created > plan.created || (latest.created === plan.created && latest.plan_id > plan.plan_id)
      ? { kind: "superseded", by: pointer.id, read: candidate.read }
      : { kind: "unknown" };
  } catch {
    return { kind: "unknown" };
  }
}

async function terminalOf(ctx: RequestContext, plan_hash: string): Promise<TerminalNotice | null> {
  try {
    const bytes = await ctx.deps.store.state.getBytes(prefix(ctx) + terminalNoticeKey(plan_hash), 64 * 1024);
    return readTerminalNotice(bytes, plan_hash);
  } catch {
    return null;
  }
}

function parseCanonicalOrThrow(text: string): Json {
  const p = parseCanonical(text);
  if (!p.ok) throw new Error("not canonical");
  return p.value;
}

async function planAskRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const read = await caseResponseAsk(ctx);
  if (!read.ok) return messagePage(ctx, read.status, "Not recorded", read.text);
  const r = await requestPlan(ctx, read.ask);
  if (!r.ok) return messagePage(ctx, r.status, "Not recorded", r.text);
  return redirect(`/defend/plans/${r.value}`);
}

function planAskFormIdOf(_p: Record<string, string>, form: URLSearchParams | null): string {
  const c = formValue(form, "case_id", 64);
  return c !== null && HEX64_RE.test(c) ? planAskFormId(c) : "defend:unreadable";
}

async function signedOf(ctx: RequestContext, read: ReadPlan, state: FoldState): Promise<number | null> {
  try {
    const t = await readText(
      ctx,
      planKeys.signed(read.plan_hash, Date.parse(read.plan.created)),
      MAX_STORED_PLAN_BYTES,
    );
    if (t === null) return 0;
    const p = parseCanonical(t);
    const sigs = p.ok ? (p.value as Obj).sigs : undefined;
    if (!Array.isArray(sigs)) return null;
    const dir = prefix(ctx) + planSigDir(read.plan_hash);
    const further = await ctx.deps.store.state.listKeys(dir, { maxPages: 10, keepPartial: true });
    if (!further.complete) return null;
    const credentials = new Set(sigs.map((s) => String(s.credential_id)));
    for (const key of further.keys) credentials.add(key.slice(dir.length, -".json".length));
    const roster = rosterOf(state, new Map());
    const floor = floorFor("critical", roster.read);
    const signers = roster.keepers.filter(
      (keeper) =>
        keeper.state === "confirmed" &&
        keeper.credentials.some(
          (c) => c.state === "live" && meetsFloor(c.key_class, floor) && credentials.has(c.credential_id),
        ),
    );
    return Math.max(1, signers.length);
  } catch {
    return null;
  }
}

async function planApproval(ctx: RequestContext, read: ReadPlan, state: FoldState) {
  const [history, sigs, terminal] = await Promise.all([
    actEntries(ctx, read.plan_hash, Date.parse(read.plan.created)).catch(() => null),
    signedOf(ctx, read, state),
    terminalOf(ctx, read.plan_hash),
  ]);
  const undo = history?.entries.some((e) => e.kind === "revert_accepted") === true;
  const heldApproved = history?.entries.some((e) => e.heldTranche) === true;
  const closed = undo || heldApproved || terminal !== null || !history?.complete;
  const first = !closed && sigs === 0;
  const second = !closed && sigs === 1 && !soloOf(state) && read.plan.steps.some((s) => s.tranche === "held");
  return { history, sigs, terminal, undo, first, second };
}

// ---- the one more check of a signed plan. The steps that wait run after a second approver signs. Where one person
// approves they run after that person types the four words Warden mailed, on the plan's own page: this reads where that
// check stands, from what the console and the verifier wrote.

const MINUTE_MS = 60_000;
/** How long the page waits for Warden's answer to typed words before it offers the field again. */
const CHECK_ANSWER_MS = 2 * MINUTE_MS;

/** Where one step ends up on the page for each outcome the ledger can hold. */
const OUTCOME_STATUS: Readonly<Record<PlanStepOutcome, PlanStepStatus>> = {
  applied: "done",
  already: "done",
  target_gone: "done",
  held_cap: "pending",
  not_confirmed: "failed",
  target_changed: "failed",
  class_rose: "failed",
  protected_now: "failed",
  failed: "failed",
  not_started: "stopped",
  expired: "stopped",
};

type PlanHistory = Awaited<ReturnType<typeof actEntries>> | null;

/** How far a signed plan is, step by step, from the ledger. Null when part of the ledger could not be read. */
function planProgress(plan: ResponsePlan, history: PlanHistory): PlanProgress | null {
  if (history === null || !history.complete) return null;
  const heldStarted = history.entries.some((e) => e.heldTranche);
  let running = 0;
  const runs = plan.steps.map((s): PlanStepRun => {
    const end = history.steps.get(s.n);
    if (end === undefined && (s.tranche === "now" || heldStarted)) running += 1;
    const status = end === undefined ? "pending" : OUTCOME_STATUS[end.outcome];
    const ended = end !== undefined && (status === "done" || status === "failed");
    return {
      n: s.n,
      status,
      started_at: null,
      finished_at: ended ? new Date(end.at_ms).toISOString() : null,
      result: end === undefined || end.outcome === "applied" ? null : [stepOutcomeWords({ ...end, target: s.target })],
      evidence: [],
    };
  });
  const count = (status: PlanStepStatus) => runs.filter((r) => r.status === status).length;
  const keys = leakedKeySteps(plan.steps);
  const off = keys.every((s) => runs.find((r) => r.n === s.n)?.status === "done");
  return {
    runs,
    total: runs.length,
    done: count("done"),
    running,
    failed: count("failed"),
    key: keys.length === 0 ? null : off ? "off" : "on",
  };
}

const stepsThatWait = (plan: ResponsePlan) => plan.steps.filter((s) => s.tranche === "held");

/** The seconds between the last check of a plan and its steps, as the signed policy has them. */
const planHoldSeconds = (state: FoldState): number => holdFor({ cls: "critical", intent: "apply" }, readerOf(state));

/** The minute the verifier's pass reaches steps whose hold starts at `from`. */
const runMinute = (hold_ends_ms: number): number =>
  Math.ceil((hold_ends_ms + HOLD_SETTLE_S * 1000) / MINUTE_MS) * MINUTE_MS;

/** One person approves here, so the four words of the mail are the check a plan's steps wait for. */
const checksByMail = (state: FoldState): boolean =>
  soloOf(state) && state.policy["assurance.second_path"] !== "terminal";

function checkMeans(state: FoldState): string {
  if (state.policy["assurance.second_path"] === "terminal") return "";
  return soloOf(state)
    ? PLAN_CHECK_WORDS.means_one(Math.round(planHoldSeconds(state) / 60))
    : PLAN_CHECK_WORDS.means_two;
}

/** Under a plan where some steps wait: what "one more check" is on this install; "" when that cannot be said. */
export async function planCheckMeans(ctx: RequestContext): Promise<string> {
  const state = await foldOf(ctx);
  return state === null ? "" : checkMeans(state);
}

/** An approver whose own live passkey counts for a critical step, as the verifier counts people. */
function confirmsPlans(state: FoldState, keeper: string | null): boolean {
  if (keeper === null || state.install === null) return false;
  const roster = rosterOf(state, new Map());
  const floor = floorFor("critical", roster.read);
  const me = roster.keepers.find((k) => k.keeper_id === keeper);
  return me?.state === "confirmed" && me.credentials.some((c) => c.state === "live" && meetsFloor(c.key_class, floor));
}

interface TypedWords {
  readonly at_ms: number;
  readonly words: string;
  readonly wrong: boolean;
}

/** The words typed for this plan so far, newest first, each held against the wrong tries the verifier recorded. */
async function typedWordsOf(
  ctx: RequestContext,
  hash: string,
): Promise<{ typed: TypedWords[]; tries: number; sent: boolean }> {
  const dir = `${CONFIRM_SLOTS_PREFIX}${hash}/`;
  const [slots, filings] = await Promise.all([listDir(ctx, dir), listDir(ctx, `${CONFIRM_REQUESTS_PREFIX}${hash}/`)]);
  const taken = slots.filter((k) => /\/[0-9]\.json$/.test(k));
  const wrong = new Set(
    await Promise.all(
      taken.map(async (k) => {
        const p = parseCanonical((await readText(ctx, k.slice(prefix(ctx).length), 1024)) ?? "");
        return p.ok ? String((p.value as Obj | null)?.confirmation_sha256) : "";
      }),
    ),
  );
  const typed = await Promise.all(
    filings
      .filter((k) => /\/[0-9a-f]{64}\.json$/.test(k))
      .slice(0, 16)
      .map(async (k): Promise<TypedWords> => {
        const got = await ctx.deps.store.state.getBytesWithEtag(k, 16 * 1024, false);
        const stored = Buffer.from(got?.bytes ?? new Uint8Array()).toString("utf8");
        const p = parseCanonical(stored);
        const words = p.ok ? ((p.value as Obj | null)?.body as Obj | undefined)?.words : undefined;
        return {
          at_ms: got?.lastModified ?? ctx.now.getTime(),
          words: Array.isArray(words) ? words.join(" ") : "",
          wrong: wrong.has(sha256Hex(stored)),
        };
      }),
  );
  typed.sort((a, b) => b.at_ms - a.at_ms);
  return {
    typed,
    tries: Math.max(0, CONFIRM_ATTEMPTS - taken.length),
    sent: slots.some((k) => k === `${prefix(ctx)}${dir}sent.json`),
  };
}

/**
 * Where the one more check of a signed plan stands. Null when nothing of it waits for four words: nothing is held,
 * two people approve, the plan is not signed, was undone, or its last steps started.
 */
async function planCheckOf(
  ctx: RequestContext,
  read: ReadPlan,
  state: FoldState,
  approval: Awaited<ReturnType<typeof planApproval>>,
  keeper: string | null,
): Promise<PlanCheck | null> {
  const { plan, plan_hash: hash } = read;
  if (stepsThatWait(plan).length === 0 || plan.drill || approval.sigs !== 1 || !checksByMail(state)) return null;
  if (approval.undo || approval.history?.entries.some((e) => e.heldTranche)) return null;
  const now = ctx.now.getTime();
  const expires = Date.parse(plan.expires_at);
  const hold = planHoldSeconds(state) * 1000;
  const ended = (why: "cancelled" | "refused" | "expired" | "over"): PlanCheck => ({
    kind: "ended",
    why,
    at_ms: expires,
  });
  try {
    if ((await listDir(ctx, cancelDir(hash))).length > 0) return ended("cancelled");
    const stored = await readText(ctx, holdKey(hash), 16 * 1024);
    const held = stored === null ? null : readHeldRecord(stored);
    const { typed, tries, sent } = await typedWordsOf(ctx, hash);
    if (tries === 0) return ended("refused");
    if ((await readText(ctx, `defend/verdicts/${hash}.json`)) !== null) return ended("over");
    if (held !== null && held.act_hash === hash) {
      const until = ms(held.hold_until);
      return heldRanOut(until, expires, { late: now })
        ? ended("over")
        : { kind: "confirmed", run_ms: runMinute(until) };
    }
    const newest = typed[0];
    const open = newest !== undefined && !newest.wrong;
    if (open && now - newest.at_ms < CHECK_ANSWER_MS)
      return { kind: "checking", typed_ms: newest.at_ms, run_ms: runMinute(newest.at_ms + hold) };
    if (now > expires) return ended("expired");
    const mail = (await confirmMailOf(ctx, keeper, { entries: approval.history?.entries ?? [] })).mail;
    return {
      kind: "words",
      run_ms: runMinute(now + hold),
      until_ms: expires,
      mail:
        mail === "pending"
          ? "pending"
          : mail === "missing" || mail === "unproved"
            ? "missing"
            : sent
              ? "sent"
              : "coming",
      wrong: newest?.wrong ? { typed: newest.words, tries } : null,
      known: typed.filter((t) => t.wrong).map((t) => t.words),
      late_ms: open ? newest.at_ms : null,
    };
  } catch {
    return { kind: "unread" };
  }
}

/** Why a plan's steps cannot be confirmed now although they wait: Defend is paused, off, or leaves. */
const planCheckBlock = (ctx: RequestContext, state: FoldState, plan: ResponsePlan): Promise<string | null> =>
  signingBlock(ctx, state, { intent: "apply", items: stepsThatWait(plan).map((s) => ({ action: s.act })) }, undefined);

/** The passkey page's link over a `defend.cancel` body for the steps that wait; null when nothing can be signed. */
function planCancelHref(ctx: RequestContext, state: FoldState, keeper: string, hash: string): string | null {
  const signer = casePlanSigner(ctx, state, keeper);
  if (signer.why !== undefined) return null;
  const created = Math.floor(ctx.now.getTime() / 1000) * 1000;
  const body = canon({
    v: 1,
    ctx: "wardensec.defend.v1",
    kind: "defend.cancel",
    instance_id: ctx.deps.config.config.instance_id,
    hub_account_id: signer.install.hub_account_id,
    created: formatUtcSeconds(created),
    not_after: formatUtcSeconds(created + CANCEL_MAX_SPAN_S * 1000),
    nonce: randomBytes(16).toString("base64url"),
    note: PLAN_CHECK_WORDS.cancel_note,
    act_hash: hash,
  });
  const classes = new Set(signer.keys.map((c) => c.key_class));
  const link = {
    v: 2,
    body,
    facts: {
      install_sha256: signer.install.genesis_hash,
      signer_key_class: classes.size === 1 ? (signer.keys[0]?.key_class ?? null) : null,
    },
    credentials: signer.keys.map((c) => ({ id: c.credential_id, key_class: c.key_class })),
    return: "/defend/cancel/decide",
    intent: defendIntent(ctx, cancelFormId(hash)),
  };
  return `https://${signer.signing}/warrant#${Buffer.from(JSON.stringify(link), "utf8").toString("base64url")}`;
}

interface SignedPlan {
  readonly plan: ResponsePlan;
  readonly hash: string;
  readonly sigs: readonly Obj[];
}

const HOUR_MS = 3_600_000;

/** The signed plan with this hash, filed under the hour it was created: at most two hours before `near_ms`. */
async function signedPlanByHash(ctx: RequestContext, hash: string, near_ms: number): Promise<SignedPlan | null> {
  if (!HEX64_RE.test(hash) || !Number.isFinite(near_ms)) return null;
  for (let back = 0; back <= 2; back += 1) {
    const stored = await readText(ctx, planKeys.signed(hash, near_ms - back * HOUR_MS), MAX_STORED_PLAN_BYTES);
    if (stored !== null) return readSignedPlan(ctx, stored, hash);
  }
  return null;
}

function readSignedPlan(ctx: RequestContext, stored: string, hash: string): SignedPlan | null {
  const p = parseCanonical(stored);
  const o = p.ok ? (p.value as Obj | null) : null;
  if (o === null || !Array.isArray(o.sigs) || !isObject(o.plan)) return null;
  const c14n = canon(o.plan);
  const plan = parsePlan(c14n);
  if (!plan.ok || planHash(c14n) !== hash || plan.value.instance_id !== ctx.deps.config.config.instance_id) return null;
  return { plan: plan.value, hash, sigs: o.sigs as readonly Obj[] };
}

/** On Defend, first: each plan signed in the last two hours that waits for the four words, or for its time to run. */
async function planCheckCards(ctx: RequestContext, state: FoldState): Promise<string> {
  if (!checksByMail(state)) return "";
  const W = PLAN_CHECK_WORDS;
  const now = ctx.now.getTime();
  const dir = `${prefix(ctx)}console/defend/signed-plans/`;
  const { keys } = await ctx.deps.store.state.listKeys(dir, {
    maxPages: 1,
    keepPartial: true,
    startAfter: `${dir}${hourOf(now - 2 * HOUR_MS)}`,
  });
  const keeper = ctx.role === "viewer" ? null : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null);
  const you = confirmsPlans(state, keeper);
  const card = async (key: string): Promise<string> => {
    const hash = /\/([0-9a-f]{64})\.json$/.exec(key)?.[1] ?? "";
    const stored = await readText(ctx, key.slice(prefix(ctx).length), MAX_STORED_PLAN_BYTES);
    const signed = stored === null ? null : readSignedPlan(ctx, stored, hash);
    if (signed === null || stepsThatWait(signed.plan).length === 0) return "";
    const { plan } = signed;
    const read: ReadPlan = { plan, c14n: canon(plan as unknown as Json), plan_hash: hash, words: planWords(plan) };
    const check = await planCheckOf(ctx, read, state, await planApproval(ctx, read, state), keeper);
    const waits = stepsThatWait(plan).length;
    const name = planLabel(hash);
    const at = (t: number) => clockDayWords(t, now);
    const [title, line, button] =
      check?.kind === "words"
        ? [
            W.card_words(name, waits, you),
            you ? W.card_until(at(check.until_ms)) : "",
            you ? W.type_words : W.open_plan,
          ]
        : check?.kind === "checking"
          ? [W.card_checking(name), "", W.look_again]
          : check?.kind === "confirmed"
            ? [W.card_confirmed(name, waits, at(check.run_ms)), "", W.open_plan]
            : ["", "", ""];
    if (title === "") return "";
    return `<section class="card" data-plan-check="${escHtml(check?.kind ?? "")}"><h2>${escHtml(title)}</h2>${line === "" ? "" : `<p>${escHtml(line)}</p>`}<p><a class="button primary" href="/defend/plans/${escHtml(plan.plan_id)}">${escHtml(button)}</a></p></section>`;
  };
  return (await Promise.all(keys.slice(-5).reverse().map(card))).join("");
}

/** Why a signed confirmation of this plan is not recorded: the plan's end, then an act's own checks; null when it is. */
async function planConfirmBlock(
  ctx: RequestContext,
  state: FoldState,
  { plan, hash }: SignedPlan,
  not_after: string,
): Promise<string | null> {
  const W = PLAN_CHECK_WORDS;
  const ends = Date.parse(plan.expires_at);
  const now = ctx.now.getTime();
  const waits = stepsThatWait(plan).length;
  if (waits === 0 || plan.expires_at !== not_after) return W.not_waiting;
  if (now > ends) return `${W.ended(clockDayWords(ends, now))} ${W.nothing_confirmed}`;
  if ((await listDir(ctx, cancelDir(hash))).length > 0) return `${W.cancelled} ${W.never(waits)}`;
  const read: ReadPlan = { plan, c14n: canon(plan as unknown as Json), plan_hash: hash, words: planWords(plan) };
  if ((await planApproval(ctx, read, state)).undo)
    return `${ACT_TIMELINE_WORDS.plan_ended_by_undo} ${W.nothing_confirmed}`;
  if ((await supersessionOf(ctx, plan, plan.hub_account_id)).kind === "superseded")
    return `${W.replaced} ${W.nothing_confirmed}`;
  return planCheckBlock(ctx, state, plan);
}

/** The four words as typed, or what is wrong with them, in the words of the field's label. */
function typedWordsFault(typed: string): string | null {
  const W = PLAN_CHECK_WORDS;
  const words = typed
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => w !== "");
  if (words.length === 0) return W.empty;
  const strange = words.find((w) => !SEAL_WORDS.includes(w));
  if (words.length !== 4) return `${W.wrong} ${W.typed(words.length)}`;
  return strange === undefined ? null : `${W.wrong} ${W.spelling(strange)}`;
}

/** POST /defend/plans/:id/confirm: the four words of the mail, then the passkey page. */
async function planConfirmRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  const W = PLAN_CHECK_WORDS;
  const r = await readPlanFor(ctx, ctx.params.id ?? "", g.state.install?.hub_account_id ?? null);
  if (r.state === "unreachable") return messagePage(ctx, 503, "Not confirmed", readFailures.stateWrite("unavailable"));
  if (r.state !== "ready")
    return messagePage(ctx, 404, "No such plan", `No response plan has this id. ${W.nothing_confirmed}`);
  const { plan, plan_hash } = r.read;
  const back = { href: `/defend/plans/${plan.plan_id}`, label: W.open_plan };
  if (!confirmsPlans(g.state, g.keeper)) return messagePage(ctx, 403, "Not confirmed", W.not_yours, back);
  const check = await planCheckOf(ctx, r.read, g.state, await planApproval(ctx, r.read, g.state), g.keeper);
  if (check === null) return messagePage(ctx, 409, "Not confirmed", W.not_waiting, back);
  const replaced = (await supersessionOf(ctx, plan, g.state.install?.hub_account_id ?? null)).kind === "superseded";
  if (check.kind !== "words" || replaced || (await planCheckBlock(ctx, g.state, plan)) !== null)
    return planPageFor(ctx, g, r.read, { status: 409, again: true });
  const typed = formValue(ctx.req.form, "words", MAX_WORDS_CHARS) ?? "";
  const words = readTypedWords(typed);
  const known = check.wrong !== null && check.known.includes(words?.join(" ") ?? "") ? check.wrong : null;
  const why = known === null ? typedWordsFault(typed) : `${W.wrong} ${W.tries(known.tries)}`;
  if (why !== null) return planPageFor(ctx, g, r.read, { status: 422, refused: { typed, why } });
  const body = {
    v: 1,
    kind: "defend.confirm",
    hub_account: plan.hub_account_id,
    instance: plan.instance_id,
    act_hash: plan_hash,
    words,
    not_after: plan.expires_at,
  };
  return confirmHandoff(ctx, g, body, (seal, link) =>
    planConfirmHandoff({ typed: (words ?? []).join(" "), seal, plan: planLabel(plan_hash), link }),
  );
}

/** Asks for one more plan of the plan's case: the whole case again, or only what it gained since this plan. */
function planAgainForm(
  ctx: RequestContext,
  plan: ResponsePlan,
  since: CaseSincePlan,
  ask: "again" | "remainder",
  note: string,
): string {
  const intent = defendIntent(ctx, planAskFormId(plan.case_id));
  const field = (name: string, value: string) => `<input type="hidden" name="${name}" value="${escHtml(value)}">`;
  const rest = ask === "remainder" ? field("remainder_of", plan.plan_id) : "";
  const why = note === "" ? "" : `<p class="muted">${escHtml(note)}</p>`;
  return `<form method="post" action="/defend/plan-request" class="plan-${ask}">${field("intent", intent)}${field("case_id", plan.case_id)}${field("case_sha256", since.case_sha256)}${rest}${why}<button type="submit" class="button">${escHtml(PLAN_CHECK_WORDS[ask])}</button></form>`;
}

async function responsePlanRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await gate(ctx, true);
  if (!("state" in g)) return g;
  const id = ctx.params.id ?? "";
  const r = await readPlanFor(ctx, id, g.state.install?.hub_account_id ?? null);
  if (r.state === "unreachable")
    return messagePage(
      ctx,
      503,
      STATUS_WORDS.unknown,
      "The plan is hidden because the state read did not complete. Check access to the state bucket.",
    );
  if (r.state === "none") return messagePage(ctx, 404, "No such plan", "No response plan has this id.");
  // Such an ask can find nothing left to do, so its pages promise no plan, and an empty answer is an ordinary one.
  const followed = r.state === "preparing" || (r.state === "refused" && r.why === "no_steps") ? r.remainder_of : null;
  if (followed !== null) {
    const W = PLAN_CHECK_WORDS;
    const [title, note] =
      r.state === "preparing"
        ? [W.remainder_checking, W.remainder_checking_note]
        : [W.remainder_none, W.remainder_none_note];
    return page(
      ctx,
      200,
      title,
      `<div class="card"><h1>${escHtml(title)}</h1><p>${escHtml(note)}</p><p><a class="button" href="/defend/plans/${escHtml(followed)}">${escHtml(W.remainder_back)}</a></p></div>`,
      "defend",
    );
  }
  if (r.state === "preparing") {
    return page(
      ctx,
      200,
      "Preparing the response",
      `<div class="card"><h1>Preparing the response</h1><p>The verifier is building the plan from the case's newest version. Reload this page in a few seconds.</p><p class="muted">Plan <code>${escHtml(id)}</code>.</p></div>`,
      "defend",
    );
  }
  if (r.state === "refused") {
    if (r.detail !== undefined) return messagePage(ctx, 200, "No plan", r.detail);
    const pod = POD_REFUSED_WORDS[r.why];
    if (pod !== undefined) return messagePage(ctx, 200, "No plan", `${pod} Nothing was changed.`);
    const text =
      r.why === "perimeter_unread"
        ? `the role perimeter is unavailable because ${PERIMETER_WITHHELD}. Check the role in the signed scope.`
        : (CASE_PLAN_REFUSED_WORDS[r.why] ?? "the verifier could not build it");
    return messagePage(ctx, 200, "No plan", `The verifier built no plan for this ask: ${text}. Nothing was changed.`);
  }
  if (r.state === "unreadable")
    return messagePage(
      ctx,
      422,
      "Not shown",
      "The stored plan is not one Warden can read, so nothing from it is shown or offered.",
    );
  if (r.state === "words_differ") {
    return messagePage(
      ctx,
      422,
      "Not offered",
      `${PLAN_REFUSAL_WORDS.preview_mismatch} It is not shown or offered for signing.`,
    );
  }
  return planPageFor(ctx, g, r.read);
}

/** The plan page over the verifier's bytes; `post` when it answers a confirmation that was not taken. */
async function planPageFor(
  ctx: RequestContext,
  g: Gate,
  read: ReadPlan,
  post: { readonly status?: number; readonly again?: boolean; readonly refused?: PlanCheckInput["refused"] } = {},
): Promise<ConsoleResponse> {
  const { plan, c14n, plan_hash } = read;
  const keeper = g.keeper !== null && ctx.role !== "viewer";
  const approval = await planApproval(ctx, read, g.state);
  const { history: left, sigs, terminal: ended, undo, first, second: waitingSecond } = approval;
  const deployment = await deploymentOf(ctx, g.state);
  const newWork = keeper && defendOn(g.state) && !undo && (deployment === null || deployment.kind === "active");
  const expired = ctx.now.getTime() > Date.parse(plan.expires_at);
  const check = await planCheckOf(ctx, read, g.state, approval, keeper ? g.keeper : null);
  const notes: string[] = [];
  if (undo) notes.push(`<p>${escHtml(ACT_TIMELINE_WORDS.plan_ended_by_undo)}</p>`);
  else if (sigs === null)
    notes.push(
      `<p class="muted">Whether this plan is signed could not be read. The plan read is incomplete. Check Ledger before acting.</p>`,
    );
  else if (sigs > 0 && check === null) notes.push(`<p class="plan-why">${escHtml(ACT_TIMELINE_WORDS.plan_signed)}</p>`);
  // The latest published response for this case decides whether to offer signing.
  const sup = await supersessionOf(ctx, plan, g.state.install?.hub_account_id ?? null);
  const supersededBy = sup.kind === "superseded" && (first || waitingSecond) ? sup.by : null;
  const supersessionUnknown = sup.kind === "unknown" && (first || waitingSecond);
  if (ended !== null) notes.push(terminalNoticeHtml(ended));
  // what a revert of this plan's steps left to a person, from the verifier's ledger.
  if (left !== null) notes.push(keeperTasksHtml(left.entries, left.complete));
  const canPlanAgain = newWork && !isCreatedResourcePlan(plan);
  const newest =
    sup.kind === "superseded"
      ? `<p><a class="button primary" href="/defend/plans/${escHtml(sup.by)}">${escHtml(PLAN_CHECK_WORDS.newest)}</a></p>`
      : "";
  const over = expired || ended !== null;
  const signed = (sigs ?? 0) > 0;
  const asks =
    check === null
      ? over || signed
      : check.kind === "ended" || (check.kind === "words" && check.mail !== "sent" && check.mail !== "coming");
  const since = canPlanAgain && asks && newest === "" ? await caseSincePlan(ctx, plan) : null;
  const again =
    since === null ? "" : planAgainForm(ctx, plan, since, "again", signed ? PLAN_CHECK_WORDS.again_note : "");
  // A plan that ended with steps left is planned again whole. One that did all it said is followed only if the case grew.
  if (check === null && canPlanAgain && asks) {
    const all = plan.steps.length;
    const done = ended?.contained === all || planProgress(plan, left)?.done === all;
    if (newest !== "") notes.push(supersededBy === null ? newest : "");
    else if (over && !done) notes.push(again);
    else if (since?.grown) notes.push(planAgainForm(ctx, plan, since, "remainder", PLAN_CHECK_WORDS.remainder_note));
  }
  if (!undo) notes.push(await planEndingHtml(ctx, plan, plan_hash, keeper, left));
  const box =
    newWork && !expired && supersededBy === null && !supersessionUnknown && (first || waitingSecond)
      ? signLinkHtml(ctx, g.state, g.keeper as string, plan, c14n, plan_hash, await accountAliases(ctx))
      : "";
  let sign = first ? box : "";
  if (supersededBy !== null)
    sign = `<p class="plan-why" data-plan-field="sign" data-plan-superseded>This plan was replaced and can no longer be signed. <a href="/defend/plans/${escHtml(supersededBy)}">Open the current plan</a>.</p>`;
  else if (supersessionUnknown)
    sign = `<p class="plan-why" data-plan-field="sign" data-plan-supersession-unknown>Whether this plan was replaced could not be read, so signing is not offered. The plan read is incomplete. Check Ledger before acting.</p>`;
  else if (!undo && keeper && !newWork) sign = escHtml(ACT_TIMELINE_WORDS.disabled);
  if (supersededBy === null && !supersessionUnknown && !keeper && first)
    sign = `<p class="plan-why" data-plan-field="sign">${escHtml(ACT_TIMELINE_WORDS.viewer_plan)}</p>`;
  const waits = stepsThatWait(plan).length;
  const cancel = keeper && g.keeper !== null ? planCancelHref(ctx, g.state, g.keeper, plan_hash) : null;
  const dropped = waitingSecond && (await listDir(ctx, cancelDir(plan_hash)).catch(() => [])).length > 0;
  const second = dropped
    ? `<section class="plan-second"><h2>${escHtml(`${PLAN_CHECK_WORDS.cancelled} ${PLAN_CHECK_WORDS.never(waits)}`)}</h2></section>`
    : waitingSecond && box !== ""
      ? `<section class="plan-second"><h2>${escHtml(ACT_TIMELINE_WORDS.plan_second)}</h2>${box}${cancel === null ? "" : `<p><a class="button" href="${escHtml(cancel)}">${escHtml(PLAN_CHECK_WORDS.cancel(waits))}</a></p>`}</section>`
      : "";
  const you = keeper && confirmsPlans(g.state, g.keeper);
  const replaced = sup.kind === "superseded" && check?.kind === "words";
  const blocked = replaced
    ? PLAN_CHECK_WORDS.replaced
    : check?.kind === "words"
      ? await planCheckBlock(ctx, g.state, plan)
      : null;
  const next = newest === "" ? again : newest;
  const waiting = check?.kind === "words" || check?.kind === "checking";
  const progress = sigs === 1 && !undo && soloOf(g.state) ? planProgress(plan, left) : null;
  return signPlanPage(ctx, {
    plan,
    plan_hash,
    sign,
    notes: notes.join(""),
    second,
    waitingForApproval:
      waiting || (supersededBy === null && !supersessionUnknown && (first || (waitingSecond && !dropped))),
    means: checkMeans(g.state),
    ...(progress === null ? {} : { progress }),
    ...(check === null
      ? {}
      : {
          check: {
            check,
            waits,
            you,
            blocked,
            intent:
              you && check.kind === "words" && blocked === null
                ? defendIntent(ctx, planConfirmFormId(plan.plan_id))
                : null,
            cancel: you && (waiting || check.kind === "confirmed") ? cancel : null,
            next: keeper ? next : "",
            ...(post.refused === undefined ? {} : { refused: post.refused }),
            ...(post.again === true ? { again: true } : {}),
          },
        }),
    ...(post.status === undefined ? {} : { status: post.status }),
  });
}

/** Undo plan and Renew plan, for an approver while a step of the plan is in effect; empty otherwise. */
async function planEndingHtml(
  ctx: RequestContext,
  plan: ResponsePlan,
  plan_hash: string,
  keeper: boolean,
  history: Awaited<ReturnType<typeof actEntries>> | null,
): Promise<string> {
  const head = await readHeadObj(ctx).catch(() => null);
  const active = ((head?.active ?? []) as Obj[]).filter((a) => a.act12 === plan12(plan_hash));
  if (active.length === 0) return "";
  const state = history?.complete
    ? actStateOf(history.entries.filter((e) => e.item === undefined || active.some((a) => a.item === e.item))).state
    : "unread";
  const status = `<p>${escHtml(ACT_STATE_WORDS[state])}</p>`;
  if ((state !== "in_force" && state !== "applying") || !keeper || longestLiveStep(plan, plan_hash, head) === null)
    return status;
  const form = (path: "undo" | "renew", label: string, intent: string) =>
    `<form method="post" action="/defend/plans/${escHtml(plan.plan_id)}/${path}" class="policy-form"><input type="hidden" name="intent" value="${escHtml(intent)}"><label for="plan-${path}-note">Why</label><input type="text" id="plan-${path}-note" name="note" maxlength="200" required><button type="submit">${escHtml(label)}</button></form>`;
  const undo = form("undo", "Undo plan", defendIntent(ctx, planUndoFormId(plan.plan_id)));
  if (state === "applying") return status + undo;
  const renew = form("renew", "Renew plan", defendIntent(ctx, planRenewFormId(plan.plan_id)));
  return `<section class="card plan-ending"><h2>Ending it</h2><p>${escHtml(ACT_TIMELINE_WORDS.plan_ending_controls)}</p>${undo}${renew}</section>`;
}

/** The keeper's sign box: the signer's link over the verifier's bytes, beside the six check words; or why there is none. */
function signLinkHtml(
  ctx: RequestContext,
  state: FoldState,
  keeper: string,
  plan: ResponsePlan,
  c14n: string,
  hash: string,
  aliasOf: AliasOf,
): string {
  const link = signerHref(ctx, state, keeper, plan, c14n, aliasOf, hash);
  if ("why" in link) return `<p class="plan-why" data-plan-field="sign">${escHtml(link.why)}</p>`;
  return signBoxHtml({
    href: link.href,
    label: SIGN_PATH_WORDS.sign,
    seal: planSeal(hash).words,
    plan: planLabel(hash),
    steps: plan.steps.length,
    expires_at: plan.expires_at,
    now: ctx.now,
  });
}

function casePlanSigner(ctx: RequestContext, state: FoldState, keeper: string) {
  const install = state.install;
  const frozen = new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  const keys = (state.roster.keepers.find((k) => k.keeper_id === keeper)?.credentials ?? []).filter(
    (c) => c.state === "live" && !frozen.has(c.credential_id),
  );
  if (install === null) return { why: "The ledger names no install, so nothing can be signed." };
  if (keys.length === 0) return { why: "You hold no live passkey, so you cannot sign this." };
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (typeof signing !== "string" || signing === "") {
    return { why: "This console has no signing hostname, so nothing can be signed." };
  }
  return { install, signing, keys };
}

export async function canSignCasePlan(ctx: RequestContext): Promise<boolean> {
  if (ctx.role === "viewer") return false;
  const state = await foldOf(ctx);
  if (state === null || !defendOn(state) || defendLocked(state.license)) return false;
  const deployment = await deploymentOf(ctx, state);
  if (deployment !== null && deployment.kind !== "active") return false;
  const keeper = ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null;
  return keeper !== null && casePlanSigner(ctx, state, keeper).keys !== undefined;
}

/** The signer's link for this keeper over the verifier's bytes, with a fresh sign intent; or why there is none. */
function signerHref(
  ctx: RequestContext,
  state: FoldState,
  keeper: string,
  plan: ResponsePlan,
  c14n: string,
  aliasOf: AliasOf,
  hash: string,
): { readonly href: string } | { readonly why: string } {
  const options = casePlanSigner(ctx, state, keeper);
  if (options.why !== undefined) return { why: options.why };
  const { install, signing, keys } = options;
  const ttl = Math.max(0, Math.min(DEFEND_INTENT_TTL_MS, Date.parse(plan.expires_at) - ctx.now.getTime()));
  const intent = defendIntent(ctx, planSignFormId(plan.plan_id, hash), ttl);
  const classes = new Set(keys.map((c) => c.key_class));
  const link = {
    v: 2,
    body: c14n,
    facts: {
      install_sha256: install.genesis_hash,
      signer_key_class: classes.size === 1 ? (keys[0]?.key_class ?? null) : null,
    },
    credentials: keys.map((c) => ({ id: c.credential_id, key_class: c.key_class })),
    return: `/defend/plans/${plan.plan_id}/sign`,
    intent,
    ...planAliases(plan, aliasOf),
  };
  return { href: `https://${signing}/warrant#${Buffer.from(JSON.stringify(link), "utf8").toString("base64url")}` };
}

/**
 * GET /defend/plans/:id/sign, the plan's sign hand-off: the case's and Now's one primary action. For a keeper who can
 * sign it now, the stop where they read the plan id and six check words before the signer asks for the first two, with
 * the signer's link over the verifier's bytes (the same link the plan page draws). It never moves on by itself, so Back
 * from the signer returns to the words. Anyone else, and any plan not ready to sign, goes to the plan page, which says
 * why.
 */
async function signHandoffRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const id = ctx.params.id ?? "";
  const back = redirect(`/defend/plans/${id}`);
  if (ctx.role === "viewer") return back;
  const g = await gate(ctx);
  if (!("state" in g)) return g;
  if (g.keeper === null) return back;
  const r = await readPlanFor(ctx, id, g.state.install?.hub_account_id ?? null);
  if (r.state !== "ready") return back;
  const { plan, c14n, plan_hash } = r.read;
  if (ctx.now.getTime() > Date.parse(plan.expires_at)) return back;
  const approval = await planApproval(ctx, r.read, g.state);
  if (!approval.first && !approval.second) return back;
  const sup = await supersessionOf(ctx, plan, g.state.install?.hub_account_id ?? null);
  if (sup.kind === "unknown") {
    const notice = `<div class="card sign-handoff" data-plan-supersession-unknown><h1>${STATUS_WORDS.unknown}</h1><p>Whether this plan was replaced could not be read, so signing is not offered. The plan read is incomplete. Check Ledger before acting.</p><p><a href="/defend/plans/${escHtml(id)}">Review this plan</a></p></div>`;
    return page(ctx, 200, STATUS_WORDS.unknown, notice, "defend");
  }
  if (sup.kind === "superseded") {
    const notice = `<div class="card sign-handoff" data-plan-superseded><h1>This plan was replaced</h1><p>This plan can no longer be signed. The case has a current plan.</p><p><a href="/defend/plans/${escHtml(sup.by)}">Open the current plan</a></p></div>`;
    return page(ctx, 200, "This plan was replaced", notice, "defend");
  }
  const link = signerHref(ctx, g.state, g.keeper, plan, c14n, await accountAliases(ctx), plan_hash);
  if ("why" in link) return back;
  const W = SIGN_PATH_WORDS;
  const body = `<section data-plan-id="${escHtml(plan.plan_id)}" data-case-id="${escHtml(plan.case_id)}" data-plan-state="drafted"><div class="card sign-handoff"><h1>${escHtml(W.handoff_title)}</h1><p>${escHtml(W.handoff_lede)}</p>${planIdLine(planLabel(plan_hash))}${checkChips(planSeal(plan_hash).words)}<p data-plan-field="gone" hidden>This plan was replaced and can no longer be signed. <a data-superseded-link href="/defend/plans/${escHtml(id)}">Open the current plan</a></p><p data-plan-field="sign"><a class="button primary" id="signer-handoff" href="${escHtml(link.href)}">${escHtml(W.sign)}</a> <a href="/defend/plans/${escHtml(id)}">${escHtml(W.review)}</a></p></div></section><script nonce="${escHtml(ctx.nonce)}">${HANDOFF_JS}</script>`;
  // No case is named to the shell, so its red strip shows here too: this page exists only to stop the attack.
  return page(ctx, 200, W.handoff_title, body, "defend");
}

/** A name the signer draws beside an account id (its ALIAS_NAME): plain text a person can compare, nothing else. */
const SIGNER_ALIAS = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;

/**
 * The names of the accounts a plan touches, for the signer's reading layer only: the plan page draws "prod-acct
 * (1234…9012)", the signer "prod-acct (123456789012)" and says the name is the console's, not signed. The words signed
 * keep the id.
 */
function planAliases(plan: ResponsePlan, aliasOf: AliasOf): { aliases?: Record<string, string> } {
  const out: Record<string, string> = {};
  for (const s of plan.steps) {
    const t = s.target as { cloud?: string; account?: unknown; cluster_arn?: unknown };
    const id = t.cloud === "k8s" ? (String(t.cluster_arn).split(":")[4] ?? "") : String(t.account);
    const alias = aliasOf(id);
    if (/^[0-9]{12}$/.test(id) && alias !== undefined && SIGNER_ALIAS.test(alias)) out[id] = alias;
  }
  return Object.keys(out).length === 0 || Object.keys(out).length > 10 ? {} : { aliases: out };
}

function planSignFormIdOf(p: Record<string, string>, form: URLSearchParams | null): string {
  const reply = readPlanReply(formValue(form, "record", MAX_PLAN_REPLY_CHARS) ?? "", MAX_PLAN_REPLY_CHARS);
  return reply === null || reply.plan_id !== p.id
    ? "defend:unreadable"
    : planSignFormId(reply.plan_id, reply.plan_hash);
}

async function planSignRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const reply = readPlanReply(formValue(ctx.req.form, "record", MAX_PLAN_REPLY_CHARS) ?? "", MAX_PLAN_REPLY_CHARS);
  if (reply === null || reply.plan_id !== ctx.params.id) {
    return messagePage(
      ctx,
      400,
      "Not recorded",
      "The signer's reply is not a signature over this plan. Nothing was written.",
    );
  }
  const r = await fileSignedPlan(ctx, reply);
  if (!r.ok && r.expired !== undefined) return expiredRacePage(ctx, r.status, r.expired);
  if (!r.ok) return messagePage(ctx, r.status, "Not recorded", r.text);
  const title =
    r.value === "already" ? "Already recorded" : r.value === "added" ? "Signature recorded" : "Signed and recorded";
  const signed = { plan_id: reply.plan_id, hash: reply.plan_hash };
  // One approver: the signature is not the end of it, so the receipt leads to the words.
  const state = await foldOf(ctx);
  const read = state === null ? null : await readPlanFor(ctx, reply.plan_id, null);
  const waits = read?.state === "ready" && !read.read.plan.drill ? stepsThatWait(read.read.plan).length : 0;
  if (state !== null && waits > 0 && checksByMail(state))
    return planRecorded(ctx, signed, title, PLAN_CHECK_WORDS.mail_next(waits), { button: PLAN_CHECK_WORDS.type_words });
  const text =
    r.value === "already"
      ? "This signature was already recorded. Nothing new was written."
      : "Your signature over the plan is recorded. The verifier judges it next.";
  return planRecorded(ctx, signed, title, text, { seal: true });
}

/** "This plan expired ‹n› s ago. Here is the same response rebuilt now: ‹differences›", and one touch signs it. */
async function expiredRacePage(ctx: RequestContext, status: number, x: ExpiredRace): Promise<ConsoleResponse> {
  const head = `This plan expired ${x.expired_s} s ago, so your signature was not applied.`;
  if (x.current === null) {
    return page(
      ctx,
      status,
      "Plan expired",
      `<div class="card"><h1>Plan expired</h1><p>${escHtml(head)}</p><p>The verifier is building the same response from the case's newest version. Open the case's current plan in a few seconds to sign it.</p></div>`,
      "defend",
    );
  }
  const g = await keeperGate(ctx);
  const { plan, c14n, plan_hash } = x.current;
  const sign =
    "state" in g && g.keeper !== null
      ? signLinkHtml(ctx, g.state, g.keeper, plan, c14n, plan_hash, await accountAliases(ctx))
      : `<p class="muted">An approver signs the response.</p>`;
  const diffs = x.differences.map((d) => `<li>${escHtml(d)}</li>`).join("");
  return page(
    ctx,
    status,
    "Plan expired",
    `<div class="card"><h1>Plan expired</h1><p>${escHtml(head)} Here is the same response rebuilt now:</p><ul class="plan-differences">${diffs}</ul>${sign}<p class="muted">Rebuilt plan <code>${escHtml(planLabel(plan_hash))}</code>: <a href="/defend/plans/${escHtml(plan.plan_id)}">/defend/plans/${escHtml(plan.plan_id)}</a>.</p></div>`,
    "defend",
  );
}

interface PostedCancel {
  readonly body: Obj;
  readonly sig: Obj;
  readonly hash: string;
}

/** The signer's reply `{v:1, body_c14n, sigs:[one webauthn signature]}` over a `defend.cancel` body, or null. */
export function readPostedCancel(record: string): PostedCancel | null {
  if (record.length === 0 || record.length > 16 * 1024) return null;
  const parsed = parseCanonical(record);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
    return null;
  const r = parsed.value as Obj;
  if (Object.keys(r).sort().join(",") !== "body_c14n,sigs,v" || r.v !== 1 || typeof r.body_c14n !== "string")
    return null;
  if (!Array.isArray(r.sigs) || r.sigs.length !== 1) return null;
  const body = parseStored(r.body_c14n, readCancel, "cancel");
  if (!body.ok || canon(body.value) !== r.body_c14n) return null;
  const sig = parseStored(canon(r.sigs[0] as Json), readSignature, "sig");
  if (!sig.ok || sig.value.kind !== "webauthn") return null;
  return { body: body.value, sig: sig.value, hash: actHash(r.body_c14n) };
}

function cancelDecideFormId(_p: Record<string, string>, form: URLSearchParams | null): string {
  const posted = readPostedCancel(formValue(form, "record", 16 * 1024) ?? "");
  return posted === null ? "defend:unreadable" : cancelFormId(String(posted.body.act_hash));
}

async function cancelDecideRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const posted = readPostedCancel(formValue(ctx.req.form, "record", 16 * 1024) ?? "");
  if (posted === null) {
    return messagePage(ctx, 400, "Not recorded", "The signer's reply is not a Defend cancel. Nothing was written.");
  }
  const g = await keeperGate(ctx, true);
  if (!("state" in g)) return g;
  if (posted.body.instance_id !== ctx.deps.config.config.instance_id) {
    return messagePage(ctx, 422, "Not recorded", "This cancel names another install. Nothing was written.");
  }
  if (ctx.now.getTime() > Date.parse(String(posted.body.not_after))) {
    return messagePage(ctx, 422, "Not recorded", "This cancel expired before it was signed. Nothing was written.");
  }
  const cred = String(posted.sig.credential_id);
  if (!ownCredentials(g.state, g.keeper).includes(cred)) {
    return messagePage(ctx, 403, "Not recorded", "The signature is not by one of your passkeys. Nothing was written.");
  }
  // Cryptographically verify the cancel assertion before writing to the write-once cancel slot (matching hold.ts:
  // restraint accepts counter_regression so a cancel wins counter ties).
  const roster = g.state.install === null ? null : rosterOf(g.state, new Map());
  const judgeCred = roster?.keepers
    .find((k) => k.keeper_id === g.keeper)
    ?.credentials.find((c) => c.credential_id === cred);
  const verified =
    roster === null || judgeCred === undefined
      ? null
      : verifyDefendSig(
          {
            tag: ACT_TAG,
            body_c14n: canon(posted.body),
            created_ms: Number.MAX_SAFE_INTEGER,
            last_modified_ms: ctx.now.getTime(),
          },
          posted.sig,
          judgeCred,
          roster,
        );
  if (verified === null || (!verified.ok && verified.why !== "counter_regression")) {
    return messagePage(
      ctx,
      422,
      "Not recorded",
      "The signature does not verify against your passkey for this cancel. Nothing was written.",
    );
  }
  const actHashHex = String(posted.body.act_hash);
  const plan = await signedPlanByHash(ctx, actHashHex, Date.parse(String(posted.body.created))).catch(() => null);
  const receipt = (title: string, text: string, ofPlan = text) =>
    plan === null
      ? recorded(ctx, actHashHex, title, text)
      : planRecorded(ctx, { plan_id: plan.plan.plan_id, hash: actHashHex }, title, ofPlan);
  try {
    await ctx.deps.store.state.putBytesConditional(
      prefix(ctx) + cancelKey(actHashHex, posted.hash),
      Buffer.from(canon({ body: posted.body, sig: posted.sig }), "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
  } catch (e) {
    if (isPrecondition(e)) return receipt("Already recorded", "This cancel was already recorded.");
    return messagePage(ctx, 503, "Not recorded", "The cancel could not be written to the state bucket. Try again.");
  }
  return receipt(
    "Cancel recorded",
    "Your cancel is recorded. The held action or waiting step does not run once the verifier reads it.",
    PLAN_CHECK_WORDS.cancel_recorded,
  );
}

export const DEFEND_ROUTES: Route[] = [
  {
    method: "POST",
    pattern: /^\/defend\/plan-request$/,
    template: "/defend/plan-request",
    role: "keeper",
    form: planAskFormIdOf,
    handle: planAskRoute,
  },
  {
    method: "GET",
    pattern: new RegExp(`^/defend/plans/${RESPONSE_PLAN}$`),
    template: "/defend/plans/:id",
    role: "viewer",
    handle: responsePlanRoute,
  },
  {
    method: "GET",
    pattern: new RegExp(`^/defend/plans/${RESPONSE_PLAN}/sign$`),
    template: "/defend/plans/:id/sign",
    role: "viewer",
    handle: signHandoffRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/plans/${RESPONSE_PLAN}/sign$`),
    template: "/defend/plans/:id/sign",
    role: "keeper",
    origin: "signer",
    form: planSignFormIdOf,
    handle: planSignRoute,
  },
  {
    method: "POST",
    pattern: /^\/defend\/cancel\/decide$/,
    template: "/defend/cancel/decide",
    role: "keeper",
    origin: "signer",
    form: cancelDecideFormId,
    handle: cancelDecideRoute,
  },
  {
    method: "GET",
    pattern: /^\/defend\/orders$/,
    template: "/defend/orders",
    role: "viewer",
    handle: ordersRoute,
  },
  {
    method: "GET",
    pattern: /^\/defend\/orders\/template\/(?<id>T[1-9][0-9]?-[a-z]+(?:-[a-z]+){0,4})$/,
    template: "/defend/orders/template/:id",
    role: "viewer",
    handle: templateRoute,
  },
  // The launch release issues one kind of standing order, night watch, from Settings › Defend (NIGHT_WATCH_START). The
  // general order (a rule, a binder, an action) is not a kind this kernel judges and the kernel refuses its body, so no route
  // offers it: a keeper never signs an order that does nothing.
  {
    method: "GET",
    pattern: /^\/defend\/orders\/rehearsal\/(?<order>[0-9a-f]{64})$/,
    template: "/defend/orders/rehearsal/:order",
    role: "viewer",
    handle: rehearsalRoute,
  },
  {
    method: "GET",
    pattern: /^\/defend\/held\/(?<seq>[0-9]{1,12})$/,
    template: "/defend/held/:seq",
    role: "viewer",
    handle: heldRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/a/${ACT12}/confirm$`),
    template: "/defend/a/:act/confirm",
    role: "keeper",
    form: (p) => confirmFormId(p.act ?? ""),
    handle: confirmRoute,
  },
  {
    method: "POST",
    pattern: /^\/defend\/confirm\/decide$/,
    template: "/defend/confirm/decide",
    role: "keeper",
    origin: "signer",
    form: (_p, form) => confirmDecideFormId(form),
    handle: confirmDecideRoute,
  },
  {
    method: "GET",
    pattern: /^\/defend$/,
    template: "/defend",
    role: "viewer",
    handle: statusRoute,
  },
  ...listenerPolicyRoutes(keeperGate, lockedPage, page, messagePage, planRequestKey),
  {
    method: "GET",
    pattern: new RegExp(`^/defend/a/${ACT12}$`),
    template: "/defend/a/:act",
    role: "viewer",
    handle: actRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/a/${ACT12}/undo$`),
    template: "/defend/a/:act/undo",
    role: "keeper",
    form: (p) => undoFormId(p.act ?? ""),
    handle: actIntentRoute("revert"),
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/plans/${RESPONSE_PLAN}/undo$`),
    template: "/defend/plans/:id/undo",
    role: "keeper",
    form: (p) => planUndoFormId(p.id ?? ""),
    handle: planIntentRoute("revert"),
  },
  {
    // The one more check of a signed plan, from the console's own page only, like an action's confirmation.
    method: "POST",
    pattern: new RegExp(`^/defend/plans/${RESPONSE_PLAN}/confirm$`),
    template: "/defend/plans/:id/confirm",
    role: "keeper",
    form: (p) => planConfirmFormId(p.id ?? ""),
    handle: planConfirmRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/plans/${RESPONSE_PLAN}/renew$`),
    template: "/defend/plans/:id/renew",
    role: "keeper",
    form: (p) => planRenewFormId(p.id ?? ""),
    handle: planIntentRoute("renew"),
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/a/${ACT12}/renew$`),
    template: "/defend/a/:act/renew",
    role: "keeper",
    form: (p) => renewFormId(p.act ?? ""),
    handle: actIntentRoute("renew"),
  },
  {
    method: "POST",
    pattern: /^\/defend\/undo-all$/,
    template: "/defend/undo-all",
    role: "keeper",
    form: () => UNDO_ALL_FORM,
    handle: undoAllRoute,
  },
  {
    method: "GET",
    pattern: new RegExp(`^/defend/r/${ACT12}$`),
    template: "/defend/r/:act",
    role: "viewer",
    handle: sharedRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/r/${ACT12}/paste$`),
    template: "/defend/r/:act/paste",
    role: "keeper",
    form: (p) => pasteFormId(p.act ?? ""),
    handle: pasteRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/f/${FINDING}/defend/plan$`),
    template: "/f/:id/defend/plan",
    role: "keeper",
    form: (p) => planFormId(`f/${p.id ?? ""}`),
    handle: planRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/p/${PLAN}/sign$`),
    template: "/defend/p/:plan/sign",
    role: "keeper",
    form: (p) => signFormId(p.plan ?? ""),
    handle: signRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/defend/p/${PLAN}/drill$`),
    template: "/defend/p/:plan/drill",
    role: "keeper",
    form: (p) => drillFormId(p.plan ?? ""),
    handle: drillRoute,
  },
  {
    method: "POST",
    pattern: /^\/defend\/decide$/,
    template: "/defend/decide",
    role: "keeper",
    origin: "signer",
    form: (_p, form) => decideFormId(form),
    handle: decideRoute,
  },
  {
    method: "GET",
    pattern: new RegExp(`^/defend/p/${PLAN}$`),
    template: "/defend/p/:plan",
    role: "keeper",
    handle: reviewRoute,
  },
];
