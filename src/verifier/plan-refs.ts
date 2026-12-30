import { LISTENER_CLIENT_STATEMENT, LISTENER_POLICY_ACTION } from "./actions/table.js";
// The verifier's answer to a console request (`console/defend/plans/`). The request is a draft; the answer is built
// from the verifier's own records and reads only. An undo or renewal names a live act or signed plan: its answer is the
// act's own bound items (an undo is critical, a renewal keeps the act's class), or a plan's live step with the longest
// signed box under planEnvelope's class, and steps-acts.ts holds the act signed from it to this answer (`refBinding`).
// A one-action request from a finding's page (`answerApply`) is built by the plan builder (judge/plan.ts) over the
// target the plan step pinned and observed live, under the frozen class; a refusal names its code and the request's
// field that failed (`RefusalField`), never a value.

import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds, parseUtcSeconds } from "../authority/kernel/clock.js";
import { census } from "../authority/kernel/quorum.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { parseUnknown } from "../json/parse.js";
import { DEFEND_ACTIONS, type RefusalCode } from "./actions/table.js";
import { installHosting } from "./inputs.js";
import { OFFERED_ACTS, offeredOn } from "./judge/actor-acts.js";
import { frozenClass, type SignedClassFacts } from "./judge/class.js";
import type { Limits } from "./judge/limits.js";
import { buildPlan, misfit, type Observed, type PlanItemInput } from "./judge/plan.js";
import { identityProtected } from "./judge/protect.js";
import { floorFor, type Roster } from "./judge/quorum.js";
import { actBodyOf, type DefendEntry, type LedgerState } from "./ledger.js";
import { type DefendTarget, MAX_SPAN_S, readPlanResult } from "./parse.js";
import { planEnvelope } from "./plan/execute.js";
import type { ResponsePlan, Step } from "./plan/records.js";
import { renewalWithin } from "./store/slots.js";

type Obj = { readonly [key: string]: Json };

/** Where the verifier records what an answer covers, by plan id (write-once, beside the answer). */
export const PLAN_REFS_PREFIX = "defend/plan-refs/";
export const planRefKey = (plan_id: string): string => `${PLAN_REFS_PREFIX}${plan_id}.json`;

/** A console request naming a live act or plan, as read from `console/defend/plans/`. */
export interface RefAsk {
  readonly kind: "ref";
  readonly id: string;
  readonly intent: "apply" | "revert" | "renew";
  readonly act_ref: string | null;
  readonly request_sha256: string;
  readonly items: readonly Json[];
  /** The request's evidence (a finding's, or an approver's statement), as its reader read it. */
  readonly evidence?: Json;
}

/** The ledger as this sweep holds it, and the signed plans it holds by hash. */
export interface RefLedger {
  readonly state: LedgerState;
  readonly entries: readonly DefendEntry[];
  readonly plan: (plan_hash: string) => ResponsePlan | undefined;
}

export interface RefContext {
  readonly now_ms: number;
  readonly build: string;
  readonly roster: Roster;
  readonly limits: Limits;
}

/** The request field a refusal names: closed, a name of the format and never a value. */
export const REFUSAL_FIELDS = Object.freeze(["action", "target", "time_box_s"] as const);
export type RefusalField = (typeof REFUSAL_FIELDS)[number];

/** Why a pod that was found is not offered an isolation, by the hand's own answer (hands/kube.ts). */
export const POD_REFUSALS = Object.freeze({
  HostNetwork: "host_network",
  OtherPoliciesSelecting: "policy_allows_pod",
  OtherPoliciesUnread: "policies_unread",
  OtherPoliciesUndecided: "policy_undecided",
} as const);
export type PodRefusal = (typeof POD_REFUSALS)[keyof typeof POD_REFUSALS];

export type RefAnswer =
  | { readonly ok: true; readonly plan: Obj; readonly ref: Obj }
  | { readonly ok: false; readonly why: RefusalCode | PodRefusal; readonly field?: RefusalField };

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const keyOf = (items: readonly Json[]): string =>
  canon(
    items.map((x) =>
      isObj(x) ? { action: x.action ?? null, target: x.target ?? null, t: x.time_box_s ?? null } : null,
    ),
  );
const boxOf = (items: readonly Obj[]): number => Math.min(...items.map((i) => Number(i.time_box_s ?? 0)));

/** A plan step as a bound item. */
function stepItem(s: Step): Obj {
  return {
    action: s.act,
    target: s.target as unknown as Json,
    time_box_s: s.time_box_s,
    binding: s.binding as unknown as Json,
    info: { prior: {}, inverse_preview: [], blast: {}, caveats: [] },
    effective: s.effective,
  };
}

/** Nothing live: it ran to its box end, or it was undone before. A plan's signing window is not a box end. */
function endedWhy(entries: readonly DefendEntry[], ref: string, now_ms: number): RefusalCode {
  let end = 0;
  for (const e of entries) {
    if (e.act_hash !== ref || typeof e.expires_at !== "string" || e.kind === "plan_accepted") continue;
    end = Math.max(end, parseUtcSeconds(e.expires_at) ?? 0);
  }
  return end > 0 && end > now_ms ? "act_reverted" : "act_ended";
}

/** The answer to one request, or why none. Throws when a signed plan the ref names cannot be read now. */
export function answerRef(ask: RefAsk, led: RefLedger, ctx: RefContext): RefAnswer {
  const ref = ask.act_ref;
  if (ask.intent === "apply" || ref === null) return { ok: false, why: "not_allowed" };
  const intent = ask.intent;
  const taken = led.entries.find((e) => e.kind === "plan_accepted" && e.act_hash === ref);
  const acc = taken === undefined ? led.entries.find((e) => e.act_hash === ref && actBodyOf(e) !== null) : undefined;
  if (taken === undefined && acc === undefined) return { ok: false, why: "bad_ref" };
  let items: Obj[];
  let cls: "standard" | "critical";
  let steps: number[] = [];
  const started = parseUtcSeconds(String((taken ?? acc)?.at));
  if (started === null) return { ok: false, why: "bad_ref" };
  if (taken !== undefined) {
    const env = planEnvelope(led.state, ref, intent);
    if (env === null) return { ok: false, why: endedWhy(led.entries, ref, ctx.now_ms) };
    const plan = led.plan(ref);
    if (plan === undefined) throw new RangeError("the signed plan is not readable now");
    const live = plan.steps.filter((s) => env.items.includes(s.n));
    const pick = live.reduce<Step | undefined>(
      (a, s) => (a === undefined || s.time_box_s > a.time_box_s ? s : a),
      undefined,
    );
    if (pick === undefined) return { ok: false, why: "bad_ref" };
    items = [stepItem(pick)];
    cls = env.class;
    steps = [...env.items];
  } else {
    const body = actBodyOf(acc as DefendEntry) as Obj;
    if (body.intent !== "apply" || !isObj(body.plan) || !Array.isArray(body.plan.items))
      return { ok: false, why: "bad_ref" };
    if (![...led.state.active.values()].some((a) => a.act12 === ref.slice(0, 12)))
      return { ok: false, why: endedWhy(led.entries, ref, ctx.now_ms) };
    items = body.plan.items.filter(isObj);
    cls = intent === "revert" || body.class === "critical" ? "critical" : "standard";
  }
  if (intent === "revert") cls = "critical";
  if (keyOf(ask.items) !== keyOf(items)) return { ok: false, why: "plan_mismatch" };
  if (intent === "renew" && !renewalWithin(started, ctx.now_ms + boxOf(items) * 1000, ctx.limits))
    return { ok: false, why: "renewal_cap" };
  const critical = cls === "critical";
  const k = census(ctx.roster.keepers, null, floorFor("critical", ctx.roster.read));
  const plan: Obj = {
    v: 1,
    plan_id: ask.id,
    request_sha256: ask.request_sha256,
    at: formatUtcSeconds(Math.floor(ctx.now_ms / 1000) * 1000),
    verifier_build: ctx.build,
    intent,
    evidence_check: "keeper_statement",
    class: cls,
    quorum: critical ? Math.min(2, Math.max(1, k)) : 1,
    terminal_required: critical && ctx.roster.read("assurance.second_path") === "terminal",
    items,
  };
  try {
    readPlanResult(plan);
  } catch {
    return { ok: false, why: "not_allowed" };
  }
  const record: Obj = {
    v: 1,
    kind: "defend.plan_ref",
    plan_id: ask.id,
    request_sha256: ask.request_sha256,
    intent,
    act_ref: ref,
    class: cls,
    steps,
  };
  return { ok: true, plan, ref: record };
}

/** What the plan step read live of one requested item: its pinned target and observation, or why it has none. */
export type SeenItem =
  | { readonly ok: true; readonly target: DefendTarget; readonly observed: Observed }
  | {
      readonly ok: false;
      readonly why:
        | "class_disabled"
        | import("./actions/ipset.js").AddressRefusal
        | "unobservable"
        | "out_of_scope"
        | "gone"
        | PodRefusal
        | Extract<RefusalCode, `listener_${string}`>;
    };

export interface ApplyContext extends RefContext {
  readonly install?: string;
  /** The signed `defend.settings` facts that raise a class. */
  readonly addresses?: Parameters<typeof buildPlan>[0]["addresses"];
  readonly signed: SignedClassFacts;
  /** IAM unique ids no act may touch (the signed protected list). */
  readonly protected_ids: ReadonlySet<string>;
}

const no = (why: RefusalCode | PodRefusal, field?: RefusalField): RefAnswer =>
  field === undefined ? { ok: false, why } : { ok: false, why, field };

/** Resolve hosting exclusions before assuming a session or reading any target. */
export function unavailableAction(ask: RefAsk, setting: string | undefined) {
  const { hosting } = installHosting(setting);
  return DEFEND_ACTIONS.find(
    (a) => !offeredOn(a.id, hosting) && ask.items.some((raw) => isObj(raw) && raw.action === a.id),
  );
}

/** The checks that read nothing, made before any live read: each item's action is built and fits its target and box. */
export function applyMisfit(ask: RefAsk): RefAnswer | null {
  if (ask.intent !== "apply" || ask.act_ref !== null) return no("not_allowed");
  const tested =
    isObj(ask.evidence) &&
    ask.evidence.kind === "keeper_statement" &&
    ask.evidence.statement === LISTENER_CLIENT_STATEMENT;
  for (const raw of ask.items) {
    const x = isObj(raw) ? raw : {};
    const action = DEFEND_ACTIONS.find((a) => a.id === x.action);
    if (
      action === undefined ||
      !OFFERED_ACTS.has(action.id) ||
      (action.id === LISTENER_POLICY_ACTION && (ask.items.length !== 1 || !tested))
    )
      return no("not_allowed", "action");
    const bad = misfit(
      action,
      x.target as unknown as DefendTarget,
      typeof x.time_box_s === "number" ? x.time_box_s : 0,
    );
    if (bad !== null) return no("not_allowed", bad);
  }
  return null;
}

/**
 * A one-action request's answer: each item's action is one a hand executes and fits its target and box, its target
 * was pinned and observed live and is not protected; the plan builder binds them under the frozen class (no inventory
 * is read, so every inventory raise holds). The class is critical when any item's is.
 */
export function answerApply(ask: RefAsk, seen: readonly SeenItem[], led: RefLedger, ctx: ApplyContext): RefAnswer {
  const early = applyMisfit(ask);
  if (early !== null) return early;
  const evidence = isObj(ask.evidence) ? ask.evidence : {};
  const live = new Set([...led.state.active.values()].map((a) => a.act12)).size;
  const items: PlanItemInput[] = [];
  for (const [i, raw] of ask.items.entries()) {
    const x = isObj(raw) ? raw : {};
    const action = DEFEND_ACTIONS.find((a) => a.id === x.action);
    if (action === undefined) return no("not_allowed", "action");
    const box = typeof x.time_box_s === "number" ? x.time_box_s : 0;
    const s = seen[i];
    if (s === undefined || !s.ok) {
      if (s?.why === "gone") return no("target_identity_changed", "target");
      if (s?.why === "out_of_scope") return no("not_allowed", "target");
      return s === undefined || s.why === "unobservable" ? no("not_allowed", "action") : no(s.why, "target");
    }
    if (identityProtected(s.target, ctx.protected_ids)) return no("protected_target", "target");
    const cls = frozenClass({
      action,
      target: s.target,
      evidence,
      signed: ctx.signed,
      inventory: null,
      live_after: live + 1,
      max_live: ctx.limits.live_acts,
    });
    items.push({ action, target: s.target, time_box_s: box, observed: s.observed, cls });
  }
  const built = buildPlan({
    install: ctx.install ?? "",
    plan_id: ask.id,
    request_sha256: ask.request_sha256,
    at: formatUtcSeconds(Math.floor(ctx.now_ms / 1000) * 1000),
    verifier_build: ctx.build,
    intent: "apply",
    // Named, not linked to its run here: no inventory is read, so the class keeps every raise an inventory could lift.
    evidence_check: items[0]?.action.id === LISTENER_POLICY_ACTION ? "keeper_statement" : "finding_named",
    census: Math.max(1, census(ctx.roster.keepers, null, floorFor("critical", ctx.roster.read))),
    second_path: ctx.roster.read("assurance.second_path") === "terminal" ? "terminal" : "mail",
    items,
    ...(ctx.addresses && { addresses: ctx.addresses }),
  });
  if (!built.ok) return no(built.why);
  try {
    readPlanResult(built.plan);
  } catch {
    return no("not_allowed");
  }
  const record: Obj = {
    v: 1,
    kind: "defend.plan_ref",
    plan_id: ask.id,
    request_sha256: ask.request_sha256,
    intent: "apply",
    act_ref: null,
    class: built.plan.class ?? "critical",
    steps: [],
  };
  return { ok: true, plan: built.plan, ref: record };
}

/** How long after an answer an act may be signed from it: one critical act's span. */
export const REF_ANSWER_LIFE_S = MAX_SPAN_S.critical;

export function refAnswerStale(at: Json | undefined, created_ms: number): boolean {
  const t = typeof at === "string" ? parseUtcSeconds(at) : null;
  return t === null || created_ms - t > REF_ANSWER_LIFE_S * 1000;
}

/**
 * Null when a signed act embeds the verifier's answer byte for byte, for its ref (none for a new act), intent and
 * class, inside the answer's life, with no new step. A new act is held to it too: the items, targets, bindings and
 * class are the plan builder's, never the console's.
 */
export function refBinding(
  body: Obj,
  stored: { readonly plan: string | null; readonly ref: string | null },
  liveSteps: readonly number[] | null,
): RefusalCode | null {
  if (!isObj(body.plan) || stored.plan === null || stored.ref === null) return "plan_unknown";
  if (stored.plan !== canon(body.plan)) return "plan_unknown";
  const created = typeof body.created === "string" ? parseUtcSeconds(body.created) : null;
  if (created === null || refAnswerStale(body.plan.at, created)) return "plan_unknown";
  let r: unknown;
  try {
    r = parseUnknown(stored.ref);
  } catch {
    return "plan_unknown";
  }
  const rec = r as { kind?: unknown; act_ref?: unknown; intent?: unknown; class?: unknown; steps?: unknown };
  if (rec.kind !== "defend.plan_ref" || (rec.act_ref ?? null) !== (body.act_ref ?? null)) return "plan_unknown";
  if (rec.intent !== body.intent || rec.class !== body.plan.class || !Array.isArray(rec.steps)) return "plan_unknown";
  const held = new Set(rec.steps);
  if (liveSteps !== null && !liveSteps.every((n) => held.has(n))) return "bad_ref";
  return null;
}
