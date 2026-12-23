// Never stale (items 1 and 3): the verifier-plan function's work.
//
// - **Rebuild on view, and for the top three.** A plan expires at most 15 minutes after it was built. When a keeper
//   opens the case, the plan or a notice (the console files an ask: a plan request), and in the background for
//   the three highest-ranked open cases whose version changed, the wake refreshes an expired unsigned plan.
//   It runs on `wardensec-defend-plan` (wardensec-defend.yaml PlanFunction), a function of its own
//   with its own concurrency, so a rebuild never delays `wardensec-defend` (verifier-act), which executes signed plans:
//   nothing here is a sweep step and the act function imports none of it (rebuild.test.ts holds both).
// - **The current plan.** The first pointer and each later one are write-once. The newest complete pointer wins.
// - **The remainder.** As soon as a signed plan is terminal and the case grew by actors no step served, the remainder
//   plan is built automatically; the terminal notice offers it (terminal.ts). Building never needs a signature;
//   executing always does.
// - **Differences.** A signature that arrives for a plan that expired seconds earlier is not applied; the console shows
//   "This plan expired ‹n› s ago. Here is the same response rebuilt now: ‹differences›" from `planDifferences`, and one
//   touch signs the new plan.
//
// Every value here is an id, a time or a closed code; the builder (judge/response-plan.ts) makes every word.

import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { ResponsePlan } from "./records.js";

/** The background rebuild covers this many of the highest-ranked open cases. */
export const REBUILD_TOP = 3;
/** One wake stops starting rebuilds after this long (the function's timeout is 60 s). */
export const PLAN_WAKE_BUDGET_MS = 45_000;
/** At most this many rebuilds per wake, so a flood of views cannot hold the function. */
export const MAX_REBUILDS_PER_WAKE = 20;

const HEX64 = /^[0-9a-f]{64}$/;
export const CURRENT_PLAN_ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

/** The pointer to a case's newest plan, relative to the install's root. */
export function currentPlanKey(case_id: string): string {
  if (!HEX64.test(case_id)) throw new RangeError("not a case id");
  return `defend/plans/current/${case_id}.json`;
}

export function currentPlanBytes(case_id: string, plan_id: string): Buffer {
  if (!HEX64.test(case_id) || !CURRENT_PLAN_ID.test(plan_id)) throw new RangeError("not a case id and a plan id");
  return Buffer.from(canon({ v: 1, case_id, plan_id } as Json), "utf8");
}

/** The plan id a pointer names for this case, or null for anything off its shape. */
export function readCurrentPlan(case_id: string, body: Uint8Array | null): string | null {
  if (body === null) return null;
  const p = parseCanonical(Buffer.from(body).toString("utf8"));
  if (!p.ok) return null;
  const o = p.value as Record<string, unknown> | null;
  if (o === null || typeof o !== "object" || Array.isArray(o)) return null;
  if (Object.keys(o).sort().join(",") !== "case_id,plan_id,v" || o.v !== 1 || o.case_id !== case_id) return null;
  return typeof o.plan_id === "string" && CURRENT_PLAN_ID.test(o.plan_id) ? o.plan_id : null;
}

/** The bucket forbids overwriting any plan key. Commit later answers in creation order, after all parts landed. */
export function nextPointer(plan: ResponsePlan, prior: string | null): string {
  const stamp = plan.created.replace(/[-:TZ]/g, "");
  return `defend/plans/current/${plan.case_id}/${stamp}-${plan.plan_id}${prior ? `-${prior}` : ""}.json`;
}

// Carry the original exclusion through an unsigned remainder's own expiry.
const POINTER =
  /^defend\/plans\/current\/([a-f0-9]{64})(?:\/[0-9]{14}-[0-9A-HJKMNP-TV-Z]{26}(?:-([0-9A-HJKMNP-TV-Z]{26}))?)?\.json$/;
export const priorOf = (key: string) => POINTER.exec(key)?.[2] ?? null;

/** Only the requested case's complete listing can select a pointer. S3 orders keys by creation time then id. */
export function latestPointer(caseId: string, keys: readonly string[]): string | null {
  if (keys.some((key) => POINTER.exec(key)?.[1] !== caseId)) return null;
  return keys.at(-1) ?? currentPlanKey(caseId);
}

/** An open case as the wake sees it: its rank (0 is the highest) and its current plan. */
export interface OpenCase {
  readonly case_id: string;
  readonly rank: number;
  readonly current: { readonly changed: boolean; readonly expires_at: string; readonly signed: boolean } | null;
}

/** Whether a case's current plan expired before anyone signed it: the one thing a rebuild replaces. */
export function staleUnsigned(c: OpenCase, now: number): boolean {
  return c.current !== null && !c.current.signed && now >= Date.parse(c.current.expires_at);
}

/** The cases to rebuild, in order: the ones keepers opened (as asked), then the top three by rank. Each once. */
export function rebuildQueue(cases: readonly OpenCase[], viewed: readonly string[], now: number): string[] {
  const byId = new Map(cases.map((c) => [c.case_id, c]));
  const out: string[] = [];
  const take = (id: string): void => {
    const c = byId.get(id);
    if (c !== undefined && staleUnsigned(c, now) && !out.includes(id)) out.push(id);
  };
  for (const id of viewed) take(id);
  const top = [...cases].sort((a, b) => a.rank - b.rank || (a.case_id < b.case_id ? -1 : 1)).slice(0, REBUILD_TOP);
  for (const c of top) if (c.current?.changed) take(c.case_id);
  return out.slice(0, MAX_REBUILDS_PER_WAKE);
}

/** A signed plan at its terminal state whose case may have grown since. */
export interface TerminalPlan {
  readonly plan: ResponsePlan;
  readonly plan_hash: string;
  /** The actors of the case's newest version. */
  readonly case_actors: readonly string[];
  /** A remainder plan already built for it. */
  readonly remainder_built: boolean;
}

/** The actors of the case's newest version that no step of the plan serves: what the remainder contains. */
export function grownActors(plan: ResponsePlan, case_actors: readonly string[]): string[] {
  const served = new Set(plan.steps.flatMap((s) => s.actor_ids as readonly string[]));
  return [...new Set(case_actors)].filter((a) => !served.has(a)).sort();
}

export interface PlanWakePorts {
  /** The open cases, ranked, each with its current plan. */
  openCases(): Promise<readonly OpenCase[]>;
  /** The cases a keeper opened (the case, its plan or a notice) since the last wake: the console's asks. */
  viewed(): Promise<readonly string[]>;
  /** Builds a plan for the case from its newest version and publishes a new pointer; the new plan id. */
  build(case_id: string, remainder_of: string | null): Promise<string | null>;
  /** Signed plans that reached their terminal state and have no remainder built yet. */
  terminalPlans(): Promise<readonly TerminalPlan[]>;
}

export interface PlanWakeReport {
  readonly rebuilt: readonly string[];
  readonly remainders: readonly string[];
  /** Cases left for the next wake because the budget ran out. */
  readonly left: number;
}

/**
 * One wake of verifier-plan: rebuild the stale unsigned plans keepers asked about and the top three, then build the
 * remainder of every terminal plan whose case grew. A port that throws skips that piece, never the wake.
 */
export async function planWake(ports: PlanWakePorts, now: () => number): Promise<PlanWakeReport> {
  const deadline = now() + PLAN_WAKE_BUDGET_MS;
  const rebuilt: string[] = [];
  const remainders: string[] = [];
  const cases = await ports.openCases().catch(() => []);
  const viewed = await ports.viewed().catch(() => []);
  let left = 0;
  let started = 0;
  const build = async (id: string, prior: string | null) => {
    if (now() >= deadline || started >= MAX_REBUILDS_PER_WAKE) {
      left++;
      return;
    }
    started++;
    const plan = await ports.build(id, prior).catch(() => null);
    if (plan !== null) {
      if (prior === null) rebuilt.push(id);
      else remainders.push(plan);
    }
  };
  for (const id of rebuildQueue(cases, viewed, now())) await build(id, null);
  for (const t of await ports.terminalPlans().catch(() => [])) {
    if (!t.remainder_built && grownActors(t.plan, t.case_actors).length) await build(t.plan.case_id, t.plan.plan_id);
  }
  return Object.freeze({ rebuilt: Object.freeze(rebuilt), remainders: Object.freeze(remainders), left });
}
