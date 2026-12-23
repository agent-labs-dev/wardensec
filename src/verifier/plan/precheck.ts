// The apply-time check: immediately before a step's first write, the verifier decides whether it runs, from reads the
// attacker cannot steer, in this order:
//
//   1. identity: the target read live now (observe mode). Gone is `target_gone`; another identity under the same name
//      is `target_changed` when someone outside the case recreated it, and attacker churn (`identity_recreated`, the
//      step runs) when a case actor did or nobody can say yet. A target an actor created recently that reads as
//      gone is re-read within the step's retry budget first: a just-created identity may not be visible yet.
//   2. protection, from signed sets only (break-glass, protected roles, Warden's own ids, the deploy-assumer set
//      snapshotted at genesis and re-snapshotted by signed change): a set that changed since signing and now protects
//      the target is `protected_now`, with the set as its reason. A live reading never protects (churn.ts).
//   3. class, as of the case's T0 (now tranche only): a principal outside the case that made the step critical after
//      T0 is `class_rose`, with the class fact as its reason; the step moves to the held tranche and runs only with
//      that tranche's confirmation. Attacker churn never raises a class (churn.ts attributes; this file asks the port).
//   4. `already`: every bound forward call's effect reads, by the hand's own exact read (iam-fence's byte-equal
//      document, a key's `Inactive` status, the hold tag naming this plan), as in place. Nothing is written, so there is
//      nothing to undo. A read that fails or answers "none" for any call is not `already`: the step runs, and each call
//      the hands find in place answers `already` on its own.
//
// What a case actor changed after T0, or nobody can attribute yet, is the step's churn: it runs (or is `already`) and
// the churn travels with its outcome for PLAN_ATTACKER_CHURN and the keeper's page.
//
// A read that throws (after the transient retries) decides nothing: the step waits for a later sweep. Binding equality
// (AM2-B 1.2) still decides whether the signature covers the step; attacker-churned prior state never forces a re-sign.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { PlanClassRoseWhy, PlanProtectedWhy } from "../parse.js";
import type { CallDraft, Hands } from "../reconcile.js";
import type { ChurnChange, Recreation } from "./churn.js";
import type { Step } from "./records.js";
import { RECENT_CREATE_MS, type StepRetry } from "./retry.js";

type Obj = { readonly [key: string]: Json };

/** The reads the check makes. Each may throw; a throw is never read as an answer. */
export interface PrecheckPorts {
  /** The step's target identity read live now (observe mode), as the binding records it; null when it is gone. */
  identity(plan_hash: string, step: Step): Promise<string | null>;
  /** The signed set that now protects the target and did not when the plan was signed; null when none does. */
  protectedNow(plan_hash: string, step: Step): Promise<PlanProtectedWhy | null>;
  /** The class fact a principal outside the case changed after T0 that makes the step critical; null when none. */
  classRose(plan_hash: string, step: Step): Promise<PlanClassRoseWhy | null>;
  /**
   * Who recreated the live identity that is not the signed one. Absent, every recreation is `target_changed`.
   */
  recreatedBy?(plan_hash: string, step: Step, identity: string): Promise<Recreation>;
  /** What a case actor changed after T0, or nobody can attribute yet; never a reason to stop. */
  churn?(plan_hash: string, step: Step): Promise<readonly ChurnChange[]>;
}

export type Precheck =
  | { readonly go: true; readonly churn: readonly ChurnChange[] }
  | { readonly go: false; readonly outcome: "already"; readonly churn: readonly ChurnChange[] }
  | { readonly go: false; readonly outcome: "target_gone" | "target_changed" }
  | { readonly go: false; readonly outcome: "protected_now"; readonly why: PlanProtectedWhy }
  | { readonly go: false; readonly outcome: "class_rose"; readonly why: PlanClassRoseWhy }
  /** A read failed: decide nothing now. */
  | { readonly go: false; readonly outcome: null };

/** Whether an actor created the step's target recently enough that it may not be visible yet. */
export function createdRecently(step: Step, now: number): boolean {
  const at = step.facts.created?.at;
  if (at === undefined) return false;
  const t = Date.parse(at);
  return Number.isFinite(t) && now - t < RECENT_CREATE_MS;
}

/** The step's bound forward calls as the hands draft them (item = n, step = i). */
export function forwardDrafts(step: Step): CallDraft[] {
  return (step.binding.forward as readonly Obj[]).map((f) => ({
    item: step.n,
    step: f.i as number,
    op: String(f.op),
    account: String(f.account),
    region: String(f.region),
    resource_arn: String(f.resource_arn),
    params: (f.params ?? {}) as Obj,
  }));
}

/** True only when every forward call's effect reads as exactly in place. Any failed read is "not already". */
export async function alreadyInPlace(hands: Hands, plan_hash: string, step: Step): Promise<boolean> {
  const drafts = forwardDrafts(step);
  if (drafts.length === 0) return false;
  for (const d of drafts) {
    try {
      const prior = await hands.prior(plan_hash, d);
      const call = (prior === undefined ? d : { ...d, recorded_prior: prior }) as unknown as Obj;
      if ((await hands.observe(plan_hash, call)) !== "effect") return false;
    } catch {
      return false;
    }
  }
  return true;
}

export interface PrecheckInput {
  readonly plan_hash: string;
  readonly step: Step;
  /** The class check is the now tranche's: the held tranche is itself the confirmation. */
  readonly tranche: "now" | "held";
  readonly ports: PrecheckPorts;
  /** The step's hands, already wrapped by the step's retry (retry.ts `retryingHands`). */
  readonly hands: Hands;
  readonly retry: StepRetry;
  readonly now: () => number;
}

const UNREAD: Precheck = Object.freeze({ go: false, outcome: null });

/** The apply-time decision for one step, from the four checks in order. */
export async function precheck(x: PrecheckInput): Promise<Precheck> {
  const { plan_hash, step, ports, retry } = x;
  let identity: string | null;
  try {
    identity = await retry.read(() => ports.identity(plan_hash, step));
    for (let attempt = 0; identity === null && createdRecently(step, x.now()); attempt++) {
      if (!(await retry.pause(attempt))) break;
      identity = await retry.read(() => ports.identity(plan_hash, step));
    }
  } catch {
    return UNREAD;
  }
  if (identity === null) return { go: false, outcome: "target_gone" };
  const churn: ChurnChange[] = [];
  if (identity !== step.binding.target_identity) {
    if (ports.recreatedBy === undefined) return { go: false, outcome: "target_changed" };
    const live = identity;
    const read = ports.recreatedBy;
    let r: Recreation;
    try {
      r = await retry.read(() => read(plan_hash, step, live));
    } catch {
      return UNREAD;
    }
    if (r.by === "outside") return { go: false, outcome: "target_changed" };
    churn.push({ what: "identity_recreated", by: r.by, at_ms: r.at_ms, event: r.event });
  }

  let prot: PlanProtectedWhy | null;
  try {
    prot = await retry.read(() => ports.protectedNow(plan_hash, step));
  } catch {
    return UNREAD;
  }
  if (prot !== null) return { go: false, outcome: "protected_now", why: prot };

  if (x.tranche === "now" && step.class !== "critical") {
    let rose: PlanClassRoseWhy | null;
    try {
      rose = await retry.read(() => ports.classRose(plan_hash, step));
    } catch {
      return UNREAD;
    }
    if (rose !== null) return { go: false, outcome: "class_rose", why: rose };
  }

  if (ports.churn !== undefined) {
    const read = ports.churn;
    try {
      churn.push(...(await retry.read(() => read(plan_hash, step))));
    } catch {
      return UNREAD;
    }
  }
  const changes = Object.freeze(churn);
  if (await alreadyInPlace(x.hands, plan_hash, step)) return { go: false, outcome: "already", churn: changes };
  return { go: true, churn: changes };
}
