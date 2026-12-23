// Test builders for the response-plan builder (judge/response-plan.ts): an input whose every candidate target was
// observed, every cited event indexed, defaults for the rest.

import type { CaseForDefend } from "../../defend/case-input.js";
import { actorTable, BUILT_ACTS } from "../judge/actor-acts.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import { identityOf } from "../judge/plan.js";
import { buildProtectedSet } from "../judge/protect.js";
import {
  type BuildOutcome,
  buildResponsePlan,
  type EventStanding,
  observationKey,
  type ResponsePlanInput,
  type StepObservation,
} from "../judge/response-plan.js";
import { type SecureEdge, secureEdges } from "../judge/secure-edges.js";
import type { DefendTarget } from "../parse.js";
import type { PlanActionId, ResponsePlan } from "../plan/records.js";
import { inventory, RANGES, T1 } from "./case-input.js";

export const NOW = "2026-10-20T10:25:00Z";

export function observation(target: DefendTarget): StepObservation {
  const instance = target.cloud === "aws" && target.type === "ec2.instance";
  return {
    observed: {
      identity: identityOf(target),
      ...(instance ? { vpc_id: "vpc-0123abcd" } : {}),
      prior: {},
      blast: {},
      caveats: [],
      partial: false,
    },
    dry_run: { method: "live_reread", outcome: "would_succeed", at: T1 },
  };
}

/** Every act and target the actor table and the edges could ask for, observed. */
export function observeAll(
  c: CaseForDefend,
  edges: readonly SecureEdge[],
  base: Pick<ResponsePlanInput, "inventory" | "available" | "block_sets" | "addresses">,
): Map<string, StepObservation> {
  const out = new Map<string, StepObservation>();
  const put = (act: PlanActionId, t: DefendTarget): void => {
    out.set(observationKey(act, t), observation(t));
  };
  for (const r of actorTable(c, { ...base, podObserved: () => true })) for (const a of r.acts) put(a.act, a.target);
  for (const s of secureEdges(edges, base.available).steps) put(s.act, s.target);
  return out;
}

/** Every event the case and its edges cite, indexed. */
export function indexAll(c: CaseForDefend, edges: readonly SecureEdge[]): Map<string, EventStanding> {
  const out = new Map<string, EventStanding>();
  for (const a of c.actors) for (const e of a.because.events) out.set(e.event_id, "indexed");
  for (const g of edges) for (const e of g.because.events) out.set(e.event_id, "indexed");
  return out;
}

const NO_PROTECTED = buildProtectedSet({
  wardensec: [],
  deploy: [],
  installer: [],
  customer: [],
  breakglass: [],
  deploy_assumers: [],
  instances: [],
  buckets: [],
  k8s_uids: [],
});

export const PLAN_INSTALL_ID = "abcdefgh";

export function planInput(c: CaseForDefend, o: Partial<ResponsePlanInput> = {}): ResponsePlanInput {
  const edges = o.edges ?? [];
  const base = {
    inventory: o.inventory ?? inventory(),
    available: o.available ?? BUILT_ACTS,
    block_sets: o.block_sets ?? { v4: null, v6: null },
    addresses: o.addresses ?? RANGES,
  };
  return {
    plan_id: "01J00000000000000000000000",
    instance_id: o.instance_id ?? PLAN_INSTALL_ID,
    hub_account_id: "999988887777",
    verifier_build: "e".repeat(64),
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    drill: false,
    now: NOW,
    case: c,
    edges,
    ...base,
    observations: o.observations ?? observeAll(c, edges, base),
    limits: o.limits ?? DEFAULT_LIMITS,
    signed: o.signed ?? { crown_jewel_accounts: [], raise_class: [] },
    protected: o.protected ?? NO_PROTECTED,
    admins: o.admins ?? new Map(),
    events: o.events ?? indexAll(c, edges),
    ...(o.only === undefined ? {} : { only: o.only }),
  };
}

export function built(o: BuildOutcome): ResponsePlan {
  if (!o.ok) throw new Error(`no plan: ${o.why}${o.cap === undefined ? "" : ` ${o.cap}`}`);
  return o.plan;
}

export function build(c: CaseForDefend, o: Partial<ResponsePlanInput> = {}): ResponsePlan {
  return built(buildResponsePlan(planInput(c, o)));
}
