import { preferredRoute } from "../../model/bedrock-serving.js";
import type { ModelsLock } from "../../model/config.js";
import { renderBoundary } from "../boundary.js";
import { escapes } from "../escapes.js";
import { ADMIN } from "../policy-eval.js";
import { arenaOf, type ProofRequest } from "../run-plan.js";
import type { ModelPriceTable } from "../runner/meter.js";
import { AGENTS_PER_GOAL, TURNS_PER_AGENT } from "../runner/swarm.js";
import { renderFootholdSession } from "../session.js";
import type { Pack } from "../types.js";
import type { MeasureBasis } from "./measure.js";

// What preflight is told rather than reads (measure.ts MeasureBasis), built from the request and the release alone: the
// price table, the attacker model models.lock allows, the swarm's size, the boundary the run would carry rendered from
// the request, and the escape questions IAM's simulator must answer for it as the evaluator does. Nothing here asks
// AWS anything, and the questions are asked of the run's own boundary, never of a real policy.

/** Free-play goals the pack runs: the swarm is `AGENTS_PER_GOAL` agents on each. */
export const freeGoals = (pack: Pack): number => pack.scenarios.filter((s) => s.track === "free").length;

export function measureBasis(
  r: ProofRequest,
  o: {
    readonly lock: ModelsLock;
    readonly prices: ModelPriceTable;
    readonly pack: Pack;
    readonly canary_image: MeasureBasis["canary_image"];
  },
): MeasureBasis {
  const attacker = o.lock.roles.attacker;
  const first = attacker?.allow[0];
  if (attacker === undefined || first === undefined)
    throw new Error("models.lock has no attacker class; the swarm cannot run");
  // The base model: what its price row and its account access are read by, whichever profile a run then calls it through.
  const model = { id: first, max_in: attacker.max_in, max_out: attacker.max_out };
  if (o.prices.models[model.id] === undefined) throw new Error(`${model.id} has no price row`);
  // The call the executor will make from the hub's Region: its profile there, never a global one (executor-main.ts).
  const route = preferredRoute(o.lock.serving, first, r.home_region, false);
  const goals = freeGoals(o.pack);
  if (goals === 0) throw new Error("the catalog has no free-play goal");
  const arena = arenaOf(r);
  const start = Date.parse(r.not_before);
  const end = Date.parse(r.expires);
  const at = new Date(start + Math.floor((end - start) / 2)).toISOString().replace(/\.\d{3}Z$/, "Z");
  const account = r.scope.accounts[0];
  if (account === undefined) throw new Error("the request names no account");
  // An OU path inside the request's own paths when it has any; else one inside the organisation (the whole-org scope
  // checks the organisation id alone).
  const accountPath = r.org_paths[0] ?? `${r.org_id}/r-0000/ou-0000-00000000/`;
  const scope = { ...arena, account, accountPath, at };
  return {
    prices: o.prices,
    model,
    route,
    agents: goals * AGENTS_PER_GOAL,
    turns: TURNS_PER_AGENT,
    boundary: {
      docs: {
        identity: [ADMIN],
        boundary: renderBoundary(arena),
        session: renderFootholdSession(arena, arena.window),
      },
      escapes: escapes(scope),
    },
    canary_image: o.canary_image,
  };
}
