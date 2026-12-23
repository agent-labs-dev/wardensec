// A plan that partly fails, and a fence on a node role.

import type { DefendActor } from "../../defend/case-input.js";
import { planOutcomeWords, type StepEnd } from "../../defend/plan-outcome-words.js";
import { planWords } from "../../defend/plan-words.js";
import type { PlanStepOutcome, PlanStepWhy } from "../../verifier/parse.js";
import {
  actor,
  caseOf,
  eventId,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "../../verifier/testing/case-input.js";
import { ACCOUNT, ActWorld, type DefendPlanScenario, stepOutcomes } from "../defend-plan.js";
import { CALL_MS, signAndJudge } from "./defend-plan-swarm.js";

export interface PartialResult {
  readonly tranche: string;
  readonly outcomes: Readonly<Record<number, string>>;
  readonly failed_step_left_in_place: boolean;
  readonly contained_steps_in_place: boolean;
  readonly words: readonly string[];
  readonly node: {
    readonly act: string;
    readonly class: string;
    readonly tranche: string;
    readonly in_now: boolean;
    readonly words: readonly string[];
  };
}

const cite = (n: number): Pick<DefendActor, "because"> => ({
  because: {
    statement_ids: [`s/p${n}` as DefendActor["because"]["statement_ids"][number]],
    events: [{ account: ACCOUNT, region: "us-east-1", event_id: eventId(700 + n) }],
  },
});
const CREATED = { facts: { created_by: "a/k0" as never, created_at: "2026-10-20T10:05:00Z" } };

export const DEFEND_PLAN_PARTIAL: DefendPlanScenario<PartialResult> = {
  id: "defend-plan-partial",
  name: "One step refused by AWS, and a session cutoff on a node role",
  what: "A waiting step ends partial and says which step is not in place; the node role's session cutoff is critical and held",
  async run() {
    const node = roleTarget("eks-nodes");
    const c = caseOf([
      actor(
        "k0",
        "access_key",
        { kind: "iam.access_key", target: keyTarget("mallory", "k0") },
        { role_in_case: "origin", ...cite(1) },
      ),
      actor("ua", "principal", { kind: "iam.user", target: userTarget("ua") }, { ...CREATED, ...cite(2) }),
      actor("ub", "principal", { kind: "iam.user", target: userTarget("ub") }, { ...CREATED, ...cite(3) }),
      actor("ops", "principal", { kind: "iam.role", target: roleTarget("ops") }, cite(4)),
      actor("nodes", "principal", { kind: "iam.role", target: node }, cite(5)),
    ]);
    const inv = inventory({
      users: Object.fromEntries(["mallory", "ua", "ub"].map((u) => [String(userTarget(u).unique_id), PLAIN_USER])),
      roles: {
        [String(roleTarget("ops").unique_id)]: NO_CONSUMERS,
        [String(node.unique_id)]: { consumers: ["instance_profile"], refresh_h: 6, outside_use: null },
      },
    });
    const { plan, hash, decision } = await signAndJudge(c, inv);

    // AWS refuses the quarantine of the second user.
    const ub = plan.steps.find((s) => s.actor_ids.includes("a/ub"));
    if (ub === undefined) throw new Error("no step for ub");
    const world = new ActWorld(CALL_MS);
    for (const f of ub.binding.forward) world.errors.set(`${ub.n}/${String((f as { op: string }).op)}`, "AccessDenied");
    const { report, entries } = await world.execute(plan, hash, decision.now_steps, decision.apply_ms);
    const ends = stepOutcomes(entries);
    const stepEnds: StepEnd[] = decision.now_steps.map((n) => {
      const e = ends.get(n);
      const step = plan.steps[n - 1];
      if (e === undefined || step === undefined) throw new Error(`step ${n} has no outcome`);
      return {
        n,
        act: step.act,
        outcome: e.outcome as PlanStepOutcome,
        ...(e.why === undefined ? {} : { why: e.why as PlanStepWhy }),
        ...(typeof e.code === "string" ? { code: e.code } : {}),
      };
    });
    const nodeStep = plan.steps.find((s) => s.actor_ids.includes("a/nodes") && s.act === "aws.iam.role.fence");
    const words = planWords(plan);
    return {
      tranche: report.state,
      outcomes: Object.fromEntries(stepEnds.map((s) => [s.n, s.outcome])),
      failed_step_left_in_place: !world.stepOff(ub.n),
      contained_steps_in_place: stepEnds.filter((s) => s.outcome === "applied").every((s) => world.stepOn(s.n)),
      words: report.state === "running" ? [] : planOutcomeWords(report.state, stepEnds),
      node: {
        act: nodeStep?.act ?? "",
        class: nodeStep?.class ?? "",
        tranche: nodeStep?.tranche ?? "",
        in_now: decision.now_steps.includes(nodeStep?.n ?? -1),
        words: words.filter((l) => l.startsWith(`(${nodeStep?.n})`)),
      },
    };
  },
};
