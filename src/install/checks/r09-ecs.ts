import { fixOf, needsOf, type RowDeps, readExecutedStack, rowResult } from "../context.js";
import { STACK_NAMES } from "../contract.js";
import { ECS_R9 } from "../ecs-copy.js";
import { ECS_CLUSTER, guarded, stackPhase } from "../ecs-ready.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R9 on Fargate: the network stack is complete and the cluster it made is ACTIVE.

export function r09Ecs(deps: RowDeps): InstallCheck {
  return { id: "R9", needs: needsOf("R9"), phase: 1, run: (ctx) => checkEcsCluster(deps, ctx) };
}

async function checkEcsCluster(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const stackName = STACK_NAMES.runtime;
  const row = (status: "problem" | "needs_you" | "waiting", summary: string, fix: string): CheckResult =>
    rowResult(ctx, "R9", status, summary, [], fixOf(fix));
  if (deps.ecs === undefined) return row("waiting", ECS_R9.notReadHere, ECS_R9.notReadHereFix);
  const stack = await readExecutedStack(ctx.aws, stackName);
  if (stack === null) return row("needs_you", ECS_R9.noStack(stackName), ECS_R9.noStackFix);
  const standsAsBefore = stack.status === "UPDATE_ROLLBACK_COMPLETE" && deps.putBack?.(stack.id) === true;
  const phase = standsAsBefore ? "ready" : stackPhase(stack.status);
  if (phase === "building") return row("waiting", ECS_R9.building(stackName, stack.status), ECS_R9.buildingFix);
  if (phase === "broken") return row("problem", ECS_R9.broken(stackName, stack.status), ECS_R9.brokenFix(stackName));
  const cluster = stack.outputs.ClusterName ?? "";
  if (cluster === "" || cluster !== ECS_CLUSTER) {
    return row("problem", ECS_R9.noOutput(stackName, "ClusterName"), ECS_R9.noClusterFix(stackName));
  }
  const reads = deps.ecs;
  const read = await guarded(() => reads.describeCluster(cluster));
  if (!read.read) return row("waiting", ECS_R9.unread(read.why), ECS_R9.unreadFix);
  if (read.value === null) {
    return row("problem", ECS_R9.noCluster(cluster, deps.settings.region), ECS_R9.noClusterFix(stackName));
  }
  if (read.value.status !== "ACTIVE") {
    return row("problem", ECS_R9.notActive(cluster, read.value.status ?? "unknown"), ECS_R9.notActiveFix(stackName));
  }
  return rowResult(ctx, "R9", "done", ECS_R9.done(cluster), [
    { label: ECS_R9.networkLabel, value: stack.outputs.VpcId ?? "" },
    { label: ECS_R9.clusterLabel, value: cluster },
  ]);
}
