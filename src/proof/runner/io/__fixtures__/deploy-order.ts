import { measured, request, signedOrder } from "../../../__fixtures__/run-request.js";
import { accounts, HUB, RUN, WINDOW } from "../../../__fixtures__/scope.js";
import { type ArenaOrder, arenaTemplate, runSessionFor } from "../../../arena.js";
import { PACK } from "../../../cluster/__fixtures__/pack.js";
import { plantedAccounts } from "../../../member.js";
import { buildPlan, type Launch, launchFor, preflight } from "../../../run-plan.js";
import { policyText } from "../../../session.js";
import type { DeployOrder } from "../deploy.js";

// Deploy orders for the actuator tests: the real path (a request, its plan and a signed order through launchFor) and
// one over a cluster, whose launch is made the way launchFor makes one from the same arena. Made-up names.

export const STOP = {
  functionArn: `arn:aws:lambda:us-east-1:${HUB}:function:wardensec-proof-stop`,
  roleArn: `arn:aws:iam::${HUB}:role/wardensec-proof/Proof-StopSchedule`,
};
export const ORG = { rootId: "r-ab12", callAs: "DELEGATED_ADMIN" as const };
export const BODY = "b".repeat(64);

/** The order a signed `proof.order` launches, through the real plan and launchFor. */
export function signedDeploy(over: Parameters<typeof request>[0] = {}): DeployOrder {
  const plan = buildPlan(request(over), preflight(request(over), measured()));
  return { arena: plan.arena, launch: launchFor(signedOrder(plan), BODY, plan), org: ORG, stop: STOP };
}

/** The same order with only the foothold roles, the class an executor runs today: a run that can finish. */
export function signedRunnableDeploy(): DeployOrder {
  return signedDeploy({ footholds: request().footholds.filter((f) => f.cls === "F2") });
}

/** A launch for this arena in the shape launchFor gives, over the arena's scope. */
export function launchOf(arena: ArenaOrder, anchor: "lake" | "trail", clusters: readonly string[] = []): Launch {
  const t = arenaTemplate(arena);
  const scope = accounts(3);
  const stack = `wardensec-proof-${arena.run}-arena`;
  return {
    order: {
      run_id: arena.run,
      pack_sha256: "a".repeat(64),
      boundary_sha256: t.boundarySha256,
      change_set_sha256: "c".repeat(64),
      scope: { accounts: scope, regions: [...arena.regions].sort(), clusters: [...clusters] },
      ceiling_usd_cents: 50_000,
      lake_line_cents: anchor === "lake" ? 1_200 : 0,
      scan_interval_s: 300,
      anchor,
      not_before: arena.window.start,
      expires: arena.window.end,
    },
    order_body_sha256: BODY,
    stacks: scope.map((account) => ({
      account,
      region: arena.bucketRegion,
      StackName: stack,
      ChangeSetName: `${stack}-create`,
      ChangeSetType: "CREATE" as const,
      ClientToken: `${arena.run}-${account}`,
      TemplateURL: t.templateUrl,
      Capabilities: ["CAPABILITY_NAMED_IAM"] as const,
      Tags: [{ Key: "wardensec-proof", Value: arena.run }],
      Description: `Proof arena ${arena.run}, order ${BODY}`,
    })),
    planted: plantedAccounts(arena),
  };
}

/** The hub's cluster (PACK) in the arena, in the cluster's Region. */
export function clusterDeploy(anchor: "lake" | "trail" = "trail"): DeployOrder {
  const base = signedDeploy().arena;
  const arena: ArenaOrder = { ...base, bucketRegion: PACK.region, clusters: [PACK] };
  const arn = `arn:aws:eks:${PACK.region}:${PACK.account}:cluster/${PACK.cluster}`;
  return {
    arena,
    launch: launchOf(arena, anchor, [arn]),
    org: ORG,
    stop: {
      functionArn: `arn:aws:lambda:${PACK.region}:${HUB}:function:wardensec-proof-stop`,
      roleArn: STOP.roleArn,
    },
  };
}

export const policyFor = (d: DeployOrder): string => policyText(runSessionFor(d.arena));
export { HUB, RUN, WINDOW };
