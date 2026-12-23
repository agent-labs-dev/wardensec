import {
  edgeOutput,
  edgeParameter,
  type Finding,
  firstFinding,
  fixOf,
  needsOf,
  type Part,
  type RowDeps,
  readExecutedStack,
  rowResult,
} from "../context.js";
import { STACK_NAMES } from "../contract.js";
import { R11 } from "../copy.js";
import { ECS_R11 } from "../ecs-copy.js";
import {
  ECS_CLUSTER,
  ECS_SERVICES,
  ecsDeploymentParts,
  guarded,
  type ReleaseDigests,
  readTasks,
  stackPhase,
} from "../ecs-ready.js";
import { CONSOLE_REPLICAS, footprintSizeOf } from "../footprint-size.js";
import {
  CONSOLE_GROUP,
  DescribeVpcsOutput,
  evaluate,
  evaluateSigner,
  TargetHealthOutput,
  vpcCidrs,
} from "./r11-deploy.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R11 on Fargate: the stack has started the tasks, each service is steady at the count this install needs on the
// stack's own task version, the running image is this release's, and the console's targets are healthy.

export function r11Ecs(deps: RowDeps): InstallCheck {
  return { id: "R11", needs: needsOf("R11"), phase: 1, run: (ctx) => checkEcsDeploy(deps, ctx) };
}

async function releaseOf(deps: RowDeps): Promise<ReleaseDigests | null | { readonly unread: string }> {
  if (deps.chartRelease === undefined) return null;
  const release = await deps.chartRelease().catch(() => ({ unread: "the release" }));
  if (release === null || "unread" in release) return release;
  // A release this computer holds that the install has moved past is no yardstick for what runs.
  return release.adopted === false ? null : release;
}

async function checkEcsDeploy(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const stackName = STACK_NAMES.runtime;
  const edgeName = ctx.stack.stackName;
  const row = (status: "problem" | "needs_you" | "waiting", summary: string, fix: string, copy?: string): CheckResult =>
    rowResult(ctx, "R11", status, summary, [], fixOf(fix, undefined, copy));
  const reads = deps.ecs;
  if (reads === undefined) return row("waiting", ECS_R11.notReadHere, ECS_R11.notReadHereFix);

  const stack = await readExecutedStack(ctx.aws, stackName);
  if (stack === null) return row("needs_you", ECS_R11.noStack(stackName), ECS_R11.noStackFix);
  const phase = stackPhase(stack.status);
  if (phase === "building") return row("waiting", ECS_R11.building(stackName, stack.status), ECS_R11.buildingFix);
  if (phase === "broken") return row("problem", ECS_R11.broken(stackName, stack.status), ECS_R11.brokenFix(stackName));
  if (stack.parameters.Workload !== "on") return row("needs_you", ECS_R11.tasksOff(stackName), ECS_R11.tasksOffFix);
  for (const output of ["ConsoleTargetGroupArn", "SignerTargetGroupArn"] as const) {
    if (edgeOutput(ctx, output) === "")
      return row("problem", R11.noOutput(edgeName, output), R11.noOutputFix(edgeName));
  }
  const size = footprintSizeOf(stack.parameters.FootprintSize);
  if (size === null) return row("problem", R11.sizeUnread(stack.parameters.FootprintSize ?? ""), R11.sizeUnreadFix);
  const cluster = stack.outputs.ClusterName ?? ECS_CLUSTER;
  const vpcId = edgeParameter(ctx, "VpcId");

  const [definitions, services, running, stopped, consoleTargets, signerTargets, vpcs, release] = await Promise.all([
    guarded(() => reads.stackTaskDefinitions()),
    guarded(() => reads.describeServices(cluster, ECS_SERVICES)),
    guarded(() => readTasks(reads, cluster, { desired: "RUNNING" })),
    guarded(() => readTasks(reads, cluster, { desired: "STOPPED" })),
    ctx.aws.call(
      "elasticloadbalancing",
      "DescribeTargetHealth",
      { TargetGroupArn: edgeOutput(ctx, "ConsoleTargetGroupArn") },
      TargetHealthOutput,
    ),
    ctx.aws.call(
      "elasticloadbalancing",
      "DescribeTargetHealth",
      { TargetGroupArn: edgeOutput(ctx, "SignerTargetGroupArn") },
      TargetHealthOutput,
    ),
    ctx.aws.call("ec2", "DescribeVpcs", { VpcIds: [vpcId] }, DescribeVpcsOutput),
    releaseOf(deps),
  ]);
  for (const read of [definitions, services, running, stopped]) {
    if (!read.read) return row("waiting", ECS_R11.unread(read.why), ECS_R11.unreadFix);
  }
  if (!definitions.read || !services.read || !running.read || !stopped.read)
    return row("waiting", ECS_R11.unread("a read"), ECS_R11.unreadFix);
  if ("unread" in (release ?? {})) {
    const why = (release as { unread: string }).unread;
    return row("waiting", R11.releaseUnread(why), R11.imagesUnreadFix);
  }
  const digests = release as ReleaseDigests | null;

  const parts = ecsDeploymentParts({
    stackName,
    cluster,
    size,
    now: ctx.now,
    region: deps.settings.region,
    definitions: definitions.value,
    services: services.value,
    running: running.value,
    stopped: stopped.value,
    stackImage: stack.parameters.ImageDigest ?? "",
    release: digests,
  });
  const imageProved = firstFinding(parts) === null;
  const targets = consoleTargets.TargetHealthDescriptions ?? [];
  const registering: Part = {
    finding: { status: "waiting", summary: R11.registering(CONSOLE_GROUP.label, 1), fix: fixOf(R11.registeringFix) },
    evidence: [],
  };
  parts.push(
    evaluate(CONSOLE_GROUP, targets, vpcCidrs(vpcs), vpcId, registering, CONSOLE_REPLICAS[size]),
    evaluateSigner(signerTargets.TargetHealthDescriptions ?? [], fixOf(R11.signerFix(edgeName))),
  );

  const finding: Finding | null = firstFinding(parts);
  const evidence = [
    { label: ECS_R11.stackLabel, value: `${stackName}, ${size}` },
    ...parts.flatMap((p) => p.evidence),
    {
      label: ECS_R11.imageLabel,
      value:
        digests === null
          ? ECS_R11.imageNotCompared
          : imageProved
            ? ECS_R11.imageDone(digests.name)
            : ECS_R11.imageUnproved,
    },
  ];
  if (finding !== null) return rowResult(ctx, "R11", finding.status, finding.summary, evidence, finding.fix);
  return rowResult(ctx, "R11", "done", ECS_R11.done(ECS_SERVICES.length), evidence);
}
