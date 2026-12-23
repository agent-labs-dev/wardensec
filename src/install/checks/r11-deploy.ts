import { createHash } from "node:crypto";
import { z } from "zod";
import { AwsCallError } from "../aws-call.js";
import {
  type ChartRelease,
  edgeOutput,
  edgeParameter,
  firstFinding,
  fixOf,
  githubRepository,
  needsOf,
  type Part,
  type RowDeps,
  readStack,
  rowResult,
  tryLink,
} from "../context.js";
import { STACK_NAMES } from "../contract.js";
import { R11 } from "../copy.js";
import { CONSOLE_REPLICAS, footprintSizeOf } from "../footprint-size.js";
import { CONTROLLER_COMMANDS, controllerRefusals, ESO_PODS_COMMAND, LBC_PODS_COMMAND } from "../kube/controllers.js";
import { type ImagesPolicyRead, narrowedTo } from "../kube/images-policy.js";
import { RELEASE_APPS } from "../kube/workloads.js";
import { connectWorkflowUrl } from "../links.js";
import { updateStackUrl } from "../urls.js";
import { parseValuesForRender } from "../values-for-render.js";
import type { CheckResult, Fix, InstallCheck, InstallContext } from "./types.js";
import { readWorkloads } from "./workloads-read.js";

// R11.

export const TargetHealthOutput = z.object({
  TargetHealthDescriptions: z
    .array(
      z.object({
        Target: z.object({ Id: z.string().optional() }).optional(),
        TargetHealth: z
          .object({ State: z.string().optional(), Reason: z.string().optional(), Description: z.string().optional() })
          .optional(),
      }),
    )
    .optional(),
});
export type Targets = NonNullable<z.infer<typeof TargetHealthOutput>["TargetHealthDescriptions"]>;
export const DescribeVpcsOutput = z.object({
  Vpcs: z
    .array(
      z.object({
        CidrBlock: z.string().optional(),
        CidrBlockAssociationSet: z
          .array(
            z.object({
              CidrBlock: z.string().optional(),
              CidrBlockState: z.object({ State: z.string().optional() }).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
});

const IPV4 = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/;
const CIDR = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\/([0-9]{1,2})$/;

export function ipv4InCidr(ip: string, cidr: string): boolean {
  const address = IPV4.exec(ip);
  const block = CIDR.exec(cidr);
  if (address === null || block === null) return false;
  const bits = Number(block[5]);
  const octets = (m: RegExpExecArray) => [m[1], m[2], m[3], m[4]].map(Number);
  const a = octets(address);
  const b = octets(block);
  if (bits > 32 || [...a, ...b].some((o) => o > 255)) return false;
  const value = (o: number[]) => o.reduce((acc, x) => acc * 256 + x, 0);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (value(a) & mask) >>> 0 === (value(b) & mask) >>> 0;
}

/** Every range the VPC holds, the associated additions included. */
export function vpcCidrs(vpcs: z.infer<typeof DescribeVpcsOutput>): string[] {
  const vpc = vpcs.Vpcs?.[0];
  return [
    ...(vpc?.CidrBlockAssociationSet ?? [])
      .filter((a) => (a.CidrBlockState?.State ?? "associated") === "associated")
      .map((a) => a.CidrBlock ?? ""),
    vpc?.CidrBlock ?? "",
  ].filter((c) => c !== "");
}

export function r11Deploy(deps: RowDeps): InstallCheck {
  return { id: "R11", needs: needsOf("R11"), phase: 1, run: (ctx) => checkDeploy(deps, ctx) };
}

export interface Group {
  label: "Console";
  app: "console";
  output: "ConsoleTargetGroupArn";
}

export const CONSOLE_GROUP: Group = { label: "Console", app: "console", output: "ConsoleTargetGroupArn" };

// The one target the signer's group may hold: the live alias of the edge stack's signer function, in this account.
const SIGNER_ALIAS = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:wardensec-signer:live$/;

export function evaluateSigner(targets: Targets, update: Fix): Part {
  const problem = (summary: string, fix: Fix): Part => ({ finding: { status: "problem", summary, fix }, evidence: [] });
  if (targets.length === 0) return problem(R11.signerMissing, update);
  const foreign = targets.find((t) => !SIGNER_ALIAS.test(t.Target?.Id ?? ""));
  if (foreign !== undefined) return problem(R11.signerForeign(foreign.Target?.Id ?? "an unknown target"), update);
  const state = targets[0]?.TargetHealth?.State ?? "";
  if (state === "healthy") {
    return { finding: null, evidence: [{ label: R11.targetsLabel("Signer"), value: R11.signerDone }] };
  }
  if (state === "unhealthy") {
    const reason = targets[0]?.TargetHealth?.Reason ?? "unknown reason";
    return problem(R11.unhealthy("Signer", 1, reason), fixOf(R11.signerUnhealthyFix));
  }
  return {
    finding: { status: "waiting", summary: R11.registering("Signer", 1), fix: fixOf(R11.registeringFix) },
    evidence: [],
  };
}

/**
 * An empty console target group, in the words of what the gate measured when it last applied the chart: a controller's
 * own sentence and command; nothing applied yet when the gate found none of the objects; both controllers answered;
 * or not read, and why. Never a cause nobody measured.
 */
async function emptyGroup(deps: RowDeps, label: string, connect: Fix): Promise<Part> {
  const part = (status: "problem" | "needs_you" | "waiting", summary: string, fix: Fix): Part => ({
    finding: { status, summary, fix },
    evidence: [],
  });
  const notRead = (why: string) => part("needs_you", R11.emptyNotRead(label, why), connect);
  if (deps.controllers === undefined) return notRead(R11.notReadHere);
  const read = await deps.controllers();
  if (!read.read) return notRead(read.why);
  const m = read.record;
  if (m === null) return notRead(R11.notMeasured);
  const at = new Date(m.measured_at);
  const [first] = controllerRefusals(m);
  if (first !== undefined) {
    return part(
      "problem",
      R11.emptyController(label, first.detail, at),
      fixOf(R11.controllerFix, undefined, CONTROLLER_COMMANDS[first.code]),
    );
  }
  const readings = [
    { ...m.eso, kinds: "SecretStore and ExternalSecrets" },
    { ...m.lbc, kinds: "TargetGroupBinding" },
  ];
  if (readings.some((r) => r.state === "unread")) return notRead(R11.measuredUnread(at));
  const absent = readings.filter((r) => r.state === "absent").map((r) => r.object ?? r.kinds);
  if (absent.length > 0) return part("needs_you", R11.emptyNotApplied(label, at, absent), connect);
  const unmeasured = [
    { state: m.eso.state, name: "the External Secrets controller (ESO)", command: ESO_PODS_COMMAND },
    { state: m.lbc.state, name: "the AWS Load Balancer Controller", command: LBC_PODS_COMMAND },
  ].filter((c) => c.state === "unmeasured");
  // The load balancer controller is the one that registers the console's address: its command, when it is unmeasured.
  const look = unmeasured.at(-1);
  if (look !== undefined) {
    const said = R11.emptyUnmeasured(
      label,
      at,
      unmeasured.map((c) => c.name),
    );
    return part("needs_you", said, fixOf(R11.unmeasuredFix, undefined, look.command));
  }
  return part("waiting", R11.emptySettled(label, at), fixOf(R11.settledFix, undefined, R11.settledCommand));
}

export function evaluate(
  group: Group,
  targets: Targets,
  cidrs: readonly string[],
  vpcId: string,
  empty: Part,
  want: number,
): Part {
  const problem = (summary: string, text: string): Part => ({
    finding: { status: "problem", summary, fix: fixOf(text) },
    evidence: [],
  });
  const foreign = targets.find((t) => !cidrs.some((c) => ipv4InCidr(t.Target?.Id ?? "", c)));
  if (foreign !== undefined)
    return problem(R11.foreign(group.label, foreign.Target?.Id ?? "an unknown address", vpcId), R11.foreignFix);
  if (targets.length === 0) return empty;
  const state = (t: Targets[number]) => t.TargetHealth?.State ?? "";
  const healthy = targets.filter((t) => state(t) === "healthy");
  const unhealthy = targets.filter((t) => state(t) === "unhealthy");
  const moving = targets.filter((t) => state(t) === "initial" || state(t) === "draining");
  // done is exactly the chart's replicas, all healthy; more, or any still moving, is a roll.
  if (healthy.length === want && unhealthy.length === 0 && moving.length === 0) {
    const ips = healthy.map((t) => t.Target?.Id ?? "");
    return { finding: null, evidence: [{ label: R11.targetsLabel(group.label), value: R11.targetsDone(ips, want) }] };
  }
  if (healthy.length > want || (healthy.length > 0 && moving.length > 0)) {
    return {
      finding: {
        status: "waiting",
        summary: R11.rolling(group.label, healthy.length, want),
        fix: fixOf(R11.registeringFix),
      },
      evidence: [],
    };
  }
  const [sick] = unhealthy;
  if (sick !== undefined && moving.length === 0) {
    const reason = sick.TargetHealth?.Reason ?? "unknown reason";
    if (reason === "Target.ResponseCodeMismatch") {
      const codes = /\[([0-9, ]+)\]/.exec(sick.TargetHealth?.Description ?? "")?.[1]?.replace(/\s+/g, "") ?? "unknown";
      return problem(R11.mismatch(group.label, unhealthy.length, reason, codes, group.app), R11.bindingFix);
    }
    return problem(R11.unhealthy(group.label, unhealthy.length, reason), R11.unhealthyFix);
  }
  if (healthy.length > 0) {
    return {
      finding: { status: "waiting", summary: R11.short(group.label, healthy.length, want), fix: fixOf(R11.shortFix) },
      evidence: [],
    };
  }
  return {
    finding: {
      status: "waiting",
      summary: R11.registering(group.label, Math.max(moving.length, 1)),
      fix: fixOf(R11.registeringFix),
    },
    evidence: [],
  };
}

const short8 = (digest: string) => digest.replace(/^.*sha256:/, "").slice(0, 8);

/**
 * A11 is done only once its last pass is seen in effect: the live images policy, read through the install
 * service, admits this release's image and no other. Pods up on this release's image are not enough, since the narrow
 * that takes the other images out can stop after them. After the first signature the same holds for the adopted release.
 */
async function narrowSeen(deps: RowDeps, release: ChartRelease): Promise<Part> {
  const waiting = (summary: string, fix: string, copy?: string): Part => ({
    finding: { status: "waiting", summary, fix: fixOf(fix, undefined, copy) },
    evidence: [],
  });
  const read: ImagesPolicyRead =
    deps.imagesPolicy === undefined
      ? { read: false, why: R11.narrowNotReadHere }
      : await deps.imagesPolicy().catch(() => ({ read: false as const, why: "the read failed" }));
  const seen = narrowedTo(read, {
    index: release.index,
    ...(release.imageRef === undefined ? {} : { imageRef: release.imageRef }),
  });
  if (seen.narrowed)
    return { finding: null, evidence: [{ label: R11.policyLabel, value: R11.policyDone(release.name) }] };
  if (release.bootstrapClosed) {
    return {
      finding: { status: "problem", summary: R11.narrowClosed(seen.why), fix: fixOf(R11.narrowClosedFix) },
      evidence: [],
    };
  }
  if (release.adopted !== undefined) {
    return waiting(
      R11.notNarrowedAdopted(seen.why),
      R11.otherAdoptedFix(release.adopted, release.name),
      R11.upgradeCommand(release.name),
    );
  }
  return seen.unread
    ? waiting(R11.narrowUnread(seen.why), R11.narrowUnreadFix)
    : waiting(R11.notNarrowed(seen.why), R11.notNarrowedFix);
}

// While the bootstrap window is open, A11 is done only on this release's images, and after genesis too.
async function releaseImages(
  deps: RowDeps,
  ctx: InstallContext,
  release: ChartRelease | { readonly unread: string } | null,
): Promise<Part> {
  const none: Part = { finding: null, evidence: [] };
  if (release === null) return none;
  const waiting = (summary: string, fix: string, copy?: string): Part => ({
    finding: { status: "waiting", summary, fix: fixOf(fix, undefined, copy) },
    evidence: [],
  });
  if ("unread" in release) return waiting(R11.releaseUnread(release.unread), R11.imagesUnreadFix);
  if (deps.workloads === undefined) return narrowSeen(deps, release);
  const read = await readWorkloads(deps.workloads, deps, ctx);
  if (!read.read) return waiting(R11.imagesUnread(read.why), R11.imagesUnreadFix);
  const ours = new Set([release.index, ...release.platforms, ...release.configs]);
  const digests = (read.images ?? []).map((i) => /sha256:[0-9a-f]{64}$/.exec(i.imageId)?.[0] ?? i.imageId);
  const other = digests.find((d) => d !== "" && !ours.has(d));
  if (other !== undefined && release.adopted !== undefined) {
    const words = R11.otherAdopted(short8(other), release.name, short8(release.index), release.adopted);
    return waiting(words, R11.otherAdoptedFix(release.adopted, release.name), R11.upgradeCommand(release.name));
  }
  if (other !== undefined) {
    return waiting(R11.otherRelease(short8(other), release.name, short8(release.index)), R11.otherReleaseFix);
  }
  if (release.imageRef !== undefined) {
    const images = read.images ?? [];
    const started = images.filter(
      (image) =>
        image.ready &&
        image.imageRef === release.imageRef &&
        ours.has(/sha256:[0-9a-f]{64}$/.exec(image.imageId)?.[0] ?? ""),
    );
    const apps = new Set(started.map(({ app }) => app));
    if (
      [...RELEASE_APPS].some((app) => !apps.has(app)) ||
      images.some((image) => image.imageRef !== release.imageRef || image.imageId === "")
    ) {
      return waiting(
        "The console, egress and live-events workloads have not all started from the signed image in the install repository.",
        "Inspect the wardensec Pods and their events. The node role must pull from private ECR, with DNS and HTTPS reach to the ECR API, registry and S3 layer storage.",
      );
    }
  }
  const narrow = await narrowSeen(deps, release);
  return {
    finding: narrow.finding,
    evidence: [{ label: R11.imagesLabel, value: R11.imagesDone(release.name) }, ...narrow.evidence],
  };
}

/** the hub GenesisCommitment the console would seal is the one the hub holds, or A11 is stale. */
async function consoleSeal(deps: RowDeps, ctx: InstallContext): Promise<Part> {
  const none: Part = { finding: null, evidence: [] };
  if (deps.workloads === undefined) return none;
  // After the first signature the seal is the genesis's, and A11 cannot be re-run: the row has nothing to ask.
  if ((await deps.genesis?.().catch(() => null)) === true) return none;
  const [read, hub] = await Promise.all([
    readWorkloads(deps.workloads, deps, ctx),
    readStack(ctx.aws, STACK_NAMES.hub).catch(() => null),
  ]);
  const live = hub?.parameters.GenesisCommitment;
  if (!read.read || read.consoleSeal == null || live === undefined || live === "") return none;
  if (createHash("sha256").update(live, "utf8").digest("hex") === read.consoleSeal) {
    return { finding: null, evidence: [{ label: R11.sealLabel, value: R11.sealDone }] };
  }
  return {
    finding: { status: "needs_you", summary: R11.sealStale, fix: fixOf(R11.sealStaleFix, undefined, R11.sealCommand) },
    evidence: [],
  };
}

async function checkDeploy(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const release = (await deps.chartRelease?.()) ?? null;
  const closed = release !== null && "bootstrapClosed" in release && release.bootstrapClosed;
  const policy = closed ? await narrowSeen(deps, release) : null;
  if (policy?.finding) {
    const { finding, evidence } = policy;
    return rowResult(ctx, "R11", finding.status, finding.summary, evidence, finding.fix);
  }
  const s = deps.settings;
  const stack = ctx.stack.stackName;
  const updateLink = tryLink(() => updateStackUrl({ region: s.region, stackId: ctx.stack.stackId }));
  for (const output of ["ConsoleTargetGroupArn", "SignerTargetGroupArn", "ValuesForRender"] as const) {
    if (edgeOutput(ctx, output) === "") {
      return rowResult(
        ctx,
        "R11",
        "problem",
        R11.noOutput(stack, output),
        [],
        fixOf(R11.noOutputFix(stack), updateLink),
      );
    }
  }
  const values = edgeOutput(ctx, "ValuesForRender");
  const parsed = parseValuesForRender(values, deps.bundle.psl());
  if (!parsed.ok) {
    return rowResult(
      ctx,
      "R11",
      "problem",
      R11.valuesInvalid(parsed.issues[0] ?? "unknown"),
      [],
      fixOf(R11.noOutputFix(stack), updateLink),
    );
  }
  const vpcId = edgeParameter(ctx, "VpcId");
  const [repo, consoleTargets, signerTargets, vpcs, cluster] = await Promise.all([
    githubRepository(ctx),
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
    // The chart's footprint.size comes from here (values.ts), so R11 counts the replicas the chart runs.
    readStack(ctx.aws, STACK_NAMES.cluster).catch((e: unknown) => (e instanceof AwsCallError ? e : Promise.reject(e))),
  ]);
  if (cluster instanceof AwsCallError) {
    const why = `${cluster.service}:${cluster.action} ${cluster.code}`;
    return rowResult(ctx, "R11", "waiting", R11.sizeNotRead(why), [], fixOf(R11.sizeNotReadFix));
  }
  const sizeOut = cluster?.outputs.FootprintSize;
  const size = footprintSizeOf(sizeOut);
  if (size === null) {
    return rowResult(ctx, "R11", "problem", R11.sizeUnread(sizeOut ?? ""), [], fixOf(R11.sizeUnreadFix));
  }
  const connect =
    repo === null
      ? fixOf(R11.connectFixNoRepo, undefined, values)
      : fixOf(R11.connectFix, connectWorkflowUrl(repo), values);
  const cidrs = vpcCidrs(vpcs);
  const console = consoleTargets.TargetHealthDescriptions ?? [];
  const empty: Part =
    console.length === 0 ? await emptyGroup(deps, CONSOLE_GROUP.label, connect) : { finding: null, evidence: [] };
  const parts = [
    evaluate(CONSOLE_GROUP, console, cidrs, vpcId, empty, CONSOLE_REPLICAS[size]),
    evaluateSigner(signerTargets.TargetHealthDescriptions ?? [], fixOf(R11.signerFix(stack), updateLink)),
  ];
  if (firstFinding(parts) === null) parts.push(await consoleSeal(deps, ctx));
  if (firstFinding(parts) === null) parts.push(policy ?? (await releaseImages(deps, ctx, release)));
  const evidence = parts.flatMap((p) => p.evidence);
  const finding = firstFinding(parts);
  if (finding !== null) return rowResult(ctx, "R11", finding.status, finding.summary, evidence, finding.fix);
  return rowResult(ctx, "R11", "done", R11.done, evidence);
}
