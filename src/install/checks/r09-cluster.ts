import { z } from "zod";
import {
  enforcesNetworkPolicy,
  kubernetesMinor,
  MIN_KUBERNETES_MINOR,
  type NatFact,
  type NodeSubnetVerdict,
  nodeSubnetVerdict,
  type RouteTableFact,
} from "../../launch/network.js";
import { isNotFound } from "../aws.js";
import { callAllListed } from "../aws-call.js";
import {
  type Evidence,
  edgeOutput,
  edgeParameter,
  fixOf,
  httpsListener,
  hubStack,
  listenerRules,
  needsOf,
  type RowDeps,
  readStack,
  rowResult,
  tryLink,
} from "../context.js";
import { POD_IDENTITY_ADDON, STACK_NAMES } from "../contract.js";
import { R1, R9, R11 } from "../copy.js";
import { KubeClientError } from "../kube/address.js";
import { missingPrerequisites, type ServedApis } from "../kube/prerequisites.js";
import { KubeTokenError } from "../kube/token.js";
import {
  consolePageUrl,
  eksAddonsUrl,
  eksComputeUrl,
  eksNodegroupUrl,
  iamOidcProvidersUrl,
  stackDriftUrl,
} from "../links.js";
import { updateStackUrl } from "../urls.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R9.

const DescribeClusterOutput = z.object({
  cluster: z
    .object({
      arn: z.string().optional(),
      version: z.string().optional(),
      endpoint: z.string().optional(),
      certificateAuthority: z.object({ data: z.string().optional() }).optional(),
      resourcesVpcConfig: z.object({ vpcId: z.string().optional() }).optional(),
      identity: z.object({ oidc: z.object({ issuer: z.string().optional() }).optional() }).optional(),
    })
    .optional(),
});
const DescribeAddonOutput = z.object({
  addon: z.object({ status: z.string().optional(), configurationValues: z.string().optional() }).optional(),
});
const ListNodegroupsOutput = z.object({ nodegroups: z.array(z.string()).optional() });
const DescribeNodegroupOutput = z.object({
  nodegroup: z
    .object({
      nodegroupName: z.string().optional(),
      // WHERE the node group is, which this row has to read.
      subnets: z.array(z.string()).optional(),
      labels: z.record(z.string(), z.string()).optional(),
      taints: z
        .array(z.object({ key: z.string().optional(), value: z.string().optional(), effect: z.string().optional() }))
        .optional(),
    })
    .optional(),
});
const DescribeSubnetsOutput = z.object({
  Subnets: z
    .array(
      z.object({
        SubnetId: z.string().optional(),
        CidrBlock: z.string().optional(),
        AvailabilityZone: z.string().optional(),
        MapPublicIpOnLaunch: z.boolean().optional(),
      }),
    )
    .optional(),
});
const DescribeRouteTablesOutput = z.object({
  RouteTables: z
    .array(
      z.object({
        RouteTableId: z.string().optional(),
        Associations: z.array(z.object({ Main: z.boolean().optional(), SubnetId: z.string().optional() })).optional(),
        Routes: z
          .array(
            z.object({
              DestinationCidrBlock: z.string().optional(),
              DestinationPrefixListId: z.string().optional(),
              NatGatewayId: z.string().optional(),
              GatewayId: z.string().optional(),
              State: z.string().optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
});
const DescribeNatGatewaysOutput = z.object({
  NatGateways: z
    .array(
      z.object({
        NatGatewayId: z.string().optional(),
        State: z.string().optional(),
        NatGatewayAddresses: z.array(z.object({ PublicIp: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const OidcProviderOutput = z.object({ Url: z.string().optional() });
const SimulateOutput = z.object({
  EvaluationResults: z
    .array(z.object({ EvalActionName: z.string().optional(), EvalDecision: z.string().optional() }))
    .optional(),
});

const ROLE_ARN = /^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/;
const NODEGROUPS_READ = 20;

// The version predicate and the CNI predicate live with the launch check that refuses over them, so the act and the row
// cannot disagree about whether an estate is ready.
export { enforcesNetworkPolicy, MIN_KUBERNETES_MINOR };
// The label's key and the taint's key never change; their VALUE is the node group's name, which is a parameter of the
// cluster act and not always "wardensec".
export const NODE_LABEL = { key: "node-group", value: "wardensec" } as const;
export const NODE_TAINT = { key: "dedicated", value: "wardensec", effect: "NO_SCHEDULE" } as const;

export function r09Cluster(deps: RowDeps): InstallCheck {
  return { id: "R9", needs: needsOf("R9"), phase: 1, run: (ctx) => checkCluster(deps, ctx) };
}

async function addon(ctx: InstallContext, clusterName: string, addonName: string) {
  try {
    return (await ctx.aws.call("eks", "DescribeAddon", { clusterName, addonName }, DescribeAddonOutput)).addon ?? null;
  } catch (e) {
    if (isNotFound(e, "ResourceNotFoundException")) return null;
    throw e;
  }
}

async function decision(ctx: InstallContext, roleArn: string, action: string, resource: string): Promise<string> {
  const out = await ctx.aws.call(
    "iam",
    "SimulatePrincipalPolicy",
    { PolicySourceArn: roleArn, ActionNames: [action], ResourceArns: [resource] },
    SimulateOutput,
  );
  return (
    out.EvaluationResults?.find((r) => (r.EvalActionName ?? "").toLowerCase() === action.toLowerCase())?.EvalDecision ??
    "unknown"
  );
}

interface Placement {
  problem: { summary: (nodegroup: string) => string } | null;
  evidence: string;
}

const CIDR32 = /^([0-9]{1,3}\.){3}[0-9]{1,3}\/32$/;

// Every subnet the node group actually runs in, against the same predicate the cluster act refuses a launch with, and
// then against the hub's own deny.
async function checkPlacement(
  ctx: InstallContext,
  subnetIds: readonly string[],
  vpcId: string | undefined,
): Promise<Placement> {
  if (subnetIds.length === 0 || vpcId === undefined || vpcId === "") {
    return { problem: { summary: (n) => R9.noSubnets(n) }, evidence: "" };
  }
  const [subnets, tables, gateways] = await Promise.all([
    ctx.aws.call("ec2", "DescribeSubnets", { SubnetIds: [...subnetIds] }, DescribeSubnetsOutput),
    // ONE read, filtered on the VPC, with the association resolved in memory.
    callAllListed(
      ctx.aws,
      "ec2",
      "DescribeRouteTables",
      { Filters: [{ Name: "vpc-id", Values: [vpcId] }] },
      DescribeRouteTablesOutput,
      "RouteTables",
    ),
    callAllListed(
      ctx.aws,
      "ec2",
      "DescribeNatGateways",
      { Filter: [{ Name: "vpc-id", Values: [vpcId] }] },
      DescribeNatGatewaysOutput,
      "NatGateways",
    ),
  ]);
  const routeTables: RouteTableFact[] = (tables.RouteTables ?? []).map((t) => ({
    id: t.RouteTableId ?? "",
    main: (t.Associations ?? []).some((a) => a.Main === true),
    subnetIds: (t.Associations ?? []).flatMap((a) => (a.SubnetId === undefined ? [] : [a.SubnetId])),
    routes: (t.Routes ?? []).map((r) => ({
      destination: r.DestinationCidrBlock ?? "",
      ...(r.DestinationPrefixListId === undefined ? {} : { prefixListId: r.DestinationPrefixListId }),
      ...(r.NatGatewayId === undefined ? {} : { natGatewayId: r.NatGatewayId }),
      ...(r.GatewayId === undefined ? {} : { gatewayId: r.GatewayId }),
      ...(r.State === undefined ? {} : { state: r.State }),
    })),
  }));
  const nats = new Map<string, NatFact>();
  for (const n of gateways.NatGateways ?? []) {
    const id = n.NatGatewayId ?? "";
    if (id === "") continue;
    nats.set(id, {
      id,
      state: n.State ?? "unknown",
      publicIps: (n.NatGatewayAddresses ?? []).flatMap((a) => (a.PublicIp === undefined ? [] : [a.PublicIp])),
    });
  }
  const verdicts = (subnets.Subnets ?? []).map((s) =>
    nodeSubnetVerdict(
      {
        id: s.SubnetId ?? "",
        cidr: s.CidrBlock ?? "",
        availabilityZone: s.AvailabilityZone ?? "",
        mapPublicIpOnLaunch: s.MapPublicIpOnLaunch === true,
      },
      routeTables,
      nats,
    ),
  );
  const bad = verdicts.find((v): v is Extract<NodeSubnetVerdict, { ok: false }> => !v.ok);
  if (bad !== undefined) {
    return { problem: { summary: (n) => R9.badSubnet(n, bad.subnet.id, bad.why) }, evidence: "" };
  }
  const good = verdicts as Extract<NodeSubnetVerdict, { ok: true }>[];
  // The hub pins its off-estate deny to particular addresses.
  const hub = await hubStack(ctx);
  const pinned = (hub?.parameters.NatEgressCidrs ?? "")
    .split(",")
    .map((c) => c.trim())
    .filter((c) => CIDR32.test(c));
  const unpinned = pinned.length === 0 ? undefined : good.find((g) => !pinned.includes(`${g.natAddress}/32`));
  if (unpinned !== undefined) {
    return {
      problem: { summary: (n) => R9.natNotPinned(n, unpinned.natId, unpinned.natAddress) },
      evidence: "",
    };
  }
  const lines = good.map((g) => {
    // Advisory, never a failure: without a gateway endpoint S3 leaves through the NAT, which the deny's SourceIp arm
    // still allows.
    const s3 = g.s3EndpointId === null ? R9.s3ViaNat : `S3 via ${g.s3EndpointId}`;
    const pin = pinned.length === 0 ? R9.natNotPinnedYet : R9.natPinned;
    return `${g.subnet.id} (${g.subnet.availabilityZone}, ${g.subnet.cidr}, private via ${g.tableId}, NAT ${g.natId} ${g.natAddress}, ${pin}, ${s3})`;
  });
  return { problem: null, evidence: lines.join("; ") };
}

// The reader's answer, or what R9 says it could not read: a closed reason, never the server's words.
async function servedApis(
  deps: RowDeps,
  cluster: z.infer<typeof DescribeClusterOutput>["cluster"],
): Promise<{ served: ServedApis | null; evidence: string }> {
  if (deps.clusterApis === undefined) return { served: null, evidence: R9.apisNotRead };
  const access = {
    arn: cluster?.arn ?? "",
    endpoint: cluster?.endpoint ?? "",
    caBase64: cluster?.certificateAuthority?.data ?? "",
  };
  if (access.arn === "" || access.endpoint === "" || access.caBase64 === "") {
    return { served: null, evidence: R9.apisNoEndpoint };
  }
  try {
    return { served: await deps.clusterApis(access), evidence: R9.apisServed };
  } catch (e) {
    if (e instanceof KubeClientError) return { served: null, evidence: R9.apisUnread(e.code) };
    if (e instanceof KubeTokenError) return { served: null, evidence: R9.apisUnread("no EKS token") };
    throw e;
  }
}

async function checkCluster(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const cluster = s.clusterName;
  const stack = ctx.stack.stackName;
  const problem = (summary: string, text: string, evidence: Evidence[], link?: string, copy?: string) =>
    rowResult(ctx, "R9", "problem", summary, evidence, fixOf(text, link, copy));
  const addonsLink = tryLink(() => eksAddonsUrl({ region: s.region, cluster }));

  let described: z.infer<typeof DescribeClusterOutput>;
  try {
    described = await ctx.aws.call("eks", "DescribeCluster", { name: cluster }, DescribeClusterOutput);
  } catch (e) {
    if (isNotFound(e, "ResourceNotFoundException"))
      return problem(R9.noCluster(cluster, s.region), R9.noClusterFix, []);
    throw e;
  }
  const evidence: Evidence[] = [];
  const version = described.cluster?.version ?? "";
  const minor = kubernetesMinor(version);
  if (minor === null || minor < MIN_KUBERNETES_MINOR) {
    return problem(R9.oldVersion(cluster, version === "" ? "an unknown version" : version), R9.upgradeFix, evidence);
  }
  evidence.push({ label: R9.versionLabel, value: version });

  const [agent, cni, nodegroups] = await Promise.all([
    addon(ctx, cluster, POD_IDENTITY_ADDON),
    addon(ctx, cluster, "vpc-cni"),
    callAllListed(ctx.aws, "eks", "ListNodegroups", { clusterName: cluster }, ListNodegroupsOutput, "nodegroups"),
  ]);
  if (agent === null || agent.status !== "ACTIVE") {
    return problem(R9.noPodIdentity(cluster), R9.addonFix(cluster), evidence, addonsLink);
  }
  evidence.push({ label: R9.podIdentityLabel, value: "Active" });
  if (cni === null) {
    evidence.push({ label: R9.networkPolicyLabel, value: R9.cniUnmanaged });
  } else if (!enforcesNetworkPolicy(cni.configurationValues)) {
    return problem(R9.networkPolicyOff(cluster), R9.addonFix(cluster), evidence, addonsLink);
  } else {
    evidence.push({ label: R9.networkPolicyLabel, value: "Enforced by the VPC CNI" });
  }

  const issuerHost = (described.cluster?.identity?.oidc?.issuer ?? "").replace(/^https:\/\//, "");
  let oidc = issuerHost !== "";
  if (oidc) {
    try {
      await ctx.aws.call(
        "iam",
        "GetOpenIDConnectProvider",
        { OpenIDConnectProviderArn: `arn:aws:iam::${s.account}:oidc-provider/${issuerHost}` },
        OidcProviderOutput,
      );
    } catch (e) {
      if (!isNotFound(e, "NoSuchEntity", "NoSuchEntityException")) throw e;
      oidc = false;
    }
  }
  if (!oidc) return problem(R9.noOidc(cluster), R9.noOidcFix, evidence, iamOidcProvidersUrl());
  evidence.push({ label: R9.oidcLabel, value: issuerHost });

  // what the cluster serves for the chart's controller-served kinds, read now rather than at the first scan,
  // which cannot happen until A11 has applied them. The console edge exists whenever this row runs.
  const apis = await servedApis(deps, described.cluster);
  if (apis.served !== null) {
    // One fixed sentence per missing prerequisite, and each one's install command.
    const missing = missingPrerequisites(apis.served, { edgePlanned: true });
    if (missing.length > 0) {
      return problem(
        missing.map((p) => p.sentence).join(" "),
        R9.prerequisiteFix,
        evidence,
        undefined,
        missing.map((p) => p.command(cluster)).join("\n"),
      );
    }
  }
  evidence.push({ label: R9.apisLabel, value: apis.evidence });

  // The name the cluster act was launched with, when that act has run. Before it has, the reference name is the only
  // one there is.
  const clusterStack = await readStack(ctx.aws, STACK_NAMES.cluster);
  const wanted = (clusterStack?.parameters.NodeGroupName ?? "").trim() || NODE_LABEL.value;
  const groups = await Promise.all(
    (nodegroups.nodegroups ?? [])
      .slice(0, NODEGROUPS_READ)
      .map((nodegroupName) =>
        ctx.aws.call("eks", "DescribeNodegroup", { clusterName: cluster, nodegroupName }, DescribeNodegroupOutput),
      ),
  );
  const dedicated = groups.map((g) => g.nodegroup).find((ng) => ng?.labels?.[NODE_LABEL.key] === wanted);
  if (dedicated === undefined) {
    return problem(
      R9.noNodegroup(cluster, wanted),
      R9.nodegroupFix(cluster),
      evidence,
      tryLink(() => eksComputeUrl({ region: s.region, cluster })),
    );
  }
  const nodegroup = dedicated.nodegroupName ?? wanted;
  const tainted = (dedicated.taints ?? []).some(
    (t) => t.key === NODE_TAINT.key && t.value === wanted && t.effect === NODE_TAINT.effect,
  );
  if (!tainted) {
    return problem(
      R9.noTaint(nodegroup, cluster, wanted),
      R9.noTaintFix(wanted),
      evidence,
      tryLink(() => eksNodegroupUrl({ region: s.region, cluster, nodegroup })),
    );
  }
  evidence.push({ label: R9.nodegroupLabel, value: nodegroup });

  // WHERE the node group is.
  const placement = await checkPlacement(ctx, dedicated.subnets ?? [], described.cluster?.resourcesVpcConfig?.vpcId);
  if (placement.problem !== null) {
    return problem(
      placement.problem.summary(nodegroup),
      R9.placementFix,
      evidence,
      tryLink(() => eksNodegroupUrl({ region: s.region, cluster, nodegroup })),
    );
  }
  evidence.push({ label: R9.subnetsLabel, value: placement.evidence });

  const roleArn = edgeParameter(ctx, "ControllerRoleArn");
  if (!ROLE_ARN.test(roleArn)) {
    return problem(
      R9.noControllerRole(stack),
      R9.noControllerRoleFix(stack),
      evidence,
      tryLink(() => updateStackUrl({ region: s.region, stackId: ctx.stack.stackId })),
    );
  }
  const role = roleArn.split("/").pop() ?? roleArn;
  const targetGroup = edgeOutput(ctx, "ConsoleTargetGroupArn");
  if (targetGroup === "") {
    return problem(R11.noOutput(stack, "ConsoleTargetGroupArn"), R11.noOutputFix(stack), evidence);
  }
  const listener = await httpsListener(ctx, s.albArn);
  const rule =
    listener === null ? undefined : (await listenerRules(ctx, listener.ListenerArn)).find((r) => r.IsDefault !== true);
  if (rule === undefined) {
    return problem(
      R9.noRule,
      R1.driftFix(stack),
      evidence,
      tryLink(() => stackDriftUrl({ region: s.region, stackId: ctx.stack.stackId })),
    );
  }
  const [modify, register] = await Promise.all([
    decision(ctx, roleArn, "elasticloadbalancing:ModifyRule", rule.RuleArn),
    decision(ctx, roleArn, "elasticloadbalancing:RegisterTargets", targetGroup),
  ]);
  evidence.push({ label: R9.firstScanLabel, value: R9.firstScan });
  if (register !== "allowed") return problem(R9.registerBlocked(role), R9.registerBlockedFix, evidence);
  if (modify === "allowed") {
    const statement = edgeOutput(ctx, "ControllerDenyStatement");
    evidence.push({ label: R9.denyLabel, value: R9.denyOpen });
    const waiver = edgeParameter(ctx, "ControllerDenyWaiver");
    if (waiver !== "") {
      evidence.push({ label: R9.waiverLabel, value: waiver });
      return rowResult(ctx, "R9", "waived", R9.waived(role), evidence, fixOf(R9.waivedFix, undefined, statement));
    }
    return problem(
      R9.denyMissing(cluster, role),
      R9.denyFix(role),
      evidence,
      tryLink(() => consolePageUrl(s.consoleHostname, "/install")),
      statement,
    );
  }
  evidence.push({ label: R9.denyLabel, value: R9.denyDone(modify) });
  return rowResult(ctx, "R9", "done", R9.done(cluster), evidence);
}

/** R9 read everything else and stays open only because IAM still lets the controller edit Warden's rules. */
export function controllerDenyOnly(
  result: Pick<CheckResult, "status" | "evidence" | "fix"> & { readonly id: string },
): boolean {
  return (
    result.id === "R9" &&
    (result.status === "problem" || result.status === "waived") &&
    result.evidence.some((item) => item.label === R9.denyLabel && item.value === R9.denyOpen) &&
    (result.fix?.copy ?? "") !== ""
  );
}
