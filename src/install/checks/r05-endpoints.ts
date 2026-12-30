import { z } from "zod";
import { routeTables, vpcCidrs } from "../../launch/address.js";
import { routeTableFor } from "../../launch/network.js";
import { ECS_INTERFACE_ENDPOINTS } from "../../runtime/ecs-workload-render.js";
import { awsErrorCode, coversAction, parsePolicyDocument, testsKeyPrefix } from "../aws.js";
import { callAllListed } from "../aws-call.js";
import {
  edgeParameter,
  fixOf,
  githubRepository,
  hubStack,
  needsOf,
  type RowDeps,
  readStack,
  rowResult,
  tryLink,
} from "../context.js";
import { STACK_NAMES } from "../contract.js";
import { INSTALL_SECTIONS, installStep, R5 } from "../copy.js";
import { endpointServiceNames } from "../endpoint-service.js";
import { installDocUrl, vpcEndpointsUrl } from "../links.js";
import { s3EndpointPolicy } from "../s3-endpoint-policy.js";
import { hubEndpointJudgement, judgeS3EndpointPolicy } from "../s3-path.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R5. Private network endpoints (INSTALL Step 8).

export const INTERFACE_SERVICES = [
  "sts",
  "logs",
  "kms",
  "ec2",
  "eks",
  "rds",
  "cloudtrail",
  "guardduty",
  "monitoring",
  "sns",
  "access-analyzer",
  "events",
  "secretsmanager",
] as const;
export const GLOBAL_REGION_SERVICES = ["iam", "organizations", "account"] as const;

const PRINCIPAL_KEYS = ["aws:principalorgid", "aws:principalaccount", "aws:principalarn", "aws:principalorgpaths"];
const ORG_ID = /^o-[a-z0-9]{10,32}$/;
const OrganizationIdOutput = z.object({ Organization: z.object({ Id: z.string().optional() }).optional() });
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
// The responder reads only in the aws partition: its own load balancer ARN is parsed as arn:aws (context.ts).
const PARTITION = "aws";

const DescribeVpcEndpointsOutput = z.object({
  VpcEndpoints: z
    .array(
      z.object({
        VpcEndpointId: z.string().optional(),
        VpcEndpointType: z.string().optional(),
        ServiceName: z.string().optional(),
        State: z.string().optional(),
        PolicyDocument: z.string().optional(),
        PrivateDnsEnabled: z.boolean().optional(),
        RouteTableIds: z.array(z.string()).optional(),
      }),
    )
    .optional(),
});
type Endpoint = NonNullable<z.infer<typeof DescribeVpcEndpointsOutput>["VpcEndpoints"]>[number];

export function r05Endpoints(deps: RowDeps): InstallCheck {
  return { id: "R5", needs: needsOf("R5"), phase: 1, run: (ctx) => checkEndpoints(deps, ctx) };
}

export function admitsWebIdentity(policyDocument: string | undefined): boolean {
  if (policyDocument === undefined) return true;
  const statements = parsePolicyDocument(policyDocument, "plain");
  if (statements === null) return false;
  return statements.some(
    (s) =>
      s.effect === "Allow" && coversAction(s, "sts:AssumeRoleWithWebIdentity") && !testsKeyPrefix(s, PRINCIPAL_KEYS),
  );
}

// The statement the hub template carries, in the form the hub was installed with: pinned to the organization, or, when
// the hub's OrgId is empty, to the estate's accounts by aws:ResourceAccount.
function webIdentityStatement(pin: { orgId: string } | { accounts: readonly string[] }): string {
  return JSON.stringify({
    Sid: "WebIdentityIntoOrgRoles",
    Effect: "Allow",
    Principal: "*",
    Action: "sts:AssumeRoleWithWebIdentity",
    Resource: "*",
    Condition: {
      StringEquals: "orgId" in pin ? { "aws:ResourceOrgID": pin.orgId } : { "aws:ResourceAccount": [...pin.accounts] },
    },
  });
}

async function taskSubnetsReachGateway(
  deps: RowDeps,
  ctx: InstallContext,
  vpcId: string,
  gateway: Endpoint | undefined,
) {
  const stack = await readStack(ctx.aws, STACK_NAMES.runtime, undefined, { conclusive: true });
  const standsAsBefore = stack?.status === "UPDATE_ROLLBACK_COMPLETE" && deps.putBack?.(stack.id) === true;
  if (!stack || !(standsAsBefore || ["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(stack.status))) return false;
  if (stack.outputs.VpcId !== vpcId) return false;
  const subnets = [...(stack.outputs.AppSubnetIds ?? "").split(","), stack.outputs.ProxySubnetId ?? ""];
  if (subnets.length !== 3 || new Set(subnets).size !== 3 || !subnets.every((id) => /^subnet-[0-9a-f]{8,17}$/.test(id)))
    return false;
  const tables = await routeTables(ctx.aws, vpcId);
  return subnets.every((id) => gateway?.RouteTableIds?.includes(routeTableFor(id, tables)?.id ?? ""));
}

async function checkEndpoints(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const vpcId = edgeParameter(ctx, "VpcId");
  const [out, hub, repo] = await Promise.all([
    callAllListed(
      ctx.aws,
      "ec2",
      "DescribeVpcEndpoints",
      { Filters: [{ Name: "vpc-id", Values: [vpcId] }], MaxResults: 1000 },
      DescribeVpcEndpointsOutput,
      "VpcEndpoints",
    ),
    hubStack(ctx),
    githubRepository(ctx),
  ]);
  const step = installStep(INSTALL_SECTIONS.endpoints);
  const docLink =
    repo === null
      ? tryLink(() => vpcEndpointsUrl({ region: s.region, vpcId }))
      : installDocUrl(INSTALL_SECTIONS.endpoints);
  const endpoints = out.VpcEndpoints ?? [];
  const globalRegion = hub?.parameters.GlobalRegion ?? "";
  const ecs = deps.hosting === "ecs";
  const services: string[] = ecs ? [...ECS_INTERFACE_ENDPOINTS] : [...INTERFACE_SERVICES];
  const interfaces = new Set(hub?.parameters.ReuseEndpointIds?.split(","));
  if (
    ecs &&
    (!hub ||
      !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(hub.status) ||
      hub.parameters.VpcId !== vpcId ||
      interfaces.size !== services.length ||
      ![...interfaces].every((id) => VPCE_ID.test(id)) ||
      !VPCE_ID.test(hub.parameters.ReuseS3EndpointId ?? ""))
  )
    return rowResult(
      ctx,
      "R5",
      "problem",
      "The hub stack has not confirmed the Fargate network and its private endpoint IDs.",
      [],
      fixOf(R5.followStep(step), docLink),
    );
  if (!ecs && REGION.test(globalRegion) && globalRegion === s.region) services.push(...GLOBAL_REGION_SERVICES);

  const find = (service: string, type: "Interface" | "Gateway"): Endpoint | undefined => {
    const names = endpointServiceNames(s.region, service);
    return endpoints.find(
      (e) =>
        names.includes(e.ServiceName ?? "") &&
        e.VpcEndpointType === type &&
        (!ecs || interfaces.has(e.VpcEndpointId ?? "")),
    );
  };
  const state = (e: Endpoint | undefined) => (e?.State ?? "").toLowerCase();
  // What the hub planned for S3: an endpoint of its own on Wardensec-only route tables, one it reuses as it
  // found it, or none at all, S3 keeping the VPC's existing path. Before the hub, and for a hub whose parameters predate
  // RouteTableIds being judged, a gateway is expected as it always was.
  const s3Plan = s3PlanOf(hub?.parameters);
  const s3Pick: S3Pick =
    s3Plan.kind === "reused"
      ? {
          endpoint: endpoints.find(
            (e) =>
              e.VpcEndpointId === s3Plan.id &&
              e.VpcEndpointType === "Gateway" &&
              (!ecs || e.ServiceName === `com.amazonaws.${s.region}.s3`),
          ),
        }
      : s3Plan.kind === "created" && hub !== null && hub.parameters.RouteTableIds !== undefined
        ? createdGateway(
            endpoints.filter(
              (e) => e.ServiceName === `com.amazonaws.${s.region}.s3` && e.VpcEndpointType === "Gateway",
            ),
            hub.parameters,
            hub.outputs,
          )
        : { endpoint: find("s3", "Gateway") };
  if ("unknown" in s3Pick) {
    return rowResult(
      ctx,
      "R5",
      "problem",
      R5.s3CreatedUnknown(s3Pick.unknown, vpcId),
      [],
      fixOf(R5.s3CreatedUnknownFix(step), docLink),
    );
  }
  const s3Gateway = s3Pick.endpoint;
  const all = [
    ...services.map((svc) => [svc, find(svc, "Interface")] as const),
    ...(s3Plan.kind === "none" ? [] : [["s3", s3Gateway] as const]),
  ];

  if (all.every(([, e]) => e === undefined)) {
    if (hub === null)
      return rowResult(ctx, "R5", "not_needed", R5.beforeHub(vpcId), [], fixOf(R5.beforeHubFix(), docLink));
    return rowResult(ctx, "R5", "needs_you", R5.none(vpcId), [], fixOf(R5.followStep(step), docLink));
  }
  const pending = all.filter(([, e]) => state(e) === "pending" || state(e) === "pendingacceptance").map(([svc]) => svc);
  const missing = all.filter(([svc, e]) => state(e) !== "available" && !pending.includes(svc)).map(([svc]) => svc);
  if (missing.length > 0) {
    return rowResult(ctx, "R5", "problem", R5.missing(missing, vpcId), [], fixOf(R5.followStep(step), docLink));
  }
  const noDns = services.filter((svc) => find(svc, "Interface")?.PrivateDnsEnabled !== true && !pending.includes(svc));
  if (noDns.length > 0) {
    return rowResult(ctx, "R5", "problem", R5.privateDns(noDns), [], fixOf(R5.followStep(step), docLink));
  }
  const sts = find("sts", "Interface");
  if (sts !== undefined && state(sts) === "available" && !admitsWebIdentity(sts.PolicyDocument)) {
    const hubOrg = hub?.parameters.OrgId;
    // A hub with OrgId empty was installed for a single account. Otherwise the organization id is the hub's, or read
    // with this session; a session that cannot read it gets the single-account form and the one command that reads it.
    const orgId =
      hubOrg === ""
        ? null
        : hubOrg !== undefined && ORG_ID.test(hubOrg)
          ? hubOrg
          : await ctx.aws.call("organizations", "DescribeOrganization", {}, OrganizationIdOutput).then(
              (o) => (ORG_ID.test(o.Organization?.Id ?? "") ? (o.Organization?.Id ?? null) : null),
              () => null,
            );
    const unread = hubOrg !== "" && orgId === null;
    const pin = orgId === null ? { accounts: [s.account] } : { orgId };
    return rowResult(
      ctx,
      "R5",
      "problem",
      R5.stsPolicy,
      [],
      fixOf(
        unread ? `${R5.stsPolicyFix(step)} ${R5.stsOrgUnread}` : R5.stsPolicyFix(step),
        docLink,
        webIdentityStatement(pin),
      ),
    );
  }
  // The S3 gateway's policy, judged by the one judge every caller uses, over the list the template ships (src/install/s3-path.ts).
  // The pin and spoke role every judge of the policy uses; the spoke role falls back to the template's own default when
  // a hub predates the parameter.
  const judgement = hubEndpointJudgement(hub?.parameters ?? {}, s.account);
  const pin = hub === null ? null : judgement.pin;
  const spokeRole = judgement.spokeRoleName;
  const s3Id = s3Gateway?.VpcEndpointId ?? "s3";
  const s3Judged =
    pin === null || s3Gateway === undefined || state(s3Gateway) !== "available"
      ? null
      : judgeS3EndpointPolicy(s3Gateway.PolicyDocument, pin, PARTITION, s.region, spokeRole);
  const fullPolicy = pin === null ? "" : JSON.stringify(s3EndpointPolicy(pin, PARTITION, s.region, spokeRole), null, 2);
  if (s3Plan.kind === "created" && s3Judged !== null && !s3Judged.pinned) {
    return rowResult(
      ctx,
      "R5",
      "problem",
      R5.s3PolicyCreated(s3Id),
      [],
      fixOf(R5.s3PolicyCreatedFix(step), docLink, fullPolicy),
    );
  }
  // The hub's group admits only the CIDRs A06 read; a CIDR associated since is dropped until A06 runs again.
  const admitted =
    hub !== null && !reusesInterfaceEndpoints(hub.parameters) ? hub.parameters.EndpointIngressCidr : undefined;
  const vpcRead =
    admitted === undefined
      ? null
      : await vpcCidrs(ctx.aws, vpcId).then(
          (cidrs) => ({ cidrs }),
          (e: unknown) => ({ unread: awsErrorCode(e) ?? "no answer" }),
        );
  const outside =
    vpcRead !== null && "cidrs" in vpcRead ? vpcRead.cidrs.filter((c) => !admitted?.split(",").includes(c)) : [];
  if (outside.length > 0) {
    return rowResult(ctx, "R5", "problem", R5.ingressShort(outside, vpcId), [], fixOf(R5.ingressFix, docLink));
  }
  if (pending.length > 0) {
    return rowResult(ctx, "R5", "waiting", R5.pending(pending), [], fixOf(R5.pendingFix));
  }
  // Existing endpoints alone are not evidence that A06 created the hub.
  if (hub === null)
    return rowResult(ctx, "R5", "not_needed", R5.beforeHub(vpcId), [], fixOf(R5.beforeHubFix(), docLink));
  if (ecs && !(await taskSubnetsReachGateway(deps, ctx, vpcId, s3Gateway)))
    return rowResult(
      ctx,
      "R5",
      "problem",
      "The S3 gateway could not be verified on every Fargate task subnet’s route table.",
      [],
      fixOf(R5.followStep(step), docLink),
    );
  const reusedUnpinned = s3Plan.kind === "reused" && s3Judged !== null && !s3Judged.pinned;
  return rowResult(
    ctx,
    "R5",
    "done",
    ecs
      ? `The endpoints in ${vpcId} carry ECR image pulls, logs and secrets for Fargate tasks.`
      : R5.done(all.length, vpcId),
    [
      { label: R5.interfaceLabel, value: services.join(", ") },
      {
        label: R5.gatewayLabel,
        value: s3Plan.kind === "none" ? R5.s3None : reusedUnpinned ? R5.s3ReusedUnpinned(s3Id) : s3Id,
      },
      ...(ecs ? [] : [{ label: R5.stsLabel, value: R5.stsDone }]),
      ...(vpcRead === null
        ? []
        : [
            {
              label: R5.ingressLabel,
              value: "cidrs" in vpcRead ? R5.ingressDone(vpcRead.cidrs.length) : R5.ingressUnread(vpcRead.unread),
            },
          ]),
    ],
    // A reused endpoint is the customer's and Warden leaves its policy alone; the row says how to pin it and what
    // that would govern, and does not hold the install for it.
    reusedUnpinned ? fixOf(R5.s3PolicyReusedFix(step), docLink, fullPolicy) : undefined,
  );
}

type S3Plan = { kind: "created" } | { kind: "reused"; id: string } | { kind: "none" };
type S3Pick = { endpoint: Endpoint | undefined } | { unknown: readonly string[] };

/**
 * The S3 gateway endpoint the hub created, among the VPC's S3 gateways. A customer's gateway on other route tables
 * sits beside it by design, so the first one listed proves nothing: the hub's is the one its VpceIds output names
 * (when the hub created its interface endpoints, that output lists only endpoints the stack made, the reused S3 one
 * aside), or the one on a route table the hub's RouteTableIds names, which EC2 lets no second S3 gateway route. No
 * S3 gateway at all is a missing one; gateways of which none, or more than one, is identified are not judged.
 */
export function createdGateway(
  gateways: readonly Endpoint[],
  parameters: Readonly<Record<string, string>>,
  outputs: Readonly<Record<string, string>>,
): S3Pick {
  if (gateways.length === 0) return { endpoint: undefined };
  const list = (v: string | undefined) =>
    (v ?? "")
      .split(",")
      .map((x) => x.trim())
      .filter((x) => x !== "");
  const reuse = (parameters.ReuseS3EndpointId ?? "").trim();
  const ownIds =
    list(parameters.ReuseEndpointIds).length === 0
      ? new Set(list(outputs.VpceIds).filter((x) => VPCE_ID.test(x) && x !== reuse))
      : new Set<string>();
  const tables = new Set(list(parameters.RouteTableIds));
  const hits = gateways.filter(
    (e) => ownIds.has(e.VpcEndpointId ?? "") || (e.RouteTableIds ?? []).some((t) => tables.has(t)),
  );
  if (hits.length === 1) return { endpoint: hits[0] };
  return { unknown: gateways.map((e) => e.VpcEndpointId ?? "").filter((x) => x !== "") };
}

export function s3PlanOf(parameters: Readonly<Record<string, string>> | undefined): S3Plan {
  if (parameters === undefined) return { kind: "created" };
  const reuse = (parameters.ReuseS3EndpointId ?? "").trim();
  if (VPCE_ID.test(reuse)) return { kind: "reused", id: reuse };
  const tables = parameters.RouteTableIds;
  if (tables !== undefined && tables.trim() === "") return { kind: "none" };
  // The hub creates its S3 gateway only beside interface endpoints of its own: reusing the estate's, it creates none.
  if (reusesInterfaceEndpoints(parameters)) return { kind: "none" };
  return { kind: "created" };
}

const reusesInterfaceEndpoints = (parameters: Readonly<Record<string, string>>): boolean =>
  (parameters.ReuseEndpointIds ?? "").replaceAll(",", "").trim() !== "";
