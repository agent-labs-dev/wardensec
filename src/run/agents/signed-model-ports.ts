import { DescribeVpcEndpointsCommand } from "@aws-sdk/client-ec2";
import { GetPolicyCommand, GetPolicyVersionCommand, GetRoleCommand, GetRolePolicyCommand } from "@aws-sdk/client-iam";
import { AssumeRoleCommand } from "@aws-sdk/client-sts";
import canonicalize from "canonicalize";
import { assumeSignedModel, invokeOnlyClient } from "../../agent/credentials.js";
import { LANES } from "../../authority/kernel/policykeys/model-target.js";
import type { HubSession } from "../../aws/identity.js";
import { bedrockClient } from "../../awslite/svc/bedrock.js";
import type { BedrockRuntimeClient, BedrockRuntimeOptions } from "../../awslite/svc/bedrock-runtime.js";
import { notRead, type Read, read } from "../../model/estate-read.js";
import {
  laneEndpointPolicy,
  modelLaneBoundaryPolicy,
  modelLaneRoleName,
  modelLaneValues,
  type SignedModelRoute,
} from "../../model/scanner-route.js";
import type { StepContext } from "../lifecycle.js";
import { scanReadPass } from "../scan-read.js";
import { type HubStackFacts, readAssumedInvoke } from "./ports.js";

const SETTLED = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"]);
const ENDPOINT_ID = /^vpce-[0-9a-f]{8,17}$/;

function sameDocument(observed: string | undefined, expected: string, encoded = false): boolean {
  if (observed === undefined) return false;
  try {
    return (
      canonicalize(JSON.parse(encoded ? decodeURIComponent(observed) : observed)) === canonicalize(JSON.parse(expected))
    );
  } catch {
    return false;
  }
}

export function signedEndpointOf(
  stack: HubStackFacts | null,
  partition: string,
  region: string,
): Read<{ readonly endpoint: string; readonly host: string }> {
  if (stack === null || !SETTLED.has(stack.status ?? "")) return notRead("model grants are not settled");
  const endpoint = stack.outputs.SignedModelEndpointId ?? "";
  const host = stack.outputs.SignedModelEndpointDns ?? "";
  const dns = partition === "aws-cn" ? "amazonaws.com.cn" : "amazonaws.com";
  const tail = `.bedrock-runtime.${region}.vpce.${dns}`;
  const prefix = host.endsWith(tail) ? host.slice(0, -tail.length) : "";
  if (
    !ENDPOINT_ID.test(endpoint) ||
    !prefix.startsWith(`${endpoint}-`) ||
    !/^[0-9a-z]{1,16}$/.test(prefix.slice(endpoint.length + 1))
  )
    return notRead("model endpoint address");
  return read({ endpoint, host });
}

type EndpointStatement = {
  readonly Effect?: unknown;
  readonly Condition?: { readonly ArnEquals?: Readonly<Record<string, unknown>> };
};

function sameLaneEndpointPolicy(observed: string | undefined, route: SignedModelRoute): boolean {
  const expected = laneEndpointPolicy([route]);
  if (observed === undefined || !expected.ok) return false;
  const iam = `arn:${route.partition}:iam::${route.choice.ref.accountId}:role/`;
  const otherRolePrefixes = LANES.filter((lane) => lane !== route.choice.ref.lane).map(
    (lane) => iam + modelLaneRoleName(lane, ""),
  );
  try {
    const actual: { readonly Statement?: readonly (EndpointStatement | null)[] } | null = JSON.parse(observed);
    if (!Array.isArray(actual?.Statement)) return false;
    // Ignore only grants proven to target another lane's exact role. Keep shared denies and any wider or
    // unrecognized grants in the comparison so a malformed statement cannot silently broaden this lane.
    const statements = actual.Statement.filter((s: EndpointStatement | null) => {
      const principal = s?.Condition?.ArnEquals?.["aws:PrincipalArn"];
      return !(
        s?.Effect === "Allow" &&
        typeof principal === "string" &&
        otherRolePrefixes.some(
          (prefix) => principal.startsWith(prefix) && /^[a-f0-9]{39}$/.test(principal.slice(prefix.length)),
        )
      );
    });
    return canonicalize({ ...actual, Statement: statements }) === canonicalize(JSON.parse(expected.value));
  } catch {
    return false;
  }
}

function signedModelTrust(stack: HubStackFacts, hub: HubSession, region: string): string | null {
  if (hub.role_arn === null || stack.outputs.HubRoleArn !== hub.role_arn) return null;
  const common = { Effect: "Allow", Principal: { AWS: hub.role_arn } };
  const hosting = stack.parameters.Hosting;
  if (hosting === "ecs") {
    return JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ ...common, Action: ["sts:AssumeRole", "sts:SetSourceIdentity"] }],
    });
  }
  const cluster = stack.parameters.ClusterName;
  if (hosting !== "eks" || cluster === undefined || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(cluster)) return null;
  return JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      {
        ...common,
        Action: ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        Condition: {
          StringEquals: {
            "aws:PrincipalTag/eks-cluster-arn": `arn:${hub.partition}:eks:${region}:${hub.account}:cluster/${cluster}`,
            "aws:PrincipalTag/kubernetes-namespace": "wardensec",
            "aws:PrincipalTag/kubernetes-service-account": "wardensec",
          },
        },
      },
    ],
  });
}

type RouteClient = BedrockRuntimeClient & { routeCurrent(): Promise<boolean> };

function checkModelBinding(ctx: StepContext, hub: HubSession, route: SignedModelRoute): RouteClient["routeCurrent"] {
  const { target } = route.choice;
  const profile = target.kind === "system-profile" || target.kind === "application-profile";
  if (!profile && target.kind !== "provisioned") return () => Promise.resolve(true);
  return async () => {
    const scope = ctx.broker.scope(hub.account, target.sourceRegion);
    if (scope === null || scope === undefined) return false;
    const binding = ctx.clients.lite(scope);
    const control = bedrockClient(binding.options(target.sourceRegion));
    try {
      if (target.kind === "provisioned") {
        const result = await scanReadPass("agents_reads", () =>
          control.getProvisionedModelThroughput(target.directArn),
        );
        return (
          result.status === "InService" &&
          result.modelArn === target.backingModelArn &&
          result.desiredModelArn === target.backingModelArn
        );
      }
      const result = await scanReadPass("agents_reads", () => control.getInferenceProfile(target.directArn));
      const type = target.kind === "system-profile" ? "SYSTEM_DEFINED" : "APPLICATION";
      if (result.arn !== target.directArn || result.type !== type || result.status !== "ACTIVE") return false;
      const observed = [...result.modelArns].sort();
      if (target.geography.kind === "aws-global") {
        const prefix = target.directArn.slice(0, target.directArn.indexOf(":bedrock:") + ":bedrock:".length);
        const suffix = target.backingModelArn?.split("::foundation-model/")[1];
        return (
          suffix !== undefined &&
          observed.length > 0 &&
          observed.every(
            (arn) => arn.startsWith(prefix) && arn.slice(prefix.length).endsWith(`::foundation-model/${suffix}`),
          )
        );
      }
      const backing = target.grants.flatMap((grant) => (grant.profileArn === target.directArn ? grant.resources : []));
      const exact = [...new Set(backing)].sort();
      return exact.length > 0 && exact.length === observed.length && observed.every((arn, i) => exact[i] === arn);
    } catch {
      return false;
    }
  };
}

export async function openSignedModelClients(
  ctx: StepContext,
  hub: HubSession,
  stack: HubStackFacts | null,
  routes: readonly SignedModelRoute[],
  make?: (opts: BedrockRuntimeOptions) => BedrockRuntimeClient,
): Promise<Read<ReadonlyMap<SignedModelRoute["choice"]["ref"]["lane"], RouteClient>>> {
  if (stack === null) return notRead("model grants are not settled");
  const path = signedEndpointOf(stack, hub.partition, ctx.run.home_region);
  if (!path.ok) return path;
  const hosting = ctx.run.config.hosting === "ecs" ? "ecs" : "eks";
  const trust = stack.parameters.Hosting !== hosting ? null : signedModelTrust(stack, hub, ctx.run.home_region);
  if (trust === null) return notRead("model role workload binding");
  const where = { account: hub.account, region: ctx.run.home_region };
  const ec2 = ctx.clients.client("ec2", where);
  const options = { abortSignal: ctx.signal };
  try {
    const observed = await scanReadPass("agents_reads", () =>
      ec2.send(new DescribeVpcEndpointsCommand({ VpcEndpointIds: [path.value.endpoint] }), options),
    );
    const [endpoint, extra] = observed.VpcEndpoints ?? [];
    if (
      endpoint === undefined ||
      extra !== undefined ||
      endpoint.State?.toLowerCase() !== "available" ||
      endpoint.VpcEndpointId !== path.value.endpoint ||
      endpoint.VpcId !== stack.parameters.VpcId ||
      !endpoint.DnsEntries?.some((entry) => entry.DnsName === path.value.host)
    )
      return notRead("read-back model endpoint policy");

    const iam = ctx.clients.client("iam", where);
    const sts = ctx.clients.client("sts", where);
    const clients = new Map<SignedModelRoute["choice"]["ref"]["lane"], RouteClient>();
    for (const route of routes) {
      if (
        Object.entries(modelLaneValues(route)).some(([name, value]) => stack.parameters[name] !== value) ||
        !sameLaneEndpointPolicy(endpoint.PolicyDocument, route)
      )
        continue;
      try {
        const { Role } = await scanReadPass("agents_reads", () =>
          iam.send(new GetRoleCommand({ RoleName: route.roleName }), options),
        );
        if (
          Role?.Arn !== route.roleArn ||
          Role.PermissionsBoundary?.PermissionsBoundaryArn !== route.boundaryArn ||
          !sameDocument(Role.AssumeRolePolicyDocument, trust, true)
        )
          continue;
        const inline = await scanReadPass("agents_reads", () =>
          iam.send(new GetRolePolicyCommand({ RoleName: route.roleName, PolicyName: "InvokeSignedModel" }), options),
        );
        if (!sameDocument(inline.PolicyDocument, route.policy, true)) continue;
        const network = await scanReadPass("agents_reads", () =>
          iam.send(new GetRolePolicyCommand({ RoleName: route.roleName, PolicyName: "RequireModelEndpoint" }), options),
        );
        const networkPolicy = JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Deny",
              Action: "bedrock:InvokeModel",
              Resource: "*",
              Condition: {
                StringNotEqualsIfExists: { "aws:SourceVpce": path.value.endpoint },
                BoolIfExists: { "aws:ViaAWSService": "false" },
              },
            },
          ],
        });
        if (!sameDocument(network.PolicyDocument, networkPolicy, true)) continue;
        const boundary = await scanReadPass("agents_reads", () =>
          iam.send(new GetPolicyCommand({ PolicyArn: route.boundaryArn }), options),
        );
        const version = boundary.Policy?.DefaultVersionId;
        if (version === undefined) continue;
        const policy = await scanReadPass("agents_reads", () =>
          iam.send(new GetPolicyVersionCommand({ PolicyArn: route.boundaryArn, VersionId: version }), options),
        );
        if (!sameDocument(policy.PolicyVersion?.Document, modelLaneBoundaryPolicy(hub.partition), true)) continue;

        const lane = route.choice.ref.lane;
        const creds = await assumeSignedModel(
          async (ask) => {
            const out = await scanReadPass("agents_reads", () =>
              sts.send(
                new AssumeRoleCommand({
                  RoleArn: ask.roleArn,
                  RoleSessionName: ask.roleSessionName,
                  DurationSeconds: ask.durationSeconds,
                  Policy: ask.policy,
                }),
                options,
              ),
            );
            return readAssumedInvoke(out);
          },
          {
            partition: hub.partition,
            hubAccountId: hub.account,
            sessionName: `wardensec-agent-${lane}-${ctx.run.run_id.toLowerCase().slice(0, 26)}`,
            nowMs: ctx.run.clock.now(),
          },
          route,
        );
        const client = invokeOnlyClient(
          creds,
          {
            region: route.choice.target.sourceRegion,
            host: path.value.host,
            singleAttempt: true,
            now: () => new Date(ctx.run.clock.now()),
          },
          make,
        );
        clients.set(lane, { converse: client.converse, routeCurrent: checkModelBinding(ctx, hub, route) });
      } catch {
        // This role did not settle or cannot be assumed. Other lanes keep their exact authority.
      }
    }
    return read(clients);
  } catch {
    return notRead("model role, boundary, endpoint or session");
  }
}
