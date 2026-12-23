import { createHash } from "node:crypto";
import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllPages } from "../../install/aws-call.js";
import { SIGN_IN_STACK, STACK_NAMES } from "../../install/contract.js";
import type { StackEvidence } from "../../install/removal-evidence.js";
import { type RemovalScope, removalArn } from "../../install/removal-target.js";
import { removalResources } from "../../install/stack-removal.js";

export type FirewallOwner = { id: string; evidence: StackEvidence };
const notFound = (e: unknown, code: string) => e instanceof AwsCallError && e.code === code;

/** CFN still lists the children of the original stack by ARN after deletion. Match the signed inventory digest. */
export async function recorded(
  aws: AwsCaller,
  scope: RemovalScope,
  owner: FirewallOwner,
  stack: string,
  logical: string,
  type: string,
) {
  if (!removalArn(owner.id, stack, scope)) throw new Error("EdgeRemovalIdentity");
  const children = (await removalResources(aws, scope, owner.id)).StackResourceSummaries ?? [];
  const rows = children.filter((r) => r.LogicalResourceId === logical);
  if (!rows.length && !owner.evidence.members[logical]) return null;
  if (!rows.length) throw new Error("EdgeRemovalIdentity: empty");
  if (rows.length !== 1 || rows[0]?.ResourceType !== type) throw new Error("EdgeRemovalIdentity");
  const physical = rows[0].PhysicalResourceId ?? null;
  if (
    createHash("sha256")
      .update(JSON.stringify([logical, type, physical]))
      .digest("hex") !== owner.evidence.members[logical]
  )
    throw new Error("EdgeRemovalIdentity");
  return physical;
}

export async function recordedFirewall(aws: AwsCaller, scope: RemovalScope, base: FirewallOwner) {
  const ownerName = removalArn(base.id, SIGN_IN_STACK, scope) ? SIGN_IN_STACK : STACK_NAMES.base;
  const id = await recorded(aws, scope, base, ownerName, "WebAcl", "AWS::WAFv2::WebACL");
  if (id === null) return null;
  const m = /^wardensec-edge\|([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\|REGIONAL$/.exec(id);
  if (!m?.[1]) throw new Error("EdgeFirewallIdentity");
  return {
    id: m[1],
    arn: `arn:${scope.partition}:wafv2:${scope.region}:${scope.account}:regional/webacl/wardensec-edge/${m[1]}`,
  };
}

export async function verifyEdgeRemoval(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  owner: FirewallOwner,
  baseOwner?: FirewallOwner,
  expectedAlb?: string,
): Promise<void> {
  const at = { region: scope.region };
  if (name === STACK_NAMES.edge) {
    const alb = await recorded(aws, scope, owner, name, "Alb", "AWS::ElasticLoadBalancingV2::LoadBalancer");
    if (expectedAlb && alb !== expectedAlb) throw new Error("EdgeRemovalIdentity");
    if (!alb) return;
    const prefix = `arn:${scope.partition}:elasticloadbalancing:${scope.region}:${scope.account}:loadbalancer/app/wardensec-${scope.install}-e`;
    if (!alb.startsWith(prefix) || !/^[1-9][0-9]{0,11}\/[a-f0-9]{16}$/.test(alb.slice(prefix.length)))
      throw new Error("EdgeRemovalIdentity");
    try {
      await callAllPages(
        aws,
        "elasticloadbalancing",
        "DescribeLoadBalancers",
        { LoadBalancerArns: [alb] },
        z.object({ LoadBalancers: z.array(z.unknown()) }),
        at,
      );
    } catch (e) {
      if (!notFound(e, "LoadBalancerNotFound") && !notFound(e, "LoadBalancerNotFoundException")) throw e;
      if (!baseOwner) throw new Error("EdgeFirewallIdentity");
      const acl = await recordedFirewall(aws, scope, baseOwner);
      if (!acl) throw new Error("EdgeFirewallIdentity");
      try {
        const listed = await aws.call(
          "wafv2",
          "ListResourcesForWebACL",
          { WebACLArn: acl.arn, ResourceType: "APPLICATION_LOAD_BALANCER" },
          z.object({ ResourceArns: z.array(z.string()) }),
          at,
        );
        if (listed.ResourceArns.includes(alb)) throw new Error("EdgeAssociationRemovalUnconfirmed");
      } catch (error) {
        if (!notFound(error, "WAFNonexistentItemException")) throw error;
      }
      return;
    }
    throw new Error("EdgeAssociationRemovalUnconfirmed");
  }
  if (name === SIGN_IN_STACK || name === STACK_NAMES.base) {
    const acl = await recordedFirewall(aws, scope, owner);
    if (!acl) return;
    try {
      await aws.call(
        "wafv2",
        "GetWebACL",
        { Name: "wardensec-edge", Scope: "REGIONAL", Id: acl.id },
        z.object({ WebACL: z.object({ ARN: z.string() }) }),
        at,
      );
    } catch (e) {
      if (notFound(e, "WAFNonexistentItemException")) return;
      throw e;
    }
    throw new Error("EdgeFirewallRemovalUnconfirmed");
  }
}
