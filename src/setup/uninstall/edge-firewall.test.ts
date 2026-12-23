import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import { recordedFirewall, verifyEdgeRemoval } from "./edge-firewall.js";

const scope = { partition: "aws", region: "us-east-1", account: "111111111111", install: "abcd2345" };
const uuid = "01234567-89ab-4cde-8000-0123456789ab";
const stack = (name: string) => `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/${uuid}`;
const alb = `arn:aws:elasticloadbalancing:${scope.region}:${scope.account}:loadbalancer/app/wardensec-${scope.install}-e2/0000000000000001`;
const acl = `arn:aws:wafv2:${scope.region}:${scope.account}:regional/webacl/wardensec-edge/${uuid}`;
function row(logicalId: string, resourceType: string, physicalId: string) {
  return { logicalId, resourceType, physicalId };
}
const rows = [
  row("Alb", "AWS::ElasticLoadBalancingV2::LoadBalancer", alb),
  row("WebAcl", "AWS::WAFv2::WebACL", `wardensec-edge|${uuid}|REGIONAL`),
];
async function owner(name: string, index: number) {
  const selected = rows[index];
  if (!selected) throw new Error("Missing fixture");
  return { id: stack(name), evidence: await stackEvidence(async () => ({ items: [selected], next: null })) };
}
describe("administrator removal of the recorded edge firewall pair", () => {
  it("requires separate physical absence reads and never calls detach", async () => {
    const edge = await owner("wardensec-edge", 0),
      base = await owner("wardensec-base-sign-in", 1);
    const calls: string[] = [];
    let attached = true;
    let albGone = false,
      aclGone = false,
      refused = false;
    const aws: AwsCaller = {
      call(service, action, input, schema) {
        calls.push(action);
        switch (action) {
          case "ListStackResources": {
            const r = rows[input.StackName === edge.id ? 0 : 1];
            if (!r) throw new Error("Missing fixture");
            return Promise.resolve(
              schema.parse({
                StackResourceSummaries: [
                  { LogicalResourceId: r.logicalId, ResourceType: r.resourceType, PhysicalResourceId: r.physicalId },
                ],
              }),
            );
          }
          case "DescribeLoadBalancers":
            expect(input.LoadBalancerArns).toEqual([alb]);
            if (albGone) throw new AwsCallError(service, action, "LoadBalancerNotFound", 400);
            return Promise.resolve(schema.parse({ LoadBalancers: [{ LoadBalancerArn: alb }] }));
          case "ListResourcesForWebACL":
            expect(input.WebACLArn).toBe(acl);
            return Promise.resolve(schema.parse({ ResourceArns: attached ? [alb] : [] }));
          case "GetWebACL":
            expect(input).toEqual({ Name: "wardensec-edge", Scope: "REGIONAL", Id: uuid });
            if (refused) throw new AwsCallError(service, action, "AccessDenied", 403);
            if (aclGone) throw new AwsCallError(service, action, "WAFNonexistentItemException", 400);
            return Promise.resolve(schema.parse({ WebACL: { ARN: acl } }));
          default:
            throw new Error(action);
        }
      },
    };
    expect(await recordedFirewall(aws, scope, base)).toEqual({ arn: acl, id: uuid });
    await expect(verifyEdgeRemoval(aws, scope, "wardensec-edge", edge, base)).rejects.toThrow(
      "EdgeAssociationRemovalUnconfirmed",
    );
    albGone = true;
    await expect(verifyEdgeRemoval(aws, scope, "wardensec-edge", edge, base)).rejects.toThrow(
      "EdgeAssociationRemovalUnconfirmed",
    );
    attached = false;
    await verifyEdgeRemoval(aws, scope, "wardensec-edge", edge, base);
    await expect(verifyEdgeRemoval(aws, scope, "wardensec-base-sign-in", base)).rejects.toThrow(
      "EdgeFirewallRemovalUnconfirmed",
    );
    aclGone = true;
    refused = true;
    await expect(verifyEdgeRemoval(aws, scope, "wardensec-base-sign-in", base)).rejects.toThrow();
    refused = false;
    await verifyEdgeRemoval(aws, scope, "wardensec-base-sign-in", base);
    await expect(recordedFirewall(aws, scope, { ...base, evidence: edge.evidence })).rejects.toThrow(
      "EdgeRemovalIdentity",
    );
    expect(new Set(calls)).toEqual(
      new Set(["ListStackResources", "DescribeLoadBalancers", "ListResourcesForWebACL", "GetWebACL"]),
    );
  });
});
