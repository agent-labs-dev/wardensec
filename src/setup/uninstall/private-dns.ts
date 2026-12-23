import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllListed } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { readRemovalStack, removalResources } from "../../install/stack-removal.js";

const Endpoints = z.object({
  VpcEndpoints: z.array(
    z.object({
      VpcEndpointId: z.string(),
      VpcId: z.string(),
      VpcEndpointType: z.string(),
      ServiceName: z.string().optional(),
      State: z.string(),
      PrivateDnsEnabled: z.boolean().optional(),
    }),
  ),
  NextToken: z.string().optional(),
});

const ENDPOINT_ID = /^vpce-[0-9a-f]{8,17}$/;
const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;

/** What a shared-traffic check before stack deletion found. A refusal deletes nothing and is safe to run again. */
export type SharedCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: string; readonly lines: string[] };

export const PASSED: SharedCheck = Object.freeze({ ok: true });

export function unreadCheck(code: string, what: string, e: unknown): SharedCheck {
  const why = e instanceof AwsCallError ? ` (${e.service} ${e.action}: ${e.code})` : "";
  return {
    ok: false,
    code,
    lines: [
      `Warden could not read ${what}${why}, so it deleted nothing. Run warden uninstall again once your session can read it.`,
    ],
  };
}

/**
 * Before the hub's stack goes: no interface endpoint the hub stack itself created may still serve private DNS in the
 * VPC. Ownership is the exact approved hub stack's own resource record matched to the live endpoint in the hub's VPC,
 * never a name or tag. Endpoints the install reused are the customer's and are never read for change or touched.
 * This release's EKS hub creates none with private DNS, so such an endpoint means an install from before it: Warden
 * holds no record of that VPC's other routes, so it changes nothing and hands the administrator exact steps.
 */
export async function sharedPrivateDns(aws: AwsCaller, scope: RemovalScope, hub: string): Promise<SharedCheck> {
  const what = `the hub's endpoints in stack ${hub}`;
  try {
    const live = await readRemovalStack(aws, scope, STACK_NAMES.hub, hub);
    if (live === null) return unreadCheck("SharedPrivateDnsUnread", what, null);
    if (live.StackStatus === "DELETE_COMPLETE" || live.StackStatus === "DELETE_IN_PROGRESS") return PASSED;
    const { StackResourceSummaries } = await removalResources(aws, scope, hub);
    if (StackResourceSummaries === undefined) return unreadCheck("SharedPrivateDnsUnread", what, null);
    const ids = StackResourceSummaries.filter(
      (row) => row.ResourceType === "AWS::EC2::VPCEndpoint" && row.ResourceStatus !== "DELETE_COMPLETE",
    ).map((row) => row.PhysicalResourceId ?? "");
    if (ids.length === 0) return PASSED;
    const vpc = live.Parameters?.find((p) => p.ParameterKey === "VpcId")?.ParameterValue ?? "";
    if (!VPC_ID.test(vpc) || new Set(ids).size !== ids.length || !ids.every((id) => ENDPOINT_ID.test(id)))
      return unverified(hub);
    const { VpcEndpoints } = await callAllListed(
      aws,
      "ec2",
      "DescribeVpcEndpoints",
      { Filters: [{ Name: "vpc-endpoint-id", Values: ids }] },
      Endpoints,
      "VpcEndpoints",
      { region: scope.region },
    );
    // A filter, not an ID list: an endpoint already gone serves no DNS and is not an error.
    if (VpcEndpoints.some((row) => !ids.includes(row.VpcEndpointId) || row.VpcId !== vpc)) return unverified(hub);
    const on = VpcEndpoints.filter((row) => row.VpcEndpointType === "Interface" && row.PrivateDnsEnabled !== false);
    if (on.length === 0) return PASSED;
    const aws_ = `aws ec2 --region ${scope.region}`;
    return {
      ok: false,
      code: "SharedPrivateDnsOn",
      lines: [
        `Private DNS is still on for ${on.length} endpoint(s) this install created in ${vpc}, so your workloads there may call AWS through them. Warden deleted nothing.`,
        "Before each change, confirm your workloads in that VPC reach the service another way (a NAT gateway or your own endpoint). Then, one endpoint at a time:",
        ...on.flatMap((row) => [
          `  Endpoint for ${row.ServiceName ?? "an unread service"}:`,
          `  ${aws_} modify-vpc-endpoint --vpc-endpoint-id ${row.VpcEndpointId} --no-private-dns-enabled`,
        ]),
        `Read it back with \`${aws_} describe-vpc-endpoints --vpc-endpoint-ids <id> --query 'VpcEndpoints[0].[State,PrivateDnsEnabled]'\` (available, False) and check your workloads. To undo a step, run the same command with --private-dns-enabled.`,
        "When ActiveConnections for each endpoint (CloudWatch, AWS/PrivateLinkEndpoints) has stayed at 0, run warden uninstall again.",
      ],
    };
  } catch (e) {
    return unreadCheck("SharedPrivateDnsUnread", what, e);
  }
}

function unverified(hub: string): SharedCheck {
  return {
    ok: false,
    code: "SharedEndpointsUnverified",
    lines: [
      `The endpoints recorded in ${hub} no longer match their live VPC, so Warden deleted nothing. Compare \`aws cloudformation list-stack-resources --stack-name ${hub}\` with \`aws ec2 describe-vpc-endpoints\` for those IDs.`,
    ],
  };
}
