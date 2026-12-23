import {
  AWS_OWNED_ACTION,
  AWS_OWNED_SID,
  awsOwnedBucketArns,
  type EndpointPin,
  wardenRoleArnPatterns,
} from "./s3-path.js";

// The S3 gateway endpoint policy Warden creates, built from the list its one judge reads (src/install/s3-path.ts),
// so the policy the template ships, a check accepts and a remediation prints cannot drift apart.
//
// A pod of another workload that tolerates the node group's taint shares Warden's node and its route tables, so
// the pins bind Warden's own roles alone; every other caller the estate signs for keeps any bucket. Unsigned or
// outside-signed requests stay refused outside the AWS-owned buckets: that is what an intruder in Warden's own pod
// would use, credentials brought from outside to a bucket of its own.

/** The exception statement, exactly as the hub template carries it. */
export function awsOwnedStatement(partition: string, region: string): Record<string, unknown> {
  return {
    Sid: AWS_OWNED_SID,
    Effect: "Allow",
    Principal: "*",
    Action: AWS_OWNED_ACTION,
    Resource: awsOwnedBucketArns(partition, region),
  };
}

export const ESTATE_CALLERS_SID = "AllowEstateCallersNotWardensec";

/** The statement that leaves callers the estate signs for, other than Warden's roles, as no endpoint would. */
export function estateCallersStatement(
  pin: EndpointPin,
  partition: string,
  spokeRoleName: string,
): Record<string, unknown> {
  const principal =
    "orgId" in pin ? { "aws:PrincipalOrgID": pin.orgId } : { "aws:PrincipalAccount": [...pin.accounts] };
  return {
    Sid: ESTATE_CALLERS_SID,
    Effect: "Allow",
    Principal: "*",
    Action: "*",
    Resource: "*",
    Condition: {
      StringEquals: principal,
      ArnNotLike: { "aws:PrincipalArn": wardenRoleArnPatterns(partition, spokeRoleName) },
    },
  };
}

/** The whole policy the hub template gives the endpoint it creates, in the form the hub was installed with. */
export function s3EndpointPolicy(
  pin: EndpointPin,
  partition: string,
  region: string,
  spokeRoleName: string,
): Record<string, unknown> {
  const principal =
    "orgId" in pin ? { "aws:PrincipalOrgID": pin.orgId } : { "aws:PrincipalAccount": [...pin.accounts] };
  const resource = "orgId" in pin ? { "aws:ResourceOrgID": pin.orgId } : { "aws:ResourceAccount": [...pin.accounts] };
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: "*",
        Action: "*",
        Resource: "*",
        Condition: { StringEquals: { ...principal, ...resource } },
      },
      {
        Sid: "ListAllMyBuckets",
        Effect: "Allow",
        Principal: "*",
        Action: "s3:ListAllMyBuckets",
        Resource: "*",
        Condition: { StringEquals: principal },
      },
      awsOwnedStatement(partition, region),
      estateCallersStatement(pin, partition, spokeRoleName),
    ],
  };
}
