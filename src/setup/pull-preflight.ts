import { z } from "zod";
import { isIamEntityAbsent } from "../install/aws.js";
import { AwsCallError, callAllListed } from "../install/aws-call.js";
import type { SetupAws } from "./aws.js";
import type { PullCheck } from "./pull-preflight-words.js";

const Listing = z.object({ IsTruncated: z.boolean(), Marker: z.string().optional() });

// Repository policies can grant reads, but only an identity policy can grant GetAuthorizationToken.
export async function borrowedRoleBlock(aws: SetupAws, arn: string, account: string): Promise<PullCheck | null> {
  if (!arn.startsWith(`arn:aws:iam::${account}:role/`)) return "roleUnread";
  const RoleName = arn.split("/").at(-1);
  try {
    const read = await aws.call("iam", "GetRole", { RoleName }, z.object({ Role: z.object({ Arn: z.string() }) }));
    if (read.Role.Arn !== arn) return "missingRole";
  } catch (e) {
    if (e instanceof AwsCallError) return isIamEntityAbsent(e) ? "missingRole" : "roleUnread";
    throw e;
  }
  try {
    const [attached, inline] = await Promise.all([
      callAllListed(
        aws,
        "iam",
        "ListAttachedRolePolicies",
        { RoleName },
        Listing.extend({ AttachedPolicies: z.array(z.unknown()) }),
        "AttachedPolicies",
        { maxPages: 1 },
      ),
      callAllListed(
        aws,
        "iam",
        "ListRolePolicies",
        { RoleName },
        Listing.extend({ PolicyNames: z.array(z.string()) }),
        "PolicyNames",
        { maxPages: 1 },
      ),
    ]);
    if (attached.IsTruncated || inline.IsTruncated || attached.Marker || inline.Marker) return "roleUnread";
    return attached.AttachedPolicies.length === 0 && inline.PolicyNames.length === 0 ? "noPolicies" : null;
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return "roleUnread";
  }
}

const Groups = z.object({
  NextToken: z.string().optional(),
  SecurityGroups: z.array(
    z.object({
      GroupId: z.string(),
      IpPermissionsEgress: z.array(
        z.object({
          IpProtocol: z.string(),
          FromPort: z.number().int().optional(),
          ToPort: z.number().int().optional(),
        }),
      ),
    }),
  ),
});

export async function consoleHttpsBlock(aws: SetupAws, group: string): Promise<PullCheck | null> {
  if (!/^sg-(?:[0-9a-f]{8}|[0-9a-f]{17})$/.test(group)) return "groupUnread";
  try {
    const out = await callAllListed(
      aws,
      "ec2",
      "DescribeSecurityGroups",
      { GroupIds: [group] },
      Groups,
      "SecurityGroups",
      { maxPages: 1 },
    );
    const [sg] = out.SecurityGroups;
    if (out.NextToken || out.SecurityGroups.length !== 1 || sg?.GroupId !== group) return "groupUnread";
    const possible = sg.IpPermissionsEgress.some(
      (r) =>
        r.IpProtocol === "-1" ||
        (["tcp", "6"].includes(r.IpProtocol) && (r.FromPort ?? 0) <= 443 && (r.ToPort ?? 65535) >= 443),
    );
    return possible ? null : "noHttps";
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return "groupUnread";
  }
}

const REPOSITORY_READS = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"] as const;
const Simulation = z.object({
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
  EvaluationResults: z.array(
    z.object({
      EvalActionName: z.string(),
      EvalResourceName: z.string(),
      EvalDecision: z.enum(["allowed", "implicitDeny", "explicitDeny"]),
    }),
  ),
});

export async function repositoryWarning(
  aws: SetupAws,
  role: string,
  repository: string,
  label: string,
): Promise<string | null> {
  try {
    const out = await aws.call(
      "iam",
      "SimulatePrincipalPolicy",
      {
        PolicySourceArn: role,
        ActionNames: REPOSITORY_READS,
        ResourceArns: [repository],
      },
      Simulation,
    );
    if (out.IsTruncated || out.Marker || out.EvaluationResults.length !== REPOSITORY_READS.length) return null;
    const decisions = REPOSITORY_READS.map(
      (action) =>
        out.EvaluationResults.find(
          (row) => row.EvalResourceName === repository && row.EvalActionName.toLowerCase() === action.toLowerCase(),
        )?.EvalDecision,
    );
    if (decisions.some((d) => d === undefined)) return null;
    const denied = REPOSITORY_READS.filter((_, index) => decisions[index] !== "allowed");
    if (denied.length === 0) return null;
    return `IAM's simulation for the ${label} denied ${denied.join(" and ")} on this install's image repository. Check the role and repository policies. The simulation omits the workload's request context and repository policy.`;
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return null;
  }
}
