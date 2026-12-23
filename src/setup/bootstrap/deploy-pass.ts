import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { deployRoleArnOf } from "../../install/deploy-window-fuse.js";

// Before any write: whether this session may pass Wardensec-Deploy.

/**
 * IAM's own answer to whether this session may pass Wardensec-Deploy to CloudFormation: null when it may, or when the
 * simulation itself could not be read (CloudFormation's change set then refuses before anything executes); otherwise
 * the refusal.
 */
export async function mayPassDeploy(
  aws: AwsCaller,
  principalArn: string,
  account: string,
  mustRead = false,
  deployRoleSuffix?: "V2",
): Promise<string | null> {
  const partition = /^arn:(aws(?:-[a-z]+)*):/.exec(principalArn)?.[1] ?? "aws";
  const role = deployRoleArnOf({ partition, account, ...(deployRoleSuffix ? { deployRoleSuffix } : {}) });
  try {
    const out = await aws.call(
      "iam",
      "SimulatePrincipalPolicy",
      {
        PolicySourceArn: principalArn,
        ActionNames: ["iam:PassRole"],
        ...(mustRead ? { MaxItems: 100 } : {}),
        ResourceArns: [role],
        ContextEntries: [
          {
            ContextKeyName: "iam:PassedToService",
            ContextKeyType: "string",
            ContextKeyValues: ["cloudformation.amazonaws.com"],
          },
        ],
      },
      SimulateOut,
    );
    if (mustRead && (out.IsTruncated || out.Marker))
      return "IAM returned a partial PassRole simulation. A02 cannot judge this request from one incomplete page";
    if (mustRead && out.EvaluationResults?.some((r) => r.OrganizationsDecisionDetail?.AllowedByOrganizations === false))
      return "A service control policy denies iam:PassRole to CloudFormation";
    const decision = out.EvaluationResults?.find((r) => r.EvalActionName === "iam:PassRole")?.EvalDecision;
    if (decision === "allowed" || (decision === undefined && !mustRead)) return null;
    if (decision === undefined) return "IAM did not report a decision for passing Wardensec-Deploy to CloudFormation";
    return `IAM answers ${decision === "explicitDeny" ? "an explicit deny" : "no allow"} for ${principalArn} passing ${role} to CloudFormation (iam:PassRole). A02 creates the release store and the install service and removes your session from the release store as that role, so it needs it. Nothing was written`;
  } catch (e) {
    if (e instanceof AwsCallError)
      return mustRead
        ? e.deniedBy === "service control policy" || e.noAllowIn === "service control policy"
          ? "A service control policy refused the PassRole authorization check"
          : `IAM did not verify PassRole (${e.code})`
        : null;
    throw e;
  }
}

export const SimulateOut = z.object({
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
  EvaluationResults: z
    .array(
      z.object({
        EvalActionName: z.string().optional(),
        EvalDecision: z.string().optional(),
        OrganizationsDecisionDetail: z.object({ AllowedByOrganizations: z.boolean() }).optional(),
      }),
    )
    .optional(),
});
