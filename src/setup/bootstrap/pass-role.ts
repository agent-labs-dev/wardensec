import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { deployRoleArnOf } from "../../install/serial-window-authority.js";
import { sweep } from "../../redact/redact.js";
import type { SessionAuth } from "../credentials.js";

const ACTION = "iam:PassRole";
const MFA_PRESENT = "aws:MultiFactorAuthPresent";
const MFA_AGE = "aws:MultiFactorAuthAge";
const MFA_KEYS = new Set([MFA_PRESENT.toLowerCase(), MFA_AGE.toLowerCase()]);

const Position = z.object({ Line: z.number().int().positive(), Column: z.number().int().positive() });
const Statement = z.object({
  SourcePolicyId: z.string().optional(),
  SourcePolicyType: z.string().optional(),
  StartPosition: Position.optional(),
  EndPosition: Position.optional(),
  StatementId: z.string().optional(),
  Sid: z.string().optional(),
});
const EvalDecision = z.enum(["allowed", "implicitDeny", "explicitDeny"]);
const Evidence = z.object({
  MissingContextValues: z.array(z.string()).optional(),
  MatchedStatements: z.array(Statement).optional(),
  PermissionsBoundaryDecisionDetail: z.object({ AllowedByPermissionsBoundary: z.boolean() }).optional(),
});
const Simulation = z.object({
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
  EvaluationResults: z
    .array(
      Evidence.extend({
        EvalDecision: EvalDecision.optional(),
        EvalActionName: z.string().optional(),
        EvalResourceName: z.string().optional(),
        OrganizationsDecisionDetail: z.object({ AllowedByOrganizations: z.boolean() }).optional(),
        ResourceSpecificResults: z
          .array(Evidence.extend({ EvalResourceName: z.string(), EvalResourceDecision: EvalDecision }))
          .optional(),
      }),
    )
    .optional(),
});
const ContextKeys = z.object({ ContextKeyNames: z.array(z.string()) });

function label(value: string | undefined): string | undefined {
  if (value === undefined || !/^[\w+=,.@/:*\x5b\x5d-]{1,180}$/.test(value)) return undefined;
  return sweep(value)
    .text.replace(/A(?:K|S)IA[A-Z0-9]{12,}/g, "<key id>")
    .slice(0, 180);
}

function references(statements: readonly z.infer<typeof Statement>[]): string {
  const entries = statements.slice(0, 8).flatMap((s) => {
    const policy = label(s.SourcePolicyId);
    const sid = label(s.StatementId ?? s.Sid);
    if (policy === undefined && sid === undefined) return [];
    const at = (p: z.infer<typeof Position>) => `${p.Line}:${p.Column}`;
    const pos =
      s.StartPosition === undefined
        ? ""
        : ` at ${at(s.StartPosition)}${s.EndPosition === undefined ? "" : `–${at(s.EndPosition)}`}`;
    const type = label(s.SourcePolicyType);
    return [
      `${policy ?? "statement"}${type === undefined ? "" : ` (${type})`}${sid === undefined ? "" : ` Sid ${sid}`}${pos}`,
    ];
  });
  return entries.length === 0 ? "" : ` AWS matched ${[...new Set(entries)].join(", ")}.`;
}

export type PassRoleEvidence = { state: "allowed" | "denied" | "incomplete"; detail: string; warning?: true };

// AWS sets the MFA keys for IAM-user GetSessionToken requests. Long-term IAM-user keys omit both
// keys. GetCallerIdentity cannot attest an imported token, and role simulation evaluates a role's
// policies rather than the caller's session policy. See IAM's Secure API access with MFA and
// SimulatePrincipalPolicy documentation.
export async function eksPassRoleEvidence(
  aws: AwsCaller,
  principal: string,
  account: string,
  auth: SessionAuth = "unknown",
  deployRoleSuffix?: "V2",
): Promise<PassRoleEvidence> {
  const partition = /^arn:(aws(?:-[a-z]+)*):/.exec(principal)?.[1] ?? "aws";
  const role = deployRoleArnOf({ partition, account, ...(deployRoleSuffix ? { deployRoleSuffix } : {}) });
  const request = `${ACTION} for ${role} to CloudFormation`;
  const user = principal.startsWith(`arn:${partition}:iam::${account}:user/`);
  const known = user && auth === "iam-access-key";
  const mfa = user && auth === "launcher-mfa";
  const sessionGap = mfa
    ? "The launcher's local MFA hint has no authority over the AWS request."
    : known
      ? ""
      : user
        ? "AWS does not expose MFA for the imported session. Use the IAM user's key profile and approve the plan with warden setup go to authenticate with a device code."
        : "The assumed role's simulation cannot establish the active session's policies or identity provider authentication.";
  const incomplete = (why: string, explicitDeny = false): PassRoleEvidence => ({
    state: "incomplete",
    ...(explicitDeny ? { warning: true as const } : {}),
    detail: [
      `IAM simulation for ${request} is incomplete.`,
      sessionGap,
      why,
      "CloudFormation will use this session and enforce its permissions. Setup stops if AWS refuses.",
    ]
      .filter(Boolean)
      .join(" "),
  });
  try {
    const out = await aws.call(
      "iam",
      "SimulatePrincipalPolicy",
      {
        PolicySourceArn: principal,
        ActionNames: [ACTION],
        ResourceArns: [role],
        ContextEntries: [
          {
            ContextKeyName: "iam:PassedToService",
            ContextKeyType: "string",
            ContextKeyValues: ["cloudformation.amazonaws.com"],
          },
          ...(mfa ? [{ ContextKeyName: MFA_PRESENT, ContextKeyType: "boolean", ContextKeyValues: ["true"] }] : []),
        ],
      },
      Simulation,
    );
    const rows = out.EvaluationResults ?? [];
    const row = rows[0];
    if (
      out.IsTruncated === true ||
      out.Marker ||
      rows.length !== 1 ||
      row?.EvalActionName?.toLowerCase() !== ACTION.toLowerCase()
    ) {
      return incomplete("AWS did not return one complete decision for the requested action and role.");
    }
    const resources = row.ResourceSpecificResults ?? [];
    const exact = resources.filter((entry) => entry.EvalResourceName === role);
    const resource = exact.length === 1 ? exact[0] : undefined;
    // New responses name the resource type at the top level, with the role ARN in the nested result.
    // Older responses can return only the aggregate for the single resource in this request.
    if (resources.length > 0 ? resource === undefined : row.EvalResourceName !== role)
      return incomplete("AWS did not return a decision specific to the requested role.");
    const decision = resource?.EvalResourceDecision ?? row.EvalDecision;
    // Aggregate evidence can describe other resources in a multi-resource row.
    const aggregate = resources.length <= 1 ? row : undefined;
    const statements = [...(resource?.MatchedStatements ?? []), ...(aggregate?.MatchedStatements ?? [])];
    const matched = references(statements);
    const reportedMissing = [...(aggregate?.MissingContextValues ?? []), ...(resource?.MissingContextValues ?? [])];
    const knownAbsent = (key: string) => known && !mfa && MFA_KEYS.has(key.toLowerCase());
    const absent = [...new Set(reportedMissing.filter(knownAbsent))];
    const missing = new Set(reportedMissing.filter((key) => !knownAbsent(key)));
    const absentNote = absent.length === 0 ? "" : ` This IAM access key omits ${absent.join(", ")} in AWS.`;
    const orgRefused = row.OrganizationsDecisionDetail?.AllowedByOrganizations === false;
    const boundary = resource?.PermissionsBoundaryDecisionDetail ?? aggregate?.PermissionsBoundaryDecisionDetail;
    let ageUnread = "";
    if (mfa) {
      // Do not guess a numeric age. A condition such as Null or IfExists can match an omitted
      // simulation key. Ask which keys the identity policy uses to explain what the hint could not model.
      try {
        const keys = await aws.call(
          "iam",
          "GetContextKeysForPrincipalPolicy",
          { PolicySourceArn: principal },
          ContextKeys,
        );
        if (keys.ContextKeyNames.some((key) => key.toLowerCase() === MFA_AGE.toLowerCase())) missing.add(MFA_AGE);
      } catch (e) {
        if (!(e instanceof AwsCallError)) throw e;
        ageUnread = `iam:GetContextKeysForPrincipalPolicy could not check MFA age (${label(e.code) ?? "unknown error"}).`;
      }
      if (boundary !== undefined) {
        ageUnread = `${ageUnread} The permissions boundary's MFA age conditions could not be established.`.trim();
      }
    }
    const missingText = [...missing]
      .slice(0, 12)
      .map((key) => label(key) ?? "an unnamed key")
      .join(", ");
    if ((!known && !mfa) || missing.size > 0 || ageUnread !== "" || orgRefused) {
      // Organizations does not return the context keys or matched statements for SCP evaluation.
      const org = orgRefused
        ? "The simulated SCP decision refused the action. AWS withholds its missing context and statements."
        : "";
      return incomplete(
        [
          missing.size === 0 ? "" : `Missing context keys include ${missingText}.`,
          absentNote.trim(),
          ageUnread,
          org,
          decision === "explicitDeny" ? "IAM simulation reports an explicit deny with the context it evaluated." : "",
          matched.trim(),
        ]
          .filter(Boolean)
          .join(" "),
        decision === "explicitDeny" || orgRefused,
      );
    }
    if (decision === undefined) return incomplete("AWS did not report an authorization decision.");
    if (mfa)
      return incomplete(
        `IAM simulation reports ${decision} with the local MFA hint.${matched}`,
        decision === "explicitDeny",
      );
    if (boundary?.AllowedByPermissionsBoundary === false || decision !== "allowed") {
      const cause =
        boundary?.AllowedByPermissionsBoundary === false
          ? "a permissions boundary refusal"
          : decision === "explicitDeny"
            ? "an explicit deny"
            : "no applicable allow";
      const mfaHelp =
        absent.length > 0
          ? " If the policy requires MFA, retry with warden setup go and authenticate at approval."
          : " Review the reported decision and the session's context before retrying.";
      return {
        state: "denied",
        detail: `IAM simulation reports ${cause} for ${request}.${matched}${absentNote}${mfaHelp} Nothing was written.`,
      };
    }
    return {
      state: "allowed",
      detail: `IAM simulation allows ${request} with the recorded session context.${matched}${absentNote} AWS still authorizes the real request.`,
    };
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return incomplete(`iam:SimulatePrincipalPolicy could not run (${label(e.code) ?? "unknown error"}).`);
  }
}

export function eksBootstrapDenial(e: unknown): { passRole: boolean; detail: string } | null {
  if (
    !(e instanceof AwsCallError) ||
    (e.httpStatus !== 403 && e.deniedAction === null && !/AccessDenied|Unauthorized/.test(e.code))
  )
    return null;
  const action = e.deniedAction ?? `${e.service}:${e.action}`;
  const passRole = action.toLowerCase() === ACTION.toLowerCase();
  const policy =
    e.deniedBy !== null
      ? ` AWS reports an explicit deny in a ${e.deniedBy}.`
      : e.noAllowIn === null
        ? ""
        : ` AWS reports no allow in a ${e.noAllowIn}.`;
  return {
    passRole,
    detail: `AWS refused ${label(action) ?? "an unknown action"} during ${e.service}:${e.action} (${label(e.code) ?? "unknown error"}).${policy} Setup stopped. Review the reported action and policy for the current session before retrying.`,
  };
}
