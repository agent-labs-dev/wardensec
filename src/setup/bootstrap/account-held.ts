import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllPages } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { DEPLOY_ROLE_NAME, SERIAL_DEPLOY_ROLE_NAME } from "../../install/deploy-window.js";
import { raiseSetupRefusal } from "../refusal.js";
import { BOOTSTRAP_DEPLOYMENT_ROLE } from "./deployment.js";

export const ACCOUNT_ROLE_NAMES = [
  "Wardensec-Installer",
  DEPLOY_ROLE_NAME,
  SERIAL_DEPLOY_ROLE_NAME,
  BOOTSTRAP_DEPLOYMENT_ROLE,
  "IAM",
] as const;

const HeldRole = z.object({
  Role: z
    .object({
      Arn: z.string().optional(),
      Path: z.string().optional(),
      AssumeRolePolicyDocument: z.string().optional(),
      PermissionsBoundary: z.object({ PermissionsBoundaryArn: z.string().optional() }).optional(),
      Tags: z.array(z.object({ Key: z.string().optional(), Value: z.string().optional() })).optional(),
    })
    .optional(),
});

export type DescribedIamRole = NonNullable<z.infer<typeof HeldRole>["Role"]>;

export type AccountHeldCode = "BOOTSTRAP_ACCOUNT_HELD" | "BOOTSTRAP_ROLE_NAME_COLLISION" | "BOOTSTRAP_OUTPUT_UNREAD";

export interface AccountHeldRefusal {
  readonly ok: false;
  readonly code: AccountHeldCode;
  readonly detail: string;
  readonly next: string[];
}

function trustsWardenGateInventory(rawDocument: string | undefined): boolean {
  if (!rawDocument) return false;
  try {
    const decoded = rawDocument.includes("%") ? decodeURIComponent(rawDocument) : rawDocument;
    const parsed = JSON.parse(decoded) as { Statement?: unknown };
    const statements = Array.isArray(parsed.Statement) ? parsed.Statement : parsed.Statement ? [parsed.Statement] : [];
    return statements.some((item) => {
      if (typeof item !== "object" || item === null) return false;
      const stmt = item as Record<string, unknown>;
      if (stmt.Effect !== "Allow") return false;
      const cond =
        typeof stmt.Condition === "object" && stmt.Condition !== null
          ? (stmt.Condition as Record<string, unknown>)
          : null;
      const arnEq =
        typeof cond?.ArnEquals === "object" && cond.ArnEquals !== null
          ? (cond.ArnEquals as Record<string, unknown>)
          : null;
      const strEq =
        typeof cond?.StringEquals === "object" && cond.StringEquals !== null
          ? (cond.StringEquals as Record<string, unknown>)
          : null;
      const principalArn = arnEq?.["aws:PrincipalArn"];
      const sessionName = strEq?.["sts:RoleSessionName"];
      return (
        typeof principalArn === "string" &&
        /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Gate$/.test(principalArn) &&
        sessionName === "wardensec-inventory"
      );
    });
  } catch {
    return false;
  }
}

export function isWardenOwnedIamRole(role: DescribedIamRole | undefined): boolean {
  if (role === undefined) return false;
  const tags = role.Tags ?? [];
  if (
    tags.some(
      (tag) =>
        (tag.Key === "wardensec:install" && typeof tag.Value === "string" && tag.Value.trim() !== "") ||
        (tag.Key === "aws:cloudformation:stack-name" && tag.Value === STACK_NAMES.base),
    )
  ) {
    return true;
  }
  if (role.Path !== "/wardensec/") return false;
  const boundary = role.PermissionsBoundary?.PermissionsBoundaryArn ?? "";
  if (/:policy\/wardensec\/InventoryBoundary$/.test(boundary)) return true;
  return trustsWardenGateInventory(role.AssumeRolePolicyDocument);
}

export async function accountHeld(
  aws: AwsCaller,
  region: string,
  oneInstallSentence: string,
): Promise<AccountHeldRefusal | null> {
  for (const role of ACCOUNT_ROLE_NAMES) {
    let described: z.infer<typeof HeldRole>;
    try {
      described = await aws.call("iam", "GetRole", { RoleName: role }, HeldRole);
    } catch (e) {
      if (e instanceof AwsCallError && (e.code === "NoSuchEntity" || e.code === "NoSuchEntityException")) continue;
      if (!(e instanceof AwsCallError)) throw e;
      return {
        ok: false,
        code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
        detail: `iam:GetRole of ${role} failed (${e.code}), so whether another Warden install holds this account is unknown; nothing was written`,
        next: ["Use an administrator session that can read IAM roles, then run warden setup again."],
      };
    }
    if (role === "IAM" && !isWardenOwnedIamRole(described.Role)) {
      const arn = described.Role?.Arn ?? "role/IAM";
      return {
        ok: false,
        code: raiseSetupRefusal("BOOTSTRAP_ROLE_NAME_COLLISION", ["PREFLIGHT", "APPROVED"]),
        detail: `existing role ${arn} already uses the name IAM that ${STACK_NAMES.base} needs; nothing was written`,
        next: [
          `Rename or remove ${arn}, or install in an AWS account without an unrelated role named IAM, then run warden setup again.`,
        ],
      };
    }
    return {
      ok: false,
      code: raiseSetupRefusal("BOOTSTRAP_ACCOUNT_HELD", "APPROVED"),
      detail: `role/${role} exists in this account but wardensec-base is not in ${region}; nothing was written`,
      next: [
        oneInstallSentence,
        "Run warden setup in the Region of this account's Warden install, or remove that install with warden uninstall there first.",
      ],
    };
  }
  try {
    const pages = await callAllPages(
      aws,
      "iam",
      "ListPolicies",
      { Scope: "Local" },
      z.object({
        Policies: z.array(z.object({ PolicyName: z.string() })),
      }),
    );
    const conflict = pages
      .flatMap((p) => p.Policies)
      .find((p) => ["inventoryread", "inventoryboundary"].includes(p.PolicyName.toLowerCase()));
    if (conflict)
      return {
        ok: false,
        code: raiseSetupRefusal("BOOTSTRAP_ACCOUNT_HELD", "APPROVED"),
        detail: `Local policy ${conflict.PolicyName} already exists without this base in ${region}; nothing was written`,
        next: [oneInstallSentence, "Check which administrator stack owns the policy before installing."],
      };
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return {
      ok: false,
      code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      detail: `iam:ListPolicies failed (${e.code}); the reader policy names could not be verified`,
      next: ["Use an administrator session that can list local IAM policies and run setup again."],
    };
  }
  return null;
}
