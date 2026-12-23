// The network prerequisites setup reads, and the shared price definitions used by its callers.

import { z } from "zod";
import { PRICES } from "../footprint/list-prices.js";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";
import { GLOBAL_REGION } from "../model/primitives.js";

export { PRICES };

/** The interface endpoints the hub creates (infra/cloudformation/wardensec-hub.yaml), by service. All or none. */
export const HUB_ENDPOINT_SERVICES: readonly string[] = [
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
  "iam",
  "organizations",
  "account",
];
const GLOBAL_ONLY: ReadonlySet<string> = new Set(["iam", "organizations", "account"]);
export const hubPrivateDnsServices = (region: string): ReadonlySet<string> =>
  new Set(HUB_ENDPOINT_SERVICES.filter((svc) => region === GLOBAL_REGION || !GLOBAL_ONLY.has(svc)));
/** Setup places the hub's interface endpoints in two zones (resolve.ts). */
export const ENDPOINT_ZONES = 2;
// The words gate for this file's output: running Warden is never described as costing nothing. Each phrase is
// written once, here.
const FORBIDDEN_PHRASES: readonly string[] = ["free", "no cost", "nothing to pay"];
const FORBIDDEN: readonly [RegExp, string][] = FORBIDDEN_PHRASES.map((p) => [
  new RegExp(`\\b${p.replaceAll(" ", "[\\s-]")}\\b`, "i"),
  `"${p}"`,
]);

export function costWordsIssues(text: string): string[] {
  return FORBIDDEN.filter(([re]) => re.test(text)).map(([, word]) => word);
}

const RolePage = z.object({ Roles: z.array(z.object({ RoleId: z.string().min(1) })) });
const UserPage = z.object({ Users: z.array(z.object({ UserId: z.string().min(1) })) });

export async function readAnalyzerPrincipals(aws: AwsCaller): Promise<{ roles: number; users: number } | undefined> {
  try {
    const [roles, users] = await Promise.all([
      callAllListed(aws, "iam", "ListRoles", { MaxItems: 1000 }, RolePage, "Roles"),
      callAllListed(aws, "iam", "ListUsers", { MaxItems: 1000 }, UserPage, "Users"),
    ]);
    return {
      roles: new Set(roles.Roles.map(({ RoleId }) => RoleId)).size,
      users: new Set(users.Users.map(({ UserId }) => UserId)).size,
    };
  } catch {
    return undefined;
  }
}

// What to enable in AWS: the price of each option that lets Warden read more lives with the list prices
// (src/footprint/list-prices.ts) so the console draws it from the same figures; this file is the cost card's door to
// it.
export { ENABLE_OPTION_IDS, type EnableOptionId, type EnablePrice, enablePrice } from "../footprint/list-prices.js";
