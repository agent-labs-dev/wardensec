import type { AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { type Described, describeOneStack } from "./stack-reads.js";

export const ORG_UPGRADE_REFUSAL =
  "In-place upgrades are unavailable for organization-scoped installs. Keep the current installation running and plan the migration with your AWS Organizations administrator.";

const ORGANIZATION_ID = /^o-[a-z0-9]{10,32}$/;

export const UPGRADE_SCOPE_UNREAD =
  "Warden could not read the install's Watch scope, so rerun from the original installation data directory with a session that can describe the base stack.";

export function upgradeScope(parameters: Described["Parameters"]): boolean | undefined {
  const ids = parameters?.filter((p) => p.ParameterKey === "OrgId") ?? [];
  if (ids.length !== 1) return undefined;
  const id = ids[0]?.ParameterValue;
  if (id === "") return false;
  return id !== undefined && ORGANIZATION_ID.test(id) ? true : undefined;
}

function scopeWords(id: string): string {
  return id === "" ? "Only this account (no organization ID)" : `Organization ${id}`;
}

export async function resumeScopeRefusal(aws: AwsCaller, approved: string): Promise<string | null> {
  for (const name of [STACK_NAMES.base, STACK_NAMES.hub]) {
    let stack: Described | null;
    try {
      stack = await describeOneStack(aws, name, true);
    } catch {
      return `Warden could not read the Watch scope of ${name}. Use a session that can describe that stack and rerun the same command.`;
    }
    if (stack === null || stack.StackStatus === "REVIEW_IN_PROGRESS") continue;
    const id = stack.Parameters?.find((param) => param.ParameterKey === "OrgId")?.ParameterValue ?? "";
    if (id === approved) continue;
    const installed = id === "" || ORGANIZATION_ID.test(id) ? scopeWords(id) : "an invalid organization ID";
    return [
      `${name} was built with ${installed}. Your setup answer requires ${scopeWords(approved)}.`,
      "To install with this answer, remove the partial install with warden uninstall and rebuild from the base with the approved scope.",
    ].join(" ");
  }
  return null;
}
