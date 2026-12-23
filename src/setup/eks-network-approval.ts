import { collectPages } from "../awslite/protocol.js";
import type { Ec2Client, SecurityGroupRule } from "../awslite/svc/ec2.js";

export const PRIVATE_API_PORT = 443;
export type EmbeddedCaller = "node" | "hands" | "verifier";

export interface PrivateApiPath {
  readonly caller: EmbeddedCaller;
  readonly source: string;
  readonly destination: string;
  readonly owner: string;
}

export interface PrivateApiRule extends PrivateApiPath {
  readonly ruleId: string;
  readonly direction: "ingress";
  readonly protocol: "tcp";
  readonly port: typeof PRIVATE_API_PORT;
}

type RuleReader = Pick<Ec2Client, "describeSecurityGroupRules">;
const RULE_BOUNDS = { maxPages: 64, maxItems: 4096 };
const groupId = /^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/;
const ruleId = /^sgr-(?:[a-f0-9]{8}|[a-f0-9]{17})$/;

const isExactIngress = (rule: SecurityGroupRule, path: PrivateApiPath) =>
  !rule.isEgress &&
  (rule.ipProtocol === "tcp" || rule.ipProtocol === "6") &&
  rule.fromPort === PRIVATE_API_PORT &&
  rule.toPort === PRIVATE_API_PORT &&
  rule.groupId === path.destination &&
  rule.referencedGroupId === path.source &&
  rule.cidrIpv4 === null &&
  rule.cidrIpv6 === null &&
  rule.prefixListId === null;

/** The administrator supplies endpoint groups and their owners from the verified endpoint inventory. */
export async function readPrivateApiRules(
  admin: RuleReader,
  paths: readonly PrivateApiPath[],
): Promise<{ rules: PrivateApiRule[]; missing: PrivateApiPath[] }> {
  const groupsRead = new Map<string, readonly SecurityGroupRule[]>();
  const rules: PrivateApiRule[] = [];
  const missing: PrivateApiPath[] = [];
  for (const path of paths) {
    if (
      !groupId.test(path.source) ||
      !groupId.test(path.destination) ||
      path.source === path.destination ||
      !/^\d{12}$/.test(path.owner)
    )
      throw new Error("Cannot verify the private cluster API security groups.");
    let entries = groupsRead.get(path.destination);
    if (entries === undefined) {
      entries = await collectPages((token) => admin.describeSecurityGroupRules(path.destination, token), RULE_BOUNDS);
      groupsRead.set(path.destination, entries);
    }
    if (entries.some((entry) => entry.groupId !== path.destination || !ruleId.test(entry.ruleId)))
      throw new Error("Cannot verify the private cluster API rules.");
    const matches = entries.filter((rule) => isExactIngress(rule, path));
    if (matches.length > 1) throw new Error("Found several matching private cluster API rules.");
    const match = matches[0];
    if (match === undefined) missing.push(path);
    else rules.push({ ...path, ruleId: match.ruleId, direction: "ingress", protocol: "tcp", port: PRIVATE_API_PORT });
  }
  return { rules, missing };
}

/** Retain customer rule IDs for an administrator's removal preview. */
export function customerGroupReferences(
  customerRules: readonly SecurityGroupRule[],
  ownedGroups: ReadonlySet<string>,
): SecurityGroupRule[] {
  return customerRules.filter(
    (rule) =>
      !ownedGroups.has(rule.groupId) && rule.referencedGroupId !== null && ownedGroups.has(rule.referencedGroupId),
  );
}
