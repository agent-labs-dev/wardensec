import table from "../collectors/aws/nlb-policy-groups.json" with { type: "json" };

export { documentedHybridNlbPolicy } from "../collectors/aws/nlb-policy-groups.js";

export function documentedNlbPolicyName(name: string) {
  if (!table.unknownPolicies.includes(name)) return undefined;
  return {
    url: table.sourceUrl,
    dateRead: table.dateRead,
    sha256: table.sha256,
    keyExchangeGroups: "unknown" as const,
  };
}
