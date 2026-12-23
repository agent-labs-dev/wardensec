import type { TaskNetwork } from "./table.js";
// The entire admitted rule set is one public TCP range and optionally the default outbound rule.
// Keeping the rule IDs preserves references and makes the inverse address the same two objects.
export function taskRules(n: TaskNetwork, restore: boolean) {
  const CidrIpv4 = restore ? "0.0.0.0/0" : n.Address + "/32";
  const inbound = {
    SecurityGroupRuleId: n.IngressId,
    SecurityGroupRule: { IpProtocol: "tcp", FromPort: n.FromPort, ToPort: n.ToPort, CidrIpv4 },
  };
  return n.EgressId === null
    ? [inbound]
    : [inbound, { SecurityGroupRuleId: n.EgressId, SecurityGroupRule: { IpProtocol: "-1", CidrIpv4 } }];
}
