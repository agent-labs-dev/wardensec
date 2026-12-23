import table from "./nlb-policy-groups.json" with { type: "json" };

/** A documented policy name alone cannot establish negotiated key exchange groups. */
export function documentedHybridNlbPolicy(name: string): boolean {
  return name.includes("-PQ-") && table.unknownPolicies.includes(name);
}
