import data from "./data/cloudfront-policy-groups.json" with { type: "json" };

const policies: Readonly<Record<string, readonly string[]>> = data.policies;

export function documentedCloudFrontOffer(policyName: string) {
  const protocols = Object.hasOwn(policies, policyName) ? policies[policyName] : undefined;
  if (!protocols?.includes("TLSv1.3")) return undefined;
  return {
    protocols,
    serviceGroupEvidence: {
      protocol: "TLSv1.3",
      groups: data.serviceTls13Groups,
      source: "provider's published viewer documentation",
      confidence: "documented",
      documentation: { url: data.sourceUrl, dateRead: data.dateRead, sha256: data.sha256 },
    },
  };
}
