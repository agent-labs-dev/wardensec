import { z } from "zod";
import data from "../collectors/aws/alb-policy-groups.json" with { type: "json" };
import { normalizeTlsGroupName } from "./classify.js";
import type { ConfiguredOffer } from "./evidence.js";

const policyName = z.string().regex(/^ELBSecurityPolicy-(?:[A-Za-z0-9-]+-)?\d{4}-\d{2}$/);
const groupName = z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/);

const tableSchema = z
  .strictObject({
    version: z.literal(1),
    sourceUrl: z.literal(
      "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html",
    ),
    dateRead: z.iso.date(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    unknownPolicies: z.array(policyName).readonly(),
    policies: z
      .record(
        policyName,
        z
          .array(groupName)
          .min(1)
          .refine((groups) => groups.length === new Set(groups).size)
          .readonly(),
      )
      .refine((policies) => Object.keys(policies).length > 0)
      .readonly(),
  })
  .readonly();

export type AlbPolicyTable = z.infer<typeof tableSchema>;

export function loadAlbPolicyTable(value: unknown): AlbPolicyTable {
  return tableSchema.parse(value);
}

const published = loadAlbPolicyTable(data);

export function documentedAlbOffer(
  policyName: string,
  protocols: readonly string[],
  timestamp: string,
  table: AlbPolicyTable = published,
): { groups: readonly string[]; configured: ConfiguredOffer } | undefined {
  if (!Object.hasOwn(table.policies, policyName)) return undefined;
  const groups = table.policies[policyName];
  const protocolVersion = protocols.includes("TLSv1.3") ? "1.3" : protocols.includes("TLSv1.2") ? "1.2" : undefined;
  if (!groups || !protocolVersion) return undefined;
  return {
    groups,
    configured: {
      scope: "configuration",
      protocol: "TLS",
      protocolVersion,
      policyName,
      role: "server",
      timestamp,
      source: "provider's published policy table",
      confidence: "documented",
      // The table enumerates TLS 1.3 groups. Older protocols can have key exchanges outside its ECDHE list.
      complete: protocols.length === 1 && protocolVersion === "1.3",
      documentation: { url: table.sourceUrl, dateRead: table.dateRead, sha256: table.sha256 },
      choices: groups.map((name) => ({
        kind: "tls-group",
        name: normalizeTlsGroupName("elb-describe-ssl-policies", name),
      })),
    },
  };
}
