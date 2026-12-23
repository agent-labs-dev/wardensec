import { z } from "zod";
import data from "./apigateway-policies.json" with { type: "json" };

const name = z.string().regex(/^[A-Za-z0-9_]{1,128}$/);
const row = z
  .strictObject({
    protocols: z
      .array(z.enum(["TLS1.3", "TLS1.2", "TLS1.1", "TLS1.0"]))
      .min(1)
      .readonly(),
    ciphers: z.partialRecord(
      z.enum(["TLS1.3", "TLS1.2", "TLS1.0-TLS1.2"]),
      z
        .array(z.string().regex(/^[A-Za-z0-9_-]{1,64}$/))
        .min(1)
        .readonly(),
    ),
    customDomainsOnly: z.literal(true).optional(),
  })
  .readonly();
const source = {
  url: z.url({ protocol: /^https$/ }),
  dateRead: z.iso.date(),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
};
const table = z
  .strictObject({
    version: z.literal(1),
    sourceUrl: z.literal(
      "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html",
    ),
    dateRead: source.dateRead,
    sha256: source.sha256,
    fixedPolicySource: z.strictObject(source).readonly(),
    regional: z.record(name, row).readonly(),
    edge: z.record(name, row).readonly(),
    hybridKeyExchange: z.array(name).readonly(),
    httpAndWebSocketPolicy: name,
  })
  .readonly()
  .parse(data);

const documentation = { url: table.sourceUrl, dateRead: table.dateRead, sha256: table.sha256 };

function classTable(endpointType: string) {
  if (endpointType === "EDGE") return table.edge;
  return endpointType === "REGIONAL" || endpointType === "PRIVATE" ? table.regional : undefined;
}

/** The provider's published row for an exact policy name on one endpoint type; undefined when it is not listed. */
export function documentedApiGatewayPolicy(policyName: string, endpointType: string, customDomain: boolean) {
  const rows = classTable(endpointType);
  const found = rows && Object.hasOwn(rows, policyName) ? rows[policyName] : undefined;
  if (!found || (found.customDomainsOnly && !customDomain)) return undefined;
  return {
    protocols: found.protocols,
    ciphers: found.ciphers,
    hybridKeyExchangeDocumented: table.hybridKeyExchange.includes(policyName),
    documentation,
  };
}

/** Published policies the provider describes with hybrid key exchange, for one endpoint type. */
export function documentedHybridPolicies(endpointType: string): readonly string[] {
  const rows = classTable(endpointType);
  return rows ? table.hybridKeyExchange.filter((policy) => Object.hasOwn(rows, policy)) : [];
}

/** The one policy the provider documents for HTTP and WebSocket APIs; a customer cannot choose another. */
export const fixedHttpPolicy = {
  policyName: table.httpAndWebSocketPolicy,
  documentation: table.fixedPolicySource,
} as const;
