import type { classicElbClient } from "../awslite/svc/elb-classic.js";
import { type ClassicReadClient, collectClassicInventory } from "../collectors/aws/pq-classic.js";
import { classifyEvidence } from "../pq/classify.js";
import { assessCoverage, type CollectorOutcome } from "../pq/coverage.js";
import { canonicalEffectiveResource, type PostQuantumFinding } from "../pq/evidence.js";
import { ALB_SURFACE, type AlbPostQuantumReport, NLB_SURFACE } from "./pq-alb.js";
import { listing } from "./pq-alb-reads.js";
import { scanReadPass } from "./scan-read.js";

const CLASSIC_SURFACE = "03";

const CLASSIC_PROTOCOLS = new Set([
  "Protocol-SSLv2",
  "Protocol-SSLv3",
  "Protocol-TLSv1",
  "Protocol-TLSv1.1",
  "Protocol-TLSv1.2",
]);
const REFERENCE = "Reference-Security-Policy";
const CIPHER_ORDER = "Server-Defined-Cipher-Order";

function classicOffer(
  policies: Awaited<ReturnType<typeof collectClassicInventory>>["listeners"][number]["policies"],
  policyResolved: boolean,
) {
  const attributes = new Map<string, Set<string | null>>();
  for (const { PolicyAttributeDescriptions } of policies) {
    for (const { AttributeName, AttributeValue } of PolicyAttributeDescriptions ?? []) {
      const values = attributes.get(AttributeName) ?? new Set();
      values.add(AttributeValue);
      attributes.set(AttributeName, values);
    }
  }
  const references = [...(attributes.get(REFERENCE) ?? [])];
  const unrecognisedProtocolAttributes = [...attributes.keys()].filter(
    (name) => name.startsWith("Protocol-") && !CLASSIC_PROTOCOLS.has(name),
  );
  const cipherNames = new Set(
    [...attributes.keys()].filter(
      (name) => !name.startsWith("Protocol-") && name !== REFERENCE && name !== CIPHER_ORDER,
    ),
  );
  const invalid = (names: ReadonlySet<string>) =>
    [...attributes].some(
      ([name, values]) => names.has(name) && (values.size !== 1 || (!values.has("true") && !values.has("false"))),
    );
  const enabled = (names: ReadonlySet<string>) =>
    [...attributes].flatMap(([name, values]) => (names.has(name) && values.has("true") ? [name] : []));
  let reason: string | null = null;
  if (policies.length > 1) reason = "Multiple attached negotiation policies";
  else if (!policyResolved) reason = "Effective negotiation policy unavailable";
  else if (references.length) reason = "Predefined policy reference unresolved";
  else if (invalid(CLASSIC_PROTOCOLS) || invalid(cipherNames)) reason = "Conflicting or invalid policy attributes";
  const protocols = reason ? [] : enabled(CLASSIC_PROTOCOLS).map((name) => name.slice("Protocol-".length));
  const ciphers = reason ? [] : enabled(cipherNames);
  return {
    protocols: protocols.length ? protocols : ("unknown" as const),
    ciphers: ciphers.length ? ciphers : ("unknown" as const),
    serverDefinedCipherOrder:
      attributes.get(CIPHER_ORDER)?.size === 1 && policyResolved
        ? attributes.get(CIPHER_ORDER)?.has("true")
          ? true
          : attributes.get(CIPHER_ORDER)?.has("false")
            ? false
            : null
        : null,
    reason,
    references,
    unrecognisedProtocolAttributes,
  };
}

export function classicElbReadsFrom(
  client: ReturnType<typeof classicElbClient>,
  ready: () => Promise<void>,
): ClassicReadClient {
  return {
    describeLoadBalancers: () =>
      listing(ready, (token) => scanReadPass("aws_collector", () => client.describeLoadBalancers(token))),
    describeLoadBalancerPolicies: (name, policies) =>
      listing(ready, () => scanReadPass("aws_collector", () => client.describeLoadBalancerPolicies(name, policies))),
  };
}

export async function addLoadBalancerSurfaces(
  alb: AlbPostQuantumReport,
  nlb: AlbPostQuantumReport,
  classicClient: (region: string) => ClassicReadClient,
) {
  const classicListeners = [];
  const outcomes: CollectorOutcome[] = [...alb.outcomes, ...nlb.outcomes];
  for (const region of alb.regions) {
    const scope = {
      account: alb.account,
      surfaceId: CLASSIC_SURFACE,
      service: "ELB",
      location: { scope: "regional", region } as const,
    };
    const classic = await collectClassicInventory(classicClient(region));
    outcomes.push(...classic.outcomes.map((outcome) => ({ ...scope, ...outcome })));
    for (const { balancer, listener, policyNames, policies, policyResolved } of classic.listeners) {
      outcomes.push({
        ...scope,
        operation: "DescribeLoadBalancerPolicies",
        status: "visible-but-algorithm-unknown",
        reason: "Policy attributes do not enumerate exact key exchange groups",
      });
      const resource = canonicalEffectiveResource({
        kind: "service-id",
        namespace: "classic-elb-listener",
        id: `${balancer.LoadBalancerName}:${listener.LoadBalancerPort}`,
      });
      if (!resource) {
        outcomes.push({
          ...scope,
          operation: "DescribeLoadBalancers",
          status: "partial",
          reason: "Listener identity unavailable",
          unreadInputs: 1,
        });
        continue;
      }
      const offer = classicOffer(policies, policyResolved);
      const finding: PostQuantumFinding = {
        parent: {
          account: alb.account,
          region,
          resource,
          leg: "frontend",
          use: "key-establishment",
          purpose: "key-establishment",
        },
        exposure:
          balancer.Scheme === "internet-facing"
            ? "internet-facing"
            : balancer.Scheme === "internal"
              ? "private"
              : "unknown",
        retention: "unknown",
        evidence: {
          use: "key-establishment",
          configured: {
            scope: "configuration",
            protocol: listener.Protocol === "SSL" ? "SSL/TLS" : "TLS",
            protocolVersion: offer.protocols === "unknown" ? offer.protocols : offer.protocols.join(", "),
            role: "server",
            timestamp: alb.timestamp,
            source: policies.length ? "DescribeLoadBalancerPolicies" : "DescribeLoadBalancers",
            confidence: "direct",
            complete: false,
            ...(policies.length === 1 ? { policyName: policies[0]?.PolicyName } : {}),
          },
          providerLimitation: {
            source: "ELB",
            operation: "DescribeLoadBalancerPolicies",
            reason: "Exact key exchange groups are unavailable",
          },
        },
      };
      classicListeners.push({
        finding,
        classification: classifyEvidence(finding.evidence),
        region,
        loadBalancer: balancer.LoadBalancerName,
        dnsName: balancer.DNSName,
        scheme: balancer.Scheme,
        protocol: listener.Protocol,
        port: listener.LoadBalancerPort,
        certificateReference: listener.SSLCertificateId,
        policyNames,
        offer,
        policies: policies.map((policy) => ({
          name: policy.PolicyName,
          attributes: policy.PolicyAttributeDescriptions ?? [],
        })),
      });
    }
  }
  return {
    ...alb,
    listeners: [...alb.listeners, ...nlb.listeners],
    passthrough: nlb.passthrough,
    classicListeners,
    outcomes,
    coverage: assessCoverage({
      account: alb.account,
      regions: alb.regions,
      requestedSurfaceIds: [ALB_SURFACE, NLB_SURFACE, CLASSIC_SURFACE],
      clustersRequested: [],
      eligibility: [],
      outcomes,
    }),
  };
}

export type LoadBalancerPostQuantumReport = Awaited<ReturnType<typeof addLoadBalancerSurfaces>>;
