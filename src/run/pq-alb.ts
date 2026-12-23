import { type AlbInventoryInput, type AlbInventoryListener, collectAlbInventory } from "../collectors/aws/pq-alb.js";
import { type AlbPolicyTable, documentedAlbOffer } from "../pq/alb-policy-groups.js";
import { classifyEvidence } from "../pq/classify.js";
import { assessCoverage, type CollectorOutcome } from "../pq/coverage.js";
import { canonicalEffectiveResource, type FindingParent, type PostQuantumFinding } from "../pq/evidence.js";

import { documentedHybridNlbPolicy, documentedNlbPolicyName } from "../pq/nlb-policy-groups.js";

export const ALB_SURFACE = "01";
export const NLB_SURFACE = "02";

interface AlbScanInput extends AlbInventoryInput {
  timestamp: string;
  policyTable?: AlbPolicyTable;
}

export async function collectAlbPostQuantum(input: AlbScanInput) {
  const network = input.kind === "network";
  const surfaceId = network ? NLB_SURFACE : ALB_SURFACE;
  const inventory = await collectAlbInventory(input);
  const scope = (region: string) => ({
    account: inventory.account,
    service: "ELBv2",
    surfaceId,
    location: { scope: "regional", region } as const,
  });
  const outcomes: CollectorOutcome[] = inventory.outcomes
    .filter(({ operation }) => !network || operation !== "DescribeTags")
    .map(({ region, ...outcome }) => ({
      ...scope(region),
      ...outcome,
    }));
  const record = (
    region: string,
    operation: string,
    status: CollectorOutcome["status"],
    reason: string,
    unreadInputs?: number,
  ) => {
    outcomes.push({
      ...scope(region),
      operation,
      status,
      reason,
      ...(unreadInputs === undefined ? {} : { unreadInputs }),
    });
  };
  const listeners: AlbListenerFinding[] = [];
  for (const {
    region,
    balancer,
    listener,
    policy,
    certificateArns,
    certificatesComplete,
    noCertificateReferences,
  } of inventory.listeners) {
    const resource = canonicalEffectiveResource({ kind: "arn", arn: listener.arn });
    if (!resource) {
      record(region, "DescribeListeners", "partial", "Listener identity unavailable");
      continue;
    }
    const policyName = listener.sslPolicy;
    const documented =
      !network && policy?.SslProtocols
        ? documentedAlbOffer(policy.Name, policy.SslProtocols, input.timestamp, input.policyTable)
        : undefined;
    const parent: FindingParent = {
      account: inventory.account,
      region,
      resource,
      leg: "frontend",
      use: "key-establishment",
      purpose: "key-establishment",
    };
    const exposure =
      balancer.scheme === "internet-facing"
        ? "internet-facing"
        : balancer.scheme === "internal"
          ? "private"
          : "unknown";
    const finding: PostQuantumFinding = {
      parent,
      exposure,
      retention: "unknown",
      declarations: [{ resource: balancer.arn, relationship: "attaches" }],
      evidence: {
        use: parent.use,
        configured: documented?.configured ?? {
          scope: "configuration",
          protocol: "TLS",
          protocolVersion: policy?.SslProtocols?.join(", ") || "unknown",
          role: "server",
          timestamp: input.timestamp,
          source: policy ? "DescribeSSLPolicies" : "DescribeListeners",
          confidence: "direct",
          complete: false,
          ...(policyName ? { policyName } : {}),
        },
        ...(!documented
          ? {
              providerLimitation: {
                operation: "DescribeSSLPolicies",
                reason: policy ? "No matching published group evidence" : "Policy read did not resolve",
                source: "ELBv2",
              },
            }
          : {}),
      },
    };
    const certificateFindings: PostQuantumFinding[] = certificateArns.map((id) => ({
      ...finding,
      parent: { ...parent, use: "signature", purpose: "certificate-subject-key" },
      component: { kind: "sni-certificate", id },
      evidence: {
        use: "signature",
        providerLimitation: {
          operation: "DescribeListenerCertificates",
          reason: "Only the certificate reference was read",
          source: "ELBv2",
        },
      },
    }));
    const classification = classifyEvidence(finding.evidence);
    if (network && (!policy?.SslProtocols?.length || !policy.Ciphers?.length)) {
      record(region, "DescribeSSLPolicies", "partial", "Policy details unavailable", 1);
    }
    if (!documented || classification.configured.choices.some(({ match }) => match === "unknown")) {
      record(
        region,
        "DescribeSSLPolicies",
        "visible-but-algorithm-unknown",
        policy ? "Published group evidence unavailable or incomplete" : "Policy details unavailable",
      );
    }
    const groupFindings: PostQuantumFinding[] = documented
      ? documented.groups.map((id, index) => ({
          ...finding,
          component: { kind: "group", id },
          evidence: {
            use: "key-establishment",
            configured: {
              ...documented.configured,
              choices: (documented.configured.choices ?? []).slice(index, index + 1),
              complete: false,
            },
          },
        }))
      : [];
    listeners.push({
      surfaceId,
      ...(network && policy
        ? {
            documentedPolicyName: documentedNlbPolicyName(policy.Name),
            hybridPolicy: policyName === policy.Name && documentedHybridNlbPolicy(policy.Name),
          }
        : {}),
      finding,
      certificateFindings,
      classification,
      groups: documented?.groups ?? [],
      groupFindings,
      policy: policy ?? null,
      port: listener.port,
      dnsName: balancer.dnsName ?? null,
      mutualAuthentication: listener.mutualAuthentication,
      certificatesComplete,
      ...(noCertificateReferences ? { noCertificateReferences } : {}),
    });
  }
  const coverage = assessCoverage({
    account: inventory.account,
    regions: inventory.regions,
    requestedSurfaceIds: [surfaceId],
    clustersRequested: [],
    eligibility: [],
    outcomes,
  });
  return {
    account: inventory.account,
    timestamp: input.timestamp,
    regions: inventory.regions,
    listeners,
    excluded: inventory.excluded,
    coverage,
    outcomes,
    passthrough: inventory.passthrough.map(({ region, balancer, listener }) => ({
      region,
      balancer: balancer.arn,
      listener: listener.arn,
      port: listener.port,
      protocol: listener.protocol,
      outcome: "not-terminated-here" as const,
    })),
  };
}

interface AlbListenerFinding {
  surfaceId: string;
  hybridPolicy?: boolean;
  documentedPolicyName?: ReturnType<typeof documentedNlbPolicyName>;
  finding: PostQuantumFinding;
  certificateFindings: readonly PostQuantumFinding[];
  groups: readonly string[];
  groupFindings: readonly PostQuantumFinding[];
  classification: ReturnType<typeof classifyEvidence>;
  policy: NonNullable<AlbInventoryListener["policy"]> | null;
  port: number | null;
  dnsName: string | null;
  mutualAuthentication: AlbInventoryListener["listener"]["mutualAuthentication"];
  certificatesComplete: boolean;
  noCertificateReferences?: boolean;
}

export type AlbPostQuantumReport = Awaited<ReturnType<typeof collectAlbPostQuantum>>;
