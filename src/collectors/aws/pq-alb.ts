const OPERATIONS = [
  "DescribeLoadBalancers",
  "DescribeTags",
  "DescribeListeners",
  "DescribeSSLPolicies",
  "DescribeListenerCertificates",
] as const;
type Operation = (typeof OPERATIONS)[number];

type ReadStatus = "covered" | "access-denied" | "not-applicable" | "partial" | "unavailable";

export interface AlbReadOutcome {
  status: ReadStatus;
  reason?: string;
  unreadInputs?: number;
}

export interface AlbRegionalOutcome extends AlbReadOutcome {
  region: string;
  operation: Operation;
}

export interface AlbListing<T> {
  items: readonly T[];
  complete: boolean;
  outcome?: AlbReadOutcome;
}

interface Balancer {
  arn: string;
  type: string | null;
  scheme: string | null;
  dnsName: string | null;
}

interface Listener {
  arn: string;
  loadBalancerArn: string;
  port: number | null;
  protocol: string | null;
  sslPolicy: string | null;
  certificates: readonly string[];
  mutualAuthentication: {
    Mode: string | null;
    TrustStoreArn: string | null;
    IgnoreClientCertificateExpiry?: boolean | null;
    AdvertiseTrustStoreCaNames?: string | null;
    TrustStoreAssociationStatus?: string | null;
  } | null;
}

interface SslPolicy {
  Name: string;
  SslProtocols: readonly string[] | null;
  Ciphers: readonly { Name: string }[] | null;
}

export interface AlbInventoryListener {
  region: string;
  balancer: Balancer;
  listener: Listener;
  policy: SslPolicy | undefined;
  certificateArns: readonly string[];
  certificatesComplete: boolean;
  noCertificateReferences?: boolean;
}

export interface AlbReadClient {
  describeLoadBalancers(): Promise<AlbListing<Balancer>>;
  describeLoadBalancerTagKeys(arn: string): Promise<{ keys: readonly string[] } | { outcome: AlbReadOutcome }>;
  describeListenerConfigurations(arn: string): Promise<AlbListing<Listener>>;
  describeSslPolicies(name: string): Promise<AlbListing<SslPolicy>>;
  describeListenerCertificates(arn: string): Promise<AlbListing<{ CertificateArn: string }>>;
}

export interface AlbInventoryInput {
  account: string;
  kind?: "application" | "network";
  regions: readonly string[];
  client: (region: string) => AlbReadClient | null;
}

export async function collectAlbInventory(input: AlbInventoryInput) {
  const network = input.kind === "network";
  const outcomes: AlbRegionalOutcome[] = [];
  const listeners: AlbInventoryListener[] = [];
  const passthrough: { region: string; balancer: Balancer; listener: Listener }[] = [];
  const excluded: { arn: string; region: string; reason: string }[] = [];
  const regions = [...new Set(input.regions)];
  for (const region of regions) {
    const client = input.client(region);
    if (!client) continue;
    const firstOutcome = outcomes.length;
    const firstListener = listeners.length;
    const attempted = new Set<Operation>();
    const record = (operation: Operation, status: ReadStatus, reason?: string, unreadInputs?: number) => {
      attempted.add(operation);
      outcomes.push({
        region,
        operation,
        status,
        ...(reason === undefined ? {} : { reason }),
        ...(unreadInputs === undefined ? {} : { unreadInputs }),
      });
    };
    const listing = async <T>(operation: Operation, call: () => Promise<AlbListing<T>>) => {
      attempted.add(operation);
      const result = await call();
      if (result.outcome) outcomes.push({ region, operation, ...result.outcome });
      return result;
    };
    const inventory = await listing("DescribeLoadBalancers", () => client.describeLoadBalancers());
    const balancers = new Map(inventory.items.map((balancer) => [balancer.arn, balancer]));
    const seen = new Set<string>();
    const policies = new Map<string, SslPolicy | undefined>();
    let unreadTags = Number(!inventory.complete);
    let skippedListenerLists = unreadTags;
    let unreadListenerInputs = 0;
    for (const balancer of balancers.values()) {
      if (balancer.type !== (input.kind ?? "application")) {
        if (balancer.type === null) {
          record("DescribeLoadBalancers", "partial", "Load balancer type unavailable", 1);
          unreadTags++;
          skippedListenerLists++;
        }
        continue;
      }
      if (
        !balancer.arn.includes(
          `:elasticloadbalancing:${region}:${input.account}:loadbalancer/${network ? "net" : "app"}/`,
        )
      ) {
        record("DescribeLoadBalancers", "partial", "Load balancer outside requested scope", 1);
        unreadTags++;
        skippedListenerLists++;
        continue;
      }
      if (!network) {
        const tags = await client.describeLoadBalancerTagKeys(balancer.arn);
        if ("outcome" in tags) {
          record("DescribeTags", tags.outcome.status, tags.outcome.reason, tags.outcome.unreadInputs);
          skippedListenerLists++;
          continue;
        }
        if (
          tags.keys.some(
            (key) =>
              key.startsWith("ingress.k8s.aws/") ||
              key === "elbv2.k8s.aws/cluster" ||
              key === "eks:eks-cluster-name" ||
              key.startsWith("kubernetes.io/cluster/"),
          )
        ) {
          excluded.push({ arn: balancer.arn, region, reason: "Controller-managed load balancer" });
          record("DescribeTags", "not-applicable", "Controller-managed load balancer");
          continue;
        }
        record("DescribeTags", "covered");
      }
      const listed = await listing("DescribeListeners", () => client.describeListenerConfigurations(balancer.arn));
      unreadListenerInputs += Number(!listed.complete);
      const listenerPrefix = `${balancer.arn.replace(":loadbalancer/", ":listener/")}/`;
      for (const listener of listed.items) {
        if (
          listener.loadBalancerArn !== balancer.arn ||
          !listener.arn.startsWith(listenerPrefix) ||
          listener.protocol === null
        ) {
          record("DescribeListeners", "partial", "Listener binding or protocol unavailable", 1);
          unreadListenerInputs++;
          continue;
        }
        if (seen.has(listener.arn)) continue;
        if (network && ["TCP", "TCP_UDP", "QUIC", "TCP_QUIC"].includes(listener.protocol)) {
          seen.add(listener.arn);
          passthrough.push({ region, balancer, listener });
          continue;
        }
        if (listener.protocol !== (network ? "TLS" : "HTTPS")) {
          if (network && listener.protocol !== "UDP") {
            record("DescribeListeners", "partial", "Listener protocol unrecognized", 1);
            unreadListenerInputs++;
          }
          continue;
        }
        seen.add(listener.arn);
        if (
          network &&
          listener.mutualAuthentication?.Mode === "verify" &&
          !listener.mutualAuthentication.TrustStoreArn
        ) {
          record("DescribeListeners", "partial", "Mutual TLS trust store reference unavailable", 1);
        }
        const policyName = listener.sslPolicy;
        if (!policyName) record("DescribeSSLPolicies", "partial", "Listener policy name unavailable", 1);
        if (policyName && !policies.has(policyName)) {
          const readback = await listing("DescribeSSLPolicies", () => client.describeSslPolicies(policyName));
          const matches = readback.items.filter(({ Name }) => Name === policyName);
          policies.set(policyName, readback.complete && matches.length === 1 ? matches[0] : undefined);
        }
        const policy = policyName ? policies.get(policyName) : undefined;
        const certificates = await listing("DescribeListenerCertificates", () =>
          client.describeListenerCertificates(listener.arn),
        );
        const certificateArns = [
          ...new Set([...listener.certificates, ...certificates.items.map(({ CertificateArn }) => CertificateArn)]),
        ];
        const noCertificateReferences = network && certificates.complete && certificateArns.length === 0;
        if (noCertificateReferences) {
          record("DescribeListenerCertificates", "partial", "Provider returned no certificate references", 1);
        }
        listeners.push({
          region,
          balancer,
          listener,
          policy,
          certificateArns,
          certificatesComplete: certificates.complete && !noCertificateReferences,
          ...(noCertificateReferences ? { noCertificateReferences } : {}),
        });
      }
    }
    if (network && listeners.length === firstListener && skippedListenerLists + unreadListenerInputs === 0) {
      for (const outcome of outcomes.slice(firstOutcome)) {
        if (outcome.status === "covered") {
          outcome.status = "not-applicable";
          outcome.reason = "No TLS termination listeners";
        }
      }
    }
    const unreadDownstream = skippedListenerLists + unreadListenerInputs;
    const skippedInputs: Partial<Record<Operation, number>> = {
      DescribeTags: unreadTags,
      DescribeListeners: skippedListenerLists,
      DescribeSSLPolicies: unreadDownstream,
      DescribeListenerCertificates: unreadDownstream,
    };
    for (const operation of OPERATIONS) {
      const unread = skippedInputs[operation] ?? 0;
      if (unread > 0) record(operation, "partial", "Upstream reads were incomplete", unread);
      else if (!attempted.has(operation)) record(operation, "not-applicable", "No applicable resources");
    }
  }
  return { account: input.account, regions, listeners, excluded, outcomes, passthrough };
}
