import type { AlbListing, AlbReadOutcome } from "./pq-alb.js";

interface ClassicBalancer {
  LoadBalancerName: string;
  DNSName: string | null;
  Scheme: string | null;
  ListenerDescriptions:
    | readonly {
        Listener: { Protocol: string; LoadBalancerPort: number; SSLCertificateId: string | null };
        PolicyNames: readonly string[] | null;
      }[]
    | null;
}

interface ClassicPolicy {
  PolicyName: string;
  PolicyTypeName: string;
  PolicyAttributeDescriptions: readonly { AttributeName: string; AttributeValue: string | null }[] | null;
}

export interface ClassicReadClient {
  describeLoadBalancers(): Promise<AlbListing<ClassicBalancer>>;
  describeLoadBalancerPolicies(name: string, policyNames: readonly string[]): Promise<AlbListing<ClassicPolicy>>;
}

export async function collectClassicInventory(client: ClassicReadClient) {
  const outcomes: (AlbReadOutcome & { operation: string })[] = [];
  const inventory = await client.describeLoadBalancers();
  if (inventory.outcome) outcomes.push({ ...inventory.outcome, operation: "DescribeLoadBalancers" });

  const operation = "DescribeLoadBalancerPolicies";
  const listeners = [];
  let unread = Number(!inventory.complete);
  let attempted = false;
  const balancers = new Map(inventory.items.map((item) => [item.LoadBalancerName, item]));
  for (const balancer of balancers.values()) {
    if (balancer.ListenerDescriptions === null) {
      outcomes.push({
        operation: "DescribeLoadBalancers",
        status: "partial",
        reason: "Listener descriptions unavailable",
        unreadInputs: 1,
      });
      unread++;
      continue;
    }
    const seen = new Set<number>();
    const secure = balancer.ListenerDescriptions.filter(({ Listener }) => {
      if (!["HTTP", "HTTPS", "TCP", "SSL"].includes(Listener.Protocol)) {
        outcomes.push({
          operation: "DescribeLoadBalancers",
          status: "partial",
          reason: "Unrecognized listener protocol",
          unreadInputs: 1,
        });
        unread++;
      }
      return Listener.Protocol === "HTTPS" || Listener.Protocol === "SSL";
    });
    if (!secure.length) continue;
    attempted = true;
    const names = [...new Set(secure.flatMap(({ PolicyNames }) => PolicyNames ?? []))];
    const readback: AlbListing<ClassicPolicy> = names.length
      ? await client.describeLoadBalancerPolicies(balancer.LoadBalancerName, names)
      : { items: [], complete: true };
    if (readback.outcome) outcomes.push({ ...readback.outcome, operation });
    for (const { Listener: listener, PolicyNames } of secure) {
      if (listener.LoadBalancerPort < 1 || listener.LoadBalancerPort > 65535) {
        outcomes.push({
          operation: "DescribeLoadBalancers",
          status: "partial",
          reason: "Invalid listener port",
          unreadInputs: 1,
        });
        unread++;
        continue;
      }
      if (seen.has(listener.LoadBalancerPort)) continue;
      seen.add(listener.LoadBalancerPort);
      const policyNames = [...new Set(PolicyNames ?? [])];
      const attached = policyNames.flatMap((name) => {
        const matches = readback.items.filter(({ PolicyName }) => PolicyName === name);
        return matches.length === 1 ? matches : [];
      });
      const missing = policyNames.length - attached.length;
      const policy = attached.filter(({ PolicyTypeName }) => PolicyTypeName === "SSLNegotiationPolicyType");
      if (missing > 0 || policy.length !== 1 || !policy[0]?.PolicyAttributeDescriptions?.length) {
        outcomes.push({
          operation,
          status: "partial",
          reason: "Listener negotiation policy or its attributes unavailable",
          unreadInputs: Math.max(1, missing),
        });
      }
      listeners.push({
        balancer,
        listener,
        policyNames,
        policies: policy,
        policyResolved: readback.complete && missing === 0 && policy.length === 1,
      });
    }
  }
  if (unread > 0)
    outcomes.push({ operation, status: "partial", reason: "Upstream reads were incomplete", unreadInputs: unread });
  else if (!attempted) outcomes.push({ operation, status: "not-applicable", reason: "No HTTPS or SSL listeners" });
  if (!attempted && unread === 0 && outcomes[0]?.status === "covered") {
    outcomes[0].status = "not-applicable";
    outcomes[0].reason = "No HTTPS or SSL listeners";
  }
  return { listeners, outcomes };
}
