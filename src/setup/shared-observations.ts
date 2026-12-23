import { z } from "zod";
import { storedNetwork } from "../install/approved-network.js";
import { AwsCallError, type AwsCaller, callAllListed } from "../install/aws-call.js";
import { dnsRecordName, listDnsRecords } from "../install/dns-records.js";
import type { KubeClient } from "../install/kube/client.js";
import { askAuthoritative, type DnsEnv, parentZone, systemDnsEnv } from "../launch/dns.js";
import { JsonValue } from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import type { Details } from "./a02.js";
import type { WholePlan } from "./go-plan.js";
import type { SharedTarget } from "./shared-baseline.js";

export const SHARED_READS = [
  ["logs", "DescribeResourcePolicies"],
  ["route53", "ListResourceRecordSets"],
  ["ec2", "DescribeSecurityGroups"],
  ["ec2", "DescribeRouteTables"],
  ["ec2", "DescribeVpcEndpoints"],
  ["eks", "DescribeCluster"],
  ["organizations", "ListDelegatedAdministrators"],
  ["cloudformation", "DescribeStackSet"],
] as const;

export function sharedTargets(
  plan: Pick<WholePlan, "watch_scope" | "organization_id" | "organization_identity_id"> & {
    acts: readonly Pick<WholePlan["acts"][number], "id" | "committed">[];
  },
  cluster: string,
  hosting: "ecs" | "eks",
  endpoints: string,
  zone: string,
  parent?: string | null,
) {
  const foundation = plan.acts.find((a) => a.id === "A02")?.committed;
  const hub = plan.acts.find((a) => a.id === "A06")?.committed;
  if (!foundation || !hub) throw new Error("Missing setup parameters");
  const targets: SharedTarget[] = [{ kind: "log-policy", id: "wardensec-log-delivery" }];
  const zoneId = foundation["wardensec-base ExistingPublicZoneId"];
  targets.push({ kind: "delegation", id: (zoneId || parent || "external") + "/" + zone });
  if (hub.TrailLogGroupInAccount === "true" && hub.TrailLogGroupName)
    targets.push({ kind: "filters", id: hub.TrailLogGroupName });
  if (hosting === "eks") {
    const network = storedNetwork(foundation["wardensec-base ApprovedEksNetwork"] ?? "");
    targets.push({ kind: "security-group", id: network.securityGroupId });
    for (const id of network.routes) targets.push({ kind: "routes", id });
    for (const id of endpoints.split(",").filter(Boolean)) targets.push({ kind: "private-dns", id });
    for (const kind of ["access", "namespace", "default-account"] as const) targets.push({ kind, id: cluster });
    const audit = foundation["wardensec-base ApprovedEksAuditLogGroupArn"]?.split(":log-group:")[1]?.split(":")[0];
    if (audit && audit !== hub.TrailLogGroupName) targets.push({ kind: "filters", id: audit });
  }
  if (plan.watch_scope === "organization") {
    targets.push(
      { kind: "policies", id: "SERVICE_CONTROL_POLICY" },
      { kind: "policies", id: "RESOURCE_CONTROL_POLICY" },
      { kind: "resource-policy", id: plan.organization_identity_id || plan.organization_id },
      { kind: "stack-set", id: "wardensec-member" },
      { kind: "delegated-admin", id: "member.org.stacksets.cloudformation.amazonaws.com" },
    );
  }
  return targets;
}

const rows = z.array(z.record(z.string(), z.unknown()));
export const sorted = (values: unknown[]) =>
  JsonValue.array()
    .parse(JSON.parse(JSON.stringify(values)))
    .sort((a, b) => {
      const left = canonicalJson(a),
        right = canonicalJson(b);
      return left === right ? 0 : left < right ? -1 : 1;
    });
export class UnexpectedAnswer extends Error {
  override readonly name = "UnexpectedAnswer";
}
function single<T>(values: T[]) {
  if (values.length !== 1 || !values[0]) throw new UnexpectedAnswer("Missing or ambiguous setting");
  return values[0];
}

export type DelegationServer = { ns: string; ip: string | null; outcome: string };
export class DelegationReadError extends Error {
  override readonly name = "DelegationReadError";
  constructor(
    readonly zone: string,
    readonly parent: string | null,
    readonly resolvers: readonly string[],
    readonly servers: readonly DelegationServer[],
    readonly reason: "no-parent" | "no-address" | "unreachable" | "answered-unusably" | "disagree",
  ) {
    super(`Parent delegation of ${zone} unread: ${reason}`);
  }
}

// Only the parent's own servers, asked directly, say how it delegates: a resolver answers with the child's NS set.
export async function externalRecords(zone: string, dns: DnsEnv = systemDnsEnv()) {
  const parent = await parentZone(dns, zone, true);
  const fail = (servers: DelegationServer[], reason: DelegationReadError["reason"]) =>
    new DelegationReadError(
      zone,
      parent?.zone ?? null,
      dns.resolvers.map((r) => r.host),
      servers,
      reason,
    );
  if (!parent?.nameServers.length) throw fail([], "no-parent");
  if (dns.via === "https") throw fail([], "unreachable");
  const results = (await askAuthoritative(dns, parent.nameServers, zone, "NS")).map(({ server, ip, answer }) => {
    const records = [...answer.authority, ...(answer.authoritative ? answer.answers : [])].filter(
      (r) => r.type === "NS" && r.name === zone,
    );
    const read =
      (answer.rcode === "NOERROR" && records.length) ||
      (answer.authoritative &&
        ["NOERROR", "NXDOMAIN"].includes(answer.rcode) &&
        !answer.answers.length &&
        answer.authority.some((r) => r.type === "SOA" && r.name === parent.zone));
    const outcome = read
      ? "answered"
      : ip === null
        ? "no-address"
        : answer.rcode === "TIMEOUT"
          ? "no-answer"
          : answer.rcode === "NOERROR"
            ? "no-delegation"
            : answer.rcode;
    return { server: { ns: server, ip: ip ?? null, outcome }, records: read ? sorted(records) : null };
  });
  const servers = results.map((r) => r.server);
  if (results.some((r) => r.records === null)) {
    // Only a server that answered with something unusable makes the answers unusable; silence is reachability.
    const failed = servers.filter((s) => s.outcome !== "answered");
    throw fail(
      servers,
      failed.some((s) => s.outcome !== "no-answer" && s.outcome !== "no-address")
        ? "answered-unusably"
        : failed.every((s) => s.outcome === "no-address")
          ? "no-address"
          : "unreachable",
    );
  }
  const answers = results.map((r) => canonicalJson(r.records));
  const distinct = [...new Set(answers)];
  if (results.length !== parent.nameServers.length || distinct.length !== 1)
    throw fail(
      servers.map((s, i) => ({ ...s, outcome: "answer " + (distinct.indexOf(answers[i] as string) + 1) })),
      "disagree",
    );
  return results[0]?.records as JsonValue[];
}

export async function observeShared(
  aws: AwsCaller,
  kube: (cluster: string) => Promise<Pick<KubeClient, "get">>,
  { kind, id }: SharedTarget,
  details: Details,
  dns?: DnsEnv,
): Promise<JsonValue> {
  switch (kind) {
    case "delegation": {
      const [host, zone] = id.split("/");
      if (!host || !zone) throw new Error("Unknown delegation");
      if (host === "external") return externalRecords(zone, dns);
      return sorted(
        (await listDnsRecords(aws, host))
          .filter((r) => r.Type === "NS" && dnsRecordName(r.Name) === zone)
          .map((r) => ({
            ...r,
            ResourceRecords: r.ResourceRecords?.slice().sort((a, b) => a.Value.localeCompare(b.Value)),
          })),
      );
    }
    case "log-policy": {
      const { resourcePolicies } = await callAllListed(
        aws,
        "logs",
        "DescribeResourcePolicies",
        { policyScope: "ACCOUNT" },
        z.object({
          resourcePolicies: z.array(z.object({ policyName: z.string(), policyDocument: z.string().optional() })),
        }),
        "resourcePolicies",
      );
      const matching = resourcePolicies.filter((p) => p.policyName === id);
      if (!matching.length) return null;
      return JsonValue.parse(JSON.parse(z.string().parse(single(matching).policyDocument)));
    }
    case "filters":
      return details(kind, id);
    case "security-group": {
      const { SecurityGroups } = await callAllListed(
        aws,
        "ec2",
        "DescribeSecurityGroups",
        { GroupIds: [id] },
        z.object({
          SecurityGroups: z.array(z.object({ GroupId: z.literal(id), IpPermissions: rows, IpPermissionsEgress: rows })),
        }),
        "SecurityGroups",
      );
      const group = single(SecurityGroups);
      return { ingress: sorted(group.IpPermissions), egress: sorted(group.IpPermissionsEgress) };
    }
    case "routes": {
      const { RouteTables } = await callAllListed(
        aws,
        "ec2",
        "DescribeRouteTables",
        { RouteTableIds: [id] },
        z.object({ RouteTables: z.array(z.object({ RouteTableId: z.literal(id), Routes: rows })) }),
        "RouteTables",
      );
      return sorted(single(RouteTables).Routes);
    }
    case "private-dns": {
      const { VpcEndpoints } = await callAllListed(
        aws,
        "ec2",
        "DescribeVpcEndpoints",
        { VpcEndpointIds: [id] },
        z.object({ VpcEndpoints: z.array(z.object({ VpcEndpointId: z.literal(id), PrivateDnsEnabled: z.boolean() })) }),
        "VpcEndpoints",
      );
      return single(VpcEndpoints).PrivateDnsEnabled;
    }
    case "access":
    case "resource-policy":
    case "policies":
      return details(kind, id);
    case "namespace":
    case "default-account": {
      const client = await kube(id);
      return bootstrapFields(kind, await client.get(bootstrapRef(kind)));
    }
    case "stack-set": {
      try {
        const { StackSet } = await aws.call(
          "cloudformation",
          "DescribeStackSet",
          { StackSetName: id },
          z.object({ StackSet: z.looseObject({ StackSetName: z.literal(id), StackSetId: z.string() }) }),
        );
        return JsonValue.parse(JSON.parse(JSON.stringify(StackSet)));
      } catch (e) {
        if (e instanceof AwsCallError && e.code === "StackSetNotFoundException") return null;
        throw e;
      }
    }
    case "delegated-admin": {
      const { DelegatedAdministrators } = await callAllListed(
        aws,
        "organizations",
        "ListDelegatedAdministrators",
        { ServicePrincipal: id },
        z.object({ DelegatedAdministrators: z.array(z.object({ Id: z.string().regex(/^\d{12}$/) })) }),
        "DelegatedAdministrators",
      );
      return DelegatedAdministrators.map((a) => a.Id).sort();
    }
  }
}

export type BootstrapKind = "namespace" | "default-account";
export const bootstrapRef = (kind: BootstrapKind) =>
  kind === "namespace"
    ? ({ apiVersion: "v1", kind: "Namespace", namespace: null, name: "wardensec" } as const)
    : ({ apiVersion: "v1", kind: "ServiceAccount", namespace: "wardensec", name: "default" } as const);
export const sharedLabels = ["app.kubernetes.io/part-of", "wardensec.ai/install-id"];
export const sharedAnnotations = [
  "wardensec.ai/console-target-arn",
  "wardensec.ai/current-generation",
  "wardensec.ai/scanner-generation",
  "wardensec.ai/leaving-generation",
];
export function bootstrapFields(kind: BootstrapKind, live: unknown) {
  if (live === null) return null;
  const ref = bootstrapRef(kind);
  const { metadata, automountServiceAccountToken } = z
    .object({
      apiVersion: z.literal("v1"),
      kind: z.literal(ref.kind),
      metadata: z.object({
        uid: z.string().min(1),
        name: z.literal(ref.name),
        namespace: z.string().optional(),
        labels: z.record(z.string(), z.string()).optional(),
        annotations: z.record(z.string(), z.string()).optional(),
      }),
      automountServiceAccountToken: z.boolean().optional(),
    })
    .parse(live);
  if ((metadata.namespace ?? null) !== ref.namespace) throw new UnexpectedAnswer("Unexpected namespace");
  const pick = (fields: Record<string, string> | undefined, keys: string[]) =>
    Object.fromEntries(Object.entries(fields ?? {}).filter(([k]) => keys.includes(k)));
  return {
    uid: metadata.uid,
    labels: pick(metadata.labels, sharedLabels),
    ...(kind === "namespace"
      ? { annotations: pick(metadata.annotations, sharedAnnotations) }
      : { automountServiceAccountToken: automountServiceAccountToken ?? null }),
  };
}
