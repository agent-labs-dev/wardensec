import { AwsError } from "../awslite/http.js";
import { type CloudFormationClient, stackParameterMap } from "../awslite/svc/cloudformation.js";
import type { Ec2Client, FilterName, NetworkInterface } from "../awslite/svc/ec2.js";
import type { EksClient } from "../awslite/svc/eks.js";
import { STACK_NAMES } from "../install/contract.js";
import type { ValueEnv } from "../install/param-sources.js";
import {
  classifyS3Endpoints,
  type EndpointFact,
  type EniFact,
  nodeTablesOf,
  planS3Path,
  proofOf,
  type S3PathFacts,
  type TableFact,
  wardenOnlyTables,
} from "../install/s3-path.js";
import {
  apiServerClusterIp,
  attestControlPlaneIps,
  attestVpceIps,
  type ClusterFacts,
  controlPlaneEniFilters,
  endpointSliceAddresses,
  type InterfaceFacts,
  MAX_PINNED,
  notRead,
  parseVpceIdsOutput,
  type Read,
  s3PrefixCidrs,
  s3PrefixListId,
} from "../install/values-sources.js";
import { type DeriveResult, deriveParam } from "./apply/params.js";
import { checkOutputStack } from "./stack-outputs.js";

// The gate's own estate reads for the chart's values: the cluster's version, the API server's ClusterIP and
// control-plane addresses (the hands' `service.kubernetes` read, each address proven by EC2 to be this cluster's
// control plane), the hub's VPC endpoints' addresses and the services they serve, and the region's S3 prefix list. The
// judging functions are values-sources.ts's, the scanner's too. Every read that fails or cannot be proven is `not read:
// <what>`, which refuses the render (Principle 7); nothing here throws.

export interface PinReadPorts {
  readonly region: string;
  readonly clusterArn: string;
  readonly eks: Pick<EksClient, "describeCluster">;
  readonly ec2: Pick<
    Ec2Client,
    "describeNetworkInterfaces" | "describeVpcEndpoints" | "describeManagedPrefixLists" | "getManagedPrefixListEntries"
  >;
  /** The hands' fixed read, by key (kube/hands.ts KUBE_READ_KEYS), as their answer's JSON. */
  readonly handsRead: (what: "service.kubernetes") => Promise<unknown>;
  /** The hub stack's VpceIds output, or null when unread. */
  readonly vpceIds: string | null;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const factsOf = (n: NetworkInterface): InterfaceFacts => ({
  NetworkInterfaceId: n.networkInterfaceId,
  Description: n.description ?? undefined,
  RequesterManaged: n.requesterManaged,
  InterfaceType: n.interfaceType ?? undefined,
  VpcId: n.vpcId ?? undefined,
  SubnetId: n.subnetId ?? undefined,
  Groups: n.groups.map((g) => ({ GroupId: g.groupId })),
  // awslite reads the primary address only; an address held as a secondary is then unproven, never pinned.
  PrivateIpAddresses: n.privateIpAddress === null ? [] : [{ PrivateIpAddress: n.privateIpAddress }],
});

async function pages<T>(fetch: (token: string | null) => Promise<{ items: readonly T[]; next: string | null }>) {
  const out: T[] = [];
  let token: string | null = null;
  for (let i = 0; i < 10; i++) {
    const p = await fetch(token);
    out.push(...p.items);
    if (out.length > 4 * MAX_PINNED) throw new Error("too many");
    if (p.next === null) return out;
    token = p.next;
  }
  throw new Error("too many pages");
}

/** The hands' `service.kubernetes` answer: the Service's ClusterIP and the API server's EndpointSlice. */
function serviceReads(answer: unknown): { ip: Read<string>; addresses: Read<string[]> } {
  const objects = isObj(answer) && answer.ok === true && Array.isArray(answer.objects) ? answer.objects : [];
  const find = (kind: string) =>
    objects.find((o) => isObj(o) && o.kind === kind && o.present === true) as { spec?: unknown } | undefined;
  const service = find("Service");
  const slice = find("EndpointSlice");
  return {
    ip: service === undefined ? notRead("kubernetes service clusterIP") : apiServerClusterIp({ spec: service.spec }),
    addresses:
      slice === undefined ? notRead("control-plane endpoint list") : endpointSliceAddresses({ items: [slice.spec] }),
  };
}

/** The egress document needs only the verified endpoint services, without a cluster invocation. */
export async function endpointPins(p: Pick<PinReadPorts, "region" | "ec2" | "vpceIds">) {
  const estate: ValueEnv["estate"] = {};
  // The hub's VPC endpoints: their interfaces' addresses and the home services they serve.
  const ids = p.vpceIds === null ? notRead("output hub VpceIds") : parseVpceIdsOutput(p.vpceIds);
  if (!ids.ok) {
    estate["network.vpceIps"] = ids;
    estate["network.endpointServices"] = ids;
  } else {
    try {
      const endpoints = await pages((t) => p.ec2.describeVpcEndpoints(ids.value, t));
      const eniIds = [...new Set(endpoints.flatMap((e) => e.networkInterfaceIds))];
      const enis = eniIds.length === 0 ? [] : await pages((t) => p.ec2.describeNetworkInterfaces({ ids: eniIds }, t));
      const byId = new Map(enis.map((n) => [n.networkInterfaceId, factsOf(n)]));
      const v = attestVpceIps(
        p.region,
        ids.value,
        endpoints.map((e) => ({
          VpcEndpointId: e.vpcEndpointId,
          VpcEndpointType: e.vpcEndpointType ?? undefined,
          ServiceName: e.serviceName ?? undefined,
          NetworkInterfaceIds: e.networkInterfaceIds,
        })),
        byId,
      );
      estate["network.vpceIps"] = v.ok ? { ok: true, value: v.value.ips } : v;
      estate["network.endpointServices"] = v.ok ? { ok: true, value: v.value.services } : v;
    } catch {
      estate["network.vpceIps"] = notRead("vpc endpoint interfaces");
      estate["network.endpointServices"] = notRead("vpc endpoint interfaces");
    }
  }

  return estate;
}

/** Every estate read the chart's values take that the gate makes itself (values.ts VALUE_SOURCES `estate`). */
export async function pinReads(p: PinReadPorts): Promise<ValueEnv["estate"]> {
  const estate: ValueEnv["estate"] = { "gate.region": { ok: true, value: p.region } };
  const name = p.clusterArn.split("/").pop() as string;

  let cluster: ClusterFacts | null = null;
  try {
    const c = await p.eks.describeCluster(name);
    if (c.arn === p.clusterArn) {
      if (c.version !== null && /^1\.[0-9]{2}$/.test(c.version)) {
        estate["eks.kubernetesMinor"] = { ok: true, value: `v${c.version}` };
      }
      if (c.vpcId !== null) estate["eks.vpcId"] = { ok: true, value: c.vpcId };
      if (c.vpcId !== null && c.clusterSecurityGroupId !== null && c.subnetIds.length > 0) {
        cluster = {
          name: c.name,
          vpcId: c.vpcId,
          subnetIds: c.subnetIds,
          clusterSecurityGroupId: c.clusterSecurityGroupId,
        };
      }
    }
  } catch {
    // unread
  }
  estate["eks.kubernetesMinor"] ??= notRead("eks cluster version");
  estate["eks.vpcId"] ??= notRead("eks cluster vpc");

  // 3.10.6: the API server's own list, each address proven by its one interface.
  let service: ReturnType<typeof serviceReads> = {
    ip: notRead("kubernetes service clusterIP"),
    addresses: notRead("control-plane endpoint list"),
  };
  try {
    service = serviceReads(await p.handsRead("service.kubernetes"));
  } catch {
    // unread
  }
  estate["kubernetes.apiServerClusterIp"] = service.ip;
  let controlPlane: Read<string[]> = notRead("control-plane endpoint list");
  if (service.addresses.ok && cluster !== null) {
    try {
      const byIp = new Map<string, InterfaceFacts[]>();
      for (const ip of service.addresses.value) {
        const found = await pages((t) =>
          p.ec2.describeNetworkInterfaces(
            {
              filters: controlPlaneEniFilters(ip, (cluster as ClusterFacts).vpcId).map((f) => ({
                name: f.Name as FilterName,
                values: f.Values,
              })),
            },
            t,
          ),
        );
        byIp.set(ip, found.map(factsOf));
      }
      controlPlane = attestControlPlaneIps(cluster, service.addresses.value, byIp);
    } catch {
      controlPlane = notRead("control-plane interfaces");
    }
  } else if (!service.addresses.ok) {
    controlPlane = service.addresses;
  } else {
    controlPlane = notRead("eks cluster network");
  }
  estate["network.controlPlaneIps"] = controlPlane;

  Object.assign(estate, await endpointPins(p));

  // The region's AWS-owned S3 prefix list, by name and owner, and its entries.
  try {
    const lists = await pages((t) =>
      p.ec2.describeManagedPrefixLists(
        {
          filters: [
            { name: "prefix-list-name", values: [`com.amazonaws.${p.region}.s3`] },
            { name: "owner-id", values: ["AWS"] },
          ],
        },
        t,
      ),
    );
    const id = s3PrefixListId(
      p.region,
      lists.map((l) => ({
        PrefixListId: l.prefixListId,
        PrefixListName: l.prefixListName ?? undefined,
        OwnerId: l.ownerId ?? undefined,
      })),
    );
    if (!id.ok) estate["network.s3PrefixCidrs"] = id;
    else {
      const entries = await pages((t) => p.ec2.getManagedPrefixListEntries(id.value, t));
      estate["network.s3PrefixCidrs"] = s3PrefixCidrs(entries.map((e) => ({ Cidr: e.cidr })));
    }
  } catch {
    estate["network.s3PrefixCidrs"] = notRead("s3 prefix list");
  }
  return estate;
}

// THE HUB'S ROUTETABLEIDS, JUDGED. A hub plan after genesis takes RouteTableIds from this read alone, never from the
// value the stack or the snapshot carries: the S3 gateway endpoint governs all S3 traffic of the tables it is attached
// to, so the tables are re-judged on every plan by the one judge setup uses (src/install/s3-path.ts), on facts the gate
// reads itself, the same facts setup reads: the cluster stack's node subnets and node group, the hub stack's
// parameters and VpceIds, the VPC's endpoints and route tables, the interfaces in the candidate subnets, the instances
// they are attached to, and the security groups Warden's own stacks created.
// - The proof holds: the hub's own tables that the proof holds for. A table the hub never carried is never added (only
//   setup's act widens the path, with its own consent), and a carried table the proof does not hold for is dropped.
// - The proof fails: no table, the removal setup plans when its proof is refused.
// - Any read the proof rests on is refused, or more than one other gateway routes the node subnets: not read, which
//   refuses the plan (GATE_PARAM_NOT_READ).
// A hub that carries no table keeps none and reads nothing for it: no path is planned, so none is re-signed.

export interface RouteTableReadPorts {
  readonly scope: import("../install/removal-target.js").RemovalScope;
  readonly clusterArn: string;
  readonly eks: Pick<EksClient, "describeCluster">;
  readonly cfn: Pick<CloudFormationClient, "describeStacks" | "describeStackResources">;
  readonly ec2: Pick<
    Ec2Client,
    "describeRouteTables" | "describeVpcEndpoints" | "describeNetworkInterfaces" | "describeInstances"
  >;
}

const RTB_ID = /^rtb-[0-9a-f]{8,17}$/;
const SUBNET_ID = /^subnet-[0-9a-f]{8,17}$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;
const READ_PAGES = 20;
const INSTANCE_BATCH = 100;
// The values one awslite filter may carry.
const MAX_FILTER_VALUES = 200;

// The security groups only Warden's own stacks create, by stack and logical id: the gate's hands, and the hub's
// checks function and interface endpoints.
const OWN_GROUPS: readonly (readonly [string, string])[] = [
  [STACK_NAMES.gate, "HandsSecurityGroup"],
  [STACK_NAMES.hub, "ChecksSecurityGroup"],
  [STACK_NAMES.hub, "EndpointSecurityGroup"],
];

const absentStack = (e: unknown) => e instanceof AwsError && e.code === "ValidationError";

/** A stack's parameters and outputs, null when it does not exist; a read that fails throws. */
async function stackOf(cfn: RouteTableReadPorts["cfn"], name: string) {
  let page: Awaited<ReturnType<CloudFormationClient["describeStacks"]>>;
  try {
    page = await cfn.describeStacks(name, null);
  } catch (e) {
    if (absentStack(e)) return null;
    throw e;
  }
  const s = page.items[0];
  if (s === undefined || s.stackName !== name || s.stackStatus === "REVIEW_IN_PROGRESS") return null;
  return {
    params: stackParameterMap(s.parameters),
    page,
  };
}

async function allPages<T>(fetch: (token: string | null) => Promise<{ items: readonly T[]; next: string | null }>) {
  const out: T[] = [];
  let token: string | null = null;
  for (let i = 0; i < READ_PAGES; i++) {
    const p = await fetch(token);
    out.push(...p.items);
    if (p.next === null || p.next === "") return out;
    token = p.next;
  }
  throw new Error("more pages than the proof reads");
}

const list = (v: string | undefined) =>
  (v ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");

/** The hub's RouteTableIds as the S3 path judge decides them, from the gate's own reads; nothing here throws. */
export async function routeTableReads(p: RouteTableReadPorts): Promise<Read<string[]>> {
  const quiet = async <T>(f: () => Promise<T>): Promise<{ ok: true; value: T } | { ok: false }> => {
    try {
      return { ok: true, value: await f() };
    } catch {
      return { ok: false };
    }
  };

  const hub = await quiet(() => stackOf(p.cfn, STACK_NAMES.hub));
  if (!hub.ok) return notRead("stack wardensec-hub");
  if (hub.value === null) return notRead("stack wardensec-hub, which does not exist");
  const carried = list(hub.value.params.RouteTableIds);
  if (carried.some((t) => !RTB_ID.test(t))) return notRead("the hub stack RouteTableIds, which is out of shape");
  if (carried.length === 0) return { ok: true, value: [] };
  if (p.clusterArn === "") return notRead("an empty hub RouteTableIds on ECS, which reuses its runtime stack endpoint");

  checkOutputStack(hub.value.page, STACK_NAMES.hub, p.scope, "eks");
  const cluster = await quiet(() => stackOf(p.cfn, STACK_NAMES.cluster));
  if (!cluster.ok) return notRead("stack wardensec-cluster");
  if (cluster.value === null) return notRead("stack wardensec-cluster, which does not exist");
  const nodeSubnetIds = list(cluster.value.params.NodeSubnetIds);
  if (nodeSubnetIds.some((x) => !SUBNET_ID.test(x)))
    return notRead("the cluster stack NodeSubnetIds, which is out of shape");
  const nodeGroup = (cluster.value.params.NodeGroupName ?? "").trim();
  if (nodeGroup === "") return notRead("the cluster stack NodeGroupName");

  const name = p.clusterArn.split("/").pop() as string;
  const described = await quiet(() => p.eks.describeCluster(name));
  if (!described.ok || described.value.arn !== p.clusterArn || described.value.vpcId === null)
    return notRead("the cluster VPC");
  const vpcId = described.value.vpcId;

  const endpointsRead = await quiet(() => allPages((t) => p.ec2.describeVpcEndpoints({ vpcId }, t)));
  if (!endpointsRead.ok) return notRead("the VPC endpoints");
  const endpoints: EndpointFact[] = endpointsRead.value.map((e) => ({
    id: e.vpcEndpointId,
    type: e.vpcEndpointType ?? "",
    serviceName: e.serviceName ?? "",
    state: e.state ?? "",
    routeTableIds: e.routeTableIds,
    networkInterfaceIds: e.networkInterfaceIds,
  }));
  const hubVpceIds = new Set(
    list(hub.value.page.items[0]?.outputs.find((o) => o.key === "VpceIds")?.value ?? "").filter((x) => VPCE_ID.test(x)),
  );
  const reuse = (hub.value.params.ReuseS3EndpointId ?? "").trim();
  const { foreign, ownEndpointEnis } = classifyS3Endpoints(endpoints, hubVpceIds, reuse);

  const tablesRead = await quiet(() => allPages((t) => p.ec2.describeRouteTables(vpcId, t)));
  if (!tablesRead.ok) return notRead("the VPC route tables");
  const tables: TableFact[] = tablesRead.value.map((t) => ({
    id: t.routeTableId,
    main: t.associations.some((a) => a.main),
    subnetIds: t.associations.flatMap((a) => (a.subnetId === null ? [] : [a.subnetId])),
  }));
  const nodeTables = nodeTablesOf(tables, nodeSubnetIds);
  if (nodeTables === null) return notRead("the route table of a node subnet");

  const facts: S3PathFacts = {
    tables,
    nodeSubnetIds,
    foreignRoutedTables: new Set(foreign.flatMap((e) => e.routeTableIds)),
    ownEndpointEnis,
    cluster: name,
    nodeGroup,
    enis: [],
    instanceTags: new Map(),
    wardenGroups: new Set(),
  };
  // The structural half first: a shared or foreign-routed table is refused without reading an interface.
  let verdict = wardenOnlyTables(facts);
  if (verdict.tables.length > 0) {
    const subnets = [...new Set(verdict.tables.flatMap((id) => tables.find((t) => t.id === id)?.subnetIds ?? []))];
    if (subnets.length > MAX_FILTER_VALUES) return notRead("the interfaces of more node subnets than one read names");
    const enisRead = await quiet(() =>
      allPages((t) => p.ec2.describeNetworkInterfaces({ filters: [{ name: "subnet-id", values: subnets }] }, t)),
    );
    if (!enisRead.ok) return notRead("the network interfaces in the node subnets");
    const enis: EniFact[] = [];
    for (const n of enisRead.value) {
      if (n.subnetId === null || !subnets.includes(n.subnetId)) return notRead("an interface outside the node subnets");
      enis.push({
        id: n.networkInterfaceId,
        subnetId: n.subnetId,
        interfaceType: n.interfaceType ?? "",
        instanceId: n.attachment?.instanceId ?? null,
        groupIds: n.groups.map((g) => g.groupId),
      });
    }
    const ids = [...new Set(enis.flatMap((e) => (e.instanceId === null ? [] : [e.instanceId])))];
    const instanceTags = new Map<string, Record<string, string>>();
    for (let i = 0; i < ids.length; i += INSTANCE_BATCH) {
      const batch = ids.slice(i, i + INSTANCE_BATCH);
      const got = await quiet(() => allPages((t) => p.ec2.describeInstances(batch, t)));
      if (!got.ok) return notRead("the instances in the node subnets");
      for (const inst of got.value)
        instanceTags.set(inst.instanceId, Object.fromEntries(inst.tags.map((t) => [t.key, t.value])));
    }
    const groups = new Set<string>();
    if (enis.some((e) => e.instanceId === null && !ownEndpointEnis.has(e.id))) {
      for (const [stack, logical] of OWN_GROUPS) {
        const got = await quiet(async () => {
          try {
            return await p.cfn.describeStackResources(stack, logical);
          } catch (e) {
            // A stack that does not exist holds none of Warden's groups.
            if (absentStack(e)) return [];
            throw e;
          }
        });
        if (!got.ok) return notRead("the security groups of the wardensec stacks");
        for (const r of got.value)
          if (SG_ID.test(r.physicalResourceId ?? "")) groups.add(r.physicalResourceId as string);
      }
    }
    verdict = wardenOnlyTables({ ...facts, enis, instanceTags, wardenGroups: groups });
  }

  const proof = proofOf(verdict, nodeTables);
  if (proof.kind === "unread") return notRead("the interfaces in the node subnets");
  const plan = planS3Path(proof, { routeTableIds: carried.join(","), reuseS3EndpointId: reuse }, foreign);
  switch (plan.kind) {
    case "create": {
      const proved = new Set(plan.tables);
      return { ok: true, value: carried.filter((t) => proved.has(t)).sort() };
    }
    case "none":
      return { ok: true, value: [] };
    case "several_gateways":
      return notRead("one S3 gateway endpoint for the node subnets, which more than one routes");
    default:
      return notRead("the S3 path proof");
  }
}

/** The judged read as the hub plan takes it: through RouteTableIds' own source and schema, a list joined by commas. */
export function routeTableIdsDerived(r: Read<string[]>, context: ValueEnv["context"]): DeriveResult {
  return deriveParam({
    context,
    outputs: {},
    estate: { "ec2.routeTableIds": r },
    release: {},
    keeper: {},
    docs: {},
  })("RouteTableIds");
}
