import { z } from "zod";
import { collectPages } from "../../awslite/protocol.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import type { AwsCaller, CredentialSnapshot } from "../../install/aws-call.js";
import { contains, type Ipv4Cidr, isPrivate, overlaps, parseCidr } from "../../launch/network.js";
import { type PrivateApiPath, readPrivateApiRules } from "../eks-network-approval.js";
import type { EmbeddedGroups } from "./administrator.js";

const IDs = z.string().min(1);
const NextToken = z.string().min(1).optional();
const Subnets = z.object({
  NextToken,
  Subnets: z.array(
    z.object({
      SubnetId: IDs,
      VpcId: IDs,
      OwnerId: IDs,
      CidrBlock: IDs,
      State: z.literal("available"),
    }),
  ),
});
export const Interfaces = z.object({
  NextToken,
  NetworkInterfaces: z.array(
    z.object({
      NetworkInterfaceId: IDs,
      PrivateIpAddresses: z.array(z.object({ PrivateIpAddress: IDs })).optional(),
      PrivateIpAddress: IDs,
      SubnetId: IDs,
      VpcId: IDs,
      OwnerId: IDs,
      Status: z.literal("in-use"),
      Groups: z.array(z.object({ GroupId: IDs })),
      Description: z.string().optional(),
      RequesterManaged: z.boolean().optional(),
      Attachment: z.object({ InstanceOwnerId: IDs.optional() }).optional(),
    }),
  ),
});
const Routes = z.object({
  NextToken,
  RouteTables: z.array(
    z.object({
      RouteTableId: IDs,
      VpcId: IDs,
      Associations: z.array(z.object({ SubnetId: IDs.optional(), Main: z.boolean().optional() })).optional(),
      Routes: z.array(
        z.object({
          DestinationCidrBlock: IDs.optional(),
          GatewayId: IDs.optional(),
          VpcPeeringConnectionId: IDs.optional(),
          DestinationPrefixListId: IDs.optional(),
          DestinationIpv6CidrBlock: IDs.optional(),
          State: IDs,
        }),
      ),
    }),
  ),
});
const Acls = z.object({
  NextToken,
  NetworkAcls: z.array(
    z.object({
      NetworkAclId: IDs,
      VpcId: IDs,
      Associations: z.array(z.object({ SubnetId: IDs })),
      Entries: z.array(
        z.object({
          CidrBlock: IDs.optional(),
          Ipv6CidrBlock: IDs.optional(),
          Egress: z.boolean(),
          Protocol: IDs,
          RuleNumber: z.number().int(),
          RuleAction: z.enum(["allow", "deny"]),
          PortRange: z.object({ From: z.number().int(), To: z.number().int() }).optional(),
        }),
      ),
    }),
  ),
});

const bounds = { maxPages: 64, maxItems: 4096 };
type Route = z.infer<typeof Routes>["RouteTables"][number]["Routes"][number];
type Entry = z.infer<typeof Acls>["NetworkAcls"][number]["Entries"][number];

export function localRoute(routes: readonly Route[], remote: Ipv4Cidr): boolean {
  const matching = routes.flatMap((route) => {
    if (!route.DestinationCidrBlock) return [];
    const cidr = ipv4(route.DestinationCidrBlock);
    return overlaps(cidr, remote) ? [{ route, cidr }] : [];
  });
  const covering = matching.filter(({ cidr }) => contains(cidr, remote)).sort((a, b) => b.cidr.prefix - a.cidr.prefix);
  const selected = covering[0];
  return (
    selected?.route.GatewayId === "local" &&
    selected.route.State === "active" &&
    matching
      .filter(({ cidr }) => cidr.prefix >= selected.cidr.prefix)
      .every(({ route }) => route.GatewayId === "local" && route.State === "active")
  );
}

export function aclAllows(
  entries: readonly Entry[],
  egress: boolean,
  remote: Ipv4Cidr,
  from: number,
  to: number,
  protocol = "6",
): boolean {
  for (const entry of [...entries].sort((a, b) => a.RuleNumber - b.RuleNumber)) {
    if (entry.Egress !== egress || !entry.CidrBlock || (entry.Protocol !== "-1" && entry.Protocol !== protocol))
      continue;
    const low = entry.Protocol === "-1" ? 0 : entry.PortRange?.From;
    const high = entry.Protocol === "-1" ? 65535 : entry.PortRange?.To;
    if (low === undefined || high === undefined || low > high) return false;
    const network = ipv4(entry.CidrBlock);
    if (low > to || high < from || !overlaps(network, remote)) continue;
    // A partial match is insufficient proof for a future node or function address and its reply port.
    return entry.RuleAction === "allow" && low <= from && high >= to && contains(network, remote);
  }
  return false;
}

const SHARED_IPV4_SPACE = { base: 0x64400000, prefix: 10 };

function isPrivateApiAddress(address: Ipv4Cidr): boolean {
  return isPrivate(address) || contains(SHARED_IPV4_SPACE, address);
}

export function ipv4(cidr: string): Ipv4Cidr {
  const parsed = parseCidr(cidr);
  if (parsed === null) throw new Error("Cannot verify the network address.");
  return parsed;
}

export function only<T>(items: readonly T[]): T {
  if (items.length !== 1 || items[0] === undefined) throw new Error("The private cluster network read is incomplete.");
  return items[0];
}

/** Watch and Defend read the same bounded subnet, route and ACL inventory in each VPC. */
export async function subnetInventory(
  admin: AwsCaller,
  scope: { vpc: string; subnets: readonly string[]; account: string },
) {
  const filter = { Name: "vpc-id", Values: [scope.vpc] };
  const [subnets, tables, acls] = await Promise.all([
    collectPages(async (NextToken) => {
      const out = await admin.call(
        "ec2",
        "DescribeSubnets",
        {
          SubnetIds: scope.subnets,
          ...(NextToken === null ? {} : { NextToken }),
        },
        Subnets,
      );
      return { items: out.Subnets, next: out.NextToken ?? null };
    }, bounds),
    collectPages(async (NextToken) => {
      const out = await admin.call(
        "ec2",
        "DescribeRouteTables",
        {
          Filters: [filter],
          ...(NextToken === null ? {} : { NextToken }),
        },
        Routes,
      );
      return { items: out.RouteTables, next: out.NextToken ?? null };
    }, bounds),
    collectPages(async (NextToken) => {
      const out = await admin.call(
        "ec2",
        "DescribeNetworkAcls",
        {
          Filters: [filter],
          ...(NextToken === null ? {} : { NextToken }),
        },
        Acls,
      );
      return { items: out.NetworkAcls, next: out.NextToken ?? null };
    }, bounds),
  ]);
  const expected = new Set(scope.subnets);
  for (const subnet of subnets) {
    if (!expected.delete(subnet.SubnetId) || subnet.VpcId !== scope.vpc || subnet.OwnerId !== scope.account)
      throw new Error("The private cluster subnet inventory is incomplete.");
  }
  if (
    !scope.subnets.length ||
    expected.size ||
    subnets.length !== scope.subnets.length ||
    tables.some((t) => t.VpcId !== scope.vpc) ||
    acls.some((a) => a.VpcId !== scope.vpc)
  )
    throw new Error("The private cluster subnet inventory is incomplete.");
  const reach = (subnetId: string) => {
    const explicit = tables.filter((table) => table.Associations?.some((entry) => entry.SubnetId === subnetId));
    const table = only(explicit.length ? explicit : tables.filter((t) => t.Associations?.some((entry) => entry.Main)));
    const acl = only(acls.filter((a) => a.Associations.some((entry) => entry.SubnetId === subnetId)));
    return { table, acl };
  };
  return { subnets, reach };
}

export async function confirmAdministratorPaths(
  admin: AwsCaller,
  credentials: CredentialSnapshot,
  scope: {
    region: string;
    account: string;
    vpc: string;
    cluster: string;
    endpoint: string;
    apiGroup: string;
    install: string;
    subnets: readonly string[];
    dnsAddresses: readonly string[];
    expectDetached: boolean;
  },
  groups: EmbeddedGroups,
) {
  const ec2 = ec2Client({ region: scope.region, credentials: () => credentials });
  const groupIds = [scope.apiGroup, ...Object.values(groups)];
  const groupFacts = await collectPages((token) => ec2.describeSecurityGroups({ ids: groupIds }, token), bounds);
  for (const id of groupIds) {
    const fact = only(groupFacts.filter((group) => group.groupId === id));
    if (
      fact.ownerId !== scope.account ||
      fact.vpcId !== scope.vpc ||
      (id !== scope.apiGroup &&
        (!fact.tags.some((tag) => tag.key === "wardensec:install" && tag.value === scope.install) ||
          !fact.tags.some((tag) => tag.key === "wardensec:network-owner" && tag.value === "administrator")))
    )
      throw new Error("A security group differs from its approved ownership.");
  }

  if (scope.expectDetached) {
    const attachments = await collectPages(
      (token) =>
        ec2.describeNetworkInterfaces(
          {
            filters: [{ name: "group-id", values: Object.values(groups) }],
          },
          token,
        ),
      bounds,
    );
    if (attachments.length !== 0) throw new Error("A prepared group is already attached to a network interface.");
  }
  const endpoint = new URL(scope.endpoint);
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password || endpoint.port)
    throw new Error("Cannot verify the private cluster API endpoint.");

  // The private endpoint addresses are the cluster's own endpoint interfaces in its VPC, read through EC2, never this
  // host's resolver: with public and private access both on, the endpoint name resolves to public addresses outside
  // the VPC, where an administrator's workstation is. Inside the VPC the private zone EKS manages answers instead.
  // "When you create a cluster, Amazon EKS creates 2–4 elastic network interfaces in the subnets that you specify.
  // These network interfaces enable communication between your cluster and your VPC. [...] Each Amazon EKS created
  // network interface has the text `Amazon EKS cluster-name` in its description. These requester-managed network
  // interfaces also carry data plane traffic between the control plane and your worker nodes."
  // https://docs.aws.amazon.com/eks/latest/userguide/network-reqs.html
  // "Kubernetes API requests within your cluster's VPC (such as node to control plane communication) use the private
  // VPC endpoint. You use the rules on the cluster security group to control access to the private endpoint."
  // https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html
  // These interfaces also exist with private access off, as they carry the kubelet API: that cluster was refused when
  // readNetworkScope read endpointPrivateAccess from DescribeCluster in this same step.
  const filter = { Name: "vpc-id", Values: [scope.vpc] };
  const description = `Amazon EKS ${scope.cluster}`;
  const endpointInterfaces = await collectPages(async (NextToken) => {
    const out = await admin.call(
      "ec2",
      "DescribeNetworkInterfaces",
      {
        Filters: [
          filter,
          { Name: "description", Values: [description] },
          { Name: "requester-managed", Values: ["true"] },
          { Name: "status", Values: ["in-use"] },
        ],
        ...(NextToken === null ? {} : { NextToken }),
      },
      Interfaces,
    );
    return { items: out.NetworkInterfaces, next: out.NextToken ?? null };
  }, bounds);
  if (!endpointInterfaces.length)
    throw new Error(
      "No network interface of the cluster's private API endpoint was found in its VPC. Setup needs private endpoint access on.",
    );
  const addresses = endpointInterfaces.map((eni) => {
    const owner = eni.Attachment?.InstanceOwnerId;
    // Requester-managed and attached from the EKS side of the account boundary: one the account made cannot pass.
    if (
      eni.Description !== description ||
      eni.RequesterManaged !== true ||
      owner === undefined ||
      owner === scope.account
    )
      throw new Error("Cannot verify the EKS ownership of the cluster API network interfaces.");
    const address = ipv4(`${eni.PrivateIpAddress}/32`);
    if (!isPrivateApiAddress(address))
      throw new Error(`Cluster API interface address ${eni.PrivateIpAddress} is outside RFC 1918 and 100.64.0.0/10.`);
    return eni.PrivateIpAddress;
  });

  const [interfaces, { subnets, reach }] = await Promise.all([
    collectPages(async (NextToken) => {
      const out = await admin.call(
        "ec2",
        "DescribeNetworkInterfaces",
        {
          Filters: [
            filter,
            {
              Name: "addresses.private-ip-address",
              Values: [...new Set([...addresses, ...scope.dnsAddresses])],
            },
          ],
          ...(NextToken === null ? {} : { NextToken }),
        },
        Interfaces,
      );
      return { items: out.NetworkInterfaces, next: out.NextToken ?? null };
    }, bounds),
    subnetInventory(admin, scope),
  ]);
  const endpoints = addresses.map((address) => {
    const eni = only(interfaces.filter((item) => item.PrivateIpAddress === address));
    if (
      eni.VpcId !== scope.vpc ||
      eni.OwnerId !== scope.account ||
      !eni.Groups.some((item) => item.GroupId === scope.apiGroup) ||
      !scope.subnets.includes(eni.SubnetId)
    )
      throw new Error("A private API interface does not match the approved cluster.");
    const destination = ipv4(`${address}/32`);
    const to = reach(eni.SubnetId);
    for (const subnetId of scope.subnets) {
      const subnet = only(subnets.filter((s) => s.SubnetId === subnetId));
      const source = ipv4(subnet.CidrBlock);
      const from = reach(subnetId);
      if (
        !localRoute(from.table.Routes, destination) ||
        !localRoute(to.table.Routes, source) ||
        !aclAllows(from.acl.Entries, true, destination, 443, 443) ||
        !aclAllows(to.acl.Entries, false, source, 443, 443) ||
        !aclAllows(to.acl.Entries, true, source, 1024, 65535) ||
        !aclAllows(from.acl.Entries, false, destination, 1024, 65535) ||
        !aclAllows(to.acl.Entries, true, source, 10250, 10250) ||
        !aclAllows(from.acl.Entries, false, destination, 10250, 10250) ||
        !aclAllows(from.acl.Entries, true, destination, 1024, 65535) ||
        !aclAllows(to.acl.Entries, false, source, 1024, 65535)
      )
        throw new Error("The subnet routes or network ACLs do not prove private cluster API reach.");
    }
    return { interface: eni.NetworkInterfaceId, address, subnet: eni.SubnetId };
  });
  // The receipt, and through it the approved plan hash, carries these: the same network must give the same bytes.
  const order = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  endpoints.sort((a, b) => order(a.address, b.address) || order(a.interface, b.interface));
  const callers: Array<readonly [PrivateApiPath["caller"], string]> = [
    ["node", groups.NodeSecurityGroupId],
    ["hands", groups.HandsSecurityGroupId],
  ];
  if (groups.VerifierSecurityGroupId) callers.push(["verifier", groups.VerifierSecurityGroupId]);
  const result = await readPrivateApiRules(
    ec2,
    callers.map(([caller, source]) => ({ caller, source, destination: scope.apiGroup, owner: scope.account })),
  );
  if (!scope.dnsAddresses.length) throw new Error("The CoreDNS path could not be verified.");
  const dnsRules = await collectPages((token) => ec2.describeSecurityGroupRules(scope.apiGroup, token), bounds);
  const sources = scope.subnets.map((subnetId) => ipv4(only(subnets.filter((s) => s.SubnetId === subnetId)).CidrBlock));
  // The setup-made node group reaches CoreDNS through the cluster security group, which by default admits only itself.
  // A protocol with no admitting rule is listed with the missing API rules, so one run names every rule to add.
  const dnsMissing = (["tcp", "udp"] as const).flatMap((name) => {
    const protocol = name === "tcp" ? "6" : "17";
    const admits = (source: Ipv4Cidr) =>
      dnsRules.some(
        (rule) =>
          rule.groupId === scope.apiGroup &&
          !rule.isEgress &&
          (rule.ipProtocol === "-1" ||
            ((rule.ipProtocol === name || rule.ipProtocol === protocol) &&
              rule.fromPort !== null &&
              rule.toPort !== null &&
              rule.fromPort <= 53 &&
              rule.toPort >= 53)) &&
          (rule.referencedGroupId === groups.NodeSecurityGroupId ||
            (rule.cidrIpv4 !== null && contains(ipv4(rule.cidrIpv4), source))),
      );
    return sources.every(admits)
      ? []
      : [{ protocol: name, port: 53 as const, destination: scope.apiGroup, source: groups.NodeSecurityGroupId }];
  });
  for (const address of scope.dnsAddresses) {
    const eni = only(
      interfaces.filter(
        (item) =>
          item.PrivateIpAddress === address || item.PrivateIpAddresses?.some((ip) => ip.PrivateIpAddress === address),
      ),
    );
    if (
      eni.VpcId !== scope.vpc ||
      eni.OwnerId !== scope.account ||
      !eni.Groups.some(({ GroupId }) => GroupId === scope.apiGroup)
    )
      throw new Error("A CoreDNS interface differs from the verified VPC and security group.");
    const destination = ipv4(`${address}/32`);
    const to = reach(eni.SubnetId);
    for (const [i, subnetId] of scope.subnets.entries()) {
      const source = sources[i] as Ipv4Cidr;
      const from = reach(subnetId);
      for (const protocol of ["6", "17"]) {
        if (
          !localRoute(from.table.Routes, destination) ||
          !localRoute(to.table.Routes, source) ||
          !aclAllows(from.acl.Entries, true, destination, 53, 53, protocol) ||
          !aclAllows(to.acl.Entries, false, source, 53, 53, protocol) ||
          !aclAllows(to.acl.Entries, true, source, 1024, 65535, protocol) ||
          !aclAllows(from.acl.Entries, false, destination, 1024, 65535, protocol)
        )
          throw new Error("The existing subnet routes or network ACLs do not admit DNS from the dedicated nodes.");
      }
    }
  }
  return { ...result, dnsMissing, endpoints, subnets: [...scope.subnets].sort() };
}

const Cni = z.object({
  metadata: z.object({ name: z.literal("aws-node"), namespace: z.literal("kube-system") }),
  spec: z.object({
    template: z.object({
      spec: z.object({
        containers: z.array(
          z.object({ name: IDs, env: z.array(z.object({ name: IDs, value: z.string().optional() })).optional() }),
        ),
      }),
    }),
  }),
});
const DnsPod = z.object({
  metadata: z.object({
    labels: z.object({ "k8s-app": z.literal("kube-dns") }),
    deletionTimestamp: z.string().optional(),
  }),
  status: z.object({ podIP: z.string(), conditions: z.array(z.object({ type: z.string(), status: z.string() })) }),
});

export function embeddedDnsAddresses(pods: readonly unknown[], daemonSets: readonly unknown[]): string[] {
  const cni = only(
    daemonSets.flatMap((item) => {
      const value = Cni.safeParse(item);
      return value.success ? [value.data] : [];
    }),
  );
  const container = only(cni.spec.template.spec.containers.filter(({ name }) => name === "aws-node"));
  const setting = (name: string) => container.env?.filter((entry) => entry.name === name);
  if (
    only(setting("ENABLE_POD_ENI") ?? []).value !== "true" ||
    only(setting("POD_SECURITY_GROUP_ENFORCING_MODE") ?? []).value !== "standard" ||
    setting("AWS_VPC_K8S_CNI_CUSTOM_NETWORK_CFG")?.some(({ value }) => value !== "false")
  )
    throw new Error("Pod security groups are unavailable with the cluster’s current VPC CNI configuration.");
  const addresses = pods.flatMap((item) => {
    const fact = DnsPod.safeParse(item);
    return fact.success &&
      !fact.data.metadata.deletionTimestamp &&
      fact.data.status.conditions.some(({ type, status }) => type === "Ready" && status === "True")
      ? [fact.data.status.podIP]
      : [];
  });
  if (!addresses.length || new Set(addresses).size !== addresses.length)
    throw new Error("CoreDNS Pods could not be verified.");
  return addresses;
}
