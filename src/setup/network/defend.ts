import { z } from "zod";
import { collectPages } from "../../awslite/protocol.js";
import { AwsCallError, type AwsCaller, callAllListed } from "../../install/aws-call.js";
import { readStack } from "../../install/context.js";
import { STACK_NAMES } from "../../install/contract.js";
import { MAX_DEFEND_CONTROL_PLANE_SUBNETS } from "../../install/defend-network.js";
import type { DeploymentIntent } from "../../install/deployment-intent.js";
import { eksEndpointUrl } from "../../install/kube/endpoint.js";
import { removalArn } from "../../install/removal-target.js";
import { removalResources } from "../../install/stack-removal.js";
import { contains, formatCidr, isPrivate, maskOf, overlaps } from "../../launch/network.js";
import { Cluster } from "./administrator.js";
import { aclAllows, Interfaces, ipv4, only, subnetInventory } from "./reach.js";
import { exact443, GroupId, GroupInventory, OwnerId, PeeringId, referencedRules, VpcId } from "./security-groups.js";

export const DEFEND_NETWORK_READS = [
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "ListStackResources"],
  ["eks", "DescribeCluster"],
  ["ec2", "DescribeSecurityGroups"],
  ["ec2", "DescribeVpcPeeringConnections"],
  ["ec2", "DescribeNetworkInterfaces"],
  ["ec2", "DescribeRouteTables"],
  ["ec2", "DescribeNetworkAcls"],
  ["ec2", "DescribeSubnets"],
] as const;

const side = z.object({ VpcId, OwnerId, Region: z.string() });
const Peers = z.object({
  NextToken: z.string().min(1).optional(),
  VpcPeeringConnections: z.array(
    z.object({
      VpcPeeringConnectionId: PeeringId,
      Status: z.object({ Code: z.string() }),
      RequesterVpcInfo: side,
      AccepterVpcInfo: side,
    }),
  ),
});
function check(ok: unknown, what: string): asserts ok {
  if (!ok) throw new PathError(what);
}
class PathError extends Error {}

type Scope = { region: string; account: string; install: string; cluster: string };
export type DefendNetworkCheck =
  | "complete"
  | {
      outputs: Readonly<Record<string, string>>;
      intents: readonly DeploymentIntent[];
    };

async function reach(admin: AwsCaller, id: string, ids: readonly string[], owner: string) {
  const { subnets, reach: pathOf } = await subnetInventory(admin, { vpc: id, account: owner, subnets: ids });
  return ids.map((subnet) => {
    const range = ipv4(only(subnets.filter((s) => s.SubnetId === subnet)).CidrBlock);
    check((range.base & maskOf(range.prefix)) >>> 0 === range.base && isPrivate(range), "private subnet range");
    const { table, acl } = pathOf(subnet);
    check(
      acl.Entries.every((e) => !!e.CidrBlock !== !!e.Ipv6CidrBlock && /^(-1|[0-9]{1,3})$/.test(e.Protocol)),
      "network ACL entries",
    );
    check(/^acl-[0-9a-f]{8,17}$/.test(acl.NetworkAclId), "the network ACL identity");
    return { subnet, range, table, acl: acl.Entries, aclId: acl.NetworkAclId };
  });
}

type Path = Awaited<ReturnType<typeof reach>>[number];
function routed(from: Path, to: Path, connection: string, destination: string) {
  const matching = from.table.Routes.filter((r) => {
    check(
      [r.DestinationIpv6CidrBlock, r.DestinationCidrBlock, r.DestinationPrefixListId].filter(Boolean).length === 1,
      "route destination",
    );
    if (r.DestinationIpv6CidrBlock) return false;
    if (r.DestinationPrefixListId) {
      // AWS gateway endpoints use public service prefixes. A customer prefix could override the peer.
      check(/^vpce-[0-9a-f]{8,17}$/.test(r.GatewayId ?? ""), "the prefix list route beside the peering connection");
      return false;
    }
    check(r.DestinationCidrBlock, "route destination");
    const range = ipv4(r.DestinationCidrBlock);
    return range.prefix >= ipv4(destination).prefix && overlaps(range, to.range);
  });
  if (matching.length !== 1) return false;
  const route = only(matching);
  return (
    route.DestinationCidrBlock === destination &&
    route.VpcPeeringConnectionId === connection &&
    route.State === "active" &&
    !route.GatewayId
  );
}

/** The customer owns the shared group. Read both sides using the administrator's live regional session. */
export async function defendNetworkProblem(
  admin: AwsCaller,
  scope: Scope,
  approval?: DefendNetworkCheck,
): Promise<string | null> {
  const { region, account, install, cluster: name } = scope;
  try {
    const arn = `arn:aws:eks:${region}:${account}:cluster/${name}`;
    const [defend, resident, { cluster }] = await Promise.all([
      readStack(admin, STACK_NAMES.defend, region, { conclusive: true }),
      readStack(admin, STACK_NAMES.cluster, region, { conclusive: true }),
      admin.call("eks", "DescribeCluster", { name }, Cluster),
    ]);
    check(
      defend &&
        resident &&
        [defend, resident].every(
          (s) =>
            removalArn(s.id, s.name, { ...scope, partition: "aws" }) &&
            /^(CREATE|UPDATE)_COMPLETE$/.test(s.status) &&
            s.parameters.InstallId === install,
        ),
      "the installed Defend and cluster stacks",
    );
    const { parameters: p, outputs: o } = defend;
    const source = GroupId.parse(o.VerifierSecurityGroupId);
    const enclave = VpcId.parse(o.DefendVpcId);
    const connection = PeeringId.parse(o.HubPeeringId);
    const hub = VpcId.parse(p.HubVpcId);
    const target = GroupId.parse(cluster.resourcesVpcConfig.clusterSecurityGroupId);
    const ids = cluster.resourcesVpcConfig.subnetIds;
    const privateIds = o.VerifierSubnetIds?.split(",") ?? [];
    check(
      cluster.arn === arn &&
        cluster.resourcesVpcConfig.vpcId === hub &&
        hub !== enclave &&
        source !== target &&
        resident.parameters.ClusterName === name &&
        resident.parameters.ClusterSecurityGroupId === target &&
        p.Hosting === "eks" &&
        ["prepare", "active"].includes(p.DeploymentStage ?? "") &&
        ids.length <= MAX_DEFEND_CONTROL_PLANE_SUBNETS &&
        privateIds.length === 2,
      "the resident private EKS endpoint",
    );
    eksEndpointUrl(arn, cluster.endpoint);
    if (approval === "complete") {
      const { StackResourceSummaries: rows } = await removalResources(
        admin,
        { ...scope, partition: "aws" },
        resident.id,
      );
      const entry = only((rows ?? []).filter((r) => r.LogicalResourceId === "DefendAccessEntry"));
      check(
        p.DeploymentStage === "active" &&
          resident.parameters.DefendEnabled === "yes" &&
          resident.parameters.VerifierSecurityGroupId === source &&
          entry.ResourceType === "AWS::EKS::AccessEntry" &&
          !!entry.PhysicalResourceId &&
          /^(CREATE|UPDATE)_COMPLETE$/.test(entry.ResourceStatus ?? ""),
        "the deployed Defend access entry for this cluster",
      );
    } else if (approval) {
      const intent = (stack: string) =>
        only(
          approval.intents.filter(
            (i) =>
              i.target.kind === "stack" &&
              i.target.name === stack &&
              i.region === region &&
              i.account === account &&
              i.install_id === install,
          ),
        ).parameters;
      const active = intent(STACK_NAMES.defend);
      const access = intent(STACK_NAMES.cluster);
      check(
        approval.outputs.VerifierSecurityGroupId === source &&
          approval.outputs.DefendVpcId === enclave &&
          Object.entries(approval.outputs).every(([key, value]) => o[key] === value) &&
          active.DeploymentStage === "active" &&
          active.Hosting === "eks" &&
          active.HubVpcId === hub &&
          active.EnclaveCidr === p.EnclaveCidr &&
          Object.keys(p)
            .filter((k) => /^Cluster(SubnetCidr|RouteTable)[1-4]$/.test(k))
            .every((k) => active[k] === p[k]) &&
          access.ClusterName === name &&
          access.DefendEnabled === "yes" &&
          access.ClusterSecurityGroupId === target &&
          access.VerifierSecurityGroupId === source,
        "the activation's network and cluster access",
      );
    }
    const peering = only(
      await collectPages(
        async (NextToken) => {
          const out = await admin.call(
            "ec2",
            "DescribeVpcPeeringConnections",
            { VpcPeeringConnectionIds: [connection], ...(NextToken === null ? {} : { NextToken }) },
            Peers,
          );
          return { items: out.VpcPeeringConnections, next: out.NextToken ?? null };
        },
        { maxPages: 4, maxItems: 1 },
      ),
    );
    const local = (s: z.infer<typeof side>, id: string) =>
      s.VpcId === id && s.OwnerId === account && s.Region === region;
    check(
      peering.VpcPeeringConnectionId === connection &&
        peering.Status.Code === "active" &&
        local(peering.RequesterVpcInfo, enclave) &&
        local(peering.AccepterVpcInfo, hub),
      "active VPC peering",
    );
    const description = `Amazon EKS ${name}`;
    const [clients, servers, { NetworkInterfaces: endpoints }, { SecurityGroups: groups }] = await Promise.all([
      reach(admin, enclave, privateIds, account),
      reach(admin, hub, ids, account),
      callAllListed(
        admin,
        "ec2",
        "DescribeNetworkInterfaces",
        {
          Filters: [
            { Name: "vpc-id", Values: [hub] },
            { Name: "description", Values: [description] },
            { Name: "requester-managed", Values: ["true"] },
            { Name: "status", Values: ["in-use"] },
          ],
        },
        Interfaces,
        "NetworkInterfaces",
      ),
      callAllListed(
        admin,
        "ec2",
        "DescribeSecurityGroups",
        { GroupIds: [source, target] },
        GroupInventory,
        "SecurityGroups",
      ),
    ]);
    const network = ipv4(p.EnclaveCidr ?? "");
    const back = formatCidr({ ...network, prefix: 25 });
    check(
      network.prefix === 24 &&
        network.base % 256 === 0 &&
        clients.every(({ range }, i) => range.prefix === 26 && range.base === network.base + 64 * i),
      "both private verifier subnets",
    );
    check(
      endpoints.length &&
        endpoints.every(
          (e) =>
            e.Description === description &&
            e.RequesterManaged &&
            e.Attachment?.InstanceOwnerId &&
            e.Attachment.InstanceOwnerId !== account &&
            e.OwnerId === account &&
            e.VpcId === hub &&
            e.Groups.some((g) => g.GroupId === target) &&
            servers.some((s) => s.subnet === e.SubnetId && contains(s.range, ipv4(e.PrivateIpAddress + "/32"))),
        ),
      "the private EKS interfaces",
    );
    const slots = (prefix: string) =>
      Array.from({ length: MAX_DEFEND_CONTROL_PLANE_SUBNETS }, (_, i) => p[prefix + (i + 1)]).filter(Boolean);
    check(
      slots("ClusterSubnetCidr").length === servers.length &&
        slots("ClusterRouteTable").length === new Set(servers.map((s) => s.table.RouteTableId)).size,
      "the prepared control-plane network",
    );
    for (const server of servers) {
      const destination = formatCidr(server.range);
      check(
        slots("ClusterSubnetCidr").includes(destination) &&
          slots("ClusterRouteTable").includes(server.table.RouteTableId),
        "the approved control-plane subnets and route tables",
      );
      for (const client of clients) {
        check(
          routed(client, server, connection, destination) && routed(server, client, connection, back),
          "the forward and return peering routes",
        );
        check(
          aclAllows(client.acl, true, server.range, 443, 443) &&
            aclAllows(server.acl, false, client.range, 443, 443) &&
            aclAllows(server.acl, true, client.range, 1024, 65535) &&
            aclAllows(client.acl, false, server.range, 1024, 65535),
          `network ACLs ${client.aclId} and ${server.aclId} for TCP 443 from ${back} to ${destination} and reply ports 1024–65535`,
        );
      }
    }
    const verifier = only(groups.filter((g) => g.GroupId === source));
    const api = only(groups.filter((g) => g.GroupId === target));
    check(
      groups.length === 2 &&
        verifier.VpcId === enclave &&
        verifier.OwnerId === account &&
        api.VpcId === hub &&
        api.OwnerId === account &&
        verifier.Tags?.some((t) => t.Key === "wardensec:install" && t.Value === install),
      "security group ownership",
    );
    const outgoing = only(verifier.IpPermissionsEgress);
    check(
      !verifier.IpPermissions.length &&
        exact443(outgoing) &&
        only(outgoing.IpRanges ?? []).CidrIp === "0.0.0.0/0" &&
        !outgoing.UserIdGroupPairs.length &&
        !outgoing.Ipv6Ranges?.length &&
        !outgoing.PrefixListIds?.length,
      "verifier HTTPS egress",
    );
    const refs = referencedRules(api, source);
    if (!refs.length)
      return [
        `In ${region}, add one inbound rule to the EKS cluster security group ${target}.`,
        `TCP 443 from security group ${source}`,
        JSON.stringify([{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, UserIdGroupPairs: [{ GroupId: source }] }]),
        "Warden leaves your security group unchanged. Then run `warden defend on`.",
      ].join("\n");
    const { pair, exact } = only(refs);
    check(
      exact &&
        pair.UserId === account &&
        pair.VpcId === enclave &&
        pair.VpcPeeringConnectionId === connection &&
        pair.PeeringStatus === "active",
      `the exact inbound TCP 443 rule on ${target} from ${source} in ${region}`,
    );
    return null;
  } catch (e) {
    const what =
      e instanceof PathError
        ? e.message
        : e instanceof AwsCallError
          ? `${e.service} ${e.action} (${e.code})`
          : "the complete private network inventory";
    return `Could not verify ${what}. Check the prepared network in ${region}, then run \`warden defend on\`.`;
  }
}
