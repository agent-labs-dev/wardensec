import { z } from "zod";
import { EDGE_INTERFACE_WORDS } from "../console/words/edge-interface.js";
import { AwsCallError, callAllListed } from "../install/aws-call.js";
import { EDGE_NAME, SIGNING_HOSTNAME_CHANGE_PHRASE, STACK_NAMES } from "../install/contract.js";
import type { EdgeChecksData, EdgeChecksProperties } from "../install/custom-resources.js";
import { answersOnly, edgeEniKind } from "../model/edge-interface.js";
import { hostnameIssues, sameNameServerSet } from "../model/hostnames.js";
import {
  type CheckContext,
  checkNames,
  describeCluster,
  hostedZone,
  internetGateway,
  natAddresses,
  providerName,
  routeTables,
  vpcCidrs,
  vpcSubnets,
  zoneServing,
} from "./address.js";
import { askAuthoritative, normaliseName, parentZone, recordsAt } from "./dns.js";
import { defaultNatGateway, edgeCidrIssue, routeTableFor } from "./network.js";
import { RETRY_OR_RELAUNCH, refuse } from "./respond.js";

// Launch 2's check, which the certificate and every other edge resource wait on, in order: the two addresses, the
// signing address on Update, the delegation, the network, the trail.

export const DELEGATION_POLL_MS = 20_000;
export const DELEGATION_WINDOW_MS = 10 * 60_000;

type Props = EdgeChecksProperties;

const SIGNING_RULES =
  /cannot sit under the signing address|share one registrable domain|different addresses|public suffix/;

function signingGuard(props: Props, old: Readonly<Record<string, unknown>> | undefined): void {
  if (old === undefined) return;
  const previous = typeof old.SigningHostname === "string" ? old.SigningHostname : undefined;
  if (previous === undefined || previous === props.SigningHostname) return;
  if (props.SigningHostnameChange === SIGNING_HOSTNAME_CHANGE_PHRASE) return;
  refuse(
    `The signing address would change from ${previous.slice(0, 128)}. Every recorded decision is signed for that address and would stop applying for good. To do it anyway, set SigningHostnameChange to ${SIGNING_HOSTNAME_CHANGE_PHRASE}.`,
  );
}

// Whether public DNS delegates the name to this zone.
export async function delegationProblem(
  ctx: Pick<CheckContext, "aws" | "dns">,
  props: Pick<Props, "ZoneName" | "WhereDnsLives" | "ConsoleHostname">,
  zone: { id: string; name: string; nameServers: string[] },
  relaunch: string,
  retry: string | null = RETRY_OR_RELAUNCH,
): Promise<string | null> {
  const wanted = normaliseName(props.ZoneName);
  if (props.WhereDnsLives === "route53-here") {
    const serving = await zoneServing(ctx, { id: zone.id, name: zone.name });
    if (serving.served) return null;
    return `${zone.name} is not served by its Route 53 zone ${zone.id}: public DNS asks ${providerName(serving.publicNs)} for it, so the certificate cannot validate. Relaunch ${relaunch} to choose a zone that works, then launch this stack again.`;
  }
  const retryNow = retry === null ? "" : ` Wait two minutes, then ${retry}.`;
  const cut = await parentZone(ctx.dns, wanted);
  if (cut === null) {
    return `${props.ConsoleHostname} cannot be validated yet: no public resolver named the zone above ${wanted}.${retryNow}`;
  }
  const answers = (await askAuthoritative(ctx.dns, cut.nameServers, wanted, "NS")).filter(
    (a) => a.answer.rcode !== "TIMEOUT",
  );
  if (answers.length === 0) {
    return `None of ${cut.zone}'s name servers (${cut.nameServers.slice(0, 4).join(", ")}) answered for ${wanted}.${retryNow}`;
  }
  const provider = providerName(cut.nameServers);
  for (const { answer } of answers) {
    const ns = [...new Set(recordsAt(answer, wanted, "NS"))];
    if (ns.length === 0) {
      const how = answer.rcode === "NXDOMAIN" ? "answer NXDOMAIN for" : "have no NS records for";
      const next = retry === null ? "." : `, wait two minutes, then ${retry}.`;
      return `${props.ConsoleHostname} cannot be validated yet: ${cut.zone}'s name servers ${how} ${wanted}. Add the four NS records from ${relaunch} → Outputs${next}`;
    }
    if (sameNameServerSet(ns, zone.nameServers)) continue;
    const missing = zone.nameServers.filter((n) => !ns.includes(n));
    const foreign = ns.filter((n) => !zone.nameServers.includes(n));
    if (foreign.length === 0) {
      return `${provider} answers for ${wanted} with ${zone.nameServers.length - missing.length} of the ${zone.nameServers.length} name servers. Add the missing ones: ${missing.join(", ")}.${retry === null ? "" : ` Then ${retry}.`}`;
    }
    return `${cut.zone}'s name servers delegate ${wanted} to ${foreign.slice(0, 4).join(", ")}, not to this zone's name servers. Replace those NS records at ${provider} with the four from ${relaunch} → Outputs${retry === null ? "." : `, then ${retry}.`}`;
  }
  return null;
}

// Polls every 20 seconds for up to 10 minutes (or until the helper must answer), then refuses with what it last saw.
export async function waitFor(ctx: CheckContext, problem: () => Promise<string | null>): Promise<void> {
  const start = ctx.now();
  const end = Math.min(start + DELEGATION_WINDOW_MS, ctx.deadlineMs);
  for (let attempt = 1; ; attempt++) {
    const found = await problem();
    if (found === null) return;
    ctx.log.info("launch.edge.polled", { attempt, elapsed_ms: ctx.now() - start });
    if (ctx.now() + DELEGATION_POLL_MS > end) refuse(found);
    await ctx.sleep(DELEGATION_POLL_MS);
  }
}

const Instances = z.object({
  Reservations: z.array(
    z.object({
      Instances: z
        .array(
          z.object({
            NetworkInterfaces: z
              .array(z.object({ Groups: z.array(z.object({ GroupId: z.string() })).optional() }))
              .optional(),
          }),
        )
        .optional(),
    }),
  ),
  NextToken: z.string().optional(),
});

async function nodeSecurityGroups(ctx: CheckContext, cluster: string): Promise<string[]> {
  const filters = [
    { Name: "tag:eks:cluster-name", Values: [cluster] },
    { Name: `tag:kubernetes.io/cluster/${cluster}`, Values: ["owned", "shared"] },
  ];
  const groups = new Set<string>();
  for (const filter of filters) {
    let token: string | undefined;
    for (let page = 0; page < 20; page++) {
      const input: Record<string, unknown> = {
        Filters: [filter, { Name: "instance-state-name", Values: ["running"] }],
        MaxResults: 1000,
      };
      if (token !== undefined) input.NextToken = token;
      const res = await ctx.aws.call("ec2", "DescribeInstances", input, Instances);
      for (const r of res.Reservations) {
        for (const i of r.Instances ?? []) {
          for (const eni of i.NetworkInterfaces ?? []) for (const g of eni.Groups ?? []) groups.add(g.GroupId);
        }
      }
      if (res.NextToken === undefined) break;
      token = res.NextToken;
    }
    if (groups.size > 0) break;
  }
  return [...groups].sort();
}

const NetworkInterfaces = z.object({
  NetworkInterfaces: z.array(
    z.object({
      NetworkInterfaceId: z.string(),
      InterfaceType: z.string().optional(),
      Description: z.string().optional(),
      RequesterManaged: z.boolean().optional(),
      Attachment: z.object({ InstanceId: z.string().optional() }).optional(),
    }),
  ),
});

async function checkNetwork(
  ctx: CheckContext,
  props: Props,
  alb: string,
  relaunch: string,
  isUpdate: boolean,
): Promise<void> {
  const again = `Relaunch ${relaunch} and use its 4Continue link.`;
  const cluster = await describeCluster(ctx, props.ClusterName);
  if (cluster.resourcesVpcConfig.vpcId !== props.VpcId) {
    refuse(
      `VpcId ${props.VpcId} is not cluster ${props.ClusterName}'s VPC (${cluster.resourcesVpcConfig.vpcId}). ${again}`,
    );
  }
  const clusterSg = cluster.resourcesVpcConfig.clusterSecurityGroupId ?? "";
  const nodeSgs = await nodeSecurityGroups(ctx, props.ClusterName);
  if (nodeSgs.length === 0) {
    refuse(
      `Cluster ${props.ClusterName} has no running nodes, so Warden cannot confirm the security group its pods carry. Start a node group, then ${RETRY_OR_RELAUNCH}.`,
    );
  }
  if (props.ClusterSecurityGroupId !== clusterSg || !nodeSgs.includes(props.ClusterSecurityGroupId)) {
    const carried = nodeSgs.includes(clusterSg) ? clusterSg : nodeSgs.slice(0, 3).join(", ");
    refuse(
      `${props.ClusterSecurityGroupId} is not the security group on the Warden nodes' network interfaces (they carry ${carried}). ${again}`,
    );
  }

  const [cidrs, subnets, tables, igw] = await Promise.all([
    vpcCidrs(ctx.aws, props.VpcId),
    vpcSubnets(ctx.aws, props.VpcId),
    routeTables(ctx.aws, props.VpcId),
    internetGateway(ctx.aws, props.VpcId),
  ]);
  if (igw === null) {
    refuse(
      `${props.VpcId} has no internet gateway attached, so an internet-facing load balancer cannot serve Warden there. Attach one, then ${RETRY_OR_RELAUNCH}.`,
    );
  }
  const own = subnets.filter(
    (s) => s.tags["aws:cloudformation:stack-id"] === ctx.stackId && props.EdgeSubnetCidrs.includes(s.cidr),
  );
  const others = subnets.filter((s) => !own.includes(s));
  const cidrIssue = edgeCidrIssue(props.EdgeSubnetCidrs, cidrs, others, relaunch);
  if (cidrIssue !== null) refuse(cidrIssue);

  if (isUpdate && own.length > 0) {
    // Every page: an interface past the first page is refused like one on it.
    const res = await callAllListed(
      ctx.aws,
      "ec2",
      "DescribeNetworkInterfaces",
      { Filters: [{ Name: "subnet-id", Values: own.map((s) => s.id) }] },
      NetworkInterfaces,
      "NetworkInterfaces",
    );
    const mine = new RegExp(`^ELB app/${alb}/[0-9a-f]{16}$`);
    for (const eni of res.NetworkInterfaces) {
      if (mine.test(eni.Description ?? "") || answersOnly(eni)) continue;
      const named = EDGE_INTERFACE_WORDS.sentence({
        kind: edgeEniKind(eni),
        type: eni.InterfaceType?.slice(0, 64) ?? null,
        instance: eni.Attachment?.InstanceId?.slice(0, 32) ?? null,
        count: 1,
      });
      refuse(
        `${named} It is ${eni.NetworkInterfaceId.slice(0, 32)}, not load balancer ${alb}. Remove it: nothing but the Warden load balancer and interface endpoints may sit in the console endpoint subnets.`,
      );
    }
  }

  if (props.ResponderSubnetIds.length === 0) refuse(`ResponderSubnetIds is empty. ${again}`);
  const nats: string[] = [];
  for (const id of props.ResponderSubnetIds) {
    if (!subnets.some((s) => s.id === id)) refuse(`${id} is not a subnet of ${props.VpcId}. ${again}`);
    const nat = defaultNatGateway(routeTableFor(id, tables));
    if (nat === null) {
      refuse(`${id} does not route 0.0.0.0/0 to a NAT gateway, so the setup page could not reach AWS. ${again}`);
    }
    nats.push(nat);
  }
  const addresses = await natAddresses(ctx.aws, [...new Set(nats)]);
  const actual = [...new Set(nats.flatMap((n) => (addresses.get(n) ?? []).map((ip) => `${ip}/32`)))].sort();
  const declared = [...new Set(props.NatEgressCidrs)].sort();
  if (actual.join(",") !== declared.join(",")) {
    refuse(
      `NatEgressCidrs lists ${declared.join(", ") || "nothing"}, but the setup page's subnets leave through ${actual.join(", ") || "no public address"}. ${again}`,
    );
  }
}

const Trails = z.object({
  trailList: z
    .array(
      z.object({
        TrailARN: z.string().optional(),
        HomeRegion: z.string().optional(),
        IsMultiRegionTrail: z.boolean().optional(),
      }),
    )
    .optional(),
});
const TrailStatus = z.object({ IsLogging: z.boolean().optional() });

async function checkTrail(ctx: CheckContext): Promise<void> {
  const trails = (await ctx.aws.call("cloudtrail", "DescribeTrails", { includeShadowTrails: true }, Trails)).trailList;
  for (const trail of trails ?? []) {
    if (trail.TrailARN === undefined) continue;
    if (trail.IsMultiRegionTrail !== true && trail.HomeRegion !== ctx.region) continue;
    try {
      const status = await ctx.aws.call("cloudtrail", "GetTrailStatus", { Name: trail.TrailARN }, TrailStatus);
      if (status.IsLogging === true) return;
    } catch (e) {
      if (!(e instanceof AwsCallError) || e.code === "AccessDeniedException") throw e;
    }
  }
  refuse(
    `No CloudTrail trail is logging management events in ${ctx.region}. Warden's change alerts need one. Turn a trail on in CloudTrail → Trails, then ${RETRY_OR_RELAUNCH}.`,
  );
}

export async function edgeChecks(
  ctx: CheckContext,
  props: Props,
  old: Readonly<Record<string, unknown>> | undefined,
): Promise<EdgeChecksData> {
  const zoneName = normaliseName(props.ZoneName);
  const issues = hostnameIssues(props.ConsoleHostname, props.SigningHostname, zoneName);
  // The rules about who could sign come first: they are the reason the shape rules exist.
  const hostIssue = issues.find((i) => SIGNING_RULES.test(i)) ?? issues[0];
  if (hostIssue !== undefined) refuse(hostIssue);
  checkNames(ctx, "edge-helper");
  const relaunch = STACK_NAMES.address;
  signingGuard(props, old);

  const zone = { id: props.ZoneId, ...(await hostedZone(ctx.aws, props.ZoneId)) };
  const matches =
    props.WhereDnsLives === "elsewhere"
      ? zone.name === zoneName
      : zone.name === zoneName || zoneName.endsWith(`.${zone.name}`);
  if (!matches) {
    refuse(
      `ZoneId ${props.ZoneId} is the Route 53 zone for ${zone.name}, not for ${zoneName}. Relaunch ${relaunch} and use its 4Continue link.`,
    );
  }
  if (zone.nameServers.length !== 4) {
    refuse(
      `Route 53 zone ${zone.name} lists ${zone.nameServers.length} name servers instead of 4. Check the zone in Route 53, then ${RETRY_OR_RELAUNCH}.`,
    );
  }
  await waitFor(ctx, () => delegationProblem(ctx, props, zone, relaunch));
  await checkNetwork(ctx, props, EDGE_NAME, relaunch, old !== undefined);
  await checkTrail(ctx);
  return { Checked: "true", ZoneNameServers: zone.nameServers.join(",") };
}
