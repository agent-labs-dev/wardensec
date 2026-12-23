import {
  DescribeInternetGatewaysCommand,
  DescribeNetworkAclsCommand,
  DescribeRouteTablesCommand,
  DescribeVpcBlockPublicAccessOptionsCommand,
  type EC2Client,
} from "@aws-sdk/client-ec2";
import { z } from "zod";
import { NODE_PORT_NETWORK_SCOPE } from "../../model/evidence.js";
import { nodePortGapCode } from "../../model/node-port.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import { callOnce, paginate, rawPage, STOP_REASON } from "./paginate.js";
import type { PageSink, ScopeContext } from "./types.js";

const ROUTES = "ec2:DescribeRouteTables";
const GATEWAYS = "ec2:DescribeInternetGateways";
const ACLS = "ec2:DescribeNetworkAcls";
const BPA = "ec2:DescribeVpcBlockPublicAccessOptions";
const MAX_VPCS = 8;
const MAX_SUBNETS_PER_VPC = 64;
const PAGE_SIZE = 100;
const MAX_PAGES = 5;
const id = (prefix: string) => z.string().regex(new RegExp(`^${prefix}-[0-9a-f]{8,17}$`));
const Vpc = id("vpc");
const Subnet = id("subnet");
const Gateway = id("igw");
const OptString = z.string().optional();
const Cidr = z.cidrv4();
const Page = { NextToken: OptString };
const Association = z.looseObject({
  Main: z.boolean().optional(),
  SubnetId: Subnet.optional(),
  GatewayId: OptString,
  AssociationState: z.looseObject({ State: z.string() }).optional(),
});
const Route = z.looseObject({
  DestinationCidrBlock: Cidr.optional(),
  DestinationIpv6CidrBlock: z.cidrv6().optional(),
  DestinationPrefixListId: OptString,
  GatewayId: OptString,
  NatGatewayId: OptString,
  State: z.enum(["active", "blackhole", "filtered"]),
});
const Tables = z.looseObject({
  RouteTables: z
    .array(
      z.looseObject({
        RouteTableId: id("rtb"),
        VpcId: Vpc,
        OwnerId: z.string(),
        Routes: z.array(Route).max(1000),
        Associations: z.array(Association).max(1000),
      }),
    )
    .max(PAGE_SIZE),
  ...Page,
});
const Gateways = z.looseObject({
  InternetGateways: z
    .array(
      z.looseObject({
        InternetGatewayId: Gateway,
        OwnerId: z.string(),
        Attachments: z.array(z.looseObject({ VpcId: Vpc, State: z.string() })).max(10),
      }),
    )
    .max(PAGE_SIZE),
  ...Page,
});
const PORT = z.number().int().min(0).max(65535);
const Acls = z.looseObject({
  NetworkAcls: z
    .array(
      z.looseObject({
        NetworkAclId: id("acl"),
        VpcId: Vpc,
        OwnerId: z.string(),
        Associations: z.array(z.looseObject({ SubnetId: Subnet })).max(1000),
        Entries: z
          .array(
            z.looseObject({
              Egress: z.boolean(),
              RuleNumber: z.number().int().min(1).max(32768),
              Protocol: z.string().regex(/^(?:-1|\d{1,3})$/),
              RuleAction: z.enum(["allow", "deny"]),
              CidrBlock: Cidr.optional(),
              Ipv6CidrBlock: z.cidrv6().optional(),
              PortRange: z.looseObject({ From: PORT, To: PORT }).optional(),
            }),
          )
          .max(100),
      }),
    )
    .max(PAGE_SIZE),
  ...Page,
});
const BlockAccess = z.looseObject({
  VpcBlockPublicAccessOptions: z.looseObject({
    AwsAccountId: z.string(),
    AwsRegion: z.string(),
    InternetGatewayBlockMode: z.enum(["off", "block-ingress", "block-bidirectional"]),
    State: z.enum(["default-state", "update-complete", "update-in-progress"]),
  }),
});
const Node = z.looseObject({
  VpcId: Vpc,
  NetworkInterfaces: z.array(z.looseObject({ SubnetId: Subnet.optional() })),
});

export function rememberNodeSubnets(scopes: Map<string, Set<string>>, value: unknown): boolean {
  const node = Node.safeParse(value);
  if (!node.success) return false;
  const { VpcId: vpc, NetworkInterfaces: interfaces } = node.data;
  const subnets = scopes.get(vpc) ?? new Set();
  let capped = false;
  for (const { SubnetId: subnet } of interfaces) {
    if (subnet === undefined || subnets.has(subnet)) continue;
    if ((!scopes.has(vpc) && scopes.size >= MAX_VPCS) || subnets.size >= MAX_SUBNETS_PER_VPC) {
      capped = true;
      continue;
    }
    subnets.add(subnet);
    scopes.set(vpc, subnets);
  }
  return capped;
}

type Table = z.infer<typeof Tables>["RouteTables"][number];
type Igw = z.infer<typeof Gateways>["InternetGateways"][number];
type Acl = z.infer<typeof Acls>["NetworkAcls"][number];
type Listed<T> = { ok: true; items: T[] } | { ok: false; reason: string };
type RouteDecision = { route: "direct" | "blocked" | "unknown"; routeReason: string; gateway?: string; table?: string };

function chooseRoute(tables: Table[], subnet: string, igws: Listed<Igw>, bpa: string): RouteDecision {
  const explicit = tables.flatMap((table) =>
    table.Associations.filter((a) => a.SubnetId === subnet).map((a) => ({ table, a })),
  );
  const choices =
    explicit.length > 0
      ? explicit
      : tables.flatMap((table) => table.Associations.filter((a) => a.Main === true).map((a) => ({ table, a })));
  const choice = choices.length === 1 ? choices[0] : undefined;
  if (choice?.a.AssociationState?.State !== "associated")
    return { route: "unknown", routeReason: "EffectiveRouteTableUnknown" };
  const table = choice.table.RouteTableId;
  const ipv4 = choice.table.Routes.filter((r) => r.DestinationIpv6CidrBlock === undefined);
  const nonLocal = ipv4.filter(
    (r) => r.GatewayId !== "local" || r.State !== "active" || r.DestinationCidrBlock === undefined,
  );
  const route = nonLocal.length === 1 ? nonLocal[0] : undefined;
  const simpleDefault =
    route?.DestinationCidrBlock === "0.0.0.0/0" &&
    route.State === "active" &&
    route.DestinationPrefixListId === undefined;
  if (
    ipv4.length > 0 &&
    (nonLocal.length === 0 || (simpleDefault && route?.NatGatewayId !== undefined && route.GatewayId === undefined))
  )
    return { table, route: "blocked", routeReason: "NoDirectInternetGatewayRoute" };
  const gateway = simpleDefault ? route?.GatewayId : undefined;
  if (!Gateway.safeParse(gateway).success || gateway === undefined)
    return { table, route: "unknown", routeReason: "UnsupportedIPv4Routes" };
  if (!igws.ok) return { table, gateway, route: "unknown", routeReason: igws.reason };
  const matching = igws.items.filter((g) => g.InternetGatewayId === gateway);
  if (
    matching.length !== 1 ||
    !matching[0]?.Attachments.some((a) => a.VpcId === choice.table.VpcId && a.State === "available")
  )
    return { table, gateway, route: "unknown", routeReason: "InternetGatewayAttachmentUnknown" };
  if (tables.some((t) => t.Associations.some((a) => a.GatewayId === gateway)))
    return { table, gateway, route: "unknown", routeReason: "GatewayIngressRoutingUnsupported" };
  if (bpa !== "Off") return { table, gateway, route: "unknown", routeReason: bpa };
  return { table, gateway, route: "direct", routeReason: "DefaultInternetGatewayRoute" };
}

function aclOf(acls: Listed<Acl>, subnet: string) {
  if (!acls.ok) return { aclReason: acls.reason };
  const associated = acls.items.filter((a) => a.Associations.some((s) => s.SubnetId === subnet));
  const acl = associated.length === 1 ? associated[0] : undefined;
  if (acl === undefined || acl.Entries.length === 0) return { aclReason: "EffectiveNetworkAclUnknown" };
  const entries = acl.Entries.filter((e) => e.CidrBlock !== undefined).map((e) => ({
    egress: e.Egress,
    number: e.RuleNumber,
    protocol: e.Protocol,
    action: e.RuleAction,
    world: e.CidrBlock === "0.0.0.0/0",
    ...(e.PortRange === undefined ? {} : { from: e.PortRange.From, to: e.PortRange.To }),
  }));
  if (
    acl.Entries.some((e) => e.CidrBlock === undefined && e.Ipv6CidrBlock === undefined) ||
    new Set(entries.map((e) => `${e.egress}/${e.number}`)).size !== entries.length
  )
    return { acl: acl.NetworkAclId, aclReason: "NetworkAclEntriesUnknown" };
  return { acl: acl.NetworkAclId, aclReason: "Read", entries: entries.sort((a, b) => a.number - b.number) };
}

export async function collectNodePortNetwork(
  ctx: ScopeContext,
  client: EC2Client,
  scopes: ReadonlyMap<string, ReadonlySet<string>>,
  sink: PageSink,
  base: ReceiptBuilder,
): Promise<void> {
  if (scopes.size === 0) return;
  // This optional inventory has its own read outcomes. An old scanner policy refusing the new calls must not
  // demote unrelated observations from the ordinary EC2 receipt.
  const receipt = new ReceiptBuilder("ec2", { account: ctx.account, region: ctx.region }, ctx.clock);
  const bucket = `ec2/${ctx.account}/${ctx.region}`;
  async function read<T>(
    api: string,
    send: (token: string | undefined) => Promise<{ items: T[]; NextToken?: string | undefined }>,
    inScope: (item: T) => boolean,
  ): Promise<Listed<T>> {
    const items: T[] = [];
    const read = await paginate(
      ctx,
      receipt,
      {
        api,
        bucket,
        request: { Scope: NODE_PORT_NETWORK_SCOPE },
        maxPages: MAX_PAGES,
        send,
        nextToken: (p) => p.NextToken,
        items: (p) => p.items.length,
        body: (p) => ({ items: p.items.length }),
      },
      (p) => {
        items.push(...p.out.items);
      },
    );
    const reason = !read.exhausted
      ? STOP_REASON[read.stop ?? "Error"]
      : items.every(inScope)
        ? undefined
        : "SchemaRejected";
    if (reason === undefined) return { ok: true, items };
    base.error(api, nodePortGapCode(reason));
    return { ok: false, reason: `${api.split(":")[1]}_${reason}` };
  }
  const bpaRead = await callOnce(ctx, receipt, {
    api: BPA,
    bucket,
    request: { Scope: NODE_PORT_NETWORK_SCOPE },
    send: async () => BlockAccess.parse(await client.send(new DescribeVpcBlockPublicAccessOptionsCommand({}))),
    body: (o) => ({ mode: o.VpcBlockPublicAccessOptions.InternetGatewayBlockMode }),
  });
  if (!bpaRead.ok) base.error(BPA, nodePortGapCode(STOP_REASON[bpaRead.stop]));
  const p = bpaRead.ok ? bpaRead.env.out.VpcBlockPublicAccessOptions : undefined;
  if (p !== undefined && (p.AwsAccountId !== ctx.account || p.AwsRegion !== ctx.region))
    base.error(BPA, nodePortGapCode("SchemaRejected"));
  const bpa = !bpaRead.ok
    ? `DescribeVpcBlockPublicAccessOptions_${STOP_REASON[bpaRead.stop]}`
    : p?.AwsAccountId === ctx.account &&
        p.AwsRegion === ctx.region &&
        p.InternetGatewayBlockMode === "off" &&
        p.State !== "update-in-progress"
      ? "Off"
      : "VpcBlockPublicAccessOrExclusionsUnknown";

  let page = 0;
  for (const [vpc, subnets] of [...scopes].sort(([a], [b]) => a.localeCompare(b))) {
    const input = (name: string, token: string | undefined) => ({
      Filters: [{ Name: name, Values: [vpc] }],
      MaxResults: PAGE_SIZE,
      NextToken: token,
    });
    const tables = await read(
      ROUTES,
      async (token) => {
        const r = Tables.parse(await client.send(new DescribeRouteTablesCommand(input("vpc-id", token))));
        return { items: r.RouteTables, NextToken: r.NextToken };
      },
      (t) => t.VpcId === vpc && t.OwnerId === ctx.account,
    );
    const igws = await read(
      GATEWAYS,
      async (token) => {
        const r = Gateways.parse(
          await client.send(new DescribeInternetGatewaysCommand(input("attachment.vpc-id", token))),
        );
        return { items: r.InternetGateways, NextToken: r.NextToken };
      },
      (g) => g.OwnerId === ctx.account && g.Attachments.some((a) => a.VpcId === vpc),
    );
    const acls = await read(
      ACLS,
      async (token) => {
        const r = Acls.parse(await client.send(new DescribeNetworkAclsCommand(input("vpc-id", token))));
        return { items: r.NetworkAcls, NextToken: r.NextToken };
      },
      (a) => a.VpcId === vpc && a.OwnerId === ctx.account,
    );
    const nodePortSubnets = [...subnets].sort().map((subnet) => ({
      subnet,
      vpc,
      ...(tables.ok ? chooseRoute(tables.items, subnet, igws, bpa) : { route: "unknown", routeReason: tables.reason }),
      ...aclOf(acls, subnet),
    }));
    const out = { nodePortSubnets };
    const body = jsonReady(out);
    await sink(
      rawPage(
        "ec2",
        ctx,
        { api: ROUTES, request: { Scope: NODE_PORT_NETWORK_SCOPE } },
        {
          page: ++page,
          out,
          body,
          response_sha256: pageDigest(body),
          bytes: pageBytes(body),
          items: subnets.size,
        },
      ),
    );
  }
  base.call(receipt.counts.api_calls);
}
