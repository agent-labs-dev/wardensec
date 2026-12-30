import { z } from "zod";
import { nodePortGapCode } from "../../model/node-port.js";
import { type AccountId, type ApiName, type IamAction, type Region, sha256Hex } from "../../model/primitives.js";
import type { ReceiptReason } from "../../model/receipt.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  paginate,
  rawPage,
  STOP_REASON,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// elb collector (per region): the load balancers an account keeps, with their listeners and the targets their target
// groups hold. A load balancer is one record that says whether it faces the internet, which security groups guard it and
// which instances, addresses, functions and balancers it hands traffic to. What leaves the collector is a projection, never
// the SDK answer: only bounded policy names and certificate references survive the TLS projection.

export const ELB_APIS = {
  balancers: "elasticloadbalancing:DescribeLoadBalancers",
  listeners: "elasticloadbalancing:DescribeListeners",
  groups: "elasticloadbalancing:DescribeTargetGroups",
  health: "elasticloadbalancing:DescribeTargetHealth",
} as const;

export interface ElbReads {
  describeLoadBalancers(marker?: string): Promise<unknown>;
  // The classic API's own listing, which the listing above never includes. Absent: this build has no client for it.
  describeClassicLoadBalancers?(marker?: string): Promise<unknown>;
  describeListeners(loadBalancerArn: string, marker?: string): Promise<unknown>;
  describeTargetGroups(marker?: string): Promise<unknown>;
  describeTargetHealth(targetGroupArn: string): Promise<unknown>;
  describeTargetGroupClientIp?(targetGroupArn: string): Promise<boolean | null>;
  // One ACM certificate's key algorithm and expiry, in this collector's own shape. Absent: certificate references
  // stay undescribed and readiness says not collected.
  describeCertificate?(certificateArn: string): Promise<unknown>;
}

export interface ElbClientFactory {
  // null: this build or route has no load balancer client; the scope is not read and leaves no receipt.
  elb(account: AccountId, region: Region): ElbReads | null;
}

export interface ElbDeps {
  clients: ElbClientFactory;
}

export interface ElbCounts {
  balancers: number;
  listeners: number;
  groups: number;
  health: number;
  cut: number;
}

export interface ElbResult extends CollectorResult {
  counts: ElbCounts;
}

// What one scope may hold before the rest is cut and counted: a region lists up to 1,000 load balancers.
export const BALANCERS_MAX = 1000;
export const GROUPS_MAX = 3000;
export const HEALTH_READS_MAX = 1500;
export const PAGE_BALANCERS = 100;
const ATTR_READS_MAX = 100;
const NODE_PORT_TARGETS_MAX = 512;
const ATTRIBUTES = "elasticloadbalancing:DescribeTargetGroupAttributes";

export const SCHEMES = ["internet-facing", "internal"] as const;
export const TYPES = ["application", "network", "gateway"] as const;
export const TARGET_TYPES = ["instance", "ip", "lambda", "alb"] as const;
// A target in these states receives no traffic from the load balancer.
const IDLE = new Set(["unused", "draining"]);

const PREFIX = "^arn:aws(-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:\\d{12}:";
const NAME = "[A-Za-z0-9-]{1,32}";
const BALANCER_ARN = new RegExp(`${PREFIX}loadbalancer/(app|net|gwy)/${NAME}/[0-9a-f]{16}$`);
const LISTENER_ARN = new RegExp(`${PREFIX}listener/(app|net|gwy)/${NAME}/[0-9a-f]{16}/[0-9a-f]{16}$`);
const GROUP_ARN = new RegExp(`${PREFIX}targetgroup/${NAME}/[0-9a-f]{16}$`);
const FUNCTION_ARN =
  /^arn:aws(-[a-z]+)*:lambda:[a-z0-9-]{1,32}:\d{12}:function:[A-Za-z0-9_-]{1,64}(:[A-Za-z0-9_$-]{1,128})?$/;
const SECURITY_GROUP = /^sg-[0-9a-f]{8,17}$/;
const VPC = /^vpc-[0-9a-f]{8,17}$/;
const DNS = /^(?=.{1,253}$)[a-z0-9.-]+$/;
const INSTANCE = /^i-[0-9a-f]{8,17}$/;
const ADDRESS = /^[0-9a-f:.]{3,45}$/;
const TOKEN = /^[A-Za-z0-9_.:-]{1,64}$/;

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const Balancers = loose({
  LoadBalancers: z
    .array(
      loose({
        LoadBalancerArn: opt,
        Type: opt,
        Scheme: opt,
        State: loose({ Code: opt }).optional(),
        SecurityGroups: z.array(z.string()).optional(),
        DNSName: opt,
        VpcId: opt,
        IpAddressType: opt,
      }),
    )
    .optional(),
  NextMarker: opt,
});
type Balancers = z.infer<typeof Balancers>;
const ClassicBalancers = loose({
  LoadBalancerDescriptions: z.array(loose({ LoadBalancerName: z.string().min(1) })).optional(),
  NextMarker: opt,
});
const Listeners = loose({
  Listeners: z
    .array(
      loose({
        ListenerArn: opt,
        SslPolicy: opt,
        Certificates: z.array(loose({ CertificateArn: opt })).optional(),
        LoadBalancerArn: opt,
        Port: z.number().int().optional(),
        Protocol: opt,
        TargetGroupArn: opt,
      }),
    )
    .optional(),
  NextMarker: opt,
});
const Groups = loose({
  TargetGroups: z
    .array(
      loose({
        TargetGroupArn: opt,
        TargetType: opt,
        Protocol: opt,
        VpcId: opt,
        LoadBalancerArns: z.array(z.string()).optional(),
      }),
    )
    .optional(),
  NextMarker: opt,
});
type Groups = z.infer<typeof Groups>;
const Health = loose({
  TargetHealthDescriptions: z
    .array(
      loose({
        Target: loose({ Id: opt, Port: z.number().optional() }).optional(),
        TargetHealth: loose({ State: opt }).optional(),
      }),
    )
    .optional(),
});

// A function by its ARN without the version or alias, as the function's own record names it.
const unqualified = (arn: string): string => arn.split(":").slice(0, 7).join(":");
const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;
const matching = (re: RegExp, v: string | undefined): string | undefined =>
  v !== undefined && re.test(v) ? v : undefined;
const marker = (v: string | undefined): string | undefined => (v === undefined || v === "" ? undefined : v);

interface Balancer {
  arn: string;
  type?: (typeof TYPES)[number];
  scheme?: (typeof SCHEMES)[number];
  state?: string;
  securityGroups: string[];
  dnsName?: string;
  vpc?: string;
  ipv4: boolean;
  listeners: {
    arn: string;
    port?: number;
    protocol?: string;
    sslPolicy?: string;
    certificateArns?: string[];
    group?: string;
  }[];
  certificates: { arn: string; keyAlgorithm?: string; notAfter?: string; read: boolean }[];
  ipTargetPaths: { address: string; vpc: string; port: number; listener: string }[];
  nodePortTargets: {
    group: string;
    listener: string;
    listenerPort: number;
    protocol: string;
    instance: string;
    port: number;
    preserveClientIp?: boolean;
    attributeReason: string;
  }[];
  listenersRead: boolean;
  targetsRead: boolean;
  instanceTargets: Set<string>;
  ipTargets: Set<string>;
  lambdaTargets: Set<string>;
  balancerTargets: Set<string>;
  balancerTargetPaths: { balancer: string; port: number; listener: string }[];
}

function balancerOf(raw: Balancers["LoadBalancers"] extends (infer E)[] | undefined ? E : never): Balancer | null {
  const arn = matching(BALANCER_ARN, raw.LoadBalancerArn);
  if (arn === undefined) return null;
  const type = oneOf(TYPES, raw.Type);
  const scheme = oneOf(SCHEMES, raw.Scheme);
  const state = matching(TOKEN, raw.State?.Code);
  const dnsName = matching(DNS, raw.DNSName?.toLowerCase().replace(/\.$/, ""));
  const vpc = matching(VPC, raw.VpcId);
  return {
    arn,
    ...(type === undefined ? {} : { type }),
    ...(scheme === undefined ? {} : { scheme }),
    ...(state === undefined ? {} : { state }),
    securityGroups: [...new Set((raw.SecurityGroups ?? []).filter((g) => SECURITY_GROUP.test(g)))].sort(),
    ...(dnsName === undefined ? {} : { dnsName }),
    ...(vpc === undefined ? {} : { vpc }),
    ipv4: raw.IpAddressType === "ipv4",
    nodePortTargets: [],
    ipTargetPaths: [],
    listeners: [],
    certificates: [],
    listenersRead: false,
    targetsRead: true,
    instanceTargets: new Set(),
    ipTargets: new Set(),
    lambdaTargets: new Set(),
    balancerTargets: new Set(),
    balancerTargetPaths: [],
  };
}

function bodyOf(b: Balancer): Record<string, unknown> {
  const sorted = (s: ReadonlySet<string>): string[] => [...s].sort();
  return {
    arn: b.arn,
    ...(b.type === undefined ? {} : { type: b.type }),
    ...(b.scheme === undefined ? {} : { scheme: b.scheme }),
    ...(b.state === undefined ? {} : { state: b.state }),
    securityGroups: b.securityGroups,
    listeners: b.listeners.map(({ group: _, ...listener }) => listener),
    ...(b.certificates.length === 0 ? {} : { certificates: b.certificates }),
    ...(b.ipTargetPaths.length === 0
      ? {}
      : {
          ipTargetPaths: b.ipTargetPaths.sort(
            (a, b) => a.listener.localeCompare(b.listener) || a.address.localeCompare(b.address) || a.port - b.port,
          ),
        }),
    listenersRead: b.listenersRead,
    targetsRead: b.targetsRead,
    instanceTargets: sorted(b.instanceTargets),
    ipTargets: sorted(b.ipTargets),
    lambdaTargets: sorted(b.lambdaTargets),
    balancerTargets: sorted(b.balancerTargets),
    ...(b.balancerTargetPaths.length === 0
      ? {}
      : {
          balancerTargetPaths: [
            ...new Map(b.balancerTargetPaths.map((p) => [`${p.listener} ${p.balancer} ${p.port}`, p])).entries(),
          ]
            .sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))
            .map(([, p]) => p),
        }),
    ...(b.nodePortTargets.length === 0 ? {} : { dnsName: b.dnsName, vpc: b.vpc, nodePortTargets: b.nodePortTargets }),
  };
}

// The pages of the aggregate: each is a projection of what several reads found, so its digest is of the projection.
function aggregate(chunk: unknown, page: number): PageEnvelope<unknown> {
  const body = jsonReady(chunk);
  const items = (chunk as { loadBalancers: unknown[] }).loadBalancers.length;
  return { page, out: chunk, body, response_sha256: pageDigest(body), bytes: pageBytes(body), items };
}

// Classic load balancers stand outside every record this collector makes, so a region that has some says how many and
// which (keyed names): exposure behind them is unknown, never "inside".
async function declareClassic(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  reads: ElbReads,
  bucket: string,
): Promise<void> {
  if (reads.describeClassicLoadBalancers === undefined) return;
  const names = new Set<string>();
  const listed = await paginate<z.infer<typeof ClassicBalancers>>(
    ctx,
    receipt,
    {
      api: ELB_APIS.balancers,
      bucket,
      request: {},
      send: async (token) => ClassicBalancers.parse(await reads.describeClassicLoadBalancers?.(token)),
      nextToken: (o) => marker(o.NextMarker),
      items: (o) => o.LoadBalancerDescriptions?.length ?? 0,
      body: (o) => ({ items: o.LoadBalancerDescriptions?.length ?? 0 }),
    },
    (env) => {
      for (const b of env.out.LoadBalancerDescriptions ?? []) names.add(b.LoadBalancerName);
    },
  );
  absorb(receipt, listed, { action: "elasticloadbalancing:DescribeLoadBalancers" as IamAction });
  if (names.size === 0) return;
  const ids = [...names].sort().map((name) => `${ctx.account}/${ctx.region}/classic/${name}`);
  const { keyed } = ctx;
  receipt.declared({
    code: "ClassicLoadBalancerUnread",
    subject: "classic_load_balancers",
    counted: ids.length,
    total: ids.length,
    members_hash: sha256Hex(ids.join(",")),
    ...(keyed === undefined ? {} : { members: ids.map((id) => keyed(id)) }),
  });
}

export async function collectElb(ctx: ScopeContext, deps: ElbDeps, sink: PageSink): Promise<ElbResult> {
  if (ctx.region === "global") throw new RangeError("elb collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.elb(ctx.account, region);
  if (reads === null) throw new RangeError("elb collector was given no client for this scope");
  const receipt = new ReceiptBuilder("elb", { account: ctx.account, region }, ctx.clock);
  const bucket = `elasticloadbalancing/${ctx.account}/${region}`;
  const counts: ElbCounts = { balancers: 0, listeners: 0, groups: 0, health: 0, cut: 0 };
  const done = (): ElbResult => ({ receipt: receipt.finish(), counts });

  const found = new Map<string, Balancer>();
  const listed = await paginate<Balancers>(
    ctx,
    receipt,
    {
      api: ELB_APIS.balancers,
      bucket,
      request: {},
      send: async (token) => Balancers.parse(await reads.describeLoadBalancers(token)),
      nextToken: (o) => marker(o.NextMarker),
      items: (o) => o.LoadBalancers?.length ?? 0,
      body: (o) => ({ items: o.LoadBalancers?.length ?? 0 }),
    },
    (env) => {
      for (const raw of env.out.LoadBalancers ?? []) {
        const b = balancerOf(raw);
        if (b === null) continue;
        if (found.size >= BALANCERS_MAX) counts.cut += 1;
        else found.set(b.arn, b);
      }
    },
  );
  absorb(receipt, listed, { primary: true, action: "elasticloadbalancing:DescribeLoadBalancers" as IamAction });
  if (counts.cut > 0) {
    receipt.partial("BudgetExhausted");
    receipt.undrained();
  }
  if (receipt.isFailed) return done();
  counts.balancers = found.size;
  const ordered = [...found.values()].sort((a, b) => (a.arn < b.arn ? -1 : a.arn > b.arn ? 1 : 0));

  await declareClassic(ctx, receipt, reads, bucket);

  // The listeners, one load balancer at a time. A load balancer whose listeners were not read says so.
  let halted: StopReason | undefined;
  for (const [i, b] of ordered.entries()) {
    if (halted !== undefined || ctx.budget.api_calls.remaining === 0) {
      if (halted === undefined) {
        receipt.partial("BudgetExhausted");
        receipt.undrained();
        halted = "ApiBudget";
      }
      receipt.pagesSkipped(ordered.length - i);
      break;
    }
    const r = await callOnce(ctx, receipt, {
      api: ELB_APIS.listeners as ApiName,
      bucket,
      request: {},
      send: async () => Listeners.parse(await reads.describeListeners(b.arn)),
      body: (o) => ({ items: o.Listeners?.length ?? 0 }),
      items: (o) => o.Listeners?.length ?? 0,
    });
    if (r.ok) {
      // A load balancer has at most 50 listeners, below one page; a further marker is not followed.
      if (marker(r.env.out.NextMarker) !== undefined) receipt.partial("PaginationIncomplete");
      else b.listenersRead = true;
      for (const l of r.env.out.Listeners ?? []) {
        const arn = matching(LISTENER_ARN, l.ListenerArn);
        if (arn === undefined) continue;
        const port = l.Port !== undefined && l.Port >= 1 && l.Port <= 65535 ? l.Port : undefined;
        const protocol = matching(TOKEN, l.Protocol);
        const group = l.LoadBalancerArn === b.arn ? matching(GROUP_ARN, l.TargetGroupArn) : undefined;
        const tls = protocol === "HTTPS" || protocol === "TLS";
        const sslPolicy = tls ? matching(/^ELBSecurityPolicy-[a-zA-Z0-9-]{1,64}$/, l.SslPolicy) : undefined;
        const certificateArns = tls
          ? [
              ...new Set(
                (l.Certificates ?? []).flatMap(({ CertificateArn: ref }) =>
                  ref &&
                  /^arn:aws(-[a-z]+)*:(?:acm:[a-z0-9-]{1,32}:\d{12}:certificate\/[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}|iam::\d{12}:server-certificate\/[A-Za-z0-9+=,.@_/-]{1,640})$/.test(
                    ref,
                  )
                    ? [ref]
                    : [],
                ),
              ),
            ].sort()
          : [];
        b.listeners.push({
          ...(sslPolicy === undefined ? {} : { sslPolicy }),
          ...(certificateArns.length === 0 ? {} : { certificateArns }),
          arn,
          ...(port === undefined ? {} : { port }),
          ...(protocol === undefined ? {} : { protocol }),
          ...(group === undefined ? {} : { group }),
        });
        counts.listeners += 1;
      }
      b.listeners.sort((x, y) => (x.arn < y.arn ? -1 : x.arn > y.arn ? 1 : 0));
      continue;
    }
    absorbSingle(receipt, r, { action: "elasticloadbalancing:DescribeListeners" as IamAction });
    if (FANOUT_HALTING.has(r.stop) || r.stop === "AccessDenied") {
      halted = r.stop;
      receipt.pagesSkipped(ordered.length - i - 1);
    }
  }

  // The key algorithm and expiry of each ACM certificate a listener references. IAM server certificates are not
  // described here; readiness names that gap. A certificate whose read failed says read: false, never a guess.
  if (reads.describeCertificate !== undefined) {
    const CERT_READS_MAX = 200;
    // The adapter answers an absent field with null: an attempted read that returned one field keeps read: true
    // with only that field, so readiness names the other unavailable instead of treating it as never attempted.
    const CertDetail = loose({ keyAlgorithm: z.string().nullish(), notAfter: z.string().nullish() });
    const refs = [...new Set(ordered.flatMap((b) => b.listeners.flatMap((l) => l.certificateArns ?? [])))]
      .filter((ref) => ref.includes(":acm:"))
      .sort();
    const described = new Map<string, { keyAlgorithm?: string; notAfter?: string; read: boolean }>();
    let certHalted = false;
    for (const [i, ref] of refs.entries()) {
      if (certHalted || i >= CERT_READS_MAX || ctx.budget.api_calls.remaining === 0) {
        if (i < refs.length) receipt.pagesSkipped(refs.length - i);
        if (i >= CERT_READS_MAX || ctx.budget.api_calls.remaining === 0) receipt.partial("BudgetExhausted");
        break;
      }
      const r = await callOnce(ctx, receipt, {
        api: "acm:DescribeCertificate" as ApiName,
        bucket,
        request: {},
        send: async () => CertDetail.parse(await reads.describeCertificate?.(ref)),
        body: () => ({}),
        items: () => 1,
      });
      if (r.ok) {
        const keyAlgorithm = matching(/^[A-Za-z0-9_-]{1,32}$/, r.env.out.keyAlgorithm ?? undefined);
        const notAfter =
          typeof r.env.out.notAfter === "string" && Number.isFinite(Date.parse(r.env.out.notAfter))
            ? r.env.out.notAfter.slice(0, 32)
            : undefined;
        described.set(ref, {
          ...(keyAlgorithm === undefined ? {} : { keyAlgorithm }),
          ...(notAfter === undefined ? {} : { notAfter }),
          read: true,
        });
        continue;
      }
      described.set(ref, { read: false });
      absorbSingle(receipt, r, { action: "acm:DescribeCertificate" as IamAction });
      if (FANOUT_HALTING.has(r.stop) || r.stop === "AccessDenied") certHalted = true;
    }
    for (const b of ordered) {
      const own = [...new Set(b.listeners.flatMap((l) => l.certificateArns ?? []))].sort();
      b.certificates = own.flatMap((arn) => {
        const d = described.get(arn);
        return d === undefined ? [] : [{ arn, ...d }];
      });
    }
  }

  // The target groups that serve a load balancer read, each with the balancers it serves.
  const groups: {
    arn: string;
    type: (typeof TARGET_TYPES)[number] | undefined;
    balancers: string[];
    protocol?: string | undefined;
    vpc?: string | undefined;
  }[] = [];
  let groupsRead = false;
  let groupsSeen = 0;
  const grouped = await paginate<Groups>(
    ctx,
    receipt,
    {
      api: ELB_APIS.groups,
      bucket,
      request: {},
      send: async (token) => Groups.parse(await reads.describeTargetGroups(token)),
      nextToken: (o) => (groupsSeen < GROUPS_MAX ? marker(o.NextMarker) : undefined),
      items: (o) => o.TargetGroups?.length ?? 0,
      body: (o) => ({ items: o.TargetGroups?.length ?? 0 }),
    },
    (env) => {
      for (const raw of env.out.TargetGroups ?? []) {
        groupsSeen += 1;
        const arn = matching(GROUP_ARN, raw.TargetGroupArn);
        const served = (raw.LoadBalancerArns ?? []).filter((a) => found.has(a));
        if (arn !== undefined && served.length > 0) {
          groups.push({
            arn,
            type: oneOf(TARGET_TYPES, raw.TargetType),
            balancers: [...new Set(served)].sort(),
            protocol: raw.Protocol,
            vpc: matching(VPC, raw.VpcId),
          });
        }
      }
    },
  );
  absorb(receipt, grouped, { action: "elasticloadbalancing:DescribeTargetGroups" as IamAction });
  groupsRead = grouped.exhausted && groupsSeen < GROUPS_MAX;
  if (grouped.exhausted && groupsSeen >= GROUPS_MAX) {
    receipt.partial("BudgetExhausted");
    receipt.undrained();
  }
  counts.groups = groups.length;
  // Without the listing no load balancer's targets are known; with it, each group's health is read below.
  if (!groupsRead) for (const b of ordered) b.targetsRead = false;
  groups.sort((x, y) => (x.arn < y.arn ? -1 : x.arn > y.arn ? 1 : 0));

  // A group whose health was read; every balancer of any other group has targets not known whole.
  const readGroups = new Set<string>();
  const cappedInstanceTargets = new Set<string>();
  const healthyInstanceTargets = new Map<string, { id: string; port: number }[]>();
  let healthHalted: StopReason | undefined;
  for (const [i, g] of groups.entries()) {
    if (!groupsRead) break;
    if (healthHalted !== undefined || ctx.budget.api_calls.remaining === 0 || counts.health >= HEALTH_READS_MAX) {
      if (healthHalted === undefined) {
        receipt.partial("BudgetExhausted");
        receipt.undrained();
        healthHalted = "ApiBudget";
      }
      receipt.pagesSkipped(groups.length - i);
      break;
    }
    counts.health += 1;
    const r = await callOnce(ctx, receipt, {
      api: ELB_APIS.health as ApiName,
      bucket,
      request: {},
      send: async () => Health.parse(await reads.describeTargetHealth(g.arn)),
      body: (o) => ({ items: o.TargetHealthDescriptions?.length ?? 0 }),
      items: (o) => o.TargetHealthDescriptions?.length ?? 0,
    });
    if (!r.ok) {
      absorbSingle(receipt, r, { action: "elasticloadbalancing:DescribeTargetHealth" as IamAction });
      if (FANOUT_HALTING.has(r.stop) || r.stop === "AccessDenied") {
        healthHalted = r.stop;
        receipt.pagesSkipped(groups.length - i - 1);
      }
      continue;
    }
    readGroups.add(g.arn);
    if (g.type === "instance" && (g.protocol === "TCP" || g.protocol === "UDP") && g.vpc !== undefined) {
      const targets = r.env.out.TargetHealthDescriptions ?? [];
      if (targets.length > NODE_PORT_TARGETS_MAX) cappedInstanceTargets.add(g.arn);
      else {
        const healthy = targets.flatMap((t) => {
          const id = matching(INSTANCE, t.Target?.Id);
          const port = t.Target?.Port;
          return id !== undefined &&
            port !== undefined &&
            Number.isInteger(port) &&
            port >= 1 &&
            port <= 65535 &&
            t.TargetHealth?.State === "healthy"
            ? [{ id, port }]
            : [];
        });
        if (healthy.length > 0) healthyInstanceTargets.set(g.arn, healthy);
      }
    }
    for (const t of r.env.out.TargetHealthDescriptions ?? []) {
      const id = t.Target?.Id;
      const state = t.TargetHealth?.State;
      if (id === undefined || (state !== undefined && IDLE.has(state))) continue;
      for (const a of g.balancers) {
        const b = found.get(a);
        if (b === undefined) continue;
        if (g.type === "instance" && INSTANCE.test(id)) b.instanceTargets.add(id);
        else if (g.type === "ip" && ADDRESS.test(id)) {
          b.ipTargets.add(id);
          const port = t.Target?.Port;
          if (
            b.type === "application" &&
            g.vpc !== undefined &&
            g.vpc === b.vpc &&
            state === "healthy" &&
            (g.protocol === "HTTP" || g.protocol === "HTTPS") &&
            port !== undefined &&
            Number.isInteger(port) &&
            port >= 1 &&
            port <= 65535
          ) {
            for (const listener of b.listeners.filter((l) => l.group === g.arn)) {
              b.ipTargetPaths.push({ address: id, vpc: g.vpc, port, listener: listener.arn });
            }
          }
        } else if (g.type === "lambda" && FUNCTION_ARN.test(id)) b.lambdaTargets.add(unqualified(id));
        else if (g.type === "alb" && BALANCER_ARN.test(id)) {
          b.balancerTargets.add(id);
          const port = t.Target?.Port;
          if (port !== undefined && Number.isInteger(port) && port >= 1 && port <= 65535)
            for (const l of b.listeners.filter((l) => l.group === g.arn))
              b.balancerTargetPaths.push({ balancer: id, port, listener: l.arn });
        }
      }
    }
  }
  for (const g of groups) {
    if (readGroups.has(g.arn)) continue;
    for (const a of g.balancers) {
      const b = found.get(a);
      if (b !== undefined) b.targetsRead = false;
    }
  }

  // Use the existing listener, group and health reads. Finish them before optional attributes so an old
  // policy that denies the new call leaves the legacy ELB evidence and receipt intact.
  const attributeReceipt = new ReceiptBuilder("elb", { account: ctx.account, region }, ctx.clock);
  const own = (arn: string) => {
    const [, , , arnRegion, account] = arn.split(":");
    return arnRegion === region && account === ctx.account;
  };
  let attributes = 0;
  let attributesHalted: ReceiptReason | undefined;
  for (const g of groups) {
    const targets = healthyInstanceTargets.get(g.arn);
    if (!own(g.arn) || (targets === undefined && !cappedInstanceTargets.has(g.arn))) continue;
    const paths = g.balancers.flatMap((arn) => {
      const b = found.get(arn);
      if (
        !b?.listenersRead ||
        !b.targetsRead ||
        !own(arn) ||
        b.type !== "network" ||
        b.scheme !== "internet-facing" ||
        b.state !== "active" ||
        !b.ipv4 ||
        b.vpc !== g.vpc ||
        b.dnsName === undefined
      )
        return [];
      return b.listeners.flatMap((l) =>
        own(l.arn) && l.group === g.arn && l.port !== undefined && l.protocol === g.protocol
          ? [{ b, listener: l.arn, listenerPort: l.port, protocol: l.protocol as string }]
          : [],
      );
    });
    if (paths.length === 0) continue;
    if (targets === undefined || paths.every(({ b }) => b.nodePortTargets.length >= NODE_PORT_TARGETS_MAX)) {
      receipt.error(ELB_APIS.health, nodePortGapCode("BudgetExhausted"));
      continue;
    }
    let preserveClientIp: boolean | undefined;

    const readClientIp = reads.describeTargetGroupClientIp;
    let gap =
      attributesHalted ??
      (readClientIp === undefined ? "ReadFailed" : undefined) ??
      (attributes >= ATTR_READS_MAX || ctx.budget.api_calls.remaining === 0 ? "BudgetExhausted" : undefined);
    if (gap === undefined && readClientIp !== undefined) {
      attributes += 1;
      const attr = await callOnce(ctx, attributeReceipt, {
        api: ATTRIBUTES,
        bucket,
        request: {},
        send: async () => ({ value: await readClientIp(g.arn) }),
      });
      if (!attr.ok) {
        gap = STOP_REASON[attr.stop];
        if (FANOUT_HALTING.has(attr.stop) || attr.stop === "AccessDenied") attributesHalted = gap;
      } else if (typeof attr.env.out.value === "boolean") {
        preserveClientIp = attr.env.out.value;
      } else {
        gap = "SchemaRejected";
      }
    }
    if (gap !== undefined) receipt.error(ATTRIBUTES, nodePortGapCode(gap));
    const attributeReason = gap === undefined ? "Read" : `TargetGroupAttributes_${gap}`;
    for (const { b, ...path } of paths) {
      const room = NODE_PORT_TARGETS_MAX - b.nodePortTargets.length;
      if (room < targets.length) receipt.error(ELB_APIS.health, nodePortGapCode("BudgetExhausted"));
      for (const target of targets.slice(0, room))
        b.nodePortTargets.push({
          ...path,
          group: g.arn,
          instance: target.id,
          port: target.port,
          attributeReason,
          ...(preserveClientIp === undefined ? {} : { preserveClientIp }),
        });
    }
  }

  receipt.call(attributeReceipt.counts.api_calls);
  for (let at = 0; at < ordered.length; at += PAGE_BALANCERS) {
    const chunk = { loadBalancers: ordered.slice(at, at + PAGE_BALANCERS).map(bodyOf) };
    await sink(
      rawPage("elb", ctx, { api: ELB_APIS.balancers, request: {} }, aggregate(chunk, at / PAGE_BALANCERS + 1)),
    );
  }
  return done();
}
