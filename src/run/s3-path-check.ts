import {
  DescribeInstancesCommand,
  DescribeNetworkInterfacesCommand,
  DescribeRouteTablesCommand,
  DescribeVpcEndpointsCommand,
} from "@aws-sdk/client-ec2";
import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import { type CloudFormationClient, cloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { DenialCause } from "../collectors/aws/errors.js";
import {
  outsideAllowSet,
  type PageSpec,
  paginate,
  STOP_REASON,
  type StopReason,
  sendOnce,
} from "../collectors/aws/paginate.js";
import type { ScopeContext } from "../collectors/aws/types.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  classifyS3Endpoints,
  type EndpointFact,
  type EniFact,
  hubEndpointJudgement,
  type InterfaceJudgement,
  judgeInterfaces,
  judgeS3EndpointPolicy,
  WARDEN_GROUP_RESOURCES,
} from "../install/s3-path.js";
import type { AccountId, CollectorReceipt, Facts, IamAction, ReceiptReason, Region } from "../model/index.js";
import { tokenOr } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { awsliteCredentialsFor } from "./awslite-creds.js";
import type { StepContext } from "./lifecycle.js";
import { scanReadPass } from "./scan-read.js";

// THE S3 GATEWAY PATH, CHECKED AGAIN EVERY FULL SWEEP. Setup creates an S3 gateway endpoint only on route tables it
// proved carry nothing but Warden's own interfaces, and an install never changes what another workload can reach
// only while that proof still holds. So every full sweep reads, with the scanner's own access, what the one judge
// (src/install/s3-path.ts) needs and asks it again:
// - an endpoint the hub created: the available S3 gateway among the hub's own endpoints, which exists only when the hub
//   created the endpoints itself on route tables it proved. Every interface in a subnet that gateway's route tables
//   route that the judge does not count as Warden's raises VPCE_PATH_FOREIGN_INTERFACE, one signal per interface;
// - an endpoint the hub reuses: its routes are the customer's and no interface behind it is read; its policy is judged
//   as R5 judges it, with the same pin, partition, region and spoke role, and VPCE_POLICY_UNPINNED is raised when it
//   is not in the pinned form.
// A read that is refused, cut short or answered in a shape this build does not accept, and a fact the judge needs that
// could not be read, is a gap on the self-check receipt: never a pass and never a code.

const HUB_STACK = STACK_NAMES.hub;
const BUCKET_EC2 = "ec2";
const BUCKET_CFN = "cloudformation";
const PAGE_SIZE = 1000;
// More pages than a VPC's route tables or a few subnets' interfaces hold; a listing past it is a gap.
const MAX_PAGES = 20;
// At most this many values in one filter, so each request stays small; more are read in further requests.
const FILTER_VALUES = 100;

const SUBNET_ID = /^subnet-[0-9a-f]{8,17}$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;
const ROUTE_TABLE_ID = /^rtb-[0-9a-f]{8,17}$/;

/** What the check sends EC2: the run's SDK client in production, a recorder in a test. */
export interface Ec2Sender {
  send(command: object): Promise<unknown>;
}

export interface S3PathClients {
  ec2: Ec2Sender;
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeStackResources">;
}

export interface S3PathCheckInput {
  // The hub account in the home region, where the hub stack and its endpoints live.
  ctx: ScopeContext;
  clients: S3PathClients;
  partition: string;
  // The node group the scan's own CronJob is placed on, read only when an interface is attached to an instance; null
  // when it could not be read.
  nodeGroup: () => Promise<string | null>;
}

export interface S3PathCheckResult {
  // created: the hub created the endpoint; reused: it reuses the customer's; none: it has no S3 endpoint; unread: the
  // hub stack, or the endpoints it created, could not be read.
  path: "created" | "reused" | "none" | "unread";
  signals: SelfSignal[];
  receipt: CollectorReceipt;
  // Why the check is not complete, one plain sentence each; empty when it is.
  gaps: string[];
}

// ---- the reads ----

const RouteTablesPage = z.looseObject({
  RouteTables: z
    .array(
      z.looseObject({
        RouteTableId: z.string().optional(),
        Associations: z
          .array(z.looseObject({ SubnetId: z.string().optional(), Main: z.boolean().optional() }))
          .optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const InterfacesPage = z.looseObject({
  NetworkInterfaces: z
    .array(
      z.looseObject({
        NetworkInterfaceId: z.string().optional(),
        SubnetId: z.string().optional(),
        InterfaceType: z.string().optional(),
        Attachment: z.looseObject({ InstanceId: z.string().optional() }).optional(),
        Groups: z.array(z.looseObject({ GroupId: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const InstancesPage = z.looseObject({
  Reservations: z
    .array(
      z.looseObject({
        Instances: z
          .array(
            z.looseObject({
              InstanceId: z.string().optional(),
              Tags: z.array(z.looseObject({ Key: z.string().optional(), Value: z.string().optional() })).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const EndpointsPage = z.looseObject({
  VpcEndpoints: z
    .array(
      z.looseObject({
        VpcEndpointId: z.string().optional(),
        VpcEndpointType: z.string().optional(),
        ServiceName: z.string().optional(),
        State: z.string().optional(),
        PolicyDocument: z.string().optional(),
        RouteTableIds: z.array(z.string()).optional(),
        NetworkInterfaceIds: z.array(z.string()).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type Endpoint = NonNullable<z.infer<typeof EndpointsPage>["VpcEndpoints"]>[number];

// The two EKS tags the judge reads off an instance, and no other tag: a sentence can never echo a customer's tag value.
const EKS_TAGS: ReadonlySet<string> = new Set(["eks:cluster-name", "eks:nodegroup-name"]);

// awslite answers its own error type; the collectors' classifier reads the SDK's shape, so a refusal is carried in it.
function sdkShaped(e: unknown): unknown {
  if (!(e instanceof AwsError)) return e;
  return Object.assign(new Error(e.message), { name: e.code, $metadata: { httpStatusCode: e.status } });
}

const isValidationError = (e: unknown): boolean => e instanceof AwsError && e.code === "ValidationError";

const list = (v: string | undefined): string[] =>
  (v ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");

const chunks = <T>(xs: readonly T[], n: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < xs.length; i += n) out.push(xs.slice(i, i + n));
  return out;
};

interface Reader {
  ctx: ScopeContext;
  receipt: ReceiptBuilder;
  gaps: string[];
}

// A read that stopped: the receipt goes PARTIAL with the stop's reason, an AccessDenied Warden's own allow set could
// lift names its action, and the gap is said.
function stopped(r: Reader, outcome: { stop: StopReason; cause?: DenialCause }, action: IamAction, gap: string): void {
  if (outcome.stop === "AccessDenied" && !outsideAllowSet(outcome)) r.receipt.deniedAction(action);
  r.receipt.partial(STOP_REASON[outcome.stop]);
  r.gaps.push(`${gap} (${STOP_REASON[outcome.stop]})`);
}

// Something read back that the check cannot judge: a gap with its own reason.
function unjudged(r: Reader, reason: ReceiptReason, gap: string): void {
  r.receipt.partial(reason);
  r.gaps.push(gap);
}

// Every page of one EC2 listing, or null when it stopped (the gap already said).
async function listEc2<O extends object>(
  r: Reader,
  spec: Omit<PageSpec<O>, "bucket"> & { action: IamAction; gap: string },
  each: (out: O) => void,
): Promise<boolean> {
  const outcome = await paginate<O>(r.ctx, r.receipt, { ...spec, bucket: BUCKET_EC2, maxPages: MAX_PAGES }, (env) =>
    each(env.out),
  );
  if (outcome.stop === undefined) return true;
  stopped(
    r,
    { stop: outcome.stop, ...(outcome.cause === undefined ? {} : { cause: outcome.cause }) },
    spec.action,
    spec.gap,
  );
  return false;
}

interface HubFacts {
  parameters: Record<string, string>;
  outputs: Record<string, string>;
}

async function readHub(r: Reader, cfn: S3PathClients["cfn"]): Promise<HubFacts | null | "unread"> {
  const res = await sendOnce(r.ctx, r.receipt, BUCKET_CFN, {
    api: "cloudformation:DescribeStacks",
    send: async (): Promise<HubFacts | null> => {
      try {
        const page = await cfn.describeStacks(HUB_STACK, null);
        const s = page.items.find((x) => x.stackName === HUB_STACK);
        if (s === undefined) return null;
        const map = (xs: readonly { key: string; value: string | null }[]) =>
          Object.fromEntries(xs.map((x) => [x.key, x.value ?? ""]));
        return { parameters: map(s.parameters), outputs: map(s.outputs) };
      } catch (e) {
        // CloudFormation answers a stack that does not exist with ValidationError.
        if (isValidationError(e)) return null;
        throw sdkShaped(e);
      }
    },
  });
  if (!res.ok) {
    stopped(
      r,
      res,
      "cloudformation:DescribeStacks",
      `Warden could not read stack ${HUB_STACK}, so nothing here says which S3 endpoint carries its traffic or what is behind it`,
    );
    return "unread";
  }
  return res.out;
}

async function readEndpoints(
  r: Reader,
  ec2: Ec2Sender,
  ids: readonly string[],
  gap: string,
): Promise<Endpoint[] | null> {
  const out: Endpoint[] = [];
  for (const batch of chunks(ids, FILTER_VALUES)) {
    const ok = await listEc2(
      r,
      {
        api: "ec2:DescribeVpcEndpoints",
        action: "ec2:DescribeVpcEndpoints",
        gap,
        request: { Filter: "vpc-endpoint-id", Scope: "s3_path", MaxResults: PAGE_SIZE },
        send: async (token) =>
          EndpointsPage.parse(
            await scanReadPass("defend_checks", () =>
              ec2.send(
                new DescribeVpcEndpointsCommand({
                  Filters: [{ Name: "vpc-endpoint-id", Values: batch }],
                  MaxResults: PAGE_SIZE,
                  NextToken: token,
                }),
              ),
            ),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.VpcEndpoints?.length ?? 0,
      },
      (o) => {
        for (const e of o.VpcEndpoints ?? []) if (batch.includes(e.VpcEndpointId ?? "")) out.push(e);
      },
    );
    if (!ok) return null;
  }
  return out;
}

// ---- a reused endpoint: its policy ----

async function judgeReused(r: Reader, i: S3PathCheckInput, hub: HubFacts, id: string, signals: SelfSignal[]) {
  const where = `the S3 gateway endpoint ${id}, which the hub reuses,`;
  const read = await readEndpoints(
    r,
    i.clients.ec2,
    [id],
    `Warden could not read ${where} so its policy was not judged`,
  );
  if (read === null) return;
  const e = read.find((x) => x.VpcEndpointId === id);
  if (e === undefined) {
    unjudged(r, "ReadFailed", `${where.replace(/,$/, "")} no longer exists, so its policy was not judged`);
    return;
  }
  const s3Gateway = e.VpcEndpointType === "Gateway" && (e.ServiceName ?? "").endsWith(".s3");
  if (!s3Gateway || e.State !== "available") {
    unjudged(
      r,
      "ReadFailed",
      `${where} is ${s3Gateway ? `in state ${e.State ?? "unknown"}` : "not an S3 gateway endpoint"}, so its policy was not judged`,
    );
    return;
  }
  const { pin, spokeRoleName } = hubEndpointJudgement(hub.parameters, i.ctx.account);
  if (pin === null) {
    unjudged(
      r,
      "SchemaRejected",
      `the hub stack's OrgId is not an organization id, so the policy of ${where} could not be judged against a pin`,
    );
    return;
  }
  const region = i.ctx.region === "global" ? "" : i.ctx.region;
  const verdict = judgeS3EndpointPolicy(e.PolicyDocument, pin, i.partition, region, spokeRoleName);
  if (verdict.pinned) return;
  signals.push({
    code: "VPCE_POLICY_UNPINNED",
    account: i.ctx.account,
    region: i.ctx.region,
    subject: id,
    facts: { endpoint: id, reused: true, why: verdict.why, pin: "orgId" in pin ? "organization" : "accounts" },
  });
}

// ---- a created endpoint: the interfaces behind it ----

async function readTables(
  r: Reader,
  ec2: Ec2Sender,
  tables: readonly string[],
): Promise<{ subnetTable: Map<string, string>; main: string | null } | null> {
  const subnetTable = new Map<string, string>();
  let main: string | null = null;
  let malformed = false;
  const ok = await listEc2(
    r,
    {
      api: "ec2:DescribeRouteTables",
      action: "ec2:DescribeRouteTables",
      gap: `Warden could not read the route tables the hub's S3 endpoint routes (${tables.join(", ")}), so nothing here says which interfaces are behind it`,
      request: { Filter: "route-table-id", Scope: "s3_path", MaxResults: 100 },
      send: async (token) =>
        RouteTablesPage.parse(
          await scanReadPass("defend_checks", () =>
            ec2.send(
              new DescribeRouteTablesCommand({
                Filters: [{ Name: "route-table-id", Values: [...tables] }],
                MaxResults: 100,
                NextToken: token,
              }),
            ),
          ),
        ),
      nextToken: (o) => o.NextToken,
      items: (o) => o.RouteTables?.length ?? 0,
    },
    (o) => {
      for (const t of o.RouteTables ?? []) {
        const id = t.RouteTableId ?? "";
        // A table the hub does not name is not this check's; a deleted one routes nothing.
        if (!tables.includes(id)) continue;
        for (const a of t.Associations ?? []) {
          if (a.Main === true) main = id;
          if (a.SubnetId === undefined) continue;
          if (!SUBNET_ID.test(a.SubnetId)) malformed = true;
          else subnetTable.set(a.SubnetId, id);
        }
      }
    },
  );
  if (!ok) return null;
  if (malformed) {
    unjudged(
      r,
      "SchemaRejected",
      "a route table the hub's S3 endpoint routes read back with a malformed subnet, so the interfaces behind it were not judged",
    );
    return null;
  }
  return { subnetTable, main };
}

async function readInterfaces(r: Reader, ec2: Ec2Sender, subnets: readonly string[]): Promise<EniFact[] | null> {
  const out: EniFact[] = [];
  let malformed = false;
  const named = new Set(subnets);
  for (const batch of chunks(subnets, FILTER_VALUES)) {
    const ok = await listEc2(
      r,
      {
        api: "ec2:DescribeNetworkInterfaces",
        action: "ec2:DescribeNetworkInterfaces",
        gap: `Warden could not read the network interfaces in ${subnets.join(", ")}, the subnets its S3 endpoint routes, so nothing here says whether another workload's interface is behind it`,
        request: { Filter: "subnet-id", Scope: "s3_path", MaxResults: PAGE_SIZE },
        send: async (token) =>
          InterfacesPage.parse(
            await scanReadPass("defend_checks", () =>
              ec2.send(
                new DescribeNetworkInterfacesCommand({
                  Filters: [{ Name: "subnet-id", Values: batch }],
                  MaxResults: PAGE_SIZE,
                  NextToken: token,
                }),
              ),
            ),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.NetworkInterfaces?.length ?? 0,
      },
      (o) => {
        for (const n of o.NetworkInterfaces ?? []) {
          const id = n.NetworkInterfaceId ?? "";
          const subnetId = n.SubnetId ?? "";
          const instanceId = n.Attachment?.InstanceId ?? null;
          const groupIds = (n.Groups ?? []).map((g) => g.GroupId ?? "");
          if (
            !ENI_ID.test(id) ||
            !SUBNET_ID.test(subnetId) ||
            (instanceId !== null && !INSTANCE_ID.test(instanceId)) ||
            groupIds.some((g) => !SG_ID.test(g))
          ) {
            malformed = true;
            continue;
          }
          // The filter is the server's; the allowlist is ours.
          if (named.has(subnetId))
            out.push({ id, subnetId, interfaceType: n.InterfaceType ?? "", instanceId, groupIds });
        }
      },
    );
    if (!ok) return null;
  }
  if (malformed) {
    unjudged(
      r,
      "SchemaRejected",
      "a network interface behind the hub's S3 endpoint read back malformed, so the interfaces there were not judged",
    );
    return null;
  }
  return out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

async function readInstanceTags(
  r: Reader,
  ec2: Ec2Sender,
  ids: readonly string[],
): Promise<Map<string, Record<string, string>> | null> {
  const tags = new Map<string, Record<string, string>>();
  for (const batch of chunks(ids, FILTER_VALUES)) {
    const ok = await listEc2(
      r,
      {
        api: "ec2:DescribeInstances",
        action: "ec2:DescribeInstances",
        gap: "Warden could not read the instances attached to the interfaces behind its S3 endpoint, so those interfaces were not judged",
        request: { Filter: "instance-id", Scope: "s3_path", MaxResults: PAGE_SIZE },
        send: async (token) =>
          InstancesPage.parse(
            await scanReadPass("defend_checks", () =>
              ec2.send(
                new DescribeInstancesCommand({
                  Filters: [{ Name: "instance-id", Values: batch }],
                  MaxResults: PAGE_SIZE,
                  NextToken: token,
                }),
              ),
            ),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => (o.Reservations ?? []).reduce((n, x) => n + (x.Instances?.length ?? 0), 0),
      },
      (o) => {
        for (const res of o.Reservations ?? []) {
          for (const inst of res.Instances ?? []) {
            if (inst.InstanceId === undefined || !batch.includes(inst.InstanceId)) continue;
            const t: Record<string, string> = {};
            for (const tag of inst.Tags ?? []) {
              if (tag.Key !== undefined && EKS_TAGS.has(tag.Key)) t[tag.Key] = tag.Value ?? "";
            }
            tags.set(inst.InstanceId, t);
          }
        }
      },
    );
    if (!ok) return null;
  }
  return tags;
}

// The groups only Warden's own stacks create; a stack, or a resource of it, that does not exist holds none.
async function readOwnGroups(r: Reader, cfn: S3PathClients["cfn"]): Promise<Set<string> | null> {
  const ids = new Set<string>();
  for (const [stack, logicalIds] of WARDEN_GROUP_RESOURCES) {
    const name = STACK_NAMES[stack];
    for (const logical of logicalIds) {
      const res = await sendOnce(r.ctx, r.receipt, BUCKET_CFN, {
        api: "cloudformation:DescribeStackResources",
        send: async () => {
          try {
            return await cfn.describeStackResources(name, logical);
          } catch (e) {
            if (isValidationError(e)) return [];
            throw sdkShaped(e);
          }
        },
      });
      if (!res.ok) {
        stopped(
          r,
          res,
          "cloudformation:DescribeStackResources",
          `Warden could not read the security groups stack ${name} created, so the Lambda and endpoint interfaces behind its S3 endpoint were not judged`,
        );
        return null;
      }
      for (const x of res.out) {
        if (x.logicalResourceId === logical && x.physicalResourceId !== null && SG_ID.test(x.physicalResourceId)) {
          ids.add(x.physicalResourceId);
        }
      }
    }
  }
  return ids;
}

// What a foreign interface can and cannot reach through the endpoint, and the one next step, as the facts every
// finding of the code carries beside the owner fields read.
function foreignSignal(i: S3PathCheckInput, j: InterfaceJudgement, table: string): SelfSignal {
  const facts: Facts = {
    interface: j.id,
    subnet: j.subnetId,
    route_table: table,
    interface_type: tokenOr(j.owner.interfaceType || undefined, "none"),
    attached_instance: j.owner.instanceId ?? "none",
  };
  if (j.owner.eks !== null) {
    facts.eks_cluster = j.owner.eks.cluster === null ? "none" : tokenOr(j.owner.eks.cluster, "other");
    facts.eks_nodegroup = j.owner.eks.nodeGroup === null ? "none" : tokenOr(j.owner.eks.nodeGroup, "other");
  }
  facts.groups = j.owner.groupIds.length;
  j.owner.groupIds.forEach((g, n) => {
    facts[`group_${n + 1}`] = g;
  });
  if (j.verdict === "foreign") facts.basis = j.basis;
  // The endpoint's policy leaves a caller of the estate that is not Warden's as no endpoint would, and confines an
  // unsigned or outside caller to the AWS-owned regional buckets.
  facts.estate_callers = "unchanged";
  facts.unsigned_or_outside_callers = "aws_owned_buckets_only";
  facts.next_step = "move_the_interface_or_rerun_a06";
  return { code: "VPCE_PATH_FOREIGN_INTERFACE", account: i.ctx.account, region: i.ctx.region, subject: j.id, facts };
}

async function judgeCreated(
  r: Reader,
  i: S3PathCheckInput,
  hub: HubFacts,
  own: { gateway: Endpoint; endpoints: readonly Endpoint[] },
  signals: SelfSignal[],
) {
  const tables = [...new Set(own.gateway.RouteTableIds ?? [])].sort();
  if (tables.length === 0) return;
  if (tables.some((t) => !ROUTE_TABLE_ID.test(t))) {
    unjudged(
      r,
      "SchemaRejected",
      "the S3 endpoint the hub created routes a malformed route table id, so the interfaces behind it were not judged",
    );
    return;
  }
  const read = await readTables(r, i.clients.ec2, tables);
  if (read === null) return;
  if (read.main !== null) {
    // Every subnet with no association of its own uses the main table, and an association listing cannot name them.
    unjudged(
      r,
      "ReadFailed",
      `${read.main}, a route table the hub's S3 endpoint routes, is now the VPC's main route table: every subnet without its own association uses it, so the interfaces behind the endpoint cannot all be listed`,
    );
    return;
  }
  const subnets = [...read.subnetTable.keys()].sort();
  if (subnets.length === 0) return;
  const enis = await readInterfaces(r, i.clients.ec2, subnets);
  if (enis === null) return;

  // The attached instances' EKS tags, and the node group they must name.
  let instanceTags: ReadonlyMap<string, Readonly<Record<string, string>>> | null = new Map();
  let nodeGroup = "";
  const cluster = (hub.parameters.ClusterName ?? "").trim();
  const instances = [...new Set(enis.flatMap((e) => (e.instanceId === null ? [] : [e.instanceId])))].sort();
  if (instances.length > 0) {
    const group = await i.nodeGroup().catch(() => null);
    if (group === null || cluster === "") {
      instanceTags = null;
      unjudged(
        r,
        "ReadFailed",
        `Warden could not read ${group === null ? "the node group its scan runs on" : "its cluster's name from the hub stack"}, so the instance interfaces behind its S3 endpoint were not judged`,
      );
    } else {
      nodeGroup = group;
      instanceTags = await readInstanceTags(r, i.clients.ec2, instances);
    }
  }

  // The hub's own interface endpoints, and the groups Warden's stacks created, only where an interface needs them.
  let wardenGroups: ReadonlySet<string> | null = new Set();
  const facts: EndpointFact[] = own.endpoints.map((e) => ({
    id: e.VpcEndpointId ?? "",
    type: e.VpcEndpointType ?? "",
    serviceName: e.ServiceName ?? "",
    state: e.State ?? "",
    routeTableIds: e.RouteTableIds ?? [],
    networkInterfaceIds: e.NetworkInterfaceIds ?? [],
  }));
  const ownEndpointEnis = classifyS3Endpoints(facts, new Set(facts.map((f) => f.id)), "").ownEndpointEnis;
  const needGroups = enis.some(
    (e) =>
      e.instanceId === null &&
      !ownEndpointEnis.has(e.id) &&
      (e.interfaceType === "lambda" || e.interfaceType === "vpc_endpoint"),
  );
  if (needGroups) wardenGroups = await readOwnGroups(r, i.clients.cfn);

  const judged = judgeInterfaces({ enis, ownEndpointEnis, instanceTags, wardenGroups, cluster, nodeGroup }, subnets);
  for (const j of judged) {
    if (j.verdict === "foreign") signals.push(foreignSignal(i, j, read.subnetTable.get(j.subnetId) ?? "none"));
  }
  // An interface left undecided is one whose instance or groups could not be read: its gap was said with that read.
}

/** One full sweep's re-check of Warden's S3 gateway path. */
export async function checkS3Path(i: S3PathCheckInput): Promise<S3PathCheckResult> {
  if (i.ctx.region === "global") throw new RangeError("the S3 path is checked in the hub's home region");
  const r: Reader = {
    ctx: i.ctx,
    receipt: new ReceiptBuilder("selfcheck", { account: i.ctx.account, region: i.ctx.region }, i.ctx.clock),
    gaps: [],
  };
  const signals: SelfSignal[] = [];
  const done = (path: S3PathCheckResult["path"]): S3PathCheckResult => ({
    path,
    signals,
    receipt: r.receipt.finish(),
    gaps: r.gaps,
  });
  const hub = await readHub(r, i.clients.cfn);
  if (hub === "unread") return done("unread");
  if (hub === null) {
    unjudged(
      r,
      "ReadFailed",
      `stack ${HUB_STACK} does not exist, so nothing here says which S3 endpoint carries Warden's traffic`,
    );
    return done("unread");
  }
  const reuse = (hub.parameters.ReuseS3EndpointId ?? "").trim();
  if (reuse !== "") {
    if (!VPCE_ID.test(reuse)) {
      unjudged(
        r,
        "SchemaRejected",
        "the hub stack's ReuseS3EndpointId is not an endpoint id, so the reused endpoint's policy was not judged",
      );
    } else await judgeReused(r, i, hub, reuse, signals);
    return done("reused");
  }
  // The hub creates its S3 gateway only beside interface endpoints of its own (ReuseEndpointIds empty) and on route
  // tables it proved (RouteTableIds); without both there is none. With both, the gateway is the one that exists.
  if (list(hub.parameters.RouteTableIds).length === 0 || list(hub.parameters.ReuseEndpointIds).length > 0) {
    return done("none");
  }
  const own = await readCreated(r, i, hub);
  if (own === "unread") return done("unread");
  if (own.gateway === undefined) return done("none");
  await judgeCreated(r, i, hub, { gateway: own.gateway, endpoints: own.endpoints }, signals);
  return done("created");
}

/** The hub's own endpoints, and among them the available S3 gateway in this region the hub created, if one is. */
async function readCreated(
  r: Reader,
  i: S3PathCheckInput,
  hub: HubFacts,
): Promise<{ gateway: Endpoint | undefined; endpoints: Endpoint[] } | "unread"> {
  const ids = list(hub.outputs.VpceIds).filter((x) => VPCE_ID.test(x));
  if (ids.length === 0) return { gateway: undefined, endpoints: [] };
  const endpoints = await readEndpoints(
    r,
    i.clients.ec2,
    ids,
    "Warden could not read the endpoints the hub created, so whether its S3 endpoint exists, and what is behind it, was not judged",
  );
  if (endpoints === null) return "unread";
  const s3 = `com.amazonaws.${i.ctx.region}.s3`;
  const gateway = endpoints.find(
    (e) => e.VpcEndpointType === "Gateway" && e.ServiceName === s3 && e.State === "available",
  );
  return { gateway, endpoints };
}

/**
 * The deployed clients: the run's own EC2 client and an awslite CloudFormation client, both with the scanner's
 * session in the hub account. Null when the run holds no session there.
 */
export function liveS3PathClients(ctx: StepContext, hub: { account: AccountId; region: Region }): S3PathClients | null {
  const scope = ctx.broker.scope(hub.account, hub.region);
  if (scope === null) return null;
  const credentials = awsliteCredentialsFor({
    broker: ctx.broker,
    clients: ctx.clients,
    hub_account: hub.account,
    home_region: hub.region,
  });
  const cfn = async () => {
    const c = await credentials(hub.account);
    if (c === null) throw new Error("no session for the hub account");
    return cloudFormationClient({ region: hub.region, credentials: () => c });
  };
  return {
    ec2: ctx.clients.client("ec2", scope),
    cfn: {
      describeStacks: (stack, token) =>
        scanReadPass("defend_checks", async () => (await cfn()).describeStacks(stack, token)),
      describeStackResources: (stack, logicalId) =>
        scanReadPass("defend_checks", async () => (await cfn()).describeStackResources(stack, logicalId)),
    },
  };
}
