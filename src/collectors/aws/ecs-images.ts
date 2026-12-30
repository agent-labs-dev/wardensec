import { DescribeNetworkInterfacesCommand, type EC2Client, type NetworkInterface } from "@aws-sdk/client-ec2";
import { isImageDigest } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import { collectNodePortNetwork, rememberNodeSubnets } from "./node-port-network.js";
import { paginate } from "./paginate.js";
import type { ScopeContext } from "./types.js";
import { ECS_RUNTIME_ID } from "./workload-identity.js";

// Project running task and container identity, image digests, the network attachment and task role.
// Container overrides, commands, environment values and tags stay out of the projection.

export const ECS_DESCRIBE_MAX = 100;

// One running task as the join (vulns/images.ts EcsTaskInput) takes it; the layers keep the two modules apart, so the
// shape is stated on both sides and the compiler checks the join.
export interface EcsTaskInput {
  task: string;
  cluster: string;
  created_at?: string;
  eni?: string;
  task_role?: string;
  definition?: string;
  containers: { image: string; digest?: string; runtime_id?: string }[];
}

export interface EcsReads {
  listClusters(token: string | undefined): Promise<unknown>;
  listTasks(cluster: string, token: string | undefined): Promise<unknown>;
  describeTasks(cluster: string, tasks: readonly string[]): Promise<unknown>;
}

export type EcsGapReason = "budget" | "denied" | "error";

export interface EcsImagesResult {
  tasks: EcsTaskInput[];
  failures: number;
  gaps: { reason: EcsGapReason; count: number }[];
  // True only when every cluster was listed and every listed task described.
  complete: boolean;
  calls: number;
}

function obj(v: unknown): Record<string, unknown> | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x !== "") : [];

// The only place a DescribeTasks answer is read. Running tasks only: a stopped task serves nothing.
export function projectTasks(
  out: unknown,
  requested?: { cluster: string; arns: ReadonlySet<string> },
): {
  tasks: EcsTaskInput[];
  failures: number;
  gaps: number;
} {
  const o = obj(out);
  const tasks: EcsTaskInput[] = [];
  const unanswered = new Set(requested?.arns);
  const failed = Array.isArray(o?.failures) ? o.failures : [];
  const failedArns = new Set(failed.map((f) => str(obj(f)?.arn)));
  let unexpected = false;
  const raw = o?.tasks;
  if (Array.isArray(raw)) {
    for (const t of raw) {
      const to = obj(t);
      const task = str(to?.taskArn);
      const cluster = str(to?.clusterArn);
      if (to === null || task === undefined || cluster === undefined) continue;
      if (requested !== undefined) {
        if (cluster !== requested.cluster || !requested.arns.has(task)) {
          unexpected = true;
          continue;
        }
        // A stopped task accounts for a listed identity but contributes no running image.
        if (failedArns.has(task) || (to.lastStatus !== "RUNNING" && to.lastStatus !== "STOPPED")) continue;
        if (!unanswered.delete(task)) continue;
      }
      if (to.lastStatus !== "RUNNING") continue;
      const containers: EcsTaskInput["containers"][number][] = [];
      if (Array.isArray(to.containers)) {
        for (const c of to.containers) {
          const co = obj(c);
          const image = str(co?.image);
          if (co === null || image === undefined) continue;
          const digest = co.imageDigest;
          const runtime =
            typeof co.runtimeId === "string" && ECS_RUNTIME_ID.test(co.runtimeId) ? co.runtimeId : undefined;
          containers.push({
            image,
            ...(isImageDigest(digest) ? { digest } : {}),
            ...(runtime === undefined ? {} : { runtime_id: runtime }),
          });
        }
      }
      const attachments = Array.isArray(to.attachments) ? to.attachments.map(obj) : [];
      const networks = attachments.filter((a) => a?.type === "ElasticNetworkInterface" && a.status === "ATTACHED");
      const details = networks.length === 1 ? networks[0]?.details : undefined;
      const enis = Array.isArray(details)
        ? details
            .map(obj)
            .filter((d) => d?.name === "networkInterfaceId")
            .map((d) => str(d?.value))
        : [];
      const eni = enis.length === 1 && /^eni-[0-9a-f]{8,17}$/.test(enis[0] ?? "") ? enis[0] : undefined;
      const rawRole = obj(to.overrides)?.taskRoleArn;
      const role =
        typeof rawRole === "string" &&
        /^arn:aws(?:-[a-z0-9]+)*:iam::[0-9]{12}:role\/[A-Za-z0-9_+=,.@/-]{1,512}$/.test(rawRole)
          ? rawRole
          : undefined;
      const created = to.createdAt;
      const definition =
        typeof to.taskDefinitionArn === "string" &&
        /^arn:aws(?:-[a-z0-9]+)*:ecs:[a-z0-9-]+:[0-9]{12}:task-definition\/[A-Za-z0-9_-]{1,255}:[1-9][0-9]{0,9}$/.test(
          to.taskDefinitionArn,
        )
          ? to.taskDefinitionArn
          : undefined;
      tasks.push({
        task,
        cluster,
        containers,
        ...(eni === undefined ? {} : { eni }),
        ...(role === undefined ? {} : { task_role: role }),
        ...(definition === undefined ? {} : { definition }),
        ...(created instanceof Date && Number.isFinite(created.getTime()) ? { created_at: created.toISOString() } : {}),
      });
    }
  }
  // A failed identity stays unanswered, even if also returned. Count each requested identity once.
  // An inconsistent response with no missing requests still leaves a gap.
  const gaps = unanswered.size || (failed.length > 0 || unexpected ? 1 : 0);
  return { tasks, failures: failed.length, gaps };
}

function errorName(e: unknown): string {
  return typeof e === "object" && e !== null && typeof (e as { name?: unknown }).name === "string"
    ? (e as { name: string }).name
    : "";
}

/** `expired` says the reading time is over: no further call is made, and the gap says `budget`. */
export async function collectEcsImages(
  reads: EcsReads,
  opts: { maxCalls: number; expired?: () => boolean },
): Promise<EcsImagesResult> {
  const tasks: EcsTaskInput[] = [];
  const gaps = new Map<EcsGapReason, number>();
  let failures = 0;
  let calls = 0;
  const gap = (r: EcsGapReason, n = 1): void => {
    gaps.set(r, (gaps.get(r) ?? 0) + n);
  };
  // true: the call may be made. Every call is counted before it is sent.
  const take = (): boolean => {
    if (calls >= opts.maxCalls || opts.expired?.() === true) return false;
    calls += 1;
    return true;
  };
  let stopped = false;
  const fail = (e: unknown): void => {
    const n = errorName(e);
    const denied = n === "AccessDeniedException" || n === "AccessDenied";
    // The account's signed call budget is spent, or the step's time ended the call (aws/ratelimit.ts): not a failed read.
    const spent = n === "BudgetExhaustedError" || n === "AbortError";
    gap(denied ? "denied" : spent ? "budget" : "error");
    if (denied || spent) stopped = true;
  };

  const clusters: string[] = [];
  let token: string | undefined;
  do {
    if (!take()) {
      gap("budget");
      break;
    }
    try {
      const o = obj(await reads.listClusters(token));
      clusters.push(...strings(o?.clusterArns));
      token = str(o?.nextToken);
    } catch (e) {
      fail(e);
      token = undefined;
    }
  } while (token !== undefined && !stopped);

  outer: for (const cluster of clusters) {
    if (stopped) break;
    const arns: string[] = [];
    let t: string | undefined;
    do {
      if (!take()) {
        gap("budget");
        break outer;
      }
      try {
        const o = obj(await reads.listTasks(cluster, t));
        arns.push(...strings(o?.taskArns));
        t = str(o?.nextToken);
      } catch (e) {
        // A cluster deleted between the two lists has nothing to read.
        if (errorName(e) === "ClusterNotFoundException") break;
        fail(e);
        t = undefined;
      }
    } while (t !== undefined && !stopped);
    for (let i = 0; i < arns.length && !stopped; i += ECS_DESCRIBE_MAX) {
      if (!take()) {
        gap("budget");
        break outer;
      }
      try {
        const requested = new Set(arns.slice(i, i + ECS_DESCRIBE_MAX));
        const p = projectTasks(await reads.describeTasks(cluster, [...requested]), { cluster, arns: requested });
        if (p.gaps > 0) gap("error", p.gaps);
        tasks.push(...p.tasks);
        failures += p.failures;
      } catch (e) {
        fail(e);
      }
    }
  }
  const list = [...gaps].map(([reason, count]) => ({ reason, count }));
  return { tasks, failures, gaps: list, complete: list.length === 0 && !stopped, calls };
}

/** Read only interfaces named by running tasks. Unread interfaces stay absent from the network proof. */
export async function readEcsTaskNetworks(ctx: ScopeContext, client: EC2Client, ids: readonly string[]) {
  if (ids.length === 0) return [];
  const receipt = new ReceiptBuilder("ec2", { account: ctx.account, region: ctx.region }, ctx.clock);
  const enis = new Map<string, NetworkInterface>();
  const wanted = new Set([...ids].sort().slice(0, 100));
  const listed = await paginate(
    ctx,
    receipt,
    {
      api: "ec2:DescribeNetworkInterfaces",
      bucket: `ec2/${ctx.account}/${ctx.region}`,
      request: { Filter: "network-interface-id", MaxResults: 100 },
      maxPages: 5,
      send: (NextToken) =>
        client.send(
          new DescribeNetworkInterfacesCommand({
            Filters: [{ Name: "network-interface-id", Values: [...wanted] }],
            MaxResults: 100,
            NextToken,
          }),
        ),
      nextToken: (o) => o.NextToken,
      items: (o) => o.NetworkInterfaces?.length ?? 0,
      body: (o) => ({ items: o.NetworkInterfaces?.length ?? 0 }),
    },
    ({ out }) => {
      for (const n of out.NetworkInterfaces ?? []) {
        if (
          n.NetworkInterfaceId !== undefined &&
          wanted.has(n.NetworkInterfaceId) &&
          n.OwnerId === ctx.account &&
          n.Status === "in-use"
        )
          enis.set(n.NetworkInterfaceId, n);
      }
    },
  );
  if (!listed.exhausted) return [];
  const subnets = new Map<string, Set<string>>();
  for (const n of enis.values()) {
    if (n.Association?.PublicIp !== undefined) rememberNodeSubnets(subnets, { VpcId: n.VpcId, NetworkInterfaces: [n] });
  }
  const networks = new Map<string, object>();
  await collectNodePortNetwork(
    ctx,
    client,
    subnets,
    (page) => {
      const snapshots = obj(page.body)?.nodePortSubnets;
      if (!Array.isArray(snapshots)) return;
      for (const raw of snapshots) {
        const network = obj(raw);
        if (network === null || typeof network.vpc !== "string" || typeof network.subnet !== "string") continue;
        networks.set(`${network.vpc}/${network.subnet}`, { ...network, inventory_sha256: page.source.response_sha256 });
      }
    },
    receipt,
  );
  return [...enis.values()].map((n) => {
    const network = networks.get(`${n.VpcId}/${n.SubnetId}`);
    return network === undefined ? n : { ...n, SubnetNetwork: network };
  });
}
