import { z } from "zod";
import type { AccountId, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorb, paginate, rawPage } from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// cloudhsm collector (per region): the CloudHSM clusters an account keeps. What leaves the collector is a projection,
// never the SDK answer. A value outside its closed set is dropped, never copied.

export const CLOUDHSM_APIS = { describe: "cloudhsm:DescribeClusters" } as const;

export interface CloudHsmReads {
  describeClusters(nextToken?: string): Promise<unknown>;
}

export interface CloudHsmClientFactory {
  // null: this build or route has no CloudHSM client; the scope is not read and leaves no receipt.
  cloudhsm(account: AccountId, region: Region): CloudHsmReads | null;
}

export interface CloudHsmDeps {
  clients: CloudHsmClientFactory;
}

export interface CloudHsmCounts {
  clusters: number;
}

export interface CloudHsmResult extends CollectorResult {
  counts: CloudHsmCounts;
}

export const CLUSTER_STATES = [
  "CREATE_IN_PROGRESS",
  "UNINITIALIZED",
  "INITIALIZE_IN_PROGRESS",
  "INITIALIZED",
  "ACTIVE",
  "UPDATE_IN_PROGRESS",
  "DELETE_IN_PROGRESS",
  "DELETED",
  "DEGRADED",
] as const;
const MODES = ["FIPS", "NON_FIPS"] as const;
const NETWORKS = ["IPV4", "DUALSTACK"] as const;
// The service's own id alphabet; anything else is not a cluster this collector will name.
const CLUSTER_ID = /^[A-Za-z0-9_-]{1,64}$/;
const TOKEN = /^[A-Za-z0-9._-]{1,32}$/;
const MAX_RETENTION_DAYS = 36_500;

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const Cluster = loose({
  ClusterId: opt,
  State: opt,
  HsmType: opt,
  Mode: opt,
  NetworkType: opt,
  SourceBackupId: opt,
  BackupRetentionPolicy: loose({ Type: opt, Value: opt }).optional(),
  Hsms: z.array(loose({ State: opt })).optional(),
});
type Cluster = z.infer<typeof Cluster>;
const Clusters = loose({ Clusters: z.array(Cluster).optional(), NextToken: opt });
type Clusters = z.infer<typeof Clusters>;

const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;

function retentionDays(c: Cluster): number | undefined {
  const p = c.BackupRetentionPolicy;
  if (p?.Type !== "DAYS" || p.Value === undefined || !/^\d{1,5}$/.test(p.Value)) return undefined;
  const n = Number(p.Value);
  return n <= MAX_RETENTION_DAYS ? n : undefined;
}

function clusterBody(c: Cluster, where: { account: AccountId; region: Region }): Record<string, unknown> | null {
  const id = c.ClusterId;
  if (id === undefined || !CLUSTER_ID.test(id)) return null;
  const hsms = c.Hsms ?? [];
  const body: Record<string, unknown> = {
    arn: `arn:aws:cloudhsm:${where.region}:${where.account}:cluster/${id}`,
    clusterId: id,
    hsmCount: hsms.length,
    hsmActive: hsms.filter((h) => h.State === "ACTIVE").length,
    fromBackup: c.SourceBackupId !== undefined && c.SourceBackupId !== "",
  };
  const state = oneOf(CLUSTER_STATES, c.State);
  if (state !== undefined) body.state = state;
  if (c.HsmType !== undefined && TOKEN.test(c.HsmType)) body.hsmType = c.HsmType;
  const mode = oneOf(MODES, c.Mode);
  if (mode !== undefined) body.mode = mode;
  const network = oneOf(NETWORKS, c.NetworkType);
  if (network !== undefined) body.networkType = network;
  const days = retentionDays(c);
  if (days !== undefined) body.backupRetentionDays = days;
  return body;
}

function clustersBody(o: Clusters, where: { account: AccountId; region: Region }): Record<string, unknown> {
  return {
    clusters: (o.Clusters ?? []).flatMap((c) => {
      const b = clusterBody(c, where);
      return b === null ? [] : [b];
    }),
  };
}

// The page body for raw SDK answers, for a caller that builds pages without a client (the self-play estate,
// src/selfplay/estate.ts): the same projection the collector puts on every page, so the replay cannot be kinder than a
// run.
export function projectionOfClusters(
  region: Region,
  account: AccountId,
  clusters: readonly unknown[],
): Record<string, unknown> {
  return clustersBody(Clusters.parse({ Clusters: clusters }), { account, region });
}

export async function collectCloudHsm(ctx: ScopeContext, deps: CloudHsmDeps, sink: PageSink): Promise<CloudHsmResult> {
  if (ctx.region === "global") throw new RangeError("cloudhsm collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.cloudhsm(ctx.account, region);
  if (reads === null) throw new RangeError("cloudhsm collector was given no client for this scope");
  const receipt = new ReceiptBuilder("cloudhsm", { account: ctx.account, region }, ctx.clock);
  const where = { account: ctx.account, region };
  const counts: CloudHsmCounts = { clusters: 0 };
  const outcome = await paginate<Clusters>(
    ctx,
    receipt,
    {
      api: CLOUDHSM_APIS.describe,
      bucket: `cloudhsm/${ctx.account}/${region}`,
      request: {},
      send: async (token) => Clusters.parse(await reads.describeClusters(token)),
      nextToken: (o) => o.NextToken,
      items: (o) => o.Clusters?.length ?? 0,
      body: (o) => clustersBody(o, where),
    },
    async (env) => {
      counts.clusters += env.items;
      await sink(rawPage("cloudhsm", ctx, { api: CLOUDHSM_APIS.describe, request: {} }, env));
    },
  );
  absorb(receipt, outcome, { primary: true, action: CLOUDHSM_APIS.describe });
  return { receipt: receipt.finish(), counts };
}
