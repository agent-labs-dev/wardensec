import {
  DescribeDBClusterSnapshotAttributesCommand,
  DescribeDBClusterSnapshotsCommand,
  DescribeDBClustersCommand,
  DescribeDBEngineVersionsCommand,
  DescribeDBInstancesCommand,
  DescribeDBMajorEngineVersionsCommand,
  DescribeDBSnapshotAttributesCommand,
  DescribeDBSnapshotsCommand,
  DescribeExportTasksCommand,
  DescribePendingMaintenanceActionsCommand,
  type RDSClient,
} from "@aws-sdk/client-rds";
import { z } from "zod";
import { type AccountId, type ApiName, type IamAction, type Region, sha256Hex } from "../../model/primitives.js";
import { type DbMaintenancePending, dbMaintenancePending, RDS_ACTION_TYPES } from "../../vulns/aws-updates.js";
import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import { withoutMetadata } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  type StopReason,
} from "./paginate.js";
import {
  ENGINE_NOT_JUDGED,
  EngineVersionsPage,
  EXTENDED_ENROLLED,
  engineName,
  engineNotJudged,
  engineVersionFacts,
  MAJOR_VERSION_ENGINES,
  type MajorLifecycle,
  MajorVersionsPage,
  majorLifecyclesOf,
  phaseOf,
  type RdsEngineFact,
  versionOrNull,
} from "./rds-versions.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// rds collector (catalog, per region): DescribeDBInstances, DescribeDBClusters, manual snapshots (DescribeDBSnapshots
// SnapshotType=manual + DescribeDBSnapshotAttributes per snapshot; cluster snapshots likewise), DescribeExportTasks.

export const RDS_MAX_RECORDS = 100;
export const MANUAL_SNAPSHOTS = "manual";

// The one client this collector needs; AwsClientFactory supplies it from the "rds" client route (src/aws/clients.ts).
export interface RdsClientFactory {
  rds(account: AccountId, region: Region): RDSClient;
}

export interface RdsDeps {
  clients: RdsClientFactory;
}

export interface RdsCounts {
  instances: number;
  clusters: number;
  snapshots: number;
  snapshot_attributes: number;
  cluster_snapshots: number;
  cluster_snapshot_attributes: number;
  export_tasks: number;
  // DescribeDBEngineVersions answers (one per distinct engine version in use), engines whose major-version lifecycle
  // was read, and pending maintenance actions kept (the closed action-type set).
  engine_versions: number;
  major_versions: number;
  pending_maintenance: number;
}

export interface RdsResult extends CollectorResult {
  counts: RdsCounts;
  // Engine, version and lifecycle of each instance (outside a cluster) and cluster.
  engines: RdsEngineFact[];
  // sw.platform rows for them (aws_engine), built through platformRaw.
  platforms: PlatformRaw[];
  // Pending maintenance of the closed action set, typed for V-049's DB_MAINTENANCE_PENDING.
  pending_updates: DbMaintenancePending[];
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Marked = { Marker: z.string().optional() };
const Pending = { PendingModifiedValues: z.looseObject({}).optional() };
const Engined = {
  Engine: z.string().optional(),
  EngineVersion: z.string().optional(),
  EngineLifecycleSupport: z.string().optional(),
};
const InstancesPage = z.looseObject({
  DBInstances: z
    .array(
      z.looseObject({
        ...Pending,
        ...Engined,
        DBInstanceArn: z.string().optional(),
        DBClusterIdentifier: z.string().optional(),
      }),
    )
    .optional(),
  ...Marked,
});
type InstancesPage = z.infer<typeof InstancesPage>;
const ClustersPage = z.looseObject({
  DBClusters: z.array(z.looseObject({ ...Pending, ...Engined, DBClusterArn: z.string().optional() })).optional(),
  ...Marked,
});
const PendingMaintenancePage = z.looseObject({
  PendingMaintenanceActions: z
    .array(
      z.looseObject({
        ResourceIdentifier: z.string().optional(),
        PendingMaintenanceActionDetails: z
          .array(
            z.looseObject({
              Action: z.string().optional(),
              AutoAppliedAfterDate: z.unknown().optional(),
              ForcedApplyDate: z.unknown().optional(),
              CurrentApplyDate: z.unknown().optional(),
              OptInStatus: z.string().optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  ...Marked,
});
type PendingMaintenancePage = z.infer<typeof PendingMaintenancePage>;
type ClustersPage = z.infer<typeof ClustersPage>;
const SnapshotsPage = z.looseObject({
  DBSnapshots: z
    .array(z.looseObject({ DBSnapshotIdentifier: z.string().optional(), DBSnapshotArn: z.string().optional() }))
    .optional(),
  ...Marked,
});
type SnapshotsPage = z.infer<typeof SnapshotsPage>;
const ClusterSnapshotsPage = z.looseObject({
  DBClusterSnapshots: z
    .array(
      z.looseObject({
        DBClusterSnapshotIdentifier: z.string().optional(),
        DBClusterSnapshotArn: z.string().optional(),
      }),
    )
    .optional(),
  ...Marked,
});
type ClusterSnapshotsPage = z.infer<typeof ClusterSnapshotsPage>;
const SnapshotAttributes = z.looseObject({ DBSnapshotAttributesResult: z.looseObject({}).optional() });
const ClusterSnapshotAttributes = z.looseObject({ DBClusterSnapshotAttributesResult: z.looseObject({}).optional() });
const ExportTasksPage = z.looseObject({ ExportTasks: z.array(z.looseObject({})).optional(), ...Marked });
type ExportTasksPage = z.infer<typeof ExportTasksPage>;

// RDS returns Marker only while more records follow.
function marker(out: { Marker?: string | undefined }): string | undefined {
  return out.Marker;
}

// PendingModifiedValues.MasterUserPassword would carry credential material if a response ever included it unmasked;
// removed at the boundary rather than trusting the API's own masking.
export function scrubPendingPassword(item: Record<string, unknown>): Record<string, unknown> {
  const pending = item.PendingModifiedValues;
  if (typeof pending !== "object" || pending === null || Array.isArray(pending)) return item;
  const { MasterUserPassword: _dropped, ...rest } = pending as Record<string, unknown>;
  return { ...item, PendingModifiedValues: rest };
}

interface SnapshotRef {
  id: string;
  arn: string;
}

export async function collectRds(ctx: ScopeContext, deps: RdsDeps, sink: PageSink): Promise<RdsResult> {
  if (ctx.region === "global") throw new RangeError("rds collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.rds(ctx.account, region);
  const receipt = new ReceiptBuilder("rds", { account: ctx.account, region }, ctx.clock);
  const bucket = `rds/${ctx.account}/${region}`;
  const pageNo = new Map<ApiName, number>();
  // Pages are numbered per API within the scope so per-snapshot single calls stay distinguishable.
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("rds", ctx, { api, request }, { ...env, page: n }));
  };
  const counts: RdsCounts = {
    instances: 0,
    clusters: 0,
    snapshots: 0,
    snapshot_attributes: 0,
    cluster_snapshots: 0,
    cluster_snapshot_attributes: 0,
    export_tasks: 0,
    engine_versions: 0,
    major_versions: 0,
    pending_maintenance: 0,
  };
  const engineFacts: RdsEngineFact[] = [];
  const platforms: PlatformRaw[] = [];
  const pendingUpdates: DbMaintenancePending[] = [];
  // The engine of each resource, as the listings report it; enrolment is kept beside it for the billing fact.
  interface EngineSeen {
    resource: string;
    kind: "instance" | "cluster";
    engine: string;
    name: string;
    version: string;
    enrolment: string | undefined;
  }
  const seen: EngineSeen[] = [];
  // The databases whose engine or version is not one this release judges: read as databases, named as a gap.
  const notJudged = new Set<string>();
  const noteEngine = (
    kind: "instance" | "cluster",
    arn: string | undefined,
    e: { Engine?: string | undefined; EngineVersion?: string | undefined; EngineLifecycleSupport?: string | undefined },
  ): void => {
    const name = engineName(e.Engine);
    const version = versionOrNull(e.EngineVersion);
    if (
      arn !== undefined &&
      e.Engine !== undefined &&
      (name === null || version === null) &&
      engineNotJudged(e.Engine, e.EngineVersion)
    ) {
      notJudged.add(arn);
      return;
    }
    if (arn === undefined || e.Engine === undefined || name === null || version === null) {
      receipt.error(kind === "instance" ? "rds:DescribeDBInstances" : "rds:DescribeDBClusters", "EngineRejected");
      receipt.undrained();
      return;
    }
    seen.push({ resource: arn, kind, engine: e.Engine, name, version, enrolment: e.EngineLifecycleSupport });
  };
  // A halt (the budget, or a persistent throttle on an attribute read — FANOUT_HALTING) ends every later attribute tail
  // of the scope; the region-wide lists are still attempted.
  let halted: StopReason | undefined;
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    halted = "ApiBudget";
    return false;
  };
  const listRequest: RequestParams = { MaxRecords: RDS_MAX_RECORDS };
  const manualRequest: RequestParams = { SnapshotType: MANUAL_SNAPSHOTS, MaxRecords: RDS_MAX_RECORDS };

  // One restore-attribute read per listed snapshot (V-008: who may copy or restore it), the ARN added to the page so
  // the join can find the snapshot.
  const readAttributes = async (
    refs: readonly SnapshotRef[],
    api: ApiName,
    action: IamAction,
    arnField: string,
    send: (id: string) => Promise<object>,
  ): Promise<number> => {
    let read = 0;
    for (const [i, ref] of refs.entries()) {
      if (halted !== undefined || !budgetLeft()) {
        receipt.pagesSkipped(refs.length - i);
        break;
      }
      const r = await callOnce(ctx, receipt, {
        api,
        bucket,
        request: {},
        send: () => send(ref.id),
        body: (o) => ({ ...withoutMetadata(o), [arnField]: ref.arn }),
        expectNotFound: true,
      });
      if (r.ok) {
        read += 1;
        await emit(api, {}, r.env);
        continue;
      }
      if (r.stop === "NotFound") {
        receipt.error(api, r.code ?? "NotFound");
        continue;
      }
      absorbSingle(receipt, r, { action });
      if (FANOUT_HALTING.has(r.stop)) halted = r.stop;
      receipt.pagesSkipped(refs.length - i - 1);
      break;
    }
    return read;
  };

  // 1. Instances: the primary read; nothing fetched ⇒ FAILED and nothing else is read.
  const instances = await paginate<InstancesPage>(
    ctx,
    receipt,
    {
      api: "rds:DescribeDBInstances",
      bucket,
      request: listRequest,
      send: async (m) =>
        InstancesPage.parse(
          await client.send(new DescribeDBInstancesCommand({ MaxRecords: RDS_MAX_RECORDS, Marker: m })),
        ),
      nextToken: marker,
      items: (o) => o.DBInstances?.length ?? 0,
      body: (o) => ({ ...withoutMetadata(o), DBInstances: (o.DBInstances ?? []).map(scrubPendingPassword) }),
    },
    async (env) => {
      counts.instances += env.out.DBInstances?.length ?? 0;
      // A member of a cluster is covered by its cluster's row.
      for (const i of env.out.DBInstances ?? [])
        if (i.DBClusterIdentifier === undefined) noteEngine("instance", i.DBInstanceArn, i);
      await emit("rds:DescribeDBInstances", listRequest, env);
    },
  );
  absorb(receipt, instances, { primary: true, action: "rds:DescribeDBInstances" });
  if (receipt.isFailed) {
    return { receipt: receipt.finish(), counts, engines: engineFacts, platforms, pending_updates: pendingUpdates };
  }

  // 2. Clusters.
  const clusters = await paginate<ClustersPage>(
    ctx,
    receipt,
    {
      api: "rds:DescribeDBClusters",
      bucket,
      request: listRequest,
      send: async (m) =>
        ClustersPage.parse(
          await client.send(new DescribeDBClustersCommand({ MaxRecords: RDS_MAX_RECORDS, Marker: m })),
        ),
      nextToken: marker,
      items: (o) => o.DBClusters?.length ?? 0,
      body: (o) => ({ ...withoutMetadata(o), DBClusters: (o.DBClusters ?? []).map(scrubPendingPassword) }),
    },
    async (env) => {
      counts.clusters += env.out.DBClusters?.length ?? 0;
      for (const c of env.out.DBClusters ?? []) noteEngine("cluster", c.DBClusterArn, c);
      await emit("rds:DescribeDBClusters", listRequest, env);
    },
  );
  absorb(receipt, clusters, { action: "rds:DescribeDBClusters" });
  if (notJudged.size > 0) {
    receipt.declared({
      code: ENGINE_NOT_JUDGED,
      subject: "database_engines",
      counted: notJudged.size,
      total: notJudged.size,
      members_hash: sha256Hex([...notJudged].sort().join(",")),
    });
  }

  // 3. Manual DB snapshots (owned; shared and public ones belong to other accounts), then each restore attribute.
  const snapshotRefs: SnapshotRef[] = [];
  const snapshots = await paginate<SnapshotsPage>(
    ctx,
    receipt,
    {
      api: "rds:DescribeDBSnapshots",
      bucket,
      request: manualRequest,
      send: async (m) =>
        SnapshotsPage.parse(
          await client.send(
            new DescribeDBSnapshotsCommand({ SnapshotType: MANUAL_SNAPSHOTS, MaxRecords: RDS_MAX_RECORDS, Marker: m }),
          ),
        ),
      nextToken: marker,
      items: (o) => o.DBSnapshots?.length ?? 0,
    },
    async (env) => {
      for (const s of env.out.DBSnapshots ?? []) {
        if (s.DBSnapshotIdentifier !== undefined && s.DBSnapshotArn !== undefined) {
          snapshotRefs.push({ id: s.DBSnapshotIdentifier, arn: s.DBSnapshotArn });
        }
      }
      counts.snapshots += env.out.DBSnapshots?.length ?? 0;
      await emit("rds:DescribeDBSnapshots", manualRequest, env);
    },
  );
  absorb(receipt, snapshots, { action: "rds:DescribeDBSnapshots" });
  counts.snapshot_attributes = await readAttributes(
    snapshotRefs,
    "rds:DescribeDBSnapshotAttributes",
    "rds:DescribeDBSnapshotAttributes",
    "DBSnapshotArn",
    async (id) =>
      SnapshotAttributes.parse(
        await client.send(new DescribeDBSnapshotAttributesCommand({ DBSnapshotIdentifier: id })),
      ),
  );

  // 4. Manual cluster snapshots likewise.
  const clusterSnapshotRefs: SnapshotRef[] = [];
  const clusterSnapshots = await paginate<ClusterSnapshotsPage>(
    ctx,
    receipt,
    {
      api: "rds:DescribeDBClusterSnapshots",
      bucket,
      request: manualRequest,
      send: async (m) =>
        ClusterSnapshotsPage.parse(
          await client.send(
            new DescribeDBClusterSnapshotsCommand({
              SnapshotType: MANUAL_SNAPSHOTS,
              MaxRecords: RDS_MAX_RECORDS,
              Marker: m,
            }),
          ),
        ),
      nextToken: marker,
      items: (o) => o.DBClusterSnapshots?.length ?? 0,
    },
    async (env) => {
      for (const s of env.out.DBClusterSnapshots ?? []) {
        if (s.DBClusterSnapshotIdentifier !== undefined && s.DBClusterSnapshotArn !== undefined) {
          clusterSnapshotRefs.push({ id: s.DBClusterSnapshotIdentifier, arn: s.DBClusterSnapshotArn });
        }
      }
      counts.cluster_snapshots += env.out.DBClusterSnapshots?.length ?? 0;
      await emit("rds:DescribeDBClusterSnapshots", manualRequest, env);
    },
  );
  absorb(receipt, clusterSnapshots, { action: "rds:DescribeDBClusterSnapshots" });
  counts.cluster_snapshot_attributes = await readAttributes(
    clusterSnapshotRefs,
    "rds:DescribeDBClusterSnapshotAttributes",
    "rds:DescribeDBClusterSnapshotAttributes",
    "DBClusterSnapshotArn",
    async (id) =>
      ClusterSnapshotAttributes.parse(
        await client.send(new DescribeDBClusterSnapshotAttributesCommand({ DBClusterSnapshotIdentifier: id })),
      ),
  );

  // 5. Export tasks (snapshot and cluster exports to S3; V-008 pairs them with StartExportTask by non-deployer).
  const exports = await paginate<ExportTasksPage>(
    ctx,
    receipt,
    {
      api: "rds:DescribeExportTasks",
      bucket,
      request: listRequest,
      send: async (m) =>
        ExportTasksPage.parse(
          await client.send(new DescribeExportTasksCommand({ MaxRecords: RDS_MAX_RECORDS, Marker: m })),
        ),
      nextToken: marker,
      items: (o) => o.ExportTasks?.length ?? 0,
    },
    async (env) => {
      counts.export_tasks += env.out.ExportTasks?.length ?? 0;
      await emit("rds:DescribeExportTasks", listRequest, env);
    },
  );
  absorb(receipt, exports, { action: "rds:DescribeExportTasks" });

  // 6. Versions in use: DescribeDBEngineVersions for each distinct engine version (its status, major version
  //    and upgrade targets), then DescribeDBMajorEngineVersions for each distinct engine (standard and extended
  //    support dates). The engine and version are AWS's own fields; a page carries a closed projection.
  // Page order never moves the reads or the rows: everything below walks the resources in ARN order.
  seen.sort((a, b) => (a.resource < b.resource ? -1 : 1));
  const versionKey = (e: EngineSeen): string => `${e.engine}\u0000${e.version}`;
  const distinct = new Map<string, EngineSeen>();
  for (const e of seen) if (!distinct.has(versionKey(e))) distinct.set(versionKey(e), e);
  const versionFacts = new Map<string, ReturnType<typeof engineVersionFacts>>();
  const versionRequest: RequestParams = { IncludeAll: true };
  for (const [i, e] of [...distinct.values()].entries()) {
    if (!budgetLeft()) {
      receipt.pagesSkipped(distinct.size - i);
      break;
    }
    const r = await callOnce<EngineVersionsPage>(ctx, receipt, {
      api: "rds:DescribeDBEngineVersions",
      bucket,
      request: versionRequest,
      send: async () =>
        EngineVersionsPage.parse(
          await client.send(
            new DescribeDBEngineVersionsCommand({ Engine: e.engine, EngineVersion: e.version, IncludeAll: true }),
          ),
        ),
      body: (o) => {
        const f = engineVersionFacts(o, e.engine, e.version);
        return { Engine: e.engine, EngineVersion: e.version, Facts: f };
      },
    });
    if (r.ok) {
      versionFacts.set(versionKey(e), engineVersionFacts(r.env.out, e.engine, e.version));
      counts.engine_versions += 1;
      await emit("rds:DescribeDBEngineVersions", versionRequest, r.env);
      continue;
    }
    absorbSingle(receipt, r, { action: "rds:DescribeDBEngineVersions" });
    // These are lists, not attribute tails: a persistent throttle ends this loop only.
    if (FANOUT_HALTING.has(r.stop)) {
      receipt.pagesSkipped(distinct.size - i - 1);
      break;
    }
  }
  const lifecycles = new Map<string, MajorLifecycle>();
  const engines = [...new Set(seen.map((e) => e.engine))].filter((engine) => MAJOR_VERSION_ENGINES.has(engine)).sort();
  for (const [i, engine] of engines.entries()) {
    if (!budgetLeft()) {
      receipt.pagesSkipped(engines.length - i);
      break;
    }
    const request: RequestParams = { MaxRecords: RDS_MAX_RECORDS };
    const out = await paginate<MajorVersionsPage>(
      ctx,
      receipt,
      {
        api: "rds:DescribeDBMajorEngineVersions",
        bucket,
        request,
        send: async (m) =>
          MajorVersionsPage.parse(
            await client.send(
              new DescribeDBMajorEngineVersionsCommand({ Engine: engine, MaxRecords: RDS_MAX_RECORDS, Marker: m }),
            ),
          ),
        nextToken: marker,
        items: (o) => o.DBMajorEngineVersions?.length ?? 0,
        body: (o) => ({ Engine: engine, MajorVersions: majorLifecyclesOf(o) }),
      },
      async (env) => {
        for (const l of majorLifecyclesOf(env.out))
          if (l.engine === engine) lifecycles.set(`${engine}\u0000${l.major_version}`, l);
        await emit("rds:DescribeDBMajorEngineVersions", request, env);
      },
    );
    absorb(receipt, out, { action: "rds:DescribeDBMajorEngineVersions" });
    if (out.stop === undefined) counts.major_versions += 1;
    else if (FANOUT_HALTING.has(out.stop)) {
      receipt.pagesSkipped(engines.length - i - 1);
      break;
    }
  }
  for (const e of seen) {
    const vf = versionFacts.get(versionKey(e)) ?? null;
    const life = vf?.major_version == null ? undefined : lifecycles.get(`${e.engine}\u0000${vf.major_version}`);
    const phase = phaseOf(life, ctx.clock.now());
    let billing: boolean | null = null;
    if (phase === "standard" || phase === "ended") billing = false;
    else if (phase === "extended" && e.enrolment !== undefined) billing = e.enrolment === EXTENDED_ENROLLED;
    engineFacts.push({
      resource: e.resource,
      kind: e.kind,
      engine: e.engine,
      name: e.name,
      version: e.version,
      major_version: vf?.major_version ?? null,
      status: vf?.status ?? null,
      minor_upgrade_available: vf === null ? null : vf.minor_upgrade_available,
      support_phase: phase,
      standard_support_end: life?.standard_support_end ?? null,
      extended_support_end: life?.extended_support_end ?? null,
      extended_support_billing: billing,
    });
    const row = platformRaw({
      resource: e.resource,
      identity_class: "aws_engine",
      name: e.name,
      version: e.version,
      reported_by: "aws",
    });
    if (row !== null) platforms.push(row);
  }
  engineFacts.sort((a, b) => (a.resource < b.resource ? -1 : 1));

  // 7. Pending maintenance (V-049 DB_MAINTENANCE_PENDING): only the closed action-type set is kept; the action
  //    description (AWS text naming versions) and every other action are dropped.
  const pendingRequest: RequestParams = { MaxRecords: RDS_MAX_RECORDS };
  if (budgetLeft()) {
    const out = await paginate<PendingMaintenancePage>(
      ctx,
      receipt,
      {
        api: "rds:DescribePendingMaintenanceActions",
        bucket,
        request: pendingRequest,
        send: async (m) =>
          PendingMaintenancePage.parse(
            await client.send(new DescribePendingMaintenanceActionsCommand({ MaxRecords: RDS_MAX_RECORDS, Marker: m })),
          ),
        nextToken: marker,
        items: (o) => o.PendingMaintenanceActions?.length ?? 0,
        body: (o) => ({ PendingMaintenanceActions: pendingOf(o).map((p) => ({ ...p })) }),
      },
      async (env) => {
        for (const p of pendingOf(env.out)) {
          pendingUpdates.push(p);
          counts.pending_maintenance += 1;
        }
        await emit("rds:DescribePendingMaintenanceActions", pendingRequest, env);
      },
    );
    absorb(receipt, out, { action: "rds:DescribePendingMaintenanceActions" });
  } else receipt.pagesSkipped(1);
  pendingUpdates.sort((a, b) => (a.resource + a.action < b.resource + b.action ? -1 : 1));

  return { receipt: receipt.finish(), counts, engines: engineFacts, platforms, pending_updates: pendingUpdates };
}

// The closed-action records of one pending-maintenance page.
function pendingOf(page: PendingMaintenancePage): DbMaintenancePending[] {
  const out: DbMaintenancePending[] = [];
  for (const r of page.PendingMaintenanceActions ?? []) {
    for (const d of r.PendingMaintenanceActionDetails ?? []) {
      if (!(RDS_ACTION_TYPES as readonly string[]).includes(d.Action ?? "")) continue;
      const rec = dbMaintenancePending({
        resource: r.ResourceIdentifier,
        action: d.Action,
        auto_applied_after: d.AutoAppliedAfterDate,
        forced_apply_date: d.ForcedApplyDate,
        current_apply_date: d.CurrentApplyDate,
        opt_in_status: d.OptInStatus,
      });
      if (rec !== null) out.push(rec);
    }
  }
  return out;
}
