import {
  DescribeDBClusterSnapshotAttributesCommand,
  DescribeDBClusterSnapshotsCommand,
  DescribeDBClustersCommand,
  DescribeDBEngineVersionsCommand,
  DescribeDBInstancesCommand,
  DescribeDBMajorEngineVersionsCommand,
  DescribeDBSnapshotAttributesCommand,
  type DescribeDBSnapshotAttributesCommandInput,
  DescribeDBSnapshotsCommand,
  type DescribeDBSnapshotsCommandInput,
  DescribeExportTasksCommand,
  DescribePendingMaintenanceActionsCommand,
  RDSClient,
} from "@aws-sdk/client-rds";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx, notFound, throttled } from "./__fixtures__/context.js";
import {
  CLUSTER_SNAPSHOT_SHARED,
  clusterSnapshotArn,
  dbCluster,
  dbClusterSnapshot,
  dbInstance,
  dbSnapshot,
  exportTask,
  installRdsVersionMocks,
  offlineRdsClients,
  restoreAttributes,
  SHARE_ACCOUNT,
  SNAPSHOT_PRIVATE,
  SNAPSHOT_PUBLIC,
  SNAPSHOT_SHARED,
  snapshotArn,
} from "./__fixtures__/rds.js";
import { collectRds, scrubPendingPassword } from "./rds.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const rds = mockClient(RDSClient);
// The catalog's seven reads; anything else issued by the collector is a data-plane or credential read.
const CATALOG_COMMANDS = new Set<unknown>([
  DescribeDBInstancesCommand,
  DescribeDBClustersCommand,
  DescribeDBSnapshotsCommand,
  DescribeDBSnapshotAttributesCommand,
  DescribeDBClusterSnapshotsCommand,
  DescribeDBClusterSnapshotAttributesCommand,
  DescribeExportTasksCommand,
  // engine versions, their lifecycle dates and pending maintenance (control-plane reads).
  DescribeDBEngineVersionsCommand,
  DescribeDBMajorEngineVersionsCommand,
  DescribePendingMaintenanceActionsCommand,
]);

function restoreFor(id: string | undefined): string[] {
  return id === SNAPSHOT_PUBLIC ? ["all"] : id === SNAPSHOT_SHARED ? [SHARE_ACCOUNT] : [];
}

function happyMocks() {
  rds.on(DescribeDBInstancesCommand).resolves({ DBInstances: [dbInstance()] });
  rds.on(DescribeDBClustersCommand).resolves({ DBClusters: [dbCluster()] });
  rds
    .on(DescribeDBSnapshotsCommand)
    .callsFake((input: DescribeDBSnapshotsCommandInput) =>
      input.Marker === undefined
        ? { DBSnapshots: [dbSnapshot(SNAPSHOT_PUBLIC), dbSnapshot(SNAPSHOT_SHARED)], Marker: "m2" }
        : { DBSnapshots: [dbSnapshot(SNAPSHOT_PRIVATE)] },
    );
  rds.on(DescribeDBSnapshotAttributesCommand).callsFake((input: DescribeDBSnapshotAttributesCommandInput) => ({
    DBSnapshotAttributesResult: {
      DBSnapshotIdentifier: input.DBSnapshotIdentifier,
      DBSnapshotAttributes: restoreAttributes(restoreFor(input.DBSnapshotIdentifier)),
    },
  }));
  rds
    .on(DescribeDBClusterSnapshotsCommand)
    .resolves({ DBClusterSnapshots: [dbClusterSnapshot(CLUSTER_SNAPSHOT_SHARED)] });
  rds.on(DescribeDBClusterSnapshotAttributesCommand).resolves({
    DBClusterSnapshotAttributesResult: {
      DBClusterSnapshotIdentifier: CLUSTER_SNAPSHOT_SHARED,
      DBClusterSnapshotAttributes: restoreAttributes([SHARE_ACCOUNT]),
    },
  });
  rds.on(DescribeExportTasksCommand).resolves({ ExportTasks: [exportTask()] });
  installRdsVersionMocks(rds);
}

function emptyMocks() {
  rds.on(DescribeDBInstancesCommand).resolves({ DBInstances: [] });
  rds.on(DescribeDBClustersCommand).resolves({ DBClusters: [] });
  rds.on(DescribeDBSnapshotsCommand).resolves({ DBSnapshots: [] });
  rds.on(DescribeDBClusterSnapshotsCommand).resolves({ DBClusterSnapshots: [] });
  rds.on(DescribeExportTasksCommand).resolves({ ExportTasks: [] });
  rds.on(DescribePendingMaintenanceActionsCommand).resolves({ PendingMaintenanceActions: [] });
}

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function bodyOf(pages: RawPage[], api: string, page = 1): Record<string, unknown> {
  const found = pages.find((p) => p.source.api === api && p.source.page === page);
  return (found?.body ?? {}) as Record<string, unknown>;
}

describe("rds collector", () => {
  beforeEach(() => rds.reset());
  afterEach(() => rds.reset());

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectRds(ctx, { clients: offlineRdsClients() }, sink)).rejects.toThrow(/per region/);
  });

  it("collects every catalog API per region, paginates, joins the ARN onto attribute pages, scrubs the pending password", async () => {
    happyMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "rds",
      account: ACCOUNT,
      region: HOME_REGION,
      status: "OK",
      next_token_exhausted: true,
      pages: 15,
      items: 18,
      api_calls: 15,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.counts).toEqual({
      instances: 1,
      clusters: 1,
      snapshots: 3,
      snapshot_attributes: 3,
      cluster_snapshots: 1,
      cluster_snapshot_attributes: 1,
      export_tasks: 1,
      engine_versions: 2,
      major_versions: 2,
      pending_maintenance: 2,
    });

    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("rds");
      expect(p.source.region).toBe(HOME_REGION);
    }
    expect(apisOf(pages)).toEqual([
      "rds:DescribeDBInstances",
      "rds:DescribeDBClusters",
      "rds:DescribeDBSnapshots",
      "rds:DescribeDBSnapshots",
      "rds:DescribeDBSnapshotAttributes",
      "rds:DescribeDBSnapshotAttributes",
      "rds:DescribeDBSnapshotAttributes",
      "rds:DescribeDBClusterSnapshots",
      "rds:DescribeDBClusterSnapshotAttributes",
      "rds:DescribeExportTasks",
      "rds:DescribeDBEngineVersions",
      "rds:DescribeDBEngineVersions",
      "rds:DescribeDBMajorEngineVersions",
      "rds:DescribeDBMajorEngineVersions",
      "rds:DescribePendingMaintenanceActions",
    ]);
    expect(pages.filter((p) => p.source.api === "rds:DescribeDBSnapshots").map((p) => p.source.page)).toEqual([1, 2]);
    expect(pages.filter((p) => p.source.api === "rds:DescribeDBSnapshotAttributes").map((p) => p.source.page)).toEqual([
      1, 2, 3,
    ]);
    expect(bodyOf(pages, "rds:DescribeDBInstances").Marker).toBeUndefined();
    expect(pages[0]?.source.request).toEqual({ MaxRecords: 100 });
    expect(pages[2]?.source.request).toEqual({ SnapshotType: "manual", MaxRecords: 100 });
    expect(pages[4]?.source.request).toEqual({});

    // Owned manual snapshots only, drained by Marker.
    expect(rds.commandCalls(DescribeDBSnapshotsCommand).map((c) => c.args[0].input)).toEqual([
      { SnapshotType: "manual", MaxRecords: 100, Marker: undefined },
      { SnapshotType: "manual", MaxRecords: 100, Marker: "m2" },
    ]);
    expect(rds.commandCalls(DescribeDBClusterSnapshotsCommand)[0]?.args[0].input).toEqual({
      SnapshotType: "manual",
      MaxRecords: 100,
      Marker: undefined,
    });

    // Attribute pages carry the ARN the join keys on and the restore values as the API listed them.
    expect(bodyOf(pages, "rds:DescribeDBSnapshotAttributes", 1)).toEqual({
      DBSnapshotArn: snapshotArn(SNAPSHOT_PUBLIC),
      DBSnapshotAttributesResult: {
        DBSnapshotIdentifier: SNAPSHOT_PUBLIC,
        DBSnapshotAttributes: [{ AttributeName: "restore", AttributeValues: ["all"] }],
      },
    });
    expect(bodyOf(pages, "rds:DescribeDBSnapshotAttributes", 2)).toMatchObject({
      DBSnapshotArn: snapshotArn(SNAPSHOT_SHARED),
      DBSnapshotAttributesResult: { DBSnapshotAttributes: [{ AttributeValues: [SHARE_ACCOUNT] }] },
    });
    expect(bodyOf(pages, "rds:DescribeDBSnapshotAttributes", 3)).toMatchObject({
      DBSnapshotArn: snapshotArn(SNAPSHOT_PRIVATE),
      DBSnapshotAttributesResult: { DBSnapshotAttributes: [{ AttributeValues: [] }] },
    });
    expect(bodyOf(pages, "rds:DescribeDBClusterSnapshotAttributes")).toMatchObject({
      DBClusterSnapshotArn: clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED),
      DBClusterSnapshotAttributesResult: { DBClusterSnapshotAttributes: [{ AttributeValues: [SHARE_ACCOUNT] }] },
    });

    // Credential-shaped field removed at the boundary; the rest of the pending block survives.
    for (const api of ["rds:DescribeDBInstances", "rds:DescribeDBClusters"]) {
      expect(JSON.stringify(bodyOf(pages, api))).not.toContain("MasterUserPassword");
    }
    expect(bodyOf(pages, "rds:DescribeDBInstances")).toMatchObject({
      DBInstances: [{ PendingModifiedValues: { AllocatedStorage: 200 }, PubliclyAccessible: false }],
    });
    expect(bodyOf(pages, "rds:DescribeDBClusters")).toMatchObject({
      DBClusters: [{ PendingModifiedValues: { BackupRetentionPeriod: 14 } }],
    });
    // Dates arrive JSON-ready.
    expect(bodyOf(pages, "rds:DescribeExportTasks")).toMatchObject({
      ExportTasks: [{ TaskStartTime: "2026-09-01T03:00:00.000Z", Status: "COMPLETE" }],
    });

    // Control plane only: every command issued is one of the ten catalog reads.
    for (const call of rds.calls()) expect(CATALOG_COMMANDS.has(call.args[0].constructor)).toBe(true);
    expect(rds.calls()).toHaveLength(15);
  });

  it("an empty region is OK with zero items; a denied DescribeDBInstances is FAILED(AccessDenied) and reads nothing else", async () => {
    emptyMocks();
    const first = makeCtx({ region: HOME_REGION });
    const empty = await collectRds(first.ctx, { clients: offlineRdsClients() }, first.sink);
    expect(empty.receipt).toMatchObject({ status: "OK", pages: 6, items: 0, api_calls: 6 });
    expect(empty.counts).toEqual({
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
    });

    rds.reset();
    happyMocks();
    rds.on(DescribeDBInstancesCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["rds:DescribeDBInstances"],
      errors: [{ api: "rds:DescribeDBInstances", code: "AccessDeniedException", count: 1 }],
    });
    expect(pages).toHaveLength(0);
    expect(rds.calls()).toHaveLength(1);
  });

  it("a DescribeDBInstances the estate's SCP refuses is FAILED(AccessDenied) with the cause on the error and no action asked for", async () => {
    happyMocks();
    rds
      .on(DescribeDBInstancesCommand)
      .rejects(
        accessDenied(
          "AccessDeniedException",
          "with an explicit deny in a service control policy for rds:DescribeDBInstances",
        ),
      );
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      expected_actions_denied: [],
      errors: [{ api: "rds:DescribeDBInstances", code: "AccessDeniedException", count: 1, cause: "ScpDeny" }],
    });
    expect(pages).toHaveLength(0);
  });

  it("a denied attribute read is PARTIAL(AccessDenied) with the action named and the unread snapshots counted as pages skipped", async () => {
    happyMocks();
    rds.on(DescribeDBSnapshotAttributesCommand).rejects(accessDenied("AccessDenied"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      pages_skipped: 2,
      expected_actions_denied: ["rds:DescribeDBSnapshotAttributes"],
      errors: [{ api: "rds:DescribeDBSnapshotAttributes", code: "AccessDenied", count: 1 }],
    });
    expect(rds.commandCalls(DescribeDBSnapshotAttributesCommand)).toHaveLength(1);
    expect(r.counts).toMatchObject({ snapshots: 3, snapshot_attributes: 0, cluster_snapshot_attributes: 1 });
    // The other reads are unaffected.
    expect(apisOf(pages)).toContain("rds:DescribeDBClusterSnapshotAttributes");
    expect(apisOf(pages)).toContain("rds:DescribeExportTasks");
    expect(apisOf(pages)).not.toContain("rds:DescribeDBSnapshotAttributes");
  });

  it("a snapshot deleted between the listing and its attribute read is counted, the rest still read", async () => {
    happyMocks();
    rds
      .on(DescribeDBSnapshotAttributesCommand, { DBSnapshotIdentifier: SNAPSHOT_SHARED })
      .rejects(notFound("DBSnapshotNotFoundFault"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      errors: [{ api: "rds:DescribeDBSnapshotAttributes", code: "DBSnapshotNotFoundFault", count: 1 }],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.counts.snapshot_attributes).toBe(2);
    expect(
      pages
        .filter((p) => p.source.api === "rds:DescribeDBSnapshotAttributes")
        .map((p) => (p.body as { DBSnapshotArn: string }).DBSnapshotArn),
    ).toEqual([snapshotArn(SNAPSHOT_PUBLIC), snapshotArn(SNAPSHOT_PRIVATE)]);
  });

  it("persistent throttling in an attribute tail halts every later tail: the rest pages_skipped, the lists still run", async () => {
    happyMocks();
    rds.on(DescribeDBSnapshotAttributesCommand, { DBSnapshotIdentifier: SNAPSHOT_SHARED }).rejects(throttled());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      // The snapshot listed after the refused one, and the cluster snapshot's tail never asked.
      pages_skipped: 2,
      expected_actions_denied: [],
      errors: [{ api: "rds:DescribeDBSnapshotAttributes", code: "ThrottlingException", count: 3 }],
    });
    // The first snapshot's read, then three refused attempts on the second; nothing after.
    expect(rds.commandCalls(DescribeDBSnapshotAttributesCommand)).toHaveLength(4);
    expect(rds.commandCalls(DescribeDBClusterSnapshotAttributesCommand)).toHaveLength(0);
    expect(r.counts).toMatchObject({
      snapshots: 3,
      snapshot_attributes: 1,
      cluster_snapshots: 1,
      cluster_snapshot_attributes: 0,
      export_tasks: 1,
    });
    expect(apisOf(pages)).toContain("rds:DescribeDBClusterSnapshots");
    expect(apisOf(pages)).toContain("rds:DescribeExportTasks");
  });

  it("persistent throttling on a secondary read is PARTIAL(Throttled) with the bucket slowed; the rest is collected", async () => {
    happyMocks();
    rds.on(DescribeDBClustersCommand).rejects(throttled());
    const { ctx, sink, pages, clock } = makeCtx({ region: HOME_REGION });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toContainEqual({ api: "rds:DescribeDBClusters", code: "ThrottlingException", count: 3 });
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(ctx.limiters.bucket(`rds/${ACCOUNT}/${HOME_REGION}`).currentRate).toBe(0.625);
    expect(r.counts).toMatchObject({ clusters: 0, snapshots: 3, snapshot_attributes: 3, export_tasks: 1 });
    expect(apisOf(pages)).not.toContain("rds:DescribeDBClusters");
    expect(apisOf(pages)).toContain("rds:DescribeExportTasks");
  });

  it("stops with BudgetExhausted when the account's call budget runs out, counting the attribute reads it skipped", async () => {
    happyMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION, budget: { api_calls: new ApiCallBudget(4) } });
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "BudgetExhausted",
      next_token_exhausted: false,
      api_calls: 4,
      pages: 4,
      // Three attribute reads, the two engine-version reads, the two lifecycle reads and the maintenance listing.
      pages_skipped: 8,
    });
    expect(apisOf(pages)).toEqual([
      "rds:DescribeDBInstances",
      "rds:DescribeDBClusters",
      "rds:DescribeDBSnapshots",
      "rds:DescribeDBSnapshots",
    ]);
    expect(rds.commandCalls(DescribeDBSnapshotAttributesCommand)).toHaveLength(0);
  });

  it("stops before the first call when the scope deadline has passed: FAILED(BudgetExhausted), nothing issued", async () => {
    happyMocks();
    const { ctx, sink, clock } = makeCtx({ region: HOME_REGION, budget: { deadline_ms: 0 } });
    clock.advance(1);
    const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted", pages: 0, api_calls: 0 });
    expect(rds.calls()).toHaveLength(0);
  });
});

describe("scrubPendingPassword", () => {
  it("removes only the password from the pending block and leaves items without one untouched", () => {
    expect(scrubPendingPassword({ A: 1, PendingModifiedValues: { MasterUserPassword: "****", Iops: 3000 } })).toEqual({
      A: 1,
      PendingModifiedValues: { Iops: 3000 },
    });
    const plain = { A: 1 };
    expect(scrubPendingPassword(plain)).toBe(plain);
    expect(scrubPendingPassword({ PendingModifiedValues: null })).toEqual({ PendingModifiedValues: null });
  });
});
