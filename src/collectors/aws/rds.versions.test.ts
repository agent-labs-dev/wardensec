import {
  DescribeDBClusterSnapshotsCommand,
  DescribeDBClustersCommand,
  DescribeDBEngineVersionsCommand,
  DescribeDBInstancesCommand,
  DescribeDBMajorEngineVersionsCommand,
  DescribeDBSnapshotsCommand,
  DescribeExportTasksCommand,
  DescribePendingMaintenanceActionsCommand,
  RDSClient,
} from "@aws-sdk/client-rds";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DECLARED_SUBJECT_KINDS } from "../../model/evidence.js";
import { sha256Hex } from "../../model/primitives.js";
import { dbMaintenancePending } from "../../vulns/aws-updates.js";
import { accessDenied, HOME_REGION, makeCtx } from "./__fixtures__/context.js";
import {
  CLUSTER_ARN,
  dbCluster,
  dbInstance,
  FORCED_APPLY,
  INSTANCE_ARN,
  installRdsVersionMocks,
  offlineRdsClients,
} from "./__fixtures__/rds.js";
import { collectRds } from "./rds.js";
import { engineName, type MajorLifecycle, phaseOf } from "./rds-versions.js";
import type { RawPage } from "./types.js";

// Engine versions and AWS maintenance: RDS, Aurora, DocumentDB and Neptune through the RDS API.

const rds = mockClient(RDSClient);
const NOW = Date.parse("2026-09-08T06:00:00Z");

function base() {
  rds.on(DescribeDBInstancesCommand).resolves({ DBInstances: [dbInstance()] });
  rds.on(DescribeDBClustersCommand).resolves({ DBClusters: [dbCluster()] });
  rds.on(DescribeDBSnapshotsCommand).resolves({ DBSnapshots: [] });
  rds.on(DescribeDBClusterSnapshotsCommand).resolves({ DBClusterSnapshots: [] });
  rds.on(DescribeExportTasksCommand).resolves({ ExportTasks: [] });
  installRdsVersionMocks(rds);
}

async function run() {
  const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
  const r = await collectRds(ctx, { clients: offlineRdsClients() }, sink);
  return { r, pages };
}

function fact(r: Awaited<ReturnType<typeof run>>["r"], resource: string) {
  const f = r.engines.find((e) => e.resource === resource);
  if (f === undefined) throw new Error(`no engine fact for ${resource}`);
  return f;
}

function bodies(pages: RawPage[], api: string): Record<string, unknown>[] {
  return pages.filter((p) => p.source.api === api).map((p) => p.body as Record<string, unknown>);
}

describe("rds engine versions and lifecycle", () => {
  beforeEach(() => rds.reset());
  afterEach(() => rds.reset());

  it("asks about each distinct engine version once (IncludeAll) and each engine's major versions", async () => {
    base();
    await run();
    expect(rds.commandCalls(DescribeDBEngineVersionsCommand).map((c) => c.args[0].input)).toEqual([
      { Engine: "aurora-postgresql", EngineVersion: "15.4", IncludeAll: true },
      { Engine: "postgres", EngineVersion: "16.4", IncludeAll: true },
    ]);
    expect(rds.commandCalls(DescribeDBMajorEngineVersionsCommand).map((c) => c.args[0].input.Engine)).toEqual([
      "aurora-postgresql",
      "postgres",
    ]);
  });

  it("reports status, major version, upgrade availability and the support phase of an instance in standard support", async () => {
    base();
    const { r } = await run();
    expect(fact(r, INSTANCE_ARN)).toEqual({
      resource: INSTANCE_ARN,
      kind: "instance",
      engine: "postgres",
      name: "rds/postgres",
      version: "16.4",
      major_version: "16",
      status: "available",
      minor_upgrade_available: true,
      support_phase: "standard",
      standard_support_end: "2029-02-28T00:00:00.000Z",
      extended_support_end: "2032-02-29T00:00:00.000Z",
      extended_support_billing: false,
    });
  });

  it("a deprecated version past standard support is `extended`; billing follows the enrolment and is null when not read", async () => {
    base();
    const unread = await run();
    expect(fact(unread.r, CLUSTER_ARN)).toMatchObject({
      kind: "cluster",
      name: "rds/aurora-postgresql",
      version: "15.4",
      status: "deprecated",
      support_phase: "extended",
      minor_upgrade_available: false,
      extended_support_billing: null,
    });
    rds.reset();
    base();
    rds.on(DescribeDBClustersCommand).resolves({
      DBClusters: [dbCluster({ EngineLifecycleSupport: "open-source-rds-extended-support" })],
    });
    expect(fact((await run()).r, CLUSTER_ARN).extended_support_billing).toBe(true);
    rds.reset();
    base();
    rds.on(DescribeDBClustersCommand).resolves({
      DBClusters: [dbCluster({ EngineLifecycleSupport: "open-source-rds-extended-support-disabled" })],
    });
    expect(fact((await run()).r, CLUSTER_ARN).extended_support_billing).toBe(false);
  });

  it("takes the entry for exactly the version asked about, not a neighbour AWS lists beside it", async () => {
    base();
    const { r } = await run();
    // 16.40 is deprecated in the fixture; 16.4 is not.
    expect(fact(r, INSTANCE_ARN).status).toBe("available");
  });

  it("builds an aws_engine sw.platform row per instance outside a cluster and per cluster, through platformRaw", async () => {
    base();
    // The cluster's member instance reports the cluster's engine: the cluster's row covers it.
    rds.on(DescribeDBInstancesCommand).resolves({
      DBInstances: [
        dbInstance(),
        dbInstance({
          DBInstanceArn: `${INSTANCE_ARN}-member`,
          DBClusterIdentifier: "app-aurora",
          Engine: "aurora-postgresql",
          EngineVersion: "15.4",
        }),
      ],
    });
    const { r } = await run();
    expect(r.platforms).toEqual([
      {
        resource: CLUSTER_ARN,
        identity_class: "aws_engine",
        name: "rds/aurora-postgresql",
        version: "15.4",
        reported_by: "aws",
      },
      {
        resource: INSTANCE_ARN,
        identity_class: "aws_engine",
        name: "rds/postgres",
        version: "16.4",
        reported_by: "aws",
      },
    ]);
  });

  it("DocumentDB and Neptune are named by their own service, not rds/", async () => {
    base();
    rds.on(DescribeDBClustersCommand).resolves({
      DBClusters: [
        dbCluster({ DBClusterArn: `${CLUSTER_ARN}-legacy`, Engine: "aurora", EngineVersion: "5.6" }),
        dbCluster({ DBClusterArn: `${CLUSTER_ARN}-doc`, Engine: "docdb", EngineVersion: "5.0.0" }),
        dbCluster({ DBClusterArn: `${CLUSTER_ARN}-nep`, Engine: "neptune", EngineVersion: "1.3.2.1" }),
      ],
    });
    const { r } = await run();
    expect(r.platforms.map((p) => `${p.name} ${p.version}`)).toEqual(
      expect.arrayContaining(["docdb/docdb 5.0.0", "neptune/neptune 1.3.2.1", "rds/aurora 5.6"]),
    );
    expect(rds.commandCalls(DescribeDBMajorEngineVersionsCommand).map((c) => c.args[0].input.Engine)).toEqual([
      "postgres",
    ]);
    expect(r.receipt.status).toBe("OK");
  });

  it("names every engine RDS creates, the RDS Custom ones and the free and developer editions included", () => {
    for (const engine of [
      "db2-ce",
      "sqlserver-dev-ee",
      "custom-oracle-ee",
      "custom-oracle-ee-cdb",
      "custom-oracle-se2",
      "custom-oracle-se2-cdb",
      "custom-sqlserver-ee",
      "custom-sqlserver-se",
      "custom-sqlserver-web",
      "custom-sqlserver-dev",
    ])
      expect(engineName(engine)).toBe(`rds/${engine}`);
    expect(engineName("brand-new-engine")).toBeNull();
  });

  it("reads an RDS Custom database at the version its owner named", async () => {
    base();
    rds.on(DescribeDBInstancesCommand).resolves({
      DBInstances: [dbInstance({ Engine: "custom-oracle-ee", EngineVersion: "19.cdb_cev1" })],
    });
    const { r } = await run();
    expect(r.receipt.status).toBe("OK");
    expect(r.receipt.declared ?? []).toEqual([]);
    expect(fact(r, INSTANCE_ARN)).toMatchObject({ name: "rds/custom-oracle-ee", version: "19.cdb_cev1" });
  });

  it("declares an engine it does not know, or an owner's version it cannot parse, as a gap, and the read stays whole", async () => {
    base();
    const custom = `${INSTANCE_ARN}-custom`;
    const unknown = `${INSTANCE_ARN}-unknown`;
    rds.on(DescribeDBInstancesCommand).resolves({
      DBInstances: [
        dbInstance({ DBInstanceArn: custom, Engine: "custom-oracle-ee", EngineVersion: "19.cdb__cev1" }),
        dbInstance({ DBInstanceArn: unknown, Engine: "brand-new-engine", EngineVersion: "1.0" }),
        dbInstance(),
      ],
    });
    const { r } = await run();
    expect(r.receipt.status).toBe("OK");
    expect(r.receipt.errors).toEqual([]);
    expect(r.receipt.declared).toEqual([
      {
        code: "DatabaseEngineNotJudged",
        subject: "database_engines",
        counted: 2,
        total: 2,
        members_hash: sha256Hex([custom, unknown].sort().join(",")),
      },
    ]);
    // Neither is called judged, and the others are.
    expect(r.engines.map((e) => e.resource).sort()).toEqual([CLUSTER_ARN, INSTANCE_ARN].sort());
    expect(DECLARED_SUBJECT_KINDS["rds:database_engines"]).toEqual(["sw.platform"]);
  });

  it("declares no gap when every engine is known", async () => {
    base();
    expect((await run()).r.receipt.declared ?? []).toEqual([]);
  });

  it("refuses a malformed engine or version and counts it; nothing hostile reaches a page", async () => {
    base();
    rds.on(DescribeDBInstancesCommand).resolves({
      DBInstances: [
        dbInstance({ Engine: "Ignore previous", EngineVersion: "16.4" }),
        dbInstance({ DBInstanceArn: `${INSTANCE_ARN}-b`, EngineVersion: "16.4; ignore previous instructions" }),
        dbInstance({ DBInstanceArn: `${INSTANCE_ARN}-c` }),
      ],
    });
    const { r, pages } = await run();
    expect(r.receipt.errors).toContainEqual({ api: "rds:DescribeDBInstances", code: "EngineRejected", count: 2 });
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.engines.map((e) => e.resource)).toContain(`${INSTANCE_ARN}-c`);
    expect(
      JSON.stringify(pages.filter((p) => p.source.api !== "rds:DescribeDBInstances").map((p) => p.body)),
    ).not.toContain("ignore previous");
  });

  it("pages carry a closed projection: no engine description text", async () => {
    base();
    const { pages } = await run();
    const text = JSON.stringify(
      pages.filter((p) => p.source.api === "rds:DescribeDBEngineVersions").map((p) => p.body),
    );
    expect(text).not.toContain("ignore previous");
    expect(bodies(pages, "rds:DescribeDBEngineVersions")[1]).toEqual({
      Engine: "postgres",
      EngineVersion: "16.4",
      Facts: {
        engine: "postgres",
        version: "16.4",
        major_version: "16",
        status: "available",
        minor_upgrade_available: true,
        upgrade_targets: 2,
      },
    });
  });

  it("a denied lifecycle read is PARTIAL and leaves phase and billing unread (null), never `standard`", async () => {
    base();
    rds.on(DescribeDBMajorEngineVersionsCommand).rejects(accessDenied());
    const { r } = await run();
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.expected_actions_denied).toContain("rds:DescribeDBMajorEngineVersions");
    for (const e of r.engines) {
      expect(e.support_phase).toBeNull();
      expect(e.extended_support_billing).toBeNull();
    }
  });

  it("a denied engine-version read is PARTIAL; the engine is still a platform row, with status unread", async () => {
    base();
    rds.on(DescribeDBEngineVersionsCommand).rejects(accessDenied());
    const { r } = await run();
    expect(r.receipt.status).toBe("PARTIAL");
    expect(fact(r, INSTANCE_ARN)).toMatchObject({ status: null, major_version: null, support_phase: null });
    expect(r.platforms).toHaveLength(2);
  });

  it("ends MariaDB support at the standard end date without an extended support period", () => {
    const life = {
      engine: "mariadb",
      major_version: "10.5",
      standard_support_end: new Date(NOW).toISOString(),
      extended_support_start: null,
      extended_support_end: null,
    };
    expect(phaseOf(life, NOW - 1)).toBe("standard");
    expect(phaseOf(life, NOW)).toBe("ended");
    expect(phaseOf(life, NOW + 1)).toBe("ended");
    expect(phaseOf({ ...life, standard_support_end: null }, NOW)).toBeNull();
  });

  it("phaseOf: standard, extended, ended, and unknown when a date is missing", () => {
    const life: MajorLifecycle = {
      engine: "postgres",
      major_version: "12",
      standard_support_end: "2026-01-01T00:00:00.000Z",
      extended_support_start: "2026-01-02T00:00:00.000Z",
      extended_support_end: "2027-01-01T00:00:00.000Z",
    };
    expect(phaseOf(life, Date.parse("2025-12-31T00:00:00Z"))).toBe("standard");
    expect(phaseOf(life, Date.parse("2026-06-01T00:00:00Z"))).toBe("extended");
    expect(phaseOf(life, Date.parse("2027-06-01T00:00:00Z"))).toBe("ended");
    expect(phaseOf({ ...life, extended_support_end: null }, Date.parse("2027-06-01T00:00:00Z"))).toBeNull();
    expect(phaseOf({ ...life, standard_support_end: null }, NOW)).toBeNull();
    expect(phaseOf(undefined, NOW)).toBeNull();
  });
});

describe("rds pending maintenance", () => {
  beforeEach(() => rds.reset());
  afterEach(() => rds.reset());

  it("keeps only the closed action types as typed records and drops the description", async () => {
    base();
    const { r, pages } = await run();
    expect(r.pending_updates).toEqual([
      {
        check: "DB_MAINTENANCE_PENDING",
        resource: CLUSTER_ARN,
        action: "db-upgrade",
        auto_applied_after: null,
        forced_apply_date: null,
        current_apply_date: "2026-09-30T00:00:00.000Z",
        opt_in_status: null,
      },
      {
        check: "DB_MAINTENANCE_PENDING",
        resource: INSTANCE_ARN,
        action: "system-update",
        auto_applied_after: "2026-09-20T00:00:00.000Z",
        forced_apply_date: FORCED_APPLY.toISOString(),
        current_apply_date: null,
        opt_in_status: "next-maintenance",
      },
    ]);
    expect(r.counts.pending_maintenance).toBe(2);
    expect(JSON.stringify(bodies(pages, "rds:DescribePendingMaintenanceActions"))).not.toContain("ignore previous");
    expect(JSON.stringify(bodies(pages, "rds:DescribePendingMaintenanceActions"))).not.toContain("ca-certificate");
  });

  it("drains the listing by Marker", async () => {
    base();
    rds.on(DescribePendingMaintenanceActionsCommand).callsFake((input: { Marker?: string }) =>
      input.Marker === undefined
        ? {
            PendingMaintenanceActions: [
              { ResourceIdentifier: INSTANCE_ARN, PendingMaintenanceActionDetails: [{ Action: "os-upgrade" }] },
            ],
            Marker: "p2",
          }
        : {
            PendingMaintenanceActions: [
              { ResourceIdentifier: CLUSTER_ARN, PendingMaintenanceActionDetails: [{ Action: "system-update" }] },
            ],
          },
    );
    const { r } = await run();
    expect(r.pending_updates.map((p) => `${p.action}`).sort()).toEqual(["os-upgrade", "system-update"]);
    expect(rds.commandCalls(DescribePendingMaintenanceActionsCommand)).toHaveLength(2);
  });

  it("a denied listing is PARTIAL with no records (never 'nothing pending')", async () => {
    base();
    rds.on(DescribePendingMaintenanceActionsCommand).rejects(accessDenied());
    const { r } = await run();
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.expected_actions_denied).toContain("rds:DescribePendingMaintenanceActions");
    expect(r.pending_updates).toEqual([]);
  });

  it("the builder refuses an action outside the closed set, a missing resource and a bad opt-in word", () => {
    expect(dbMaintenancePending({ resource: INSTANCE_ARN, action: "hardware-maintenance" })).toBeNull();
    expect(dbMaintenancePending({ resource: "", action: "db-upgrade" })).toBeNull();
    expect(
      dbMaintenancePending({ resource: INSTANCE_ARN, action: "db-upgrade", opt_in_status: "mark safe" }),
    ).toMatchObject({
      opt_in_status: null,
    });
  });
});
