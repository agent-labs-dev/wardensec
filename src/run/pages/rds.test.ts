import { describe, expect, it } from "vitest";
import {
  CLUSTER_RESOURCE_ID,
  CLUSTER_SNAPSHOT_SHARED,
  clusterSnapshotArn,
  dbCluster,
  dbClusterSnapshot,
  dbInstance,
  dbSnapshot,
  EXPORT_TASK_ID,
  exportTask,
  INSTANCE_RESOURCE_ID,
  restoreAttributes,
  SHARE_ACCOUNT,
  SNAPSHOT_PRIVATE,
  SNAPSHOT_PUBLIC,
  SNAPSHOT_SHARED,
  snapshotArn,
} from "../../collectors/aws/__fixtures__/rds.js";
import { jsonReady } from "../../collectors/aws/json.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { type JsonValue, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import type { KindItem } from "../pages.js";
import { clusterSnapshotAsSnapshot, isRdsPage, RdsJoin, restoreValues } from "./rds.js";

const ACCOUNT = "123456789012";
const REGION = "eu-west-1";
const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const AT = "2026-09-08T06:00:00.000Z";
const SHA = sha256Hex("page");

function page(api: string, body: unknown, p = 1): RawPage {
  return {
    collector: "rds",
    source: { api, account: ACCOUNT, region: REGION, page: p, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body: jsonReady(body),
  };
}

function attributesPage(arn: string, values: string[]): RawPage {
  return page("rds:DescribeDBSnapshotAttributes", {
    DBSnapshotArn: arn,
    DBSnapshotAttributesResult: { DBSnapshotIdentifier: "x", DBSnapshotAttributes: restoreAttributes(values) },
  });
}

// The scope's pages as the collector streams them, joined; snapshots keyed by ARN for the assertions.
function joinedEstate(): { join: RdsJoin; immediate: KindItem[]; snapshots: Map<string, KindItem> } {
  const join = new RdsJoin();
  const immediate: KindItem[] = [
    ...join.absorb(page("rds:DescribeDBInstances", { DBInstances: [dbInstance()] })),
    ...join.absorb(page("rds:DescribeDBClusters", { DBClusters: [dbCluster()] })),
    ...join.absorb(
      page("rds:DescribeDBSnapshots", { DBSnapshots: [dbSnapshot(SNAPSHOT_PUBLIC), dbSnapshot(SNAPSHOT_SHARED)] }),
    ),
    ...join.absorb(page("rds:DescribeDBSnapshots", { DBSnapshots: [dbSnapshot(SNAPSHOT_PRIVATE)] }, 2)),
    ...join.absorb(attributesPage(snapshotArn(SNAPSHOT_PUBLIC), ["all"])),
    ...join.absorb(attributesPage(snapshotArn(SNAPSHOT_SHARED), [SHARE_ACCOUNT])),
    ...join.absorb(attributesPage(snapshotArn(SNAPSHOT_PRIVATE), [])),
    ...join.absorb(
      page("rds:DescribeDBClusterSnapshots", { DBClusterSnapshots: [dbClusterSnapshot(CLUSTER_SNAPSHOT_SHARED)] }),
    ),
    ...join.absorb(
      page("rds:DescribeDBClusterSnapshotAttributes", {
        DBClusterSnapshotArn: clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED),
        DBClusterSnapshotAttributesResult: {
          DBClusterSnapshotIdentifier: CLUSTER_SNAPSHOT_SHARED,
          DBClusterSnapshotAttributes: restoreAttributes([SHARE_ACCOUNT]),
        },
      }),
    ),
    ...join.absorb(page("rds:DescribeExportTasks", { ExportTasks: [exportTask()] })),
  ];
  const snapshots = new Map<string, KindItem>();
  for (const s of join.finish()) snapshots.set(String(s.raw.DBSnapshotArn), s);
  return { join, immediate, snapshots };
}

function ctxFor(item: KindItem): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: item.source.account,
    region: item.source.region,
    observed_at: item.observed_at,
    source: {
      api: item.source.api,
      page: item.source.page,
      response_sha256: item.source.response_sha256,
      request: item.source.request,
    },
    keyed: keyedHasher(),
    handles: new HandleTable({ rng: seededRng(5) }),
  };
}

function normalised(item: KindItem) {
  const r = normaliseEvidence(item.kind, item.raw, ctxFor(item));
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  return r.record;
}

function snapshotOf(snapshots: Map<string, KindItem>, arn: string): KindItem {
  const found = snapshots.get(arn);
  if (found === undefined) throw new Error(`no joined snapshot for ${arn}`);
  return found;
}

describe("RdsJoin", () => {
  it("instances, clusters and export tasks leave at once; snapshots leave at finish with Restore merged by ARN", () => {
    const { join, immediate, snapshots } = joinedEstate();
    expect(immediate.map((i) => i.kind)).toEqual(["rds.instance", "rds.cluster", "rds.export_task"]);
    expect(immediate[0]?.raw).toMatchObject({ DbiResourceId: INSTANCE_RESOURCE_ID, PubliclyAccessible: false });
    expect(immediate[1]?.raw).toMatchObject({ DbClusterResourceId: CLUSTER_RESOURCE_ID });
    expect(immediate[2]?.raw).toMatchObject({ ExportTaskIdentifier: EXPORT_TASK_ID, Status: "COMPLETE" });

    expect([...snapshots.keys()]).toEqual([
      snapshotArn(SNAPSHOT_PUBLIC),
      snapshotArn(SNAPSHOT_SHARED),
      snapshotArn(SNAPSHOT_PRIVATE),
      clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED),
    ]);
    for (const s of snapshots.values()) expect(s.kind).toBe("rds.snapshot");
    expect(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PUBLIC)).raw).toMatchObject({
      DBSnapshotIdentifier: SNAPSHOT_PUBLIC,
      SnapshotType: "manual",
      Restore: ["all"],
    });
    expect(snapshotOf(snapshots, snapshotArn(SNAPSHOT_SHARED)).raw.Restore).toEqual([SHARE_ACCOUNT]);
    // Attributes read, nobody authorised: positively empty.
    expect(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PRIVATE)).raw.Restore).toEqual([]);
    // The second listing page's snapshot keeps its own page as provenance.
    expect(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PRIVATE)).source.page).toBe(2);
    expect(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PUBLIC)).source.api).toBe("rds:DescribeDBSnapshots");

    // A cluster snapshot takes the DB-snapshot field names; the original fields and the API stay with it.
    const cluster = snapshotOf(snapshots, clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED));
    expect(cluster.source.api).toBe("rds:DescribeDBClusterSnapshots");
    expect(cluster.raw).toMatchObject({
      DBSnapshotArn: clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED),
      DBClusterSnapshotArn: clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED),
      DBSnapshotIdentifier: CLUSTER_SNAPSHOT_SHARED,
      DBInstanceIdentifier: "app-aurora",
      DBClusterIdentifier: "app-aurora",
      Encrypted: true,
      StorageEncrypted: true,
      Restore: [SHARE_ACCOUNT],
    });

    expect(join.unmapped).toEqual({});
    // A second finish is empty: the joined items left exactly once.
    expect(join.finish()).toEqual([]);
  });

  it("a snapshot whose attributes never arrived is withheld and counted; unknown APIs are counted, not dropped silently", () => {
    const join = new RdsJoin();
    join.absorb(page("rds:DescribeDBSnapshots", { DBSnapshots: [dbSnapshot(SNAPSHOT_PRIVATE)] }));
    join.absorb(page("rds:DescribeDBLogFiles", { DescribeDBLogFiles: [] }));
    expect(join.absorb(page("rds:DescribeDBSnapshots", null))).toEqual([]);
    // Same policy as the ec2 arm: no item without its permission list, so a rule never reads absence as "not shared".
    expect(join.finish()).toEqual([]);
    expect(join.unjoined).toEqual({ "rds.snapshot": 1 });
    expect(join.unmapped).toEqual({ "rds:DescribeDBLogFiles": 1 });
    expect(isRdsPage({ collector: "rds" })).toBe(true);
    expect(isRdsPage({ collector: "ec2" })).toBe(false);
  });

  it("restoreValues reads the restore attribute only, strings only; clusterSnapshotAsSnapshot maps what it finds", () => {
    const attrs: JsonValue = [
      { AttributeName: "other", AttributeValues: ["x"] },
      { AttributeName: "restore", AttributeValues: ["all", 7, null, SHARE_ACCOUNT] },
      { AttributeName: "restore" },
    ];
    expect(restoreValues(attrs)).toEqual(["all", SHARE_ACCOUNT]);
    expect(restoreValues(undefined)).toEqual([]);
    expect(restoreValues("restore")).toEqual([]);
    expect(clusterSnapshotAsSnapshot({ Engine: "aurora" })).toEqual({ Engine: "aurora" });
    expect(clusterSnapshotAsSnapshot({ DBClusterSnapshotArn: "arn:x", StorageEncrypted: false })).toEqual({
      DBClusterSnapshotArn: "arn:x",
      DBSnapshotArn: "arn:x",
      StorageEncrypted: false,
      Encrypted: false,
    });
  });
});

describe("joined rds items against KIND_SPECS", () => {
  it("rds.snapshot: 'all' and account ids stay literal in material.Restore; anything else becomes a hash and a handle", () => {
    const { snapshots } = joinedEstate();
    const pub = normalised(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PUBLIC)));
    expect(pub.kind).toBe("rds.snapshot");
    expect(pub.resource.type).toBe("AWS::RDS::DBSnapshot");
    expect(pub.material).toMatchObject({ Restore: ["all"], SnapshotType: "manual", Encrypted: true });
    expect(pub.material.DBSnapshotArn_h).toMatch(/^[0-9a-f]{32}$/);
    expect(pub.untrusted["material.DBSnapshotIdentifier"]).toMatch(/^STR#/);
    expect(pub.untrusted["material.DBInstanceIdentifier"]).toMatch(/^STR#/);

    const shared = normalised(snapshotOf(snapshots, snapshotArn(SNAPSHOT_SHARED)));
    expect(shared.material.Restore).toEqual([SHARE_ACCOUNT]);

    // Positively unshared and never-read normalise alike (no Restore); the receipt is what separates them.
    const priv = normalised(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PRIVATE)));
    expect(priv.material).not.toHaveProperty("Restore");

    const odd = snapshotOf(snapshots, snapshotArn(SNAPSHOT_SHARED));
    const malformed = normalised({ ...odd, raw: { ...odd.raw, Restore: ["all", "not-an-account"] } });
    expect(malformed.material.Restore).toEqual(["all"]);
    expect(malformed.material.Restore_h).toEqual([expect.stringMatching(/^[0-9a-f]{32}$/)]);
    expect(malformed.untrusted["material.Restore[1]"]).toMatch(/^STR#/);
  });

  it("a cluster snapshot normalises as rds.snapshot under its own identity, with the cluster as the source handle", () => {
    const { snapshots } = joinedEstate();
    const cluster = normalised(snapshotOf(snapshots, clusterSnapshotArn(CLUSTER_SNAPSHOT_SHARED)));
    const pub = normalised(snapshotOf(snapshots, snapshotArn(SNAPSHOT_PUBLIC)));
    expect(cluster.kind).toBe("rds.snapshot");
    expect(cluster.eid).not.toBe(pub.eid);
    expect(cluster.source.api).toBe("rds:DescribeDBClusterSnapshots");
    expect(cluster.material).toMatchObject({ Restore: [SHARE_ACCOUNT], Encrypted: true, Engine: "aurora-postgresql" });
    expect(cluster.material.DBSnapshotArn_h).toMatch(/^[0-9a-f]{32}$/);
    expect(cluster.untrusted["material.DBInstanceIdentifier"]).toMatch(/^STR#/);
  });

  it("rds.instance, rds.cluster and rds.export_task normalise from the page they arrived on", () => {
    const { immediate } = joinedEstate();
    const [instance, cluster, task] = immediate.map(normalised);
    expect(instance?.kind).toBe("rds.instance");
    expect(instance?.resource.type).toBe("AWS::RDS::DBInstance");
    expect(instance?.material).toMatchObject({
      PubliclyAccessible: false,
      StorageEncrypted: true,
      Engine: "postgres",
      MultiAZ: true,
      BackupRetentionPeriod: 7,
    });
    expect(instance?.material.DBInstanceArn_h).toMatch(/^[0-9a-f]{32}$/);
    expect(instance?.volatile.LatestRestorableTime).toBe("2026-09-08T05:55:00.000Z");
    expect(instance?.untrusted["material.MasterUsername"]).toMatch(/^STR#/);
    expect(JSON.stringify(instance)).not.toContain("app_admin");

    expect(cluster?.kind).toBe("rds.cluster");
    expect(cluster?.material).toMatchObject({ EngineMode: "provisioned", DeletionProtection: true });
    expect(cluster?.volatile.EarliestRestorableTime).toBe("2026-09-01T05:55:00.000Z");

    expect(task?.kind).toBe("rds.export_task");
    expect(task?.resource.type).toBe("AWS::RDS::ExportTask");
    expect(task?.material).toMatchObject({ Status: "COMPLETE", SourceType: "SNAPSHOT", ExportOnly: ["app.public"] });
    expect(task?.material.S3Bucket_h).toMatch(/^[0-9a-f]{32}$/);
    expect(task?.material.IamRoleArn_h).toMatch(/^[0-9a-f]{32}$/);
    expect(task?.volatile).toEqual({ PercentProgress: 100, TotalExtractedDataInGB: 12 });
    expect(task?.untrusted["material.S3Prefix"]).toMatch(/^STR#/);
  });
});
