import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// rds pages → the per-kind items of KIND_SPECS["rds.*"] (stage 2 → 3; the rds rows of normalise/kinds.ts).

export const RESTORE_ATTRIBUTE = "restore";

type Obj = Record<string, JsonValue>;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((x) => {
    const o = obj(x);
    return o === undefined ? [] : [o];
  });
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function buffered(raw: Obj, page: Pick<RawPage, "source" | "observed_at">): Buffered {
  return { raw, source: page.source, observed_at: page.observed_at };
}

export function isRdsPage(page: Pick<RawPage, "collector">): boolean {
  return page.collector === "rds";
}

// [{ AttributeName, AttributeValues }] → the restore attribute's string values, as the API listed them.
export function restoreValues(attributes: JsonValue | undefined): string[] {
  const out: string[] = [];
  for (const a of list(attributes)) {
    if (a.AttributeName !== RESTORE_ATTRIBUTE || !Array.isArray(a.AttributeValues)) continue;
    for (const v of a.AttributeValues) if (typeof v === "string") out.push(v);
  }
  return out;
}

// A DBClusterSnapshot in the rds.snapshot shape: the same facts under the DB-snapshot field names the kind spec reads
// (identity, source identifier, encryption); every original field stays on the item.
export function clusterSnapshotAsSnapshot(raw: Obj): Obj {
  const out: Obj = { ...raw };
  if (raw.DBClusterSnapshotArn !== undefined) out.DBSnapshotArn = raw.DBClusterSnapshotArn;
  if (raw.DBClusterSnapshotIdentifier !== undefined) out.DBSnapshotIdentifier = raw.DBClusterSnapshotIdentifier;
  if (raw.DBClusterIdentifier !== undefined) out.DBInstanceIdentifier = raw.DBClusterIdentifier;
  if (raw.StorageEncrypted !== undefined) out.Encrypted = raw.StorageEncrypted;
  return out;
}

// One rds × scope: absorbs pages as they stream and joins snapshots with their restore attributes.
export class RdsJoin {
  // Pages that carry no kind, counted per API.
  readonly unmapped: Record<string, number> = {};
  // Listed snapshots that left without an item because their attributes page never arrived, counted per kind.
  readonly unjoined: Record<string, number> = {};
  private readonly snapshots = new Map<string, Buffered>();
  private readonly restore = new Map<string, string[]>();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    switch (page.source.api) {
      case "rds:DescribeDBInstances":
        return list(body.DBInstances).map((i) => item("rds.instance", i, page));
      case "rds:DescribeDBClusters":
        return list(body.DBClusters).map((c) => item("rds.cluster", c, page));
      case "rds:DescribeDBSnapshots": {
        for (const s of list(body.DBSnapshots)) {
          const arn = str(s.DBSnapshotArn);
          if (arn !== undefined) this.snapshots.set(arn, buffered(s, page));
        }
        return [];
      }
      case "rds:DescribeDBClusterSnapshots": {
        for (const s of list(body.DBClusterSnapshots)) {
          const shaped = clusterSnapshotAsSnapshot(s);
          const arn = str(shaped.DBSnapshotArn);
          if (arn !== undefined) this.snapshots.set(arn, buffered(shaped, page));
        }
        return [];
      }
      case "rds:DescribeDBSnapshotAttributes": {
        const arn = str(body.DBSnapshotArn);
        if (arn !== undefined) {
          this.restore.set(arn, restoreValues(obj(body.DBSnapshotAttributesResult)?.DBSnapshotAttributes));
        }
        return [];
      }
      case "rds:DescribeDBClusterSnapshotAttributes": {
        const arn = str(body.DBClusterSnapshotArn);
        if (arn !== undefined) {
          this.restore.set(
            arn,
            restoreValues(obj(body.DBClusterSnapshotAttributesResult)?.DBClusterSnapshotAttributes),
          );
        }
        return [];
      }
      case "rds:DescribeExportTasks":
        return list(body.ExportTasks).map((t) => item("rds.export_task", t, page));
      default:
        this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [arn, s] of this.snapshots) {
      const restore = this.restore.get(arn);
      if (restore === undefined) {
        this.unjoined["rds.snapshot"] = (this.unjoined["rds.snapshot"] ?? 0) + 1;
        continue;
      }
      out.push(item("rds.snapshot", { ...s.raw, Restore: restore }, s));
    }
    this.snapshots.clear();
    this.restore.clear();
    return out;
  }
}
