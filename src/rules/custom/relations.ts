import type { EvidenceKind, EvidenceRecord } from "../../model/evidence.js";
import { type FieldDef, type FieldTable, fieldOf } from "./fields.js";
import { recordView, type Val } from "./read.js";

// The declared relations a WDC1 asset rule may join through, at most one per rule.

export interface RelationDef {
  readonly id: string;
  readonly from: EvidenceKind;
  readonly from_field: string;
  readonly to: EvidenceKind;
  readonly to_field: string;
  readonly words: string;
}

export const RELATIONS: readonly RelationDef[] = [
  {
    id: "instance_role",
    from: "ec2.instance",
    from_field: "IamInstanceProfile.Arn",
    to: "iam.role",
    to_field: "InstanceProfileList[].Arn",
    words: "the role of the instance's instance profile",
  },
  {
    id: "access_key_user",
    from: "iam.access_key",
    from_field: "UserId",
    to: "iam.user",
    to_field: "id",
    words: "the user the access key belongs to",
  },
  {
    id: "bucket_kms_key",
    from: "s3.bucket",
    from_field: "Encryption.Rules[].ApplyServerSideEncryptionByDefault.KMSMasterKeyID",
    to: "kms.key",
    to_field: "Arn",
    words: "the KMS key the bucket encrypts with by default",
  },
  {
    id: "security_group_instances",
    from: "ec2.security_group",
    from_field: "GroupId",
    to: "ec2.instance",
    to_field: "SecurityGroups[].GroupId",
    words: "the instances using the security group",
  },
];

export function relationOf(id: string): RelationDef | undefined {
  return RELATIONS.find((r) => r.id === id);
}

// The keyed identifiers a ref field holds; plain (AWS-owned) values never join.
export function keysOf(values: readonly Val[] | undefined): string[] {
  const out: string[] = [];
  for (const v of values ?? []) if (typeof v === "object") out.push(v.h);
  return [...new Set(out)];
}

export interface RelationIndex {
  readonly relation: RelationDef;
  // source record eid → the target records it reaches, deduplicated, in snapshot order.
  targets(rec: EvidenceRecord): readonly EvidenceRecord[];
  // Σ over source records of their target count: what the cost estimate charges for the join's predicate.
  readonly edges: number;
}

/** The relation's index over one snapshot: every target keyed by its to_field, every source resolved once. */
export function buildRelationIndex(
  relation: RelationDef,
  table: FieldTable,
  byKind: (kind: EvidenceKind) => readonly EvidenceRecord[],
  now: string,
): RelationIndex {
  const fromField = fieldOf(table, relation.from, relation.from_field) as FieldDef;
  const toField = fieldOf(table, relation.to, relation.to_field) as FieldDef;
  const byKey = new Map<string, EvidenceRecord[]>();
  for (const t of byKind(relation.to)) {
    for (const k of keysOf(recordView(t, now).values(toField))) {
      const list = byKey.get(k);
      if (list === undefined) byKey.set(k, [t]);
      else list.push(t);
    }
  }
  const resolved = new Map<string, readonly EvidenceRecord[]>();
  let edges = 0;
  for (const s of byKind(relation.from)) {
    const seen = new Set<string>();
    const out: EvidenceRecord[] = [];
    for (const k of keysOf(recordView(s, now).values(fromField))) {
      for (const t of byKey.get(k) ?? []) {
        if (seen.has(t.eid)) continue;
        seen.add(t.eid);
        out.push(t);
      }
    }
    resolved.set(s.eid, out);
    edges += out.length;
  }
  return { relation, edges, targets: (rec) => resolved.get(rec.eid) ?? [] };
}
