import type { Jewel } from "../graph/search.js";
import { type GraphNode, nodeIdOf } from "../graph/types.js";
import type { AssetClass, EvidenceRecord } from "../model/index.js";
import type { KeyedHasher } from "../normalise/handles.js";

// The crown jewels the attack graph is searched toward, from what the estate already marks. Pure over the run's records;
// a jewel is a node the AWS edges build (a bucket or key resource), so a path to it can be found. Principals that hold
// administrator are not jewels here: the ranking already counts them as the power a workload holds (vulns-reach.ts).
//   self          the install's own state bucket and the key that seals it;
//   code_default  signing keys and audit logs by the classes code derives;
//   keeper        stores the signed policy classes as data (`assets.classes`: a tag or ARN rule), and the key that
//                 encrypts any jewel store.
// A tag alone never makes one: only the class the policy gave the record does.

/** At most this many: past it the weaker bases give way, so the search keeps its per-jewel share. */
export const JEWELS_MAX = 200;

/** The classes that make a bucket or key a jewel, and the basis each gives. */
const CLASS_BASIS: Readonly<Partial<Record<AssetClass, Jewel["basis"]>>> = {
  audit_log: "code_default",
  signing_key: "code_default",
  prod_db: "keeper",
  sensitive_origin: "keeper",
};
const BASIS_ORDER: Readonly<Record<Jewel["basis"], number>> = { self: 0, code_default: 1, keeper: 2 };

export interface JewelInput {
  evidence: readonly EvidenceRecord[];
  keyed: KeyedHasher;
  /** The bucket the install keeps its state in. */
  stateBucket: string;
}

// Every key reference a bucket's default encryption names: an ARN, a key id or an alias, each as the keyed hash of the text.
function sealingKeys(bucket: EvidenceRecord): string[] {
  const rules = (bucket.material.Encryption as { Rules?: unknown } | undefined)?.Rules;
  if (!Array.isArray(rules)) return [];
  return rules.flatMap((r) => {
    const by = (r as { ApplyServerSideEncryptionByDefault?: { KMSMasterKeyID_h?: unknown } } | null)
      ?.ApplyServerSideEncryptionByDefault;
    return typeof by?.KMSMasterKeyID_h === "string" ? [by.KMSMasterKeyID_h] : [];
  });
}

export function graphJewelsOf(i: JewelInput): Jewel[] {
  const found = new Map<GraphNode["node"], Jewel>();
  const add = (node: GraphNode["node"], j: Omit<Jewel, "node">): void => {
    const have = found.get(node);
    if (have === undefined || BASIS_ORDER[j.basis] < BASIS_ORDER[have.basis]) found.set(node, { node, ...j });
  };
  const resource = (r: EvidenceRecord) => nodeIdOf("resource", r.resource.stable_id_h);
  const state = i.keyed(i.stateBucket);
  const keys = new Map<string, EvidenceRecord>();
  for (const r of i.evidence) {
    if (r.kind !== "kms.key") continue;
    keys.set(r.resource.stable_id_h, r);
    const arn = r.material.Arn_h;
    if (typeof arn === "string") keys.set(arn, r);
  }
  // A jewel store's key is a jewel of the store's class and basis.
  const guard = (store: EvidenceRecord, asset_class: AssetClass, basis: Jewel["basis"]): void => {
    for (const ref of sealingKeys(store)) {
      const key = keys.get(ref);
      if (key !== undefined) add(resource(key), { type: "kms_key", basis, asset_class });
    }
  };

  for (const r of i.evidence) {
    if (r.kind === "s3.bucket") {
      if (r.resource.stable_id_h === state) {
        add(resource(r), { type: "s3_bucket", basis: "self", asset_class: "audit_log" });
        guard(r, "audit_log", "self");
        continue;
      }
      const basis = CLASS_BASIS[r.asset_class];
      if (basis === undefined) continue;
      add(resource(r), { type: "s3_bucket", basis, asset_class: r.asset_class });
      guard(r, r.asset_class, basis);
    } else if (r.kind === "kms.key") {
      const basis = CLASS_BASIS[r.asset_class];
      if (basis !== undefined) add(resource(r), { type: "kms_key", basis, asset_class: r.asset_class });
    }
  }
  return [...found.values()]
    .sort((a, b) => BASIS_ORDER[a.basis] - BASIS_ORDER[b.basis] || (a.node < b.node ? -1 : a.node > b.node ? 1 : 0))
    .slice(0, JEWELS_MAX);
}
