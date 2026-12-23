import type { KeyedHash } from "../../model/primitives.js";
import { ABSENT_HASH } from "../../normalise/canonical.js";
import type { RuleCtx } from "../types.js";

// What an UpdateAssumeRolePolicy call changed in the role's trust: the principals the new document added and the ones
// it removed, read from the run's own diff of the role record (one keyed hash per principal leaf). A trust update that
// only removes principals narrows who may assume the role and is said as such, never as a possible back door.

const TRUST_DOCUMENT = "material.AssumeRolePolicyDocument.";
const PRINCIPAL_LEAF =
  /^material\.AssumeRolePolicyDocument\.Statement\[\d+\]\.Principal\.(?:(?:AWS|Federated|CanonicalUser)\[\d+\]\.h|Service\[\d+\]|Any)$/;

export interface TrustChange {
  readonly added: number;
  readonly removed: number;
}

function take(bag: Map<string, number>, key: string): boolean {
  const n = bag.get(key) ?? 0;
  if (n === 0) return false;
  bag.set(key, n - 1);
  return true;
}

/** The principals added and removed in the role's trust this run; null when the run holds no diff of the document. */
export function trustChange(ctx: RuleCtx, roleArnH: KeyedHash | string | undefined): TrustChange | null {
  if (roleArnH === undefined || ctx.run.bootstrap) return null;
  const role = ctx.snapshot.byKind("iam.role").find((r) => (r.material as { Arn_h?: unknown }).Arn_h === roleArnH);
  const change = role === undefined ? undefined : ctx.diff.byEid(role.eid);
  if (change === undefined || change.kind !== "CHANGED") return null;
  // A changed role record whose trust document did not change is no diff of the trust: nothing to count.
  if (!change.changed_paths.some((p) => p.path.startsWith(TRUST_DOCUMENT))) return null;
  const leaves = change.changed_paths.filter((p) => PRINCIPAL_LEAF.test(p.path));
  // A leaf that moved index carries the same value on both sides: counted as neither.
  const before = new Map<string, number>();
  for (const p of leaves) if (p.from_hash !== ABSENT_HASH) before.set(p.from_hash, (before.get(p.from_hash) ?? 0) + 1);
  let added = 0;
  for (const p of leaves) if (p.to_hash !== ABSENT_HASH && !take(before, p.to_hash)) added += 1;
  const removed = [...before.values()].reduce((n, k) => n + k, 0);
  return { added, removed };
}
