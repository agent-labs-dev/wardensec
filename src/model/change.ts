import { z } from "zod";
import { addIssue, Eid, FieldPath, Sha256Hex } from "./primitives.js";

// Finding lifecycle computed by the differ (4b, state table).
export const Lifecycle = z.enum(["NEW", "PERSISTING", "CHANGED", "RESOLVED", "UNOBSERVED", "REOPENED"]);
export type Lifecycle = z.infer<typeof Lifecycle>;

// Evidence-level change (diff semantics): NEW = eid absent from baseline; GONE = present before, absent now, collector
// OK now and passed; CHANGED = material ahash differs.
export const ChangeKind = z.enum(["NEW", "GONE", "CHANGED"]);
export type ChangeKind = z.infer<typeof ChangeKind>;

export const ChangedPath = z
  .strictObject({
    path: FieldPath,
    from_hash: Sha256Hex,
    to_hash: Sha256Hex,
  })
  .check((ctx) => {
    if (ctx.value.from_hash === ctx.value.to_hash) addIssue(ctx, ["to_hash"], "a changed path has different hashes");
  });
export type ChangedPath = z.infer<typeof ChangedPath>;

export const ChangeRecord = z
  .strictObject({
    eid: Eid,
    kind: ChangeKind,
    changed_paths: z.array(ChangedPath),
    // Every keyed hash moved because the fingerprint key rotated, not because content did.
    reason: z.literal("fingerprint_key_rotated").optional(),
  })
  .check((ctx) => {
    const c = ctx.value;
    if (c.kind === "CHANGED" && c.changed_paths.length === 0) {
      addIssue(ctx, ["changed_paths"], "CHANGED names at least one path");
    }
    if (c.kind !== "CHANGED" && c.changed_paths.length > 0) {
      addIssue(ctx, ["changed_paths"], `${c.kind} carries no changed paths`);
    }
    if (c.reason !== undefined && c.kind !== "CHANGED") {
      addIssue(ctx, ["reason"], "fingerprint_key_rotated applies to CHANGED only");
    }
  });
export type ChangeRecord = z.infer<typeof ChangeRecord>;

// A finding is CHANGED only when changed_paths ∩ evidence[].fields is non-empty. A cited field matches a changed path
// that equals it or lies beneath it; a last-used tick under `volatile` never matches.
export function citedFieldsChanged(changedPaths: readonly string[], citedFields: readonly string[]): boolean {
  return changedPaths.some((p) => citedFields.some((f) => p === f || p.startsWith(`${f}.`) || p.startsWith(`${f}[`)));
}
