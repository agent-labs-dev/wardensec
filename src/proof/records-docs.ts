import { z } from "zod";
import { checkRun } from "./names.js";
import { refusePublish } from "./reach.js";
import type { AnalysisRec } from "./types.js";

// The documents the run's own machinery leaves in the hub's proof records bucket, and where: the executor's call log,
// the analysis rows the reach step asked IAM's simulator, and the run's union inventory. record.ts reads them (a source
// that does not parse stops the build); the writers use the same schemas, so a document the run writes is one the
// record reads. Nothing here touches S3: the runner holds no S3 SDK, and these are only shapes and keys.

/** Where the run's own machinery writes in the hub's proof records bucket (beside the arena template, arena.ts). */
export const recordKeys = Object.freeze({
  calls: (run: string): string => `proof/${checkRun(run)}/calls/`,
  analysis: (run: string): string => `proof/${checkRun(run)}/analysis.json`,
  inventory: (run: string): string => `proof/${checkRun(run)}/inventory.json`,
});

const Nullable = z.string().min(1).nullable();
export const CallLogLine = z.strictObject({
  at: z.string().min(1),
  scenario: z.string().min(1),
  step: Nullable,
  foothold: z.enum(["F1", "F2", "F3", "F4"]),
  caller_arn: z.string().min(1),
  source_identity: Nullable,
  op: z.string().min(1),
  mutating: z.boolean(),
  account: z.string().regex(/^\d{12}$/),
  region: z.string().min(1),
  status: z.enum(["ok", "denied", "error"]),
  error_code: Nullable,
  error_message: z.string().nullable(),
  request_id: Nullable,
  event_tid: Nullable,
  event_time: Nullable,
  audit_id: Nullable,
  resources: z.array(z.string().min(1)),
  refused_by: Nullable,
  params_redacted: z.unknown(),
  fields_redacted: z.number().int().min(0),
  credentials_redacted: z.number().int().min(0),
});

export const AnalysisDoc = z.strictObject({
  kind: z.literal("proof_analysis"),
  v: z.literal(1),
  run: z.string(),
  rows: z.array(
    z.strictObject({
      scenario: z.string().min(1),
      step: Nullable,
      action: z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9*]+$/),
      resource: z.string().min(1),
      decision: z.enum(["allowed", "explicitDeny", "implicitDeny"]),
      data_class: Nullable,
    }),
  ),
});

export const InventoryDoc = z.strictObject({
  kind: z.literal("proof_inventory"),
  v: z.literal(1),
  run: z.string(),
  /** The meter's union (runner/meter.ts inventory): every tagged resource and every one a create row made. */
  items: z.array(
    z.strictObject({
      arn: z.string().min(1),
      kind: z.string().min(1),
      since: z.string().min(1),
      tagged: z.boolean(),
      created: z.boolean(),
      untagged: z.boolean(),
    }),
  ),
  /** The flags the arena planted, by ARN. */
  flags: z.array(z.string().startsWith("arn:")),
});

export type AnalysisDocument = z.infer<typeof AnalysisDoc>;
export type InventoryDocument = z.infer<typeof InventoryDoc>;

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * proof/<run>/analysis.json: the rows the reach step asked IAM's simulator, in the order asked. Parsed through the
 * reader's own schema before it is returned, and refused if it carries the reach map, which is a computation and never
 * published.
 */
export function analysisDocument(run: string, rows: readonly AnalysisRec[]): string {
  const doc = AnalysisDoc.parse({ kind: "proof_analysis", v: 1, run: checkRun(run), rows });
  if (refusePublish(doc) !== null) throw new Error("the analysis rows carry the reach map");
  return `${JSON.stringify(doc)}\n`;
}

/**
 * proof/<run>/inventory.json: the meter's union (every tagged resource and every one a create row made) and the flags
 * the arena planted. Sorted, so the same inventory is the same bytes.
 */
export function inventoryDocument(run: string, items: InventoryDocument["items"], flags: readonly string[]): string {
  const doc = InventoryDoc.parse({
    kind: "proof_inventory",
    v: 1,
    run: checkRun(run),
    items: [...items].sort((a, b) => byText(a.arn, b.arn)),
    flags: [...new Set(flags)].sort(byText),
  });
  return `${JSON.stringify(doc)}\n`;
}
