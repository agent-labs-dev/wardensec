import { z } from "zod";
import { canonical } from "../policy/canonical.js";
import {
  denialOrder,
  detailKinds,
  type LedgerSummary,
  type Manifest,
  type ReleaseBinding,
  type Scope,
  wireFailures,
} from "./contract.js";
import { emitManifest } from "./manifest-schema.js";
import { deriveReceipt, receiptKey, scopeKey, summarizeLedger } from "./receipts.js";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
const place = z.strictObject({
  account: z.string().regex(/^\d{12}$/),
  partition: z.enum(["aws", "aws-cn", "aws-us-gov"]),
  region: z.string().regex(/^[a-z]{2}(?:-[a-z0-9]+)+-\d{1,2}$/),
});
const binding = {
  version: z.literal(1),
  command: z.enum(["try", "post-quantum"]),
  release: z.strictObject({ release: z.string().min(1).max(128), manifestSha256: digest, authoritySha256: digest }),
  scope: place,
};
const worker = z.strictObject(binding);
const count = z.number().int().nonnegative();
const ledgerSummary = z.object({
  attemptCount: count,
  attemptsSha256: digest,
  localRefusalCount: count,
  localRefusalsSha256: digest,
});
const id = z.string().min(1).max(128);
const gap = z.string().max(2048);
const operationBinding = { operation: id, scope: place, manifestSha256: digest };
const ledgerBinding = { ...operationBinding, run: id };
const attempt = z.strictObject({
  ...ledgerBinding,
  ordinal: count.positive(),
  parent: gap,
  generation: count,
  page: count.positive().nullable(),
  outcome: z.enum(["complete", "absent", ...wireFailures]),
});
const refusal = z.strictObject({ ...ledgerBinding, reason: z.enum(denialOrder) });
const receipt = z.strictObject({
  ...operationBinding,
  attempted: count,
  completed: count,
  pages: count,
  localRejections: count,
  outcome: z.enum(["complete", "partial", "cap", "refused", ...wireFailures]),
});
const observation = z.strictObject({
  subject: z.string().max(2048),
  port: count.max(65535).nullable().optional(),
  protocol: z.string().max(64).nullable().optional(),
  policy: z.string().max(2048).nullable().optional(),
  detailKind: z.enum(detailKinds),
  attention: z.enum(["review", "ok", "info"]),
});
const check = {
  id,
  counts: z.strictObject({ listed: count, examined: count, skipped: count, denied: count }).optional(),
  items: z.array(observation).optional(),
};
const report = z.strictObject({
  ...binding,
  observedAt: z.iso.datetime(),
  attempts: z.array(attempt),
  localRefusals: z.array(refusal),
  receipts: z.array(receipt).max(256),
  checks: z
    .array(
      z.union([
        z.strictObject({ ...check, status: z.literal("complete"), fact: z.json() }),
        z.strictObject({ ...check, status: z.literal("partial"), fact: z.json(), gap }),
        z.strictObject({ ...check, status: z.enum(["gap", "not-applicable", "out-of-scope"]), reason: gap }),
      ]),
    )
    .max(256),
});

export interface ReportEvidence {
  readonly release: ReleaseBinding;
  readonly manifestSha256: string;
  readonly manifest: Manifest;
  readonly admittedScopes: readonly Scope[];
  readonly ledger: LedgerSummary;
}

export function readWorkerBinding(input: unknown) {
  return worker.parse(input);
}

const failedOutcomes: ReadonlySet<string> = new Set(wireFailures);

export function readWorkerReport(bytes: Buffer, expected: ReportEvidence) {
  const evidence = ledgerSummary.safeParse(expected?.ledger);
  if (!evidence.success) throw new Error("MISSING_LEDGER_EVIDENCE");
  const ledger = evidence.data;
  const { limits } = expected.manifest;
  if (bytes.length > limits.reportBytes) throw new Error("REPORT_BYTES_LIMIT");
  if (
    expected.release.manifestSha256 !== expected.manifestSha256 ||
    emitManifest(expected.manifest).sha256 !== expected.manifestSha256
  )
    throw new Error("UNVERIFIED_MANIFEST");

  const value = report.parse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
  if (canonical(value.release) !== canonical(expected.release)) throw new Error("REPORT_RELEASE_MISMATCH");

  const admitted = new Set(expected.admittedScopes.map(scopeKey));
  const operations = new Set(expected.manifest.operations.map(({ id }) => id));
  if (!admitted.has(scopeKey(value.scope))) throw new Error("UNADMITTED_SCOPE");
  for (const entry of [...value.attempts, ...value.localRefusals, ...value.receipts]) {
    if (!operations.has(entry.operation)) throw new Error("UNADMITTED_OPERATION");
    if (!admitted.has(scopeKey(entry.scope))) throw new Error("UNADMITTED_SCOPE");
    if (entry.manifestSha256 !== expected.manifestSha256) throw new Error("RECEIPT_MANIFEST_MISMATCH");
  }
  if (value.attempts.some(({ ordinal }, index) => ordinal !== index + 1)) {
    throw new Error("ATTEMPT_ORDINAL_MISMATCH");
  }
  if (value.attempts.length !== ledger.attemptCount) throw new Error("ATTEMPT_COUNT_MISMATCH");
  if (value.attempts.length > limits.attemptStarts) throw new Error("ATTEMPT_LIMIT");
  const seal = summarizeLedger(value.attempts, value.localRefusals);
  if (seal.attemptsSha256 !== ledger.attemptsSha256) throw new Error("ATTEMPT_DIGEST_MISMATCH");
  if (seal.localRefusalCount !== ledger.localRefusalCount) throw new Error("REFUSAL_COUNT_MISMATCH");
  if (seal.localRefusalsSha256 !== ledger.localRefusalsSha256) throw new Error("REFUSAL_DIGEST_MISMATCH");

  const keyOf = (entry: { operation: string; scope: Scope }) => receiptKey(entry.operation, entry.scope);
  const missing = new Set([...value.attempts, ...value.localRefusals].map(keyOf));
  for (const summary of value.receipts) {
    if (summary.attempted === 0 && failedOutcomes.has(summary.outcome)) {
      throw new Error("WIRE_FAILURE_WITHOUT_ATTEMPT");
    }
    if (!missing.delete(keyOf(summary))) throw new Error("UNEXPECTED_RECEIPT_SUMMARY");
    const derived = deriveReceipt(
      summary.operation,
      summary.scope,
      expected.manifestSha256,
      value.attempts,
      value.attempts,
      value.localRefusals,
    );
    if (canonical(summary) !== canonical(derived)) throw new Error("RECEIPT_SUMMARY_MISMATCH");
  }
  if (missing.size !== 0) throw new Error("MISSING_RECEIPT_SUMMARY");
  return value;
}
