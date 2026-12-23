import { createHash } from "node:crypto";
import { canonical } from "../policy/canonical.js";
import type { AttemptAdmission, AttemptRecord, LedgerSummary, LocalRefusal, Receipt, Scope } from "./contract.js";

export function canonicalAttemptBytes(attempts: readonly AttemptRecord[]): Buffer {
  return Buffer.from(canonical(attempts), "utf8");
}

// Order is retained exactly as admitted. The local refusal seal is independent
// so that a refusal never increments the charged attempt count.
export function summarizeLedger(attempts: readonly AttemptRecord[], refusals: readonly LocalRefusal[]): LedgerSummary {
  return {
    attemptCount: attempts.length,
    attemptsSha256: createHash("sha256").update(canonicalAttemptBytes(attempts)).digest("hex"),
    localRefusalCount: refusals.length,
    localRefusalsSha256: createHash("sha256").update(canonical(refusals)).digest("hex"),
  };
}

export function scopeKey(scope: Scope): string {
  return canonical([scope.partition, scope.account, scope.region]);
}

export function receiptKey(operation: string, scope: Scope): string {
  return canonical([operation, scopeKey(scope)]);
}

export function deriveReceipt(
  operation: string,
  scope: Scope,
  manifestSha256: string,
  admitted: readonly AttemptAdmission[],
  completed: readonly AttemptRecord[],
  refusals: readonly LocalRefusal[],
): Receipt {
  const key = receiptKey(operation, scope);
  const matches = (event: AttemptAdmission | LocalRefusal) => receiptKey(event.operation, event.scope) === key;
  const attempts = completed.filter(matches);
  const complete = attempts.filter(({ outcome }) => outcome === "complete" || outcome === "absent");
  const local = refusals.filter(matches);
  const last = attempts.at(-1)?.outcome;
  return {
    operation,
    scope,
    manifestSha256,
    attempted: admitted.filter(matches).length,
    completed: complete.length,
    pages: new Set(complete.flatMap(({ page }) => (page === null ? [] : [page]))).size,
    localRejections: local.length,
    outcome: local.some(({ reason }) => reason === "budget")
      ? "partial"
      : last === "absent"
        ? "complete"
        : (last ?? "refused"),
  };
}
