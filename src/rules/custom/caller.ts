import type { EventRecord } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";

/** An assumed role keeps its IAM identity when its STS sessions change. */
export function principalHash(r: EventRecord): string {
  const { type, session_issuer_h, arn_h } = r.principal;
  return type === "AssumedRole" ? (session_issuer_h ?? arn_h) : arn_h;
}

export function indexPrincipal(index: Map<string, EvidenceRecord>, row: EvidenceRecord): void {
  if (row.kind !== "iam.role" && row.kind !== "iam.user") return;
  const key = row.material.Arn_h ?? row.material.arn_h;
  if (typeof key === "string") index.set(key, row);
}

export type PrincipalLookup = (rec: EventRecord) => EvidenceRecord | undefined;

export function principalLookup(rows: readonly EvidenceRecord[]): PrincipalLookup {
  const index = new Map<string, EvidenceRecord>();
  for (const row of rows) indexPrincipal(index, row);
  return (rec) => index.get(principalHash(rec));
}
