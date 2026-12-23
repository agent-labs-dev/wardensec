import { createHash } from "node:crypto";
import { canonicalJson } from "../../state/chain.js";
import type { Evidence } from "./cases.js";

export const evidenceKey = (row: Evidence): string =>
  createHash("sha256").update(canonicalJson(row)).digest("base64url");

export function evidenceReview(rows: readonly Evidence[]) {
  const digest = createHash("sha256").update(rows.map(evidenceKey).sort().join("")).digest("base64url");
  return { digest, count: rows.length };
}

export const evidenceDirectory = (digest: string) => `evidence/cases/${digest}`;
