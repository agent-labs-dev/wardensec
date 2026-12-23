import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "./capabilities.js";

// The design's documents as test oracles, held in data/ so they outlive the prose they were first written in. Each is
// the design's text verbatim: the IAM documents every template and org policy must carry (tools/policy-docs.ts).

export const IAM_DOCUMENTS = "data/iam/documents.json";

export const IAM_DOCUMENT_IDS = [
  "hub-trust",
  "member-trust",
  "read-extras",
  "hub-spool",
  "read-ledger",
  "deny-secrets",
  "deny-data-plane",
  "boundary",
  "scp-guard",
  "rcp-no-data",
  "state-bucket",
  "iam-role-watcher-pattern",
  "deploy-attachments-watcher-pattern",
  "signed-model-endpoint",
] as const;
export type IamDocumentId = (typeof IAM_DOCUMENT_IDS)[number];

function readObject(rel: string, root: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(readFileSync(join(root, rel), "utf8"));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(`${rel}: not an object`);
  return parsed as Record<string, unknown>;
}

export function iamDocument<T = unknown>(id: IamDocumentId, root = ROOT): T {
  const doc = readObject(IAM_DOCUMENTS, root)[id];
  if (doc === undefined) throw new Error(`${IAM_DOCUMENTS} has no document ${id}`);
  return doc as T;
}
