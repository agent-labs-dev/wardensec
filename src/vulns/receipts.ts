// Vulnerability receipts.

import { z } from "zod";
import {
  AccountId,
  ClusterName,
  IsoDateTime,
  type JsonValue,
  KeyedHash,
  RegionOrGlobal,
  RunId,
  Sha256Hex,
  Token,
} from "../model/index.js";
import { canonicalJson } from "../normalise/canonical.js";
import type { KeyedHasher } from "../normalise/handles.js";
import type { CellStatus } from "../rules/coverage/cells.js";
import { type Knowledge, NONE_REASONS, type NoneReason } from "./knowledge.js";
import { ECOSYSTEMS, type Ecosystem } from "./purl.js";

// One per row the scanner reads.
export const RECEIPT_SOURCES = [
  "inspector",
  "ecr",
  "images",
  "ssm",
  "lambda",
  "eks",
  // RDS, Aurora, DocumentDB and Neptune (the rds collector), with MSK and Amazon MQ (the dataservices collector).
  "data",
  // ElastiCache and MemoryDB, and OpenSearch, each a cell of its own (the dataservices collector's calls to them).
  "cache",
  "search",
  "ami",
  "beanstalk",
  "sbom",
  "self",
] as const;
export type ReceiptSource = (typeof RECEIPT_SOURCES)[number];

export const RECEIPT_STATES = ["read", "not_enabled", "denied", "partial", "budget", "unread"] as const;
export type ReceiptState = (typeof RECEIPT_STATES)[number];

const Count = z.number().int().nonnegative();

const Scope = z.union([
  z.strictObject({ account: AccountId, region: RegionOrGlobal }),
  z.strictObject({ account: AccountId, cluster: ClusterName }),
]);
export type ReceiptScope = z.infer<typeof Scope>;

export const VulnReceipt = z.strictObject({
  source: z.enum(RECEIPT_SOURCES),
  scope: Scope,
  state: z.enum(RECEIPT_STATES),
  read_complete: z.boolean(),
  resources_seen: Count,
  resources_with_list: z.partialRecord(z.enum(ECOSYSTEMS), Count),
  oldest_scan: IsoDateTime.optional(),
  gaps: z.array(z.strictObject({ reason: z.enum(NONE_REASONS), count: Count })),
  rows: z.strictObject({ admitted: Count, excess: Count }).optional(),
  // Hosts read last for reporting unusually many packages ("reports unusually many packages").
  outliers: z.array(KeyedHash).optional(),
});
export type VulnReceipt = z.infer<typeof VulnReceipt>;

export const Watermark = z.strictObject({
  feed_seq: Count.nullable(),
  head_sha256: Sha256Hex.nullable(),
  delegation_serial: Count.nullable(),
  baseline_release: Token.nullable(),
});
export type Watermark = z.infer<typeof Watermark>;

export const VulnReceipts = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  receipts: z.array(VulnReceipt),
  watermark: Watermark,
});
export type VulnReceipts = z.infer<typeof VulnReceipts>;

export interface ReceiptInput {
  source: ReceiptSource;
  scope: ReceiptScope;
  state: ReceiptState;
  read_complete: boolean;
  resources_seen: number;
  resources_with_list: Partial<Record<Ecosystem, number>>;
  oldest_scan?: IsoDateTime | undefined;
  gaps: { reason: NoneReason; count: number }[];
  rows?: { admitted: number; excess: number } | undefined;
  outliers?: readonly string[] | undefined;
}

export function receiptsKey(runId: RunId): string {
  return `vulns/${RunId.parse(runId)}/receipts.json`;
}

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const scopeWord = (s: ReceiptScope): string => ("cluster" in s ? `c\u0000${s.cluster}` : `r\u0000${s.region}`);
const entryKey = (e: { source: string; scope: ReceiptScope }): string =>
  `${e.source}\u0000${e.scope.account}\u0000${scopeWord(e.scope)}`;

// A read is complete only when its state is `read` and no row went over a bound; rows over a bound make a read
// `partial`, whatever the collector said.
function settle(e: ReceiptInput, keyed: KeyedHasher): VulnReceipt {
  const over = (e.rows?.excess ?? 0) > 0;
  const state: ReceiptState = e.state === "read" && over ? "partial" : e.state;
  const read_complete = state === "read" && e.read_complete && !over;
  const resources_with_list: Partial<Record<Ecosystem, number>> = {};
  for (const eco of ECOSYSTEMS) {
    const n = e.resources_with_list[eco];
    if (n !== undefined && n > 0) resources_with_list[eco] = n;
  }
  const gaps = new Map<NoneReason, number>();
  for (const g of e.gaps) if (g.count > 0) gaps.set(g.reason, (gaps.get(g.reason) ?? 0) + g.count);
  const outliers = [...new Set((e.outliers ?? []).map((r) => keyed(r)))].sort(byteOrder);
  return VulnReceipt.parse({
    source: e.source,
    scope: e.scope,
    state,
    read_complete,
    resources_seen: e.resources_seen,
    resources_with_list,
    ...(e.oldest_scan === undefined ? {} : { oldest_scan: e.oldest_scan }),
    gaps: NONE_REASONS.filter((r) => gaps.has(r)).map((reason) => ({ reason, count: gaps.get(reason) as number })),
    ...(e.rows === undefined ? {} : { rows: { admitted: e.rows.admitted, excess: e.rows.excess } }),
    ...(outliers.length === 0 ? {} : { outliers }),
  });
}

export function buildReceipts(input: {
  run_id: RunId;
  entries: readonly ReceiptInput[];
  watermark: Watermark;
  keyed: KeyedHasher;
}): VulnReceipts {
  const seen = new Set<string>();
  for (const e of input.entries) {
    const k = entryKey(e);
    if (seen.has(k)) throw new Error("vulns receipts: two entries for one source and scope");
    seen.add(k);
  }
  const receipts = input.entries.map((e) => settle(e, input.keyed)).sort((a, b) => byteOrder(entryKey(a), entryKey(b)));
  return VulnReceipts.parse({ v: 1, run_id: input.run_id, receipts, watermark: input.watermark });
}

// The file's bytes: canonical JSON, so one run's receipts are one byte string.
export function receiptsBytes(doc: VulnReceipts): string {
  return canonicalJson(doc as unknown as JsonValue);
}

export async function writeReceipts(
  put: (key: string, body: string) => Promise<void>,
  doc: VulnReceipts,
): Promise<void> {
  await put(receiptsKey(doc.run_id), receiptsBytes(doc));
}

// What one scope's knowledge states add up to: resources seen, resources with a complete list per ecosystem (from
// authority only, so SSM's OS list never counts for a language ecosystem), gaps by closed reason, and the oldest time
// behind a state.
export function tally(
  states: readonly Knowledge[],
): Pick<ReceiptInput, "resources_seen" | "resources_with_list" | "gaps" | "oldest_scan"> {
  const withList: Partial<Record<Ecosystem, number>> = {};
  const gaps = new Map<NoneReason, number>();
  let oldest: string | undefined;
  for (const k of states) {
    for (const e of k.authoritative.ecosystems) withList[e] = (withList[e] ?? 0) + 1;
    if (k.state === "none" && k.reason !== undefined) gaps.set(k.reason, (gaps.get(k.reason) ?? 0) + 1);
    if (k.at !== undefined && (oldest === undefined || k.at < oldest)) oldest = k.at;
  }
  return {
    resources_seen: states.length,
    resources_with_list: withList,
    gaps: NONE_REASONS.filter((r) => gaps.has(r)).map((reason) => ({ reason, count: gaps.get(reason) as number })),
    ...(oldest === undefined ? {} : { oldest_scan: oldest }),
  };
}

// ---- vuln.* coverage cells ----

export type VulnCell = { cell: `vuln.${ReceiptSource}`; account: AccountId; status: CellStatus } & (
  | { region: RegionOrGlobal; cluster?: undefined }
  | { cluster: ClusterName; region?: undefined }
);

export function cellStatusOf(r: Pick<VulnReceipt, "state" | "read_complete">): CellStatus {
  switch (r.state) {
    case "read":
      return r.read_complete ? "OK" : "PARTIAL";
    case "partial":
      return "PARTIAL";
    case "budget":
      return "CAPPED";
    case "denied":
      return "DENIED";
    case "not_enabled":
      return "SKIPPED";
    case "unread":
      return "MISSING";
  }
}

export function vulnCells(doc: VulnReceipts): VulnCell[] {
  return doc.receipts.map((r): VulnCell => {
    const base = { cell: `vuln.${r.source}` as const, account: r.scope.account, status: cellStatusOf(r) };
    return "cluster" in r.scope ? { ...base, cluster: r.scope.cluster } : { ...base, region: r.scope.region };
  });
}
