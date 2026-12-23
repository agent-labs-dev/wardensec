// Coverage truth: gap classes, the wanted-read ratio and the concentration rule (.5). The run's own grade keeps today's
// rule: EXPECTED_PARTIAL (src/model/receipt.ts) counts a resource-policy refusal and a volume cap "as reported, never
// as a gap".

import { classifyAwsError } from "../../collectors/aws/errors.js";
import { isNodePortGapCode } from "../../model/node-port.js";
import type { AccountId, ClusterName, RegionOrGlobal } from "../../model/primitives.js";
import {
  type CollectorId,
  type CollectorReceipt,
  type DenialCause,
  type ReceiptReason,
  receiptReadGaps,
} from "../../model/receipt.js";

// ---- The domain ----

// One word per cell.
export const CELL_STATUSES = [
  "OK",
  "PARTIAL",
  "FAILED",
  "SKIPPED",
  "SUSPECT_ZERO",
  "MISSING",
  "DENIED",
  "CAPPED",
  "STARVED",
  "EXCLUDED",
] as const;
export type CellStatus = (typeof CELL_STATUSES)[number];

// Every status but OK and EXCLUDED is a gap. EXCLUDED is not a gap, but it is still shown and counted: a signed
// decision excluded the cell, and the person reading the ratio must see how many cells that decision removed.
export const GAP_STATUSES: ReadonlySet<CellStatus> = new Set<CellStatus>(
  CELL_STATUSES.filter((s) => s !== "OK" && s !== "EXCLUDED"),
);

export function isGap(status: CellStatus): boolean {
  return GAP_STATUSES.has(status);
}

// The reasons that mean "a signed decision excluded this cell": config scope, the run's profile, an estate with no
// organisation.
export const EXCLUDED_REASONS: ReadonlySet<ReceiptReason> = new Set<ReceiptReason>([
  "ByPolicy",
  "ByProfile",
  "NoOrganization",
]);

// The policy layers whose refusal no change to Warden's own role lifts: a service control policy, a VPC endpoint
// policy, the resource's own policy.
const ESTATE_DENIAL_CAUSES: ReadonlySet<DenialCause> = new Set<DenialCause>(["ScpDeny", "VpceDeny", "ResourcePolicy"]);

// ---- One receipt to one cell status ----

type ReceiptFacts = Pick<CollectorReceipt, "status" | "reason" | "errors">;

// The fallback token the collectors write for an error with no name and an HTTP status (errors.ts tokenOf).
const HTTP_STATUS_TOKEN = /^Http([0-9]{3})$/;

// True when an error code counted on a receipt is a throttle. The code is a token the collectors already sanitised; it
// is only ever compared against the closed throttle list, never echoed.
function throttleCode(code: string): boolean {
  const http = HTTP_STATUS_TOKEN.exec(code);
  const err = http !== null ? { $metadata: { httpStatusCode: Number(http[1]) } } : { name: code };
  return classifyAwsError(err).cls === "Throttled";
}

// The cell's error class is `throttle` when the collector named the throttle as the reason, or when every error it
// counted was a throttle.
function starved(r: ReceiptFacts): boolean {
  if (r.status !== "PARTIAL" && r.status !== "FAILED") return false;
  if (r.reason === "Throttled") return true;
  const errors = r.errors.filter((e) => !isNodePortGapCode(e.code));
  return errors.length > 0 && errors.every((e) => throttleCode(e.code));
}

// A refusal the estate made: the resource's own policy as the reason, or an access denial whose counted errors name an
// SCP, a VPC endpoint policy or a resource policy. One such error is enough: a deny an intruder added beside a missing
// permission must still read as a deny.
function denied(r: ReceiptFacts): boolean {
  if (r.reason === "ResourcePolicy") return true;
  if (r.reason !== "AccessDenied") return false;
  return r.errors.some((e) => e.cause !== undefined && ESTATE_DENIAL_CAUSES.has(e.cause));
}

// A receipt is never MISSING: MISSING is a planned cell with no receipt (cellsOf).
export function cellStatus(r: ReceiptFacts): Exclude<CellStatus, "MISSING"> {
  if (r.status === "OK") return receiptReadGaps(r).length === 0 ? "OK" : "PARTIAL";
  if (r.reason !== undefined && EXCLUDED_REASONS.has(r.reason)) {
    if (r.status === "SKIPPED") return "EXCLUDED";
    if (r.status === "PARTIAL" && r.reason === "ByPolicy") return "EXCLUDED";
  }
  // Data in doubt is the stronger statement; no reason may soften it.
  if (r.status === "SUSPECT_ZERO") return "SUSPECT_ZERO";
  if (denied(r)) return "DENIED";
  if (r.reason === "HighVolumeSkipped") return "CAPPED";
  if (starved(r)) return "STARVED";
  return r.status;
}

// ---- Cells ----

// Where a cell is: exactly one of a region (or "global") or a cluster, like a receipt.
export type CellScope = { region: RegionOrGlobal; cluster?: undefined } | { cluster: ClusterName; region?: undefined };

export type Cell = { collector: CollectorId; account: AccountId; status: CellStatus } & CellScope;

// A cell the planner meant to read.
export interface PlannedCell {
  collector: CollectorId;
  account: AccountId;
  region?: RegionOrGlobal | undefined;
  cluster?: ClusterName | undefined;
}

function scopeOf(c: { region?: RegionOrGlobal | undefined; cluster?: ClusterName | undefined }): CellScope | null {
  if (c.cluster !== undefined) return { cluster: c.cluster };
  if (c.region !== undefined) return { region: c.region };
  return null;
}

function keyOf(collector: CollectorId, account: AccountId, scope: CellScope | null): string {
  const where = scope === null ? "-" : scope.cluster !== undefined ? `c:${scope.cluster}` : `r:${scope.region}`;
  return `${collector}\u0000${account}\u0000${where}`;
}

// Every cell of a run: one per receipt, in receipt order, then one MISSING cell per planned cell that no receipt
// answered, in plan order.
export function cellsOf(planned: readonly PlannedCell[], receipts: readonly CollectorReceipt[]): Cell[] {
  const unmatched = new Map<string, number>();
  const cells: Cell[] = [];
  for (const r of receipts) {
    const scope = scopeOf(r);
    if (scope === null) continue; // The receipt schema refuses this shape; a cell needs a place.
    const key = keyOf(r.collector, r.account, scope);
    unmatched.set(key, (unmatched.get(key) ?? 0) + 1);
    cells.push({ collector: r.collector, account: r.account, status: cellStatus(r), ...scope });
  }
  for (const p of planned) {
    const scope = scopeOf(p);
    const key = keyOf(p.collector, p.account, scope);
    const left = unmatched.get(key) ?? 0;
    if (left > 0) {
      unmatched.set(key, left - 1);
      continue;
    }
    // A planned cell with no place cannot be drawn on a map, but it is still a read nobody made.
    cells.push({ collector: p.collector, account: p.account, status: "MISSING", ...(scope ?? { region: "global" }) });
  }
  return cells;
}

// ---- The wanted-read ratio ----

export interface WantedReads {
  // Every cell: receipts plus planned cells with none.
  expected: number;
  excluded: number;
  // expected - excluded.
  wanted: number;
  ok: number;
  // ok / wanted; null when nothing was wanted, which a check reads as unknown, never as a pass.
  ratio: number | null;
  // Every status, EXCLUDED included, in CELL_STATUSES order.
  by_status: Record<CellStatus, number>;
}

function zeroCounts(): Record<CellStatus, number> {
  const out = {} as Record<CellStatus, number>;
  for (const s of CELL_STATUSES) out[s] = 0;
  return out;
}

export function wantedReads(cells: readonly Pick<Cell, "status">[]): WantedReads {
  const by_status = zeroCounts();
  for (const c of cells) by_status[c.status] += 1;
  const expected = cells.length;
  const excluded = by_status.EXCLUDED;
  const wanted = expected - excluded;
  const ok = by_status.OK;
  return { expected, excluded, wanted, ok, ratio: wanted > 0 ? ok / wanted : null, by_status };
}

// ---- The concentration rule ----

// A place more than `share` of whose wanted cells are not OK. An intruder works in one place; an estate-wide ratio
// dilutes them.
export interface ConcentratedPlace {
  kind: "account" | "region";
  place: AccountId | RegionOrGlobal;
  wanted: number;
  not_ok: number;
}

// `share` is the threshold table's `coverage.reads.concentration` (src/obs/thresholds.ts). It is an argument so this
// module never imports observability and the number is never written twice.
export function concentration(cells: readonly Cell[], share: number): ConcentratedPlace[] {
  if (!Number.isFinite(share) || share < 0 || share >= 1) {
    throw new RangeError("the concentration share is a ratio in [0, 1)");
  }
  const tally = new Map<string, ConcentratedPlace>();
  const count = (kind: ConcentratedPlace["kind"], place: string, notOk: boolean): void => {
    const key = `${kind}\u0000${place}`;
    const t = tally.get(key) ?? { kind, place, wanted: 0, not_ok: 0 };
    t.wanted += 1;
    if (notOk) t.not_ok += 1;
    tally.set(key, t);
  };
  for (const c of cells) {
    if (c.status === "EXCLUDED") continue;
    const notOk = c.status !== "OK";
    count("account", c.account, notOk);
    if (c.region !== undefined) count("region", c.region, notOk);
  }
  const out = [...tally.values()].filter((t) => t.not_ok > share * t.wanted);
  const rank = (k: ConcentratedPlace["kind"]): number => (k === "account" ? 0 : 1);
  return out.sort((a, b) => rank(a.kind) - rank(b.kind) || (a.place < b.place ? -1 : a.place > b.place ? 1 : 0));
}
