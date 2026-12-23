import type { CollectorId, CollectorReceipt, ReceiptStatus } from "../../model/receipt.js";
import type { EvidenceStore } from "../store.js";
import type { Query } from "./types.js";

// What vouches for a query's answer (step 5).

export interface FqCoverageSource {
  readonly collector: CollectorId;
  // The worst status among the collector's receipts in scope.
  readonly status: ReceiptStatus;
  // Receipts in scope that did not settle OK.
  readonly unobserved_scopes: number;
  // Event reads that stopped before the last page.
  readonly names_not_drained: number;
}

export interface FqCoverage {
  readonly sources: readonly FqCoverageSource[];
  readonly absence_meaningful: boolean;
  readonly horizon: string;
}

const EVENTS: CollectorId = "cloudtrail-events";
const STATUS_ORDER: readonly ReceiptStatus[] = ["OK", "SKIPPED", "PARTIAL", "SUSPECT_ZERO", "FAILED"];

function worse(a: ReceiptStatus, b: ReceiptStatus): ReceiptStatus {
  return STATUS_ORDER.indexOf(b) > STATUS_ORDER.indexOf(a) ? b : a;
}

// Which receipts vouch for a query: the event reads for anything read from events or the aggregates rolled from them;
// every other collector for what is read from evidence; nothing for the board's own history or the coverage question.
function vouching(q: Query, receipts: readonly CollectorReceipt[]): readonly CollectorReceipt[] | null {
  switch (q.op) {
    case "events":
    case "count":
    case "lineage":
    case "baseline":
      return receipts.filter((r) => r.collector === EVENTS);
    case "entity":
    case "findings":
      return receipts.filter((r) => r.collector !== EVENTS);
    case "reach":
    case "reached_by":
    case "history":
      return null;
    case "coverage":
      return null;
  }
}

function sourcesOf(receipts: readonly CollectorReceipt[]): FqCoverageSource[] {
  const by = new Map<CollectorId, { status: ReceiptStatus; unobserved: number; undrained: number }>();
  for (const r of receipts) {
    const s = by.get(r.collector) ?? { status: "OK" as ReceiptStatus, unobserved: 0, undrained: 0 };
    by.set(r.collector, {
      status: worse(s.status, r.status),
      unobserved: s.unobserved + (r.status === "OK" ? 0 : 1),
      undrained: s.undrained + (r.collector === EVENTS && !r.next_token_exhausted ? 1 : 0),
    });
  }
  return [...by.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([collector, s]) => ({
      collector,
      status: s.status,
      unobserved_scopes: s.unobserved,
      names_not_drained: s.undrained,
    }));
}

export function coverageFor(q: Query, store: EvidenceStore): FqCoverage {
  const region = q.op === "coverage" ? q.scope.region : undefined;
  const inScope = store.coverage.receipts.filter((r) => region === undefined || r.region === region);
  const vouch = vouching(q, inScope);
  if (vouch === null) return { sources: sourcesOf(inScope), absence_meaningful: false, horizon: store.horizon };
  const sources = sourcesOf(vouch);
  const absence_meaningful = sources.length > 0 && sources.every((s) => s.status === "OK" && s.names_not_drained === 0);
  return { sources, absence_meaningful, horizon: store.horizon };
}
