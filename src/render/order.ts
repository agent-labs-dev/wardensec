import type { AssetClass } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { Pack, Sev } from "../model/primitives.js";
import { sevRank } from "../model/primitives.js";
import type { DigestItem, DigestSettings } from "./types.js";

// Ordering and caps. Keys read state only (I5): never a name, tag or user agent.

export interface OrderContext {
  packs: readonly Pack[];
}

// Coverage/self findings order first; they obey `min_severity` like any other item — an INFO/LOW self code is
// board-only and must not turn a quiet day into a daily digest.
export function isCoverageFirst(f: Finding): boolean {
  return f.rule_id === "V-025" || f.mode === "meta";
}

// The V-025 codes that say a read did not happen.
const COVERAGE_CODES: ReadonlySet<string> = new Set(["COVERAGE_GAP", "EXPECTED_PERMISSION_MISSING", "DELIVERY_LAG"]);

// A fact about a scope that did not read, rather than a finding about the estate.
export function isCoverageFact(f: Pick<Finding, "rule_id" | "facts">): boolean {
  return f.rule_id === "V-025" && COVERAGE_CODES.has(String(f.facts.code));
}

// `max_items` "caps CHANGED items and reminders only" (Ordering): CRITICAL, NEW and REOPENED are never capped whatever
// their severity, so a NEW MEDIUM item under `min_severity: medium` renders in full.
export function isUncapped(item: DigestItem): boolean {
  const f = item.finding;
  return f.severity.assigned === "critical" || f.state === "NEW" || f.state === "REOPENED";
}

const STATE_ORDER: Readonly<Record<string, number>> = { NEW: 0, BASELINE: 0, CHANGED: 1, OPEN: 2 };

function exposureRank(f: Finding): number {
  if (f.exposure.internet) return 0;
  if (f.exposure.external_principal) return 1;
  return 2;
}

// Asset class tiebreak: audit_log > secret_store > identity in core; signing_key first only with the pack.
function assetRank(cls: AssetClass, packs: readonly Pack[]): number {
  switch (cls) {
    case "signing_key":
      return packs.includes("crypto-signing") ? 0 : 4;
    case "audit_log":
      return 1;
    case "secret_store":
      return 2;
    case "identity":
      return 3;
    default:
      return 4;
  }
}

function bestAssetRank(f: Finding, packs: readonly Pack[]): number {
  return f.resources.reduce((best, r) => Math.min(best, assetRank(r.asset_class, packs)), 4);
}

export function compareItems(a: DigestItem, b: DigestItem, ctx: OrderContext): number {
  const fa = a.finding;
  const fb = b.finding;
  const keys: readonly (readonly [number, number])[] = [
    [isCoverageFirst(fa) ? 0 : 1, isCoverageFirst(fb) ? 0 : 1],
    [fa.state === "REOPENED" ? 0 : 1, fb.state === "REOPENED" ? 0 : 1],
    [-sevRank(fa.severity.assigned), -sevRank(fb.severity.assigned)],
    [STATE_ORDER[fa.state] ?? 3, STATE_ORDER[fb.state] ?? 3],
    [exposureRank(fa), exposureRank(fb)],
  ];
  for (const [x, y] of keys) if (x !== y) return x - y;
  if (a.rank !== undefined && b.rank !== undefined && a.rank !== b.rank) return a.rank - b.rank;
  const asset = bestAssetRank(fa, ctx.packs) - bestAssetRank(fb, ctx.packs);
  if (asset !== 0) return asset;
  if (fa.last_seen !== fb.last_seen) return fa.last_seen < fb.last_seen ? 1 : -1;
  if (fa.rule_id !== fb.rule_id) return fa.rule_id < fb.rule_id ? -1 : 1;
  return fa.finding_id < fb.finding_id ? -1 : fa.finding_id > fb.finding_id ? 1 : 0;
}

export function orderItems(items: readonly DigestItem[], ctx: OrderContext): DigestItem[] {
  return [...items].sort((a, b) => compareItems(a, b, ctx));
}

export function meetsThreshold(sev: Sev, min: Sev): boolean {
  return sevRank(sev) >= sevRank(min);
}

export interface Partition {
  rendered: DigestItem[];
  overflow: DigestItem[];
  below: DigestItem[];
  // Reads that did not happen, held out of the item list and stated as one fact (see `isCoverageFact`).
  coverage: DigestItem[];
}

// Items at or above min_severity, ordered; uncapped ones always render, the rest up to max_items.
export function partitionItems(items: readonly DigestItem[], settings: DigestSettings, ctx: OrderContext): Partition {
  const ordered = orderItems(items, ctx);
  const rendered: DigestItem[] = [];
  const overflow: DigestItem[] = [];
  const below: DigestItem[] = [];
  const coverage: DigestItem[] = [];
  let capped = 0;
  for (const item of ordered) {
    // Before the threshold, because a coverage fact is not quieter at LOW and not news at HIGH: it is the same fact
    // either way, and the digest says it in the coverage sentence rather than in this list.
    if (isCoverageFact(item.finding)) {
      coverage.push(item);
      continue;
    }
    if (!meetsThreshold(item.finding.severity.assigned, settings.min_severity)) {
      below.push(item);
      continue;
    }
    if (isUncapped(item) || isCoverageFirst(item.finding)) {
      rendered.push(item);
    } else if (capped < settings.max_items) {
      rendered.push(item);
      capped++;
    } else {
      overflow.push(item);
    }
  }
  return { rendered, overflow, below, coverage };
}
