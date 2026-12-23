// Scanner precedence.

import type { Confidence } from "./confidence.js";
import { CONFIDENCES, MALICIOUS_BASES } from "./confidence.js";
import type { VulnMatch } from "./index.js";

export const KNOWN_FIRST_MS = 72 * 60 * 60 * 1000;

export interface ScannerFinding {
  resource: string;
  advisory: string;
  source: "inspector" | "ecr_basic";
  status: "ACTIVE" | "SUPPRESSED" | "CLOSED";
  /** The scanner's fixed version, as a handle (untrusted text). */
  fixed_version?: string;
  /** The suppressing filter, as a handle. */
  filter?: string;
}

export const ROW_LABELS = [
  "scanner",
  "suppressed_in_scanner",
  "scanner_does_not_report",
  "known_first",
  "wardensec",
] as const;
export type RowLabel = (typeof ROW_LABELS)[number];

export interface Row {
  /** Stable across record changes: resource and advisory id. */
  key: string;
  resource: string;
  advisory: string;
  shown: "scanner" | "wardensec";
  label: RowLabel;
  confidence: Confidence;
  scanner?: ScannerFinding;
  /** The covering scanner, where one covers the resource and does not report the id. */
  scanner_source?: ScannerFinding["source"];
  suppressed_by?: string;
  /** Warden's own matches for the id on the resource, never dropped. */
  matches: VulnMatch[];
}

export interface PrecedenceInput {
  matches: readonly VulnMatch[];
  findings: readonly ScannerFinding[];
  now: Date;
  /** The advisory's earliest first_in_feed, where the feed holds it. */
  firstInFeed: (id: string) => string | undefined;
  /** Which scanner covers the resource, or null. */
  covered: (resource: string) => ScannerFinding["source"] | null;
  /** The resource is known only through the scanner (knowledge state `scanner`). */
  scannerOnly: (resource: string) => boolean;
  /** The advisory id is a curated record's. */
  curated: (id: string) => boolean;
}

export const rowKey = (resource: string, advisory: string) => `${resource}\u0000${advisory}`;

const rank = (c: Confidence) => CONFIDENCES.indexOf(c);

function allowedOnScannerOnly(m: VulnMatch, curated: (id: string) => boolean): boolean {
  return MALICIOUS_BASES.has(m.basis) || m.basis === "declared_image" || curated(m.advisory);
}

export function precedence(input: PrecedenceInput): Row[] {
  const rows = new Map<string, Row>();
  const reported = new Map<string, ScannerFinding>();
  // One finding per key: an active report beats a suppressed one, which beats a closed one.
  const order = { ACTIVE: 0, SUPPRESSED: 1, CLOSED: 2 } as const;
  for (const f of input.findings) {
    const k = rowKey(f.resource, f.advisory);
    const prev = reported.get(k);
    if (prev === undefined || order[f.status] < order[prev.status]) reported.set(k, f);
  }
  const mine = new Map<string, VulnMatch[]>();
  for (const m of input.matches) {
    if (m.status !== "affected" && m.status !== "will_not_fix") continue;
    if (input.scannerOnly(m.resource) && !allowedOnScannerOnly(m, input.curated)) continue;
    const k = rowKey(m.resource, m.advisory);
    const list = mine.get(k);
    if (list === undefined) mine.set(k, [m]);
    else list.push(m);
  }
  const keys = new Set([...reported.keys(), ...mine.keys()]);
  for (const key of keys) {
    const f = reported.get(key);
    const ms = mine.get(key) ?? [];
    const live = f !== undefined && f.status !== "CLOSED" ? f : undefined;
    if (live === undefined && ms.length === 0) continue;
    const head = (live ?? ms[0]) as { resource: string; advisory: string };
    const base = { key, resource: head.resource, advisory: head.advisory, matches: ms };
    if (live !== undefined) {
      rows.set(key, {
        ...base,
        shown: "scanner",
        label: live.status === "SUPPRESSED" ? "suppressed_in_scanner" : "scanner",
        confidence: "confirmed",
        scanner: live,
        ...(live.status === "SUPPRESSED" && live.filter !== undefined ? { suppressed_by: live.filter } : {}),
      });
      continue;
    }
    const best = ms.reduce((a, b) => (rank(b.confidence) < rank(a.confidence) ? b : a));
    const cover = input.covered(head.resource);
    let label: RowLabel = "wardensec";
    if (cover !== null) {
      const first = input.firstInFeed(head.advisory);
      const age = first === undefined ? Number.POSITIVE_INFINITY : input.now.getTime() - Date.parse(first);
      label = age >= 0 && age < KNOWN_FIRST_MS ? "known_first" : "scanner_does_not_report";
    }
    rows.set(key, {
      ...base,
      shown: "wardensec",
      label,
      confidence: best.confidence,
      ...(cover === null ? {} : { scanner_source: cover }),
    });
  }
  return [...rows.values()].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}
