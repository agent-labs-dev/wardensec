import { markerReason } from "../../fieldpolicy/finding-value.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { projectAccount, projectScope, safeResourceName } from "../../rules/evidence-view.js";
import { findingRegionOf, findingSourceKind } from "../findings-query.js";
import { type Cell, toCsv } from "./csv.js";

type BoardFinding = DashboardInput["findings"][number];

export const FINDINGS_CSV_MAX_ROWS = 5000;

export const FINDINGS_CSV_HEADER = Object.freeze([
  "finding_id",
  "severity",
  "state",
  "rule_id",
  "source",
  "title",
  "account_id",
  "account_alias",
  "region",
  "cluster",
  "resource_type",
  "resource_name",
  "age_days",
  "first_seen",
  "last_seen",
  "suppression_id",
  "suppression_expires",
  "permalink",
]);

export interface FindingsCsvOptions {
  readonly hostname?: string | null;
  readonly maxRows?: number;
  readonly boardTruncated?: number;
}

export interface FindingsCsvResult {
  readonly csv: string;
  readonly rowCount: number;
  readonly totalMatching: number;
  readonly truncated: boolean;
  readonly truncatedNote: string | null;
}

function resourceNameCell(f: BoardFinding): string | null {
  const first = f.resources[0];
  if (first === undefined || first.name === undefined || first.name.trim() === "") return null;
  if (markerReason(first.name) !== undefined) return "Value withheld";
  return safeResourceName(first.name, first.type);
}

export function findingPermalink(fid: string, hostname?: string | null): string {
  const tail = fid.startsWith("f/") ? fid.slice(2) : fid;
  const path = `/findings/${tail}`;
  return hostname && hostname.trim() !== "" ? `https://${hostname.trim()}${path}` : path;
}

/** Export filtered findings via toCsv (with formula-injection neutralization), capped cleanly with an explicit note. */
export function exportFindingsCsv(rows: readonly BoardFinding[], opts: FindingsCsvOptions = {}): FindingsCsvResult {
  const cap = Math.max(1, opts.maxRows ?? FINDINGS_CSV_MAX_ROWS);
  const slice = rows.slice(0, cap);
  const dropped = rows.length - slice.length;
  const boardExtra = opts.boardTruncated ?? 0;
  const truncated = dropped > 0 || boardExtra > 0;
  const truncatedNote = !truncated
    ? null
    : dropped > 0
      ? `Truncated to ${slice.length} of ${rows.length} matching rows (export limit ${cap}).`
      : `Board truncated by ${boardExtra} findings beyond the 5000-row board cap.`;

  const csvRows: Cell[][] = slice.map((f) => {
    const account = projectAccount(f);
    const scope = projectScope(f);
    return [
      f.fid,
      f.severity,
      f.state,
      f.rule_id,
      findingSourceKind(f),
      f.title,
      account.id,
      account.alias ?? null,
      findingRegionOf(f),
      scope.cluster ?? null,
      f.resources[0]?.type ?? null,
      resourceNameCell(f),
      f.age_days,
      f.first_seen,
      f.last_seen,
      f.suppression?.id ?? null,
      f.suppression?.expires ?? null,
      findingPermalink(f.fid, opts.hostname),
    ];
  });

  return {
    csv: toCsv(FINDINGS_CSV_HEADER, csvRows),
    rowCount: slice.length,
    totalMatching: rows.length,
    truncated,
    truncatedNote,
  };
}
