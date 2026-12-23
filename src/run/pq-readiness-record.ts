import type { LiveSnapshot } from "../console/model/cases.js";
import {
  buildReadinessReport,
  omittedReadinessRows,
  type ReadinessItem,
  renderStoredReadinessText,
  savedReadinessRows,
} from "../rules/posture/readiness.js";
import type { RunArtifacts } from "./lifecycle.js";

type PqReadiness = NonNullable<LiveSnapshot["pq_readiness"]>;
const RECORD = "watch.pq-readiness";
const CLOUD_FRONT = "watch.cloudfront";
export interface ScheduledCloudFront {
  readonly items: readonly ReadinessItem[];
  readonly coverage: "complete" | "partial";
}

export function saveScheduledCloudFront(a: RunArtifacts, report: ScheduledCloudFront): void {
  a.extra.set(CLOUD_FRONT, report);
}
export const PQ_READINESS_ITEMS_MAX = 1000;
export const PQ_READINESS_OVERFLOW_MAX = 9000;

const viewOf = (item: ReadinessItem): PqReadiness["items"][number] => ({
  rule: item.rule,
  resource: item.resource,
  status: item.status,
  algorithm: item.algorithm,
  remedy: item.remedy,
  ...(item.detail === undefined ? {} : { detail: item.detail }),
});

/**
 * Hold this run's full scheduled readiness report for the snapshot the console draws. Every status count is
 * taken over the whole report before the panel preview is cut, and the rows past the preview ride in
 * `overflow` inside the same stored sibling, so no summary can undercount a row it does not draw. Rows past
 * the stored bound are counted in `total` and `counts` only, and every rendering names that exact count.
 */
export function recordPqReadiness(a: RunArtifacts, items: readonly ReadinessItem[]): PqReadiness {
  const cloudFront = a.extra.get(CLOUD_FRONT) as ScheduledCloudFront | undefined;
  const report = buildReadinessReport(cloudFront ? [...items, ...cloudFront.items] : items, cloudFront?.coverage);
  const shown = report.items.slice(0, PQ_READINESS_ITEMS_MAX);
  const overflow = report.items.slice(PQ_READINESS_ITEMS_MAX, PQ_READINESS_ITEMS_MAX + PQ_READINESS_OVERFLOW_MAX);
  const view: PqReadiness = {
    items: shown.map(viewOf),
    ...(overflow.length === 0 ? {} : { overflow: overflow.map(viewOf) }),
    unread: Object.entries(report.unread).map(([surface, text]) => ({ surface, text })),
    total: report.counts.total,
    more: report.counts.total - shown.length,
    counts: {
      observed: report.counts.observed,
      providerFixed: report.counts.providerFixed,
      offline: report.counts.offline,
      unavailable: report.counts.unavailable,
      notCollected: report.counts.notCollected,
    },
  };
  a.extra.set(RECORD, view);
  return view;
}

export function recordedPqReadiness(a: RunArtifacts): PqReadiness | undefined {
  return a.extra.get(RECORD) as PqReadiness | undefined;
}

/** Every row a recorded report holds: the panel preview plus the overflow rows stored beside it. */
export function fullPqReadinessItems(view: PqReadiness): readonly PqReadiness["items"][number][] {
  return savedReadinessRows(view);
}

/** Rows of the full report past the stored bound, counted but not retrievable. */
export function omittedPqReadinessItems(view: PqReadiness): number {
  return omittedReadinessRows(view);
}

/** The stored report as plain text, rebuilt from every saved row with the persisted true counts. */
export function pqReadinessReportText(view: PqReadiness): string {
  return renderStoredReadinessText(view);
}
