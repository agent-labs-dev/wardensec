import { z } from "zod";
import { evidenceDirectory, evidenceKey, evidenceReview } from "../console/model/case-review.js";
import { type Case, Evidence } from "../console/model/cases.js";
import { canonicalJson } from "../state/chain.js";
import type { StateStore } from "../state/s3.js";
import { scanReadPass } from "./scan-read.js";

export const MAX_EVIDENCE = 1000;
const PAGE = 128;
export const CaseEvidencePage = z.array(Evidence).min(1).max(PAGE);
type Projection = Pick<Case, "evidence" | "evidence_review">;
const overflow = new WeakMap<NonNullable<Case["evidence_review"]>, Evidence[]>();

export function fullRows(view: Projection): Evidence[] | undefined {
  const review = view.evidence_review;
  if (!review) return undefined;
  return review.count === view.evidence.length ? view.evidence : overflow.get(review);
}

export function projectedEvidence(rows: Evidence[], complete: boolean): Projection {
  const evidence = rows.slice(0, MAX_EVIDENCE);
  if (!complete) return { evidence, evidence_review: undefined };
  const review = evidenceReview(rows);
  if (rows.length > evidence.length) overflow.set(review, rows);
  return { evidence, evidence_review: review };
}

// A later observation of the same citation replaces its fields without moving it in the table.
export function mergedEvidence(was: Projection, next: Projection): Projection {
  const old = fullRows(was);
  const fresh = fullRows(next);
  const rows = new Map((old ?? was.evidence).map((e) => [e.id, e]));
  for (const e of fresh ?? next.evidence) rows.set(e.id, e);
  return projectedEvidence([...rows.values()], old !== undefined && fresh !== undefined);
}

type Archive = Pick<StateStore, "prefix" | "putBytesOnce">;
export async function archiveEvidence(store: Archive, rows: Evidence[], digest: string): Promise<void> {
  const sorted = [...rows].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (let i = 0; i < sorted.length; i += PAGE) {
    const page = CaseEvidencePage.parse(sorted.slice(i, i + PAGE));
    await store.putBytesOnce(
      `${store.prefix}/${evidenceDirectory(digest)}/${i / PAGE}.json`,
      Buffer.from(canonicalJson(page)),
      "application/json",
    );
  }
}

export async function restoreEvidence(view: Case, store: Pick<StateStore, "prefix" | "getBytes">): Promise<Case> {
  const review = view.evidence_review;
  if (!review) return view;
  const held = { ...view, evidence_review: undefined };
  if (review.count === view.evidence.length)
    return evidenceReview(view.evidence).digest === review.digest ? view : held;
  const archived = new Map<string, Evidence>();
  try {
    for (let i = 0; i < review.count; i += PAGE) {
      const bytes = await scanReadPass("cases_and_render_state", () =>
        store.getBytes(`${store.prefix}/${evidenceDirectory(review.digest)}/${i / PAGE}.json`, 8 * 1024 * 1024),
      );
      if (bytes === null) return held;
      const page = CaseEvidencePage.parse(JSON.parse(Buffer.from(bytes).toString("utf8")));
      if (page.length !== Math.min(PAGE, review.count - i)) return held;
      for (const row of page) archived.set(row.id, row);
    }
    if (archived.size !== review.count || evidenceReview([...archived.values()]).digest !== review.digest) return held;
    for (const shown of view.evidence) {
      const row = archived.get(shown.id);
      if (!row || evidenceKey(row) !== evidenceKey(shown)) return held;
      archived.delete(row.id);
    }
    overflow.set(review, [...view.evidence, ...archived.values()]);
    return view;
  } catch {
    return held;
  }
}
