import { RUN_ID } from "../../model/__fixtures__/samples.js";
import type { CaseIndexEntry } from "../../model/case-index.js";
import type { RunId } from "../../model/primitives.js";
import type { StateStore } from "../../state/s3.js";
import type { Case } from "../model/cases.js";

/** One case index entry for a case as the console shows it, with the case hash the run would have bound. */
export function indexEntryOf(c: Pick<Case, "case_id" | "updated_at" | "opened_at" | "status">, sha: string) {
  return {
    case_id: c.case_id,
    merged_from: [],
    opened_at: c.opened_at,
    updated_at: c.updated_at,
    seed_fingerprints: [c.case_id],
    status: c.status,
    phase: "live",
    severity: "high",
    case_sha256: sha,
  } satisfies CaseIndexEntry;
}

/** The last run's case index and the pointer that names it, as persist_post writes them. */
export async function seedCaseIndex(
  state: StateStore,
  cases: readonly CaseIndexEntry[],
  run_id: RunId = RUN_ID,
  at = "2026-10-19T14:00:00.000Z",
): Promise<void> {
  let sha = "";
  await state.putRunCases({ v: 1, run_id, at, cases: [...cases] }, (o) => {
    sha = o.sha256;
  });
  await state.putCasesCurrent({ v: 1, run_id, sha256: sha });
}
