import { DetailFailure, detailWords } from "../../state/optional-details.js";
import type { BlastRadius } from "./cases.js";

export const reachNotComputed = "Warden has not worked out what this case's actors can reach yet.";
export const noStoredCounts = "Access test counts were not recorded.";
export const noEvaluation = "Access was not tested because no simulator evaluation was available.";
export const reachFailureWords = (reason: DetailFailure) => `Reach details ${detailWords(reason)}`;

export const isReachTestWord = (word: unknown) =>
  word === noStoredCounts ||
  word === noEvaluation ||
  DetailFailure.options.some((reason) => word === reachFailureWords(reason));

export type ReachTest =
  | { state: "tested"; tested: number; denied: number | undefined; hidden: number | undefined }
  | { state: "not_tested"; reason: "no_evaluation" | "not_recorded"; hidden: number | undefined }
  | { state: "unread"; reason: DetailFailure };

export function reachTest(b: BlastRadius): ReachTest {
  // Previous snapshots accept a missing-detail sentence. Decode only the exact reasons the store writes.
  const reasons = new Set(b.missing.flatMap((gap) => (gap.length === 1 ? gap : [])));
  const failure = DetailFailure.options.find((r) => reasons.has(reachFailureWords(r)));

  const hidden = b.hidden_count;
  if (b.tested_count !== undefined) {
    const answers = Object.values(b.evaluations ?? {});
    const denied =
      b.denied_count ??
      (answers.length > 0 && answers.length === b.tested_count
        ? answers.filter((allowed) => !allowed).length
        : undefined);
    return { state: "tested", tested: b.tested_count, denied, hidden };
  }
  if (reasons.has(noEvaluation)) return { state: "not_tested", reason: "no_evaluation", hidden };
  if (reasons.has(noStoredCounts)) return { state: "not_tested", reason: "not_recorded", hidden };
  if (failure) return { state: "unread", reason: failure };
  return { state: "not_tested", reason: "not_recorded", hidden };
}
