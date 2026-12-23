import type { JournalRecord } from "./journal.js";
import { type VerifiedNegative, type VerifiedOutcome, verifiesApproval, verifiesRefusal } from "./verified-outcome.js";

export const rowContributors = [
  "direct-deploy",
  "derived-parameters",
  "signed-parameters",
  "member-reconciliation",
  "defend-enable",
  "defend-disable",
  "recipient-changes",
  "refusals",
  "history",
  "adoption",
  "administrator",
  "staged-secrets",
  "doors",
  "pager-tests",
] as const;

export type RowContributor = (typeof rowContributors)[number];
export type VerifiedFailureFor = (
  approval: string,
  code?: JournalRecord["refusal"],
  intent?: string,
) => Promise<VerifiedNegative | null>;
export type VerifiedOutcomeFor = (approval: string) => Promise<VerifiedOutcome | null>;

export interface RowProposals {
  readonly source: RowContributor;
  readonly rows: readonly JournalRecord[];
}

const checked: unique symbol = Symbol("journal row evidence");

type NonAppliedRow = Omit<JournalRecord, "outcome"> & { readonly outcome: "refused" | "recorded" };
type AppliedRow = Omit<JournalRecord, "outcome"> & {
  readonly outcome: "applied";
  readonly [checked]: VerifiedOutcome;
};
export type PublishedJournalRow = NonAppliedRow | AppliedRow;

function appliedRow(outcome: VerifiedOutcome): AppliedRow {
  const row = { record_sha256: outcome.approval, outcome: "applied" as const };
  // The proof belongs to the writer, not to the serialized journal that readers may cache.
  return Object.freeze(Object.defineProperty(row, checked, { value: outcome })) as AppliedRow;
}

/** Insulates the verified journal from plain proposals, cached decisions and late contributors. */
export async function publishJournalRows(
  groups: readonly RowProposals[],
  verify?: VerifiedOutcomeFor,
  verifyFailure?: VerifiedFailureFor,
): Promise<readonly PublishedJournalRow[]> {
  const refusals = new Map<string, NonAppliedRow>();
  const historic = new Map<string, NonAppliedRow>();
  const candidates = new Set<string>();
  const observations = new Map<string, NonAppliedRow>();
  for (const { source, rows } of groups) {
    for (const row of rows) {
      if (row.outcome === "refused") {
        if (source === "history") {
          if (!historic.has(row.record_sha256)) historic.set(row.record_sha256, { ...row, outcome: "refused" });
        } else if (!refusals.has(row.record_sha256) || source === "refusals")
          refusals.set(row.record_sha256, { ...row, outcome: "refused" });
        continue;
      }
      if (source === "history" || source === "refusals") continue;
      if (row.outcome !== "applied") continue;
      if (source === "pager-tests") {
        if (row.published_at_ms !== undefined) observations.set(row.record_sha256, { ...row, outcome: "recorded" });
        continue;
      }
      if (source === "administrator" || source === "doors" || source === "staged-secrets" || source === "adoption")
        observations.set(row.record_sha256, { record_sha256: row.record_sha256, outcome: "recorded" });
      candidates.add(row.record_sha256);
    }
  }
  const rows = new Map<string, PublishedJournalRow>(refusals);
  for (const approval of candidates) {
    if (rows.has(approval)) continue;
    const evidence = await verify?.(approval).catch(() => null);
    if (evidence && verifiesApproval(evidence, approval)) rows.set(approval, appliedRow(evidence));
  }
  for (const [approval, row] of observations) if (!rows.has(approval)) rows.set(approval, row);
  for (const [approval, row] of historic) if (!rows.has(approval)) rows.set(approval, row);
  for (const [approval, row] of rows) {
    if (
      row.outcome === "refused" &&
      (row.authority === "applier" || row.refusal === "GATE_CHANGE_SET_FAILED") &&
      !verifiesRefusal(
        await verifyFailure?.(approval, row.refusal, row.proving_intent).catch(() => null),
        approval,
        row.refusal,
        row.proving_intent,
      )
    )
      rows.delete(approval);
  }
  return [...rows.values()];
}
