import { z } from "zod";
import { FindingId, IsoDateTime, KeyedHash, RunId, Sha256Hex, Tid } from "./primitives.js";

// (wiring audit 2, A8): what a run persists of its cases, so the next run's cases step reads them as `prior` and a case
// keeps its id, its merges and its absorbed redirects across runs.

export const CASE_INDEX_MAX = 500;
export const ADVISORY_CASE_MAX = 30;
export const MODEL_FOUND_CASE_WORDS =
  "Model-found case. Review the evidence. Warden has not independently found this case.";
export const CASE_DARK_MAX = 12;

const AttackRecord = z.strictObject({ at: IsoDateTime, event: Tid });
export const CaseEpisodes = z.strictObject({
  onset: AttackRecord.optional(),
  reopened: AttackRecord.optional(),
});
export type CaseEpisodes = z.infer<typeof CaseEpisodes>;

const CaseStatus = z.enum(["active_attack", "suspected", "contained", "closed"]);
const CasePhase = z.enum(["live", "quiet", "blind"]);
export const CaseTrailSource = z.string().regex(/^trail:[A-Za-z0-9:_-]{1,96}$/);
export const CASE_STATUS_BASES = [
  "signal",
  "anchor",
  "carried",
  "contained",
  "suspected",
  "signed_close",
  "signed_downgrade",
  "quiet_close",
] as const;
const Basis = z.enum([...CASE_STATUS_BASES, "finding_changed"]);
const change = { at: IsoDateTime, case_id: Sha256Hex };
const CaseChange = z.discriminatedUnion("kind", [
  z.strictObject({
    ...change,
    kind: z.literal("status"),
    from: CaseStatus.nullable(),
    to: CaseStatus,
    basis: Basis,
    event: Tid.optional(),
    event_at: IsoDateTime.optional(),
    finding: FindingId.optional(),
    disposition: z
      .strictObject({
        case_sha256: Sha256Hex,
        through: IsoDateTime,
      })
      .optional(),
  }),
  z.strictObject({
    ...change,
    kind: z.literal("phase"),
    from: CasePhase.nullable(),
    to: CasePhase,
    basis: z.enum(["dark", "unread", "restored", "activity", "quiet"]),
    source: CaseTrailSource.optional(),
    event: Tid.optional(),
  }),
  z.strictObject({
    ...change,
    kind: z.literal("title"),
    basis: z.enum(["finding", "pattern", "scope"]),
    finding: FindingId.optional(),
    event: Tid.optional(),
  }),
  z.strictObject({
    ...change,
    kind: z.literal("merge"),
    absorbed: Sha256Hex,
    overlap: Sha256Hex.optional(),
  }),
]);
export type CaseChange = z.infer<typeof CaseChange>;

export const CASE_CHANGE_MAX = 24;
export const CaseHistory = z.strictObject({
  trimmed: z.literal(true).optional(),
  title_sha256: Sha256Hex.optional(),
  changes: z.array(CaseChange).max(CASE_CHANGE_MAX),
});
export type CaseHistory = z.infer<typeof CaseHistory>;

export const CaseIndexEntry = z.strictObject({
  case_id: Sha256Hex,
  origin: z.literal("model-found").optional(),
  merged_from: z.array(Sha256Hex).max(32),
  opened_at: IsoDateTime,
  updated_at: IsoDateTime,
  seed_fingerprints: z.array(Sha256Hex).min(1).max(64),
  status: CaseStatus,
  phase: CasePhase,
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  // sha256 of the canonical intel Case the run built (the plan request's case_sha256).
  case_sha256: Sha256Hex,
  episodes: CaseEpisodes.optional(),
  history: CaseHistory.optional(),
  // A blind case's sources dark now, since when, and the keyed ARNs of the trails whose stop opened each window.
  dark: z
    .array(
      z.strictObject({
        source: CaseTrailSource,
        since: IsoDateTime,
        trails: z.array(KeyedHash).max(8),
      }),
    )
    .max(CASE_DARK_MAX)
    .optional(),
});
export type CaseIndexEntry = z.infer<typeof CaseIndexEntry>;

/** runs/<run_id>.cases.json: written once by persist_post. */
export const CaseIndex = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  at: IsoDateTime,
  // A sealed run can describe what it saw without replacing the last complete case list.
  prior_unread: z.literal(true).optional(),
  cases: z.array(CaseIndexEntry).max(CASE_INDEX_MAX),
});
export type CaseIndex = z.infer<typeof CaseIndex>;

/** cases/current.json: which run's index is the newest. Overwritable, never trusted as evidence. */
export const CasesCurrent = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  sha256: Sha256Hex,
});
export type CasesCurrent = z.infer<typeof CasesCurrent>;

/** The hourly snapshot wins a tie with the full snapshot for a case both contain. */
export function hourlyCasesWin(fullAt: string, hourlyAt: string): boolean {
  return Date.parse(hourlyAt) >= Date.parse(fullAt);
}
