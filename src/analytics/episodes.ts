// Finding episodes (.1): an episode runs from the run a finding becomes an open item to the run it stops being one, and
// says how it stopped.
import { z } from "zod";
import {
  AccountId,
  AttckId,
  type Finding,
  FindingId,
  type FindingState,
  IsoDateTime,
  KeyedHash,
  NonNegInt,
  RegionOrGlobal,
  RuleId,
  RuleVersion,
  RunId,
  Sev,
  Sha256Hex,
  sevRank,
} from "../model/index.js";
import { ClusterKey } from "../obs/telemetry.js";
import { type Dims, ExposureKind, ServiceToken } from "./dims.js";

// The states in which a finding is an open item.
export const OPEN_STATES: ReadonlySet<FindingState> = new Set<FindingState>([
  "NEW",
  "CHANGED",
  "REOPENED",
  "PERSISTING",
  "OPEN",
]);

export const TransitionCause = z.enum([
  "lifecycle",
  "suppress",
  "accept_class",
  "unsuppress",
  "contained",
  "scope_removed",
  "unobserved",
]);
export type TransitionCause = z.infer<typeof TransitionCause>;

export const EpisodeClose = z.enum(["resolved", "suppressed", "accepted", "contained", "scope_removed", "lost_sight"]);
export type EpisodeClose = z.infer<typeof EpisodeClose>;

export const MarkKind = z.enum(["true_positive", "false_positive", "benign_expected", "none"]);

const Place = {
  account: AccountId.nullable(),
  region: RegionOrGlobal.optional(),
  cluster: ClusterKey.optional(),
  service: ServiceToken.nullable(),
  techniques: z.array(AttckId),
  exposure: ExposureKind.nullable(),
  principal_h: KeyedHash.optional(),
};

export const OpenEpisode = z.strictObject({
  fingerprint: Sha256Hex,
  finding_id: FindingId,
  rule_id: RuleId,
  rule_version: RuleVersion,
  severity_max: Sev,
  ...Place,
  event_time: IsoDateTime.optional(),
  detected_at: IsoDateTime,
  // Null: the episode was open before facts began holding it (seeded); no time is measured from it.
  opened_run: RunId.nullable(),
  reopen_count: NonNegInt,
});
export type OpenEpisode = z.infer<typeof OpenEpisode>;

export const FindingEpisode = z.strictObject({
  v: z.literal(1),
  fingerprint: Sha256Hex,
  finding_id: FindingId,
  rule_id: RuleId,
  rule_version: RuleVersion,
  severity_max: Sev,
  severity_close: Sev,
  ...Place,
  event_time: IsoDateTime.optional(),
  detected_at: IsoDateTime,
  opened_run: RunId.nullable(),
  closed_run: RunId,
  closed_at: IsoDateTime,
  close: EpisodeClose,
  mark: MarkKind,
  ttd_s: NonNegInt.optional(),
  // Only when close = resolved and the episode's opening is known.
  ttr_s: NonNegInt.optional(),
  reopen_count: NonNegInt,
});
export type FindingEpisode = z.infer<typeof FindingEpisode>;

export const CarryEntry = z.strictObject({
  fingerprint: Sha256Hex,
  closes: NonNegInt,
  open: OpenEpisode.nullable(),
});
export type CarryEntry = z.infer<typeof CarryEntry>;

// What the next run's fold starts from. `run_id` is the run that wrote it.
export const EpisodeCarry = z
  .strictObject({ v: z.literal(1), run_id: RunId, entries: z.array(CarryEntry) })
  .check((ctx) => {
    const fps = ctx.value.entries.map((e) => e.fingerprint);
    if (new Set(fps).size !== fps.length)
      ctx.issues.push({ code: "custom", message: "one entry per fingerprint", input: fps });
  });
export type EpisodeCarry = z.infer<typeof EpisodeCarry>;

// One finding's movement in this run. `finding` is the board's row, or the previous board's for a finding that left.
export interface EpisodeStep {
  finding: Finding;
  from: FindingState | null;
  to: FindingState;
  cause: TransitionCause;
  on_board: boolean;
  dims: Dims;
}

function closeKind(step: EpisodeStep): EpisodeClose | null {
  if (OPEN_STATES.has(step.to)) return null;
  if (step.cause === "contained") return "contained";
  if (step.cause === "scope_removed") return "scope_removed";
  if (step.to === "RESOLVED") return "resolved";
  if (step.to === "SUPPRESSED") return step.cause === "accept_class" ? "accepted" : "suppressed";
  return "lost_sight";
}

const seconds = (from: string, to: string): number | undefined => {
  const s = Math.floor((Date.parse(to) - Date.parse(from)) / 1000);
  return Number.isFinite(s) && s >= 0 ? s : undefined;
};

function place(d: Dims): Pick<OpenEpisode, keyof typeof Place> {
  return {
    account: d.account,
    ...(d.region === null ? {} : { region: d.region }),
    ...(d.cluster === null ? {} : { cluster: d.cluster }),
    service: d.service,
    techniques: d.techniques,
    exposure: d.exposure,
    ...(d.principal_h === null ? {} : { principal_h: d.principal_h }),
  };
}

function open(step: EpisodeStep, run_id: string, at: string, prior: CarryEntry | undefined): OpenEpisode {
  const f = step.finding;
  // Already open before this run, as far as the board can tell, but not held by the carry: seeded.
  const seeded =
    (step.from !== null && OPEN_STATES.has(step.from)) ||
    (step.from === null && step.to !== "NEW" && step.to !== "REOPENED");
  const closes = prior?.closes ?? 0;
  return {
    fingerprint: f.fingerprint,
    finding_id: f.finding_id,
    rule_id: f.rule_id,
    rule_version: f.rule_version,
    severity_max: f.severity.assigned,
    ...place(step.dims),
    ...(step.dims.first_event_at === null ? {} : { event_time: step.dims.first_event_at }),
    detected_at: seeded || step.to === "NEW" ? f.first_seen : at,
    opened_run: seeded ? null : run_id,
    reopen_count: step.to === "REOPENED" ? Math.max(closes, 1) : closes,
  };
}

function closed(ep: OpenEpisode, step: EpisodeStep, kind: EpisodeClose, run_id: string, at: string): FindingEpisode {
  const closed_at = kind === "resolved" && step.finding.resolved_at !== undefined ? step.finding.resolved_at : at;
  const known = ep.opened_run !== null;
  const ttd = known && ep.event_time !== undefined ? seconds(ep.event_time, ep.detected_at) : undefined;
  const ttr = known && kind === "resolved" ? seconds(ep.detected_at, closed_at) : undefined;
  return {
    v: 1,
    ...ep,
    severity_close: step.finding.severity.assigned,
    closed_run: run_id,
    closed_at,
    close: kind,
    mark: "none",
    ...(ttd === undefined ? {} : { ttd_s: ttd }),
    ...(ttr === undefined ? {} : { ttr_s: ttr }),
  };
}

export interface FoldInput {
  run_id: string;
  at: string;
  carry: EpisodeCarry | null;
  steps: readonly EpisodeStep[];
}

export interface FoldOutput {
  closed: FindingEpisode[];
  carry: EpisodeCarry;
}

export function foldEpisodes(input: FoldInput): FoldOutput {
  const { run_id, at } = input;
  if (input.carry !== null && input.carry.run_id === run_id) {
    throw new RangeError("an episode carry is folded by the run after the one that wrote it");
  }
  const prior = new Map((input.carry?.entries ?? []).map((e) => [e.fingerprint, e]));
  const out: FindingEpisode[] = [];
  const entries: CarryEntry[] = [];
  for (const step of input.steps) {
    const fp = step.finding.fingerprint;
    const was = prior.get(fp);
    let ep = was?.open ?? null;
    let closes = was?.closes ?? 0;
    const kind = closeKind(step);
    if (kind === null) {
      if (ep === null) ep = open(step, run_id, at, was);
      else if (sevRank(step.finding.severity.assigned) > sevRank(ep.severity_max)) {
        ep = { ...ep, severity_max: step.finding.severity.assigned };
      }
    } else if (ep !== null) {
      out.push(closed(ep, step, kind, run_id, at));
      ep = null;
      closes += 1;
    } else if (step.from !== null && OPEN_STATES.has(step.from)) {
      // Open on the previous board, unknown to the carry, closing now: seed and close it in one run.
      out.push(closed(open(step, run_id, at, was), step, kind, run_id, at));
      closes += 1;
    }
    if (step.on_board) entries.push({ fingerprint: fp, closes, open: ep });
  }
  entries.sort((a, b) => (a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0));
  out.sort((a, b) => (a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0));
  return { closed: out, carry: { v: 1, run_id, entries } };
}

// The closes FINDING_LOST_SIGHT (high) is raised for: a high or critical episode closed as lost sight.
export function lostSightAlarms(episodes: readonly FindingEpisode[]): FindingEpisode[] {
  return episodes.filter((e) => e.close === "lost_sight" && sevRank(e.severity_max) >= sevRank("high"));
}
