// Run facts (.1): each run's sealed contribution to analytics, built by a pure function from the run's board, the
// previous board of the same profile, what the run read, and the episode carry.
import { z } from "zod";
import { CERTAINTIES } from "../graph/mechanisms.js";
import { type Jewel, type PathIndex, pathSummary, SOURCE_CLASSES } from "../graph/search.js";
import {
  AccountId,
  AssetClass,
  AttckId,
  type ChangeKind,
  Eid,
  EvidenceKind,
  type Finding,
  FindingId,
  FindingState,
  IsoDateTime,
  KeyedHash,
  KIND_COLLECTOR,
  NonNegInt,
  profileKeeps,
  RegionOrGlobal,
  RuleId,
  RunId,
  RunProfile,
  Sev,
  Sha256Hex,
  sevRank,
  Tid,
  Token,
  type UnwatchedPlaces,
} from "../model/index.js";
import { ClusterKey, ScopeVector } from "../obs/telemetry.js";
import { TECHNIQUE_COVERAGE, type TechniqueCoverage } from "../selfplay/map.js";
import { COLLECTOR_SERVICE, type DimSources, Dims, dimsOf, ExposureKind, ServiceToken } from "./dims.js";
import {
  type EpisodeCarry,
  type EpisodeStep,
  FindingEpisode,
  foldEpisodes,
  OPEN_STATES,
  TransitionCause,
} from "./episodes.js";
import { PrincipalFacts, type PrincipalInput, principalFacts } from "./principals.js";

export const TRANSITION_BUDGET = 20_000;
export const MAX_EVIDENCE_REFS = 8;

const TransitionId = z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}\/[0-9a-f]{64}\/[A-Z]{3,10}$/);

export const Transition = z.strictObject({
  tid: TransitionId,
  at: IsoDateTime,
  run_id: RunId,
  profile: RunProfile,
  finding_id: FindingId,
  fingerprint: Sha256Hex,
  rule_id: RuleId,
  check: Dims.shape.check,
  severity: Sev,
  from: FindingState.nullable(),
  to: FindingState,
  account: z
    .string()
    .regex(/^[0-9]{12}$/)
    .nullable(),
  region: RegionOrGlobal.nullable(),
  cluster: ClusterKey.nullable(),
  service: ServiceToken.nullable(),
  techniques: z.array(AttckId),
  exposure: ExposureKind.nullable(),
  resource_h: KeyedHash.nullable(),
  principal_h: KeyedHash.nullable(),
  first_seen: IsoDateTime,
  first_event_at: IsoDateTime.nullable(),
  evidence_refs: z.array(z.union([Eid, Tid])).max(MAX_EVIDENCE_REFS),
  cause: TransitionCause,
  decision_seq: NonNegInt.nullable(),
});
export type Transition = z.infer<typeof Transition>;

// runs/<run_id>.facts-overflow.json.gz rows.
export const OverflowRow = z.strictObject({
  tid: TransitionId,
  fingerprint: Sha256Hex,
  rule_id: RuleId,
  severity: Sev,
  to: FindingState,
  account: Transition.shape.account,
  region: RegionOrGlobal.nullable(),
});
export type OverflowRow = z.infer<typeof OverflowRow>;

// rows (.1). Every field is a number, a boolean, a timestamp, a closed token or an id with a fixed grammar; no name,
// tag or ARN.

export const UnwatchedFacts = z.strictObject({
  accounts: z.array(AccountId),
  regions: z.array(z.strictObject({ account: AccountId, region: RegionOrGlobal })),
  clusters: z.array(z.strictObject({ account: AccountId, cluster_h: KeyedHash })),
});
export type UnwatchedFacts = z.infer<typeof UnwatchedFacts>;

export const TechniqueFact = z.strictObject({
  technique: AttckId,
  tactic: Token,
  status: z.enum(TECHNIQUE_COVERAGE),
  rules: z.array(RuleId),
  missing: z.array(Token),
});
export type TechniqueFact = z.infer<typeof TechniqueFact>;

export const DriftFact = z.strictObject({
  kind: EvidenceKind,
  service: ServiceToken.nullable(),
  added: NonNegInt,
  changed: NonNegInt,
  gone: NonNegInt,
});
export type DriftFact = z.infer<typeof DriftFact>;

const PathId = z.string().regex(/^q\/[1-9A-HJ-NP-Za-km-z]{1,10}$/);
export const PathFacts = z.strictObject({
  complete_jewels: NonNegInt,
  incomplete_jewels: NonNegInt,
  open: z.record(z.enum(CERTAINTIES), NonNegInt),
  to_self: NonNegInt,
  by_jewel_class: z.partialRecord(AssetClass, NonNegInt),
  by_source_class: z.record(z.enum(SOURCE_CLASSES), NonNegInt),
  opened: z.array(PathId),
  closed: z.array(PathId),
});
export type PathFacts = z.infer<typeof PathFacts>;

export const MarkFact = z.strictObject({
  finding_id: FindingId,
  fingerprint: Sha256Hex,
  rule_id: RuleId,
  mark: z.enum(["true_positive", "false_positive", "benign_expected"]),
});
export type MarkFact = z.infer<typeof MarkFact>;

// Defend analytics: one act as the scanner folds it from the undo ledger.
const Hex12 = z.string().regex(/^[0-9a-f]{12}$/);
export const DefendActFact = z.strictObject({
  act12: Hex12,
  action: Token,
  class: Token,
  source: z.enum(["manual", "standing", "drill"]),
  finding_id: FindingId.optional(),
  order12: Hex12.optional(),
  /** the night a night watch firing's act was taken in (its body's `night`, YYYY-MM-DD). */
  night: z
    .string()
    .regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/)
    .optional(),
  t: z.strictObject({
    detected: IsoDateTime.optional(),
    event: IsoDateTime.optional(),
    planned: IsoDateTime.optional(),
    accepted: IsoDateTime.optional(),
    applied: IsoDateTime.optional(),
    read_back: IsoDateTime.optional(),
    confirmed: IsoDateTime.optional(),
    renewed: z.array(IsoDateTime),
    revert_intent: IsoDateTime.optional(),
    reverted: IsoDateTime.optional(),
    expired: IsoDateTime.optional(),
  }),
  end: z.enum([
    "reverted_early",
    "expired",
    "renewed_live",
    "held",
    "revert_failed",
    "undone_externally",
    "live",
    "refused",
  ]),
  refusal: Token.optional(),
});
export type DefendActFact = z.infer<typeof DefendActFact>;

export const DefendFacts = z
  .strictObject({ since_seq: NonNegInt, until_seq: NonNegInt, acts: z.array(DefendActFact) })
  .check((ctx) => {
    if (ctx.value.until_seq < ctx.value.since_seq) {
      ctx.issues.push({ code: "custom", message: "until_seq is not before since_seq", input: ctx.value.until_seq });
    }
  });
export type DefendFacts = z.infer<typeof DefendFacts>;

// The Defend fold hook (implement it): the acts of the undo ledger after `since_seq`, the previous facts' `until_seq`.
// A hook that throws or returns what the schema refuses leaves `defend` null: Defend can never stop a run's facts.
export interface DefendFoldHook {
  fold(since_seq: number): DefendFacts | null;
}

export const RunFacts = z
  .strictObject({
    v: z.literal(1),
    run_id: RunId,
    profile: RunProfile,
    finished: IsoDateTime,
    transitions: z.array(Transition),
    transitions_elided: NonNegInt,
    episodes_closed: z.array(FindingEpisode),
    coverage: z.array(ScopeVector),
    unwatched: UnwatchedFacts,
    techniques: z.array(TechniqueFact),
    drift: z.array(DriftFact),
    paths: PathFacts.nullable(),
    principals: PrincipalFacts,
    marks: z.array(MarkFact),
    defend: DefendFacts.nullable(),
  })
  .check((ctx) => {
    const tids = ctx.value.transitions.map((t) => t.tid);
    if (new Set(tids).size !== tids.length) ctx.issues.push({ code: "custom", message: "tid is unique", input: tids });
  });
export type RunFacts = z.infer<typeof RunFacts>;

// A cause a signed decision recorded for a fingerprint this run.
export interface DecisionNote {
  cause: Exclude<TransitionCause, "lifecycle" | "unobserved">;
  decision_seq: number;
}

export interface FactsInput {
  run_id: string;
  profile: RunProfile;
  finished: string;
  board: readonly Finding[];
  // The previous board of the same profile; null when there is none.
  prevBoard: readonly Finding[] | null;
  carry: EpisodeCarry | null;
  sources: DimSources;
  decisions?: ReadonlyMap<string, DecisionNote>;
  // The accounts in this run's scope; a vanished finding outside it is `scope_removed`.
  scope_accounts?: ReadonlySet<AccountId>;
  budget?: number;
  // Each is optional: what the caller does not pass is empty (or null for paths and Defend), never guessed.
  coverage?: readonly ScopeVector[];
  // Places outside the scope (the manifest's UnwatchedPlaces) and the keyed hasher cluster names go through.
  unwatched?: { places: UnwatchedPlaces; keyed: (value: string) => string };
  techniques?: readonly TechniqueInput[];
  // The diff's change records, each with the evidence kind of the record it is about.
  changes?: readonly { kind: EvidenceKind; change: ChangeKind }[];
  // The graph step's path index and its jewels, and the previous run's index for opened and closed.
  paths?: { index: PathIndex; jewels: readonly Jewel[]; prev: PathIndex | null } | null;
  // The principal parts the board does not hold, keyed by principal_h, and who was over 150 last run.
  principals?: PrincipalSignals;
  marks?: readonly MarkFact[];
  defend?: { hook: DefendFoldHook; since_seq: number } | null;
}

// One technique as the caller measured it: each rule mapped to it, whether it runs in shadow, in how many of the scopes
// it applies to every per-check need was met by OK cells, and the needs left unmet.
export interface TechniqueInput {
  technique: string;
  tactic: string;
  rules: readonly { rule: string; shadow: boolean; scopes: number; scopes_met: number; missing: readonly string[] }[];
  // A known place outside the scope exists in an account or region the technique applies to.
  unwatched: boolean;
}

export interface PrincipalSignals {
  proven_paths?: ReadonlyMap<string, number>;
  first_privileged_7d?: ReadonlyMap<string, number>;
  anomalies_7d?: ReadonlyMap<string, number>;
  score_7d_ago?: ReadonlyMap<string, number>;
  // Principals the run cannot resolve now.
  absent?: ReadonlySet<string>;
  prev_over_150?: ReadonlySet<string>;
}

export interface FactsOutput {
  facts: RunFacts;
  overflow: OverflowRow[];
  carry: EpisodeCarry;
}

function impliedCause(from: FindingState | null, to: FindingState): TransitionCause {
  if (to === "SUPPRESSED") return "suppress";
  if (from === "SUPPRESSED") return "unsuppress";
  if (to === "UNOBSERVED") return "unobserved";
  return "lifecycle";
}

function transition(
  input: FactsInput,
  f: Finding,
  from: FindingState | null,
  to: FindingState,
  cause: TransitionCause,
  dims: Dims,
): Transition {
  const note = input.decisions?.get(f.fingerprint);
  return {
    tid: `${input.run_id}/${f.fingerprint}/${to}`,
    at: input.finished,
    run_id: input.run_id,
    profile: input.profile,
    finding_id: f.finding_id,
    fingerprint: f.fingerprint,
    rule_id: f.rule_id,
    check: dims.check,
    severity: f.severity.assigned,
    from,
    to,
    account: dims.account,
    region: dims.region,
    cluster: dims.cluster,
    service: dims.service,
    techniques: dims.techniques,
    exposure: dims.exposure,
    resource_h: dims.resource_h,
    principal_h: dims.principal_h,
    first_seen: f.first_seen,
    first_event_at: dims.first_event_at,
    evidence_refs: f.evidence.slice(0, MAX_EVIDENCE_REFS).map((c) => c.ref),
    cause,
    decision_seq: note?.decision_seq ?? null,
  };
}

const byTid = (a: { tid: string }, b: { tid: string }): number => (a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0);

// Every critical and high row; then medium, low and info in that order up to the budget.
export function bound(all: readonly Transition[], budget: number): { kept: Transition[]; overflow: OverflowRow[] } {
  const ordered = [...all].sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || byTid(a, b));
  const kept: Transition[] = [];
  const overflow: OverflowRow[] = [];
  for (const t of ordered) {
    if (sevRank(t.severity) >= sevRank("high") || kept.length < budget) kept.push(t);
    else {
      overflow.push({
        tid: t.tid,
        fingerprint: t.fingerprint,
        rule_id: t.rule_id,
        severity: t.severity,
        to: t.to,
        account: t.account,
        region: t.region,
      });
    }
  }
  return { kept, overflow };
}

export function buildFacts(input: FactsInput): FactsOutput {
  const budget = input.budget ?? TRANSITION_BUDGET;
  const prev = new Map((input.prevBoard ?? []).map((f) => [f.fingerprint, f]));
  const steps: EpisodeStep[] = [];
  const all: Transition[] = [];
  const onBoard = new Set<string>();
  const board = [...input.board].sort((a, b) =>
    a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0,
  );

  for (const f of board) {
    if (onBoard.has(f.fingerprint)) continue;
    onBoard.add(f.fingerprint);
    const from = prev.get(f.fingerprint)?.state ?? null;
    const to = f.state;
    const cause = input.decisions?.get(f.fingerprint)?.cause ?? impliedCause(from, to);
    const dims = dimsOf(f, input.sources);
    steps.push({ finding: f, from, to, cause, on_board: true, dims });
    if (from !== to || to === "CHANGED") all.push(transition(input, f, from, to, cause, dims));
  }

  const left = [...prev.values()]
    .filter((p) => !onBoard.has(p.fingerprint))
    .sort((a, b) => (a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0));
  for (const p of left) {
    // A run of another profile does not read what this one dropped; a closed finding leaving the board is no event.
    if (!profileKeeps(input.profile, p.mode)) continue;
    if (!OPEN_STATES.has(p.state)) continue;
    const outOfScope = input.scope_accounts !== undefined && !input.scope_accounts.has(p.account);
    const cause = input.decisions?.get(p.fingerprint)?.cause ?? (outOfScope ? "scope_removed" : "unobserved");
    const dims = dimsOf(p, input.sources);
    steps.push({ finding: p, from: p.state, to: "UNOBSERVED", cause, on_board: false, dims });
    all.push(transition(input, p, p.state, "UNOBSERVED", cause, dims));
  }

  const { kept, overflow } = bound(all, budget);
  const fold = foldEpisodes({ run_id: input.run_id, at: input.finished, carry: input.carry, steps });
  return {
    facts: {
      v: 1,
      run_id: input.run_id,
      profile: input.profile,
      finished: input.finished,
      transitions: kept,
      transitions_elided: overflow.length,
      episodes_closed: fold.closed,
      coverage: [...(input.coverage ?? [])],
      unwatched: unwatchedFacts(input.unwatched),
      techniques: (input.techniques ?? []).map(techniqueFact).sort((a, b) => cmp(a.technique, b.technique)),
      drift: driftFacts(input.changes ?? []),
      paths: input.paths == null ? null : pathFacts(input.paths),
      principals: principalsOf(board, input),
      marks: [...(input.marks ?? [])].sort(
        (a, b) => cmp(a.fingerprint, b.fingerprint) || cmp(a.finding_id, b.finding_id),
      ),
      defend: defendFacts(input.defend),
    },
    overflow,
    carry: fold.carry,
  };
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

// Cluster names go through the keyed hasher with their account and region: two clusters of one name stay two.
export function unwatchedFacts(u: FactsInput["unwatched"]): UnwatchedFacts {
  if (u === undefined) return { accounts: [], regions: [], clusters: [] };
  return {
    accounts: [...u.places.accounts].sort(),
    regions: u.places.regions.map((r) => ({ account: r.account, region: r.region })),
    clusters: u.places.clusters.map((c) => ({
      account: c.account,
      cluster_h: u.keyed(`${c.account}/${c.region}/${c.cluster}`),
    })),
  };
}

// Technique coverage in this estate: no_rule with no rule; shadow when every rule is in shadow; unwatched when a known
// place outside the scope exists where it applies; covered when every live rule met every need in every scope; partial
// when some scope was met; blind when none was.
export function techniqueStatus(t: TechniqueInput): TechniqueCoverage {
  if (t.rules.length === 0) return "no_rule";
  const live = t.rules.filter((r) => !r.shadow);
  if (live.length === 0) return "shadow";
  if (t.unwatched) return "unwatched";
  if (live.every((r) => r.scopes > 0 && r.scopes_met === r.scopes)) return "covered";
  if (live.some((r) => r.scopes_met > 0)) return "partial";
  return "blind";
}

function techniqueFact(t: TechniqueInput): TechniqueFact {
  return {
    technique: t.technique,
    tactic: t.tactic,
    status: techniqueStatus(t),
    rules: [...new Set(t.rules.map((r) => r.rule))].sort(),
    missing: [...new Set(t.rules.flatMap((r) => r.missing))].sort(),
  };
}

export function driftFacts(changes: readonly { kind: EvidenceKind; change: ChangeKind }[]): DriftFact[] {
  const rows = new Map<string, DriftFact>();
  for (const c of changes) {
    let row = rows.get(c.kind);
    if (row === undefined) {
      const collector = KIND_COLLECTOR[c.kind];
      row = {
        kind: c.kind,
        service: collector === null ? null : COLLECTOR_SERVICE[collector],
        added: 0,
        changed: 0,
        gone: 0,
      };
      rows.set(c.kind, row);
    }
    if (c.change === "NEW") row.added += 1;
    else if (c.change === "CHANGED") row.changed += 1;
    else row.gone += 1;
  }
  return [...rows.values()].sort((a, b) => cmp(a.kind, b.kind));
}

export function pathFacts(p: NonNullable<FactsInput["paths"]>): PathFacts {
  const s = pathSummary(p.index, p.jewels);
  const now = new Set(p.index.paths.map((x) => x.path));
  const before = new Set((p.prev?.paths ?? []).map((x) => x.path));
  return {
    complete_jewels: s.complete_jewels,
    incomplete_jewels: s.incomplete_jewels,
    open: s.open,
    to_self: s.to_self,
    by_jewel_class: s.by_jewel_class,
    by_source_class: s.by_source_class,
    opened: [...now].filter((x) => !before.has(x)).sort(),
    closed: [...before].filter((x) => !now.has(x)).sort(),
  };
}

// The findings part comes from the board: every open finding that names a principal.
function principalsOf(board: readonly Finding[], input: FactsInput): PrincipalFacts {
  const sig = input.principals ?? {};
  const open = new Map<string, Finding["severity"]["assigned"][]>();
  for (const f of board) {
    if (!OPEN_STATES.has(f.state)) continue;
    const h = dimsOf(f, input.sources).principal_h;
    if (h === null) continue;
    const list = open.get(h);
    if (list === undefined) open.set(h, [f.severity.assigned]);
    else list.push(f.severity.assigned);
  }
  const all = new Set<string>([
    ...open.keys(),
    ...(sig.proven_paths?.keys() ?? []),
    ...(sig.first_privileged_7d?.keys() ?? []),
    ...(sig.anomalies_7d?.keys() ?? []),
  ]);
  const inputs: PrincipalInput[] = [...all].sort().map((h) => ({
    principal_h: h,
    open_findings: open.get(h) ?? [],
    proven_paths: sig.proven_paths?.get(h) ?? 0,
    first_privileged_7d: sig.first_privileged_7d?.get(h) ?? 0,
    anomalies_7d: sig.anomalies_7d?.get(h) ?? 0,
    score_7d_ago: sig.score_7d_ago?.get(h) ?? null,
    present: !(sig.absent?.has(h) ?? false),
  }));
  return principalFacts(inputs, sig.prev_over_150);
}

function defendFacts(d: FactsInput["defend"]): DefendFacts | null {
  if (d == null) return null;
  let out: DefendFacts | null;
  try {
    out = d.hook.fold(d.since_seq);
  } catch {
    return null;
  }
  if (out === null) return null;
  const parsed = DefendFacts.safeParse(out);
  if (!parsed.success || parsed.data.since_seq !== d.since_seq) return null;
  return parsed.data;
}
