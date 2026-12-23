import { type Case, headFinding } from "../intel/casefile.js";
import type { CoverageSource, PhaseResult } from "../intel/coverage-phase.js";
import { PATTERNS } from "../intel/patterns.js";
import { headlineFor, statementSentence } from "../intel/sentences.js";
import {
  ANCHOR_QUALIFIERS,
  type CaseDecisionIn,
  caseDecisionAt,
  caseDecisionsOf,
  caseStatus,
  type StatusInput,
  type StatusResult,
} from "../intel/status.js";
import type { EvidenceStore } from "../intel/store.js";
import {
  CASE_CHANGE_MAX,
  type CaseChange,
  type CaseEpisodes,
  type CaseHistory,
  type CaseIndexEntry,
  CaseTrailSource,
} from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { type IsoDateTime, sha256Hex, Tid } from "../model/primitives.js";
import { canonicalJson } from "../state/chain.js";
import { heldLine } from "./live-snapshot.js";
import type { CasesInput } from "./steps/cases.js";
import type { CasesResult } from "./steps/common.js";

type AttackRecord = NonNullable<CaseEpisodes["onset"]>;
const activity = new Set(["seen_active", ...ANCHOR_QUALIFIERS, "reaches_jewel", "from_outside"]);

export function latestAttack(episodes: CaseEpisodes | undefined): AttackRecord | undefined {
  return episodes?.reopened ?? episodes?.onset;
}

/** Replay witnessed records only. A carried verdict or a finding's scan time cannot supply an onset. */
function qualifyingAttack(input: StatusInput, through: number): AttackRecord | undefined {
  const signals = input.signals.flatMap((signal) => (signal.events ?? []).map((e) => ({ ...signal, ...e })));
  const facts = input.facts.filter((f) => f.event !== undefined && activity.has(f.kind));
  const records = [...signals, ...facts]
    .flatMap((r) => (r.event === undefined ? [] : [{ at: r.at, event: r.event }]))
    .filter((r) => Date.parse(r.at) > through && Date.parse(r.at) <= Date.parse(input.now))
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at) || a.event.localeCompare(b.event));
  const cutoff = Number.isFinite(through) ? new Date(through).toISOString() : undefined;
  const replay: StatusInput = {
    ...input,
    signals,
    facts,
    decisions: cutoff === undefined ? [] : [{ kind: "close", through: cutoff, effective_at: cutoff }],
  };
  const { carried_attack: _carried, ...witnessed } = replay;
  for (const record of records) {
    const { basis } = caseStatus({ ...witnessed, now: record.at });
    if (basis === "signal" && signals.some((s) => !s.iac && s.event === record.event)) return record;
    if (basis === "anchor" && facts.some((f) => f.event === record.event)) return record;
  }
  return undefined;
}

export function episodesOf(
  input: StatusInput,
  active: boolean,
  prior: readonly CaseIndexEntry[],
): { episodes?: CaseEpisodes; active_since: IsoDateTime | null } {
  const parent = prior[0];
  const continuing = prior.find((e) => e.status === "active_attack");
  const was = parent?.episodes ?? continuing?.episodes;
  const history = was === undefined ? {} : { episodes: was };
  if (!active) return { ...history, active_since: null };
  const decision = caseDecisionAt(input.decisions, input.now);
  const cutoff = decision === undefined ? -Infinity : Date.parse(decision.through);
  const previousAttack = latestAttack(was);
  const continuingAttack = latestAttack(continuing?.episodes);
  if (
    continuing &&
    continuingAttack &&
    parent?.status !== "closed" &&
    cutoff < Math.max(Date.parse(continuingAttack.at), Date.parse(continuing.updated_at))
  )
    return {
      ...(continuing.episodes === undefined ? {} : { episodes: continuing.episodes }),
      active_since: continuingAttack.at,
    };

  const ended = parent !== undefined && (parent.status === "closed" || previousAttack !== undefined);
  const through = ended
    ? Math.max(cutoff, Date.parse(parent.updated_at), Date.parse(previousAttack?.at ?? parent.updated_at))
    : cutoff;
  const record = qualifyingAttack(input, through);
  if (record === undefined) return { ...history, active_since: null };
  return { episodes: ended ? { ...was, reopened: record } : { onset: record }, active_since: record.at };
}

interface Observation {
  readonly at: IsoDateTime;
  readonly row: Pick<CaseIndexEntry, "case_id" | "status" | "phase" | "episodes" | "dark"> & {
    readonly seed_fingerprints: readonly string[];
    readonly merged_from: readonly string[];
  };
  readonly prior: ReadonlyMap<string, CaseIndexEntry>;
  readonly status: StatusResult;
  readonly decisions: readonly CaseDecisionIn[];
  readonly phase?: PhaseResult;
  readonly sources: readonly CoverageSource[];
  readonly title?: Pick<Extract<CaseChange, { kind: "title" }>, "basis" | "finding" | "event"> & { sha256: string };
  readonly lowered?: string;
  readonly activeSince?: IsoDateTime | null;
}

/** Compare the final published verdict with the prior index, after narrow reads have kept whatever they could not judge. */
function historyOf(i: Observation): CaseHistory {
  const { at, row, prior, status } = i;
  const was = prior.get(row.case_id);
  const base = { at, case_id: row.case_id };
  const changes = [...(was?.history?.changes ?? [])];
  let trimmed = was?.history?.trimmed === true;
  const attack = i.activeSince === null ? undefined : latestAttack(row.episodes);
  const newAttack =
    row.status === "active_attack" && attack !== undefined && attack.event !== latestAttack(was?.episodes)?.event;
  if (was?.status !== row.status || newAttack) {
    const signed = status.basis === "signed_close" || status.basis === "signed_downgrade";
    const decision = signed ? caseDecisionAt(i.decisions, at) : undefined;
    changes.push({
      ...base,
      kind: "status",
      from: was?.status ?? null,
      to: row.status,
      basis: i.lowered === undefined ? status.basis : "finding_changed",
      ...(i.lowered === undefined ? {} : { finding: i.lowered }),
      ...(row.status === "active_attack" && attack !== undefined ? { event: attack.event, event_at: attack.at } : {}),
      ...(decision?.case_sha256 === undefined
        ? {}
        : {
            disposition: { case_sha256: decision.case_sha256, through: decision.through },
          }),
    });
  }
  const dark = row.dark?.find((d) => !was?.dark?.some((old) => old.source === d.source && old.since === d.since));
  const darknessEnded = was?.phase === "blind" && (was.dark?.length ?? 0) > 0 && (row.dark?.length ?? 0) === 0;
  if ((was === undefined ? row.phase === "blind" : was.phase !== row.phase) || dark !== undefined || darknessEnded) {
    const gap = i.phase?.gaps?.find((g) =>
      was?.dark?.some((d) => d.source === g.id && Date.parse(d.since) === Date.parse(g.from)),
    );
    const stop =
      dark === undefined
        ? undefined
        : i.sources
            .find((s) => s.id === dark.source)
            ?.stops?.find((s) => Date.parse(s.at) === Date.parse(dark.since) && dark.trails.includes(s.trail));
    const event = Tid.safeParse(row.phase === "blind" ? stop?.tid : gap?.start);
    const source = CaseTrailSource.safeParse(dark?.source ?? (row.phase === "blind" ? i.phase?.unread?.[0] : gap?.id));
    changes.push({
      ...base,
      kind: "phase",
      from: was?.phase ?? null,
      to: row.phase,
      basis:
        row.phase === "blind"
          ? dark === undefined
            ? "unread"
            : "dark"
          : gap !== undefined
            ? "restored"
            : row.phase === "live"
              ? "activity"
              : "quiet",
      ...(source.success ? { source: source.data } : {}),
      ...(event.success ? { event: event.data } : {}),
    });
  }
  const previousTitle = was?.history?.title_sha256;
  const { sha256: title_sha256 = previousTitle, ...title } = i.title ?? {};
  if (i.title !== undefined && previousTitle !== undefined && title_sha256 !== previousTitle) {
    changes.push({ ...base, kind: "title", ...title, basis: i.title.basis });
  }
  for (const absorbed of row.merged_from) {
    if (was?.merged_from.includes(absorbed)) continue;
    const other = prior.get(absorbed);
    if (other === undefined && !row.seed_fingerprints.includes(absorbed)) continue;
    if (other?.history?.trimmed) trimmed = true;
    changes.push(...(other?.history?.changes ?? []));
    const overlap = [absorbed, ...(other?.seed_fingerprints ?? [])].find((fp) => row.seed_fingerprints.includes(fp));
    changes.push({ ...base, kind: "merge", absorbed, ...(overlap === undefined ? {} : { overlap }) });
  }
  const ordered = [...new Map(changes.map((c) => [JSON.stringify(c), c])).values()].sort(
    (a, b) => Date.parse(a.at) - Date.parse(b.at),
  );
  return {
    ...(trimmed || ordered.length > CASE_CHANGE_MAX ? { trimmed: true } : {}),
    ...(title_sha256 === undefined ? {} : { title_sha256 }),
    changes: ordered.slice(-CASE_CHANGE_MAX),
  };
}

function titleCause(c: Case, store: EvidenceStore): NonNullable<Observation["title"]> {
  const { subject, ...slots } = c.headline.slots;
  const id = c.headline.id;
  const actor = c.actors.find((a) => a.value === subject);
  const sha256 = sha256Hex(canonicalJson({ id, slots, subject: actor?.actor_id ?? null }));
  const findings = c.findings.flatMap((f) => store.findings.get(f) ?? []);
  const finding = headFinding(findings)?.finding_id;
  const pattern = PATTERNS.find((p) => (id === "headline.no_subject" ? slots.case === p.id : headlineFor(p.id) === id));
  if (pattern !== undefined) {
    const required = new Set(pattern.requires.flatMap((types) => types.map(statementSentence)));
    const event = c.timeline
      .filter((t) => t.proposed_by === "code" && required.has(t.sentence.id))
      .flatMap((t) => t.cites)
      .find((ref) => Tid.safeParse(ref).success);
    return { sha256, basis: "pattern", ...(event === undefined ? {} : { event }) };
  }
  if (id === "headline.finding" || id === "headline.finding_only")
    return { sha256, basis: "finding", ...(finding === undefined ? {} : { finding }) };
  return { sha256, basis: "scope" };
}

export function withHistory(
  result: CasesResult,
  input: Pick<CasesInput, "verdicts" | "store" | "sources" | "decisions">,
  loweringFinding: (fingerprints: ReadonlySet<string>, store: EvidenceStore) => Finding | undefined,
): CasesResult {
  const prior = new Map((input.verdicts ?? []).map(({ entry }) => [entry.case_id, entry]));
  const at = input.store.aws_now;
  const observe = (
    row: Observation["row"],
    status: StatusResult,
    phase?: PhaseResult,
    title?: Observation["title"],
    activeSince?: IsoDateTime | null,
  ) => {
    const was = prior.get(row.case_id);
    const fingerprints = new Set([row.case_id, ...row.seed_fingerprints, ...(was?.seed_fingerprints ?? [])]);
    const lowered =
      was?.status === "active_attack" && row.status === "suspected" && status.basis === "suspected"
        ? loweringFinding(fingerprints, input.store)?.finding_id
        : undefined;
    return historyOf({
      at,
      row,
      status,
      prior,
      sources: input.sources,
      decisions: caseDecisionsOf(input.decisions, row.case_id, true),
      ...(phase === undefined ? {} : { phase }),
      ...(title === undefined ? {} : { title }),
      ...(lowered === undefined ? {} : { lowered }),
      ...(activeSince === undefined ? {} : { activeSince }),
    });
  };
  return {
    ...result,
    cases: result.cases.map((r) => {
      const kept = result.kept?.get(r.case.case_id);
      const earlier = result.earlier?.get(r.case.case_id);
      const phase = result.mended?.get(r.case.case_id) ?? r.phase;
      const retained =
        kept?.status === r.case.status ||
        (earlier !== undefined && r.case.actors.length === 0 && earlier.view.status === r.case.status);
      return {
        ...r,
        history: observe(
          { ...r.case, ...heldLine(r.held), ...(r.episodes === undefined ? {} : { episodes: r.episodes }) },
          r.status,
          phase,
          retained ? undefined : titleCause(r.case, input.store),
          r.active_since,
        ),
      };
    }),
    ...(result.carried === undefined
      ? {}
      : {
          carried: result.carried.map((r) => {
            const phase = result.mended?.get(r.entry.case_id);
            const history = observe(r.entry, r.status, phase);
            const entry = { ...r.entry, history };
            if (r.view === null) return { ...r, entry };
            const { active_since: _since, episodes: _episodes, ...view } = r.view;
            const episode = latestAttack(entry.episodes);
            return {
              ...r,
              entry,
              view: {
                ...view,
                history,
                ...(entry.episodes === undefined ? {} : { episodes: entry.episodes }),
                ...(entry.status === "active_attack" && episode !== undefined ? { active_since: episode.at } : {}),
              },
            };
          }),
        }),
  };
}
