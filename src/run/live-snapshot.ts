export { agentsSettingOf } from "./live-agents.js";

import { renderVulnFix, type VulnFixSpec } from "../agent/harden/fix-templates/vulns.js";
import { ruleDraftConfirmed } from "../agent/jobs/harden.js";
import { defendOn } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { installedAiWords } from "../authority/scanner-ai.js";
import {
  type Actor as ConsoleActor,
  type Case as ConsoleCase,
  type DarkSource,
  type Evidence,
  estate,
  HARDEN_VIEW_KINDS,
  type HardenView,
  HardenView as HardenViewSchema,
  LIVE_SNAPSHOT_READ_MAX_BYTES,
  type LiveSnapshot,
  type NeedsYou,
  type PlanView,
  type PreviewView,
  readSnapshot,
  readStoredSnapshot,
  SEVERITIES,
  type Sentence,
  type SnapshotRead,
  say,
  TRAIL_STOP_CALLS,
  type TriageRow,
  TriageRow as TriageRowSchema,
} from "../console/model/cases.js";
import {
  changedReachCases,
  mergedPqReadiness,
  readReachForMerge,
  restoreSnapshot,
  storedSnapshot,
  withoutReach,
} from "../console/model/reach-storage.js";
import { noEvaluation } from "../console/model/reach-test.js";
import { caseShort, DARK_WORDS, rankCases, urgentSeverity } from "../console/now.js";
import { type AgentsBlockAt, agentsViewRunsOf } from "../console/pages/agents.js";
import { AGENT_DENIED_WORDS, routeProofSentence } from "../console/words/agents.js";
import { BLIND_WORDS } from "../console/words/blind.js";
import { CASE_AUDIT_WORDS } from "../console/words/case-audit.js";
import { CASE_PAGE_WORDS as PW } from "../console/words/case-response.js";
import { failedReads } from "../console/words/run-gaps.js";
import { unreadSentences } from "../console/words/unread.js";
import { dateTimeWords } from "../console/words/when.js";
import { planWordsMismatch } from "../defend/plan-words.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import { type Actor, type ActorId, type ActorKind, actorIdOf } from "../intel/actor.js";
import type { Case, CaseEvent, SentenceRef } from "../intel/casefile.js";
import type { PhaseGap } from "../intel/coverage-phase.js";
import { kindOfArn } from "../intel/jewel-actions.js";
import { renderSentence, type SentencePart } from "../intel/sentences.js";
import type { EvidenceStore } from "../intel/store.js";
import { dayStartMs, deriveDaySpend } from "../llm/spend.js";
import {
  type AgentsResult,
  type HardenRecord,
  NO_MODEL_GRANTED_WORDS,
  type VulnFixRecord,
} from "../model/agents-result.js";
import {
  ADVISORY_CASE_MAX,
  CASE_DARK_MAX,
  CASE_INDEX_MAX,
  type CaseIndex,
  type CaseIndexEntry,
  hourlyCasesWin,
  MODEL_FOUND_CASE_WORDS,
} from "../model/case-index.js";
import { aboutDecoy, DECOY } from "../model/decoy-words.js";
import type { EventRecord } from "../model/event.js";
import { evidenceIdOf } from "../model/evidence.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { scopeProfile } from "../model/manifest.js";
import { type IsoDateTime, KeyedHash, type RunId, sha256Hex, type Tid } from "../model/primitives.js";
import { SIGNED_LANE_SPEND_UNAVAILABLE } from "../model/scanner-words.js";
import type { HandleTable } from "../normalise/handles.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";
import { copyFor } from "../render/templates.js";
import { changedCitedRefs, nameable, touchesDecoy, verifiedTrailEvent } from "../rules/evidence-view.js";
import { canonicalJson } from "../state/chain.js";
import { JSON_WRITE_VERSION_BYTES, jsonWriteVersion } from "../state/conditional-json.js";
import { isStateError } from "../state/errors.js";
import type { Ledger } from "../state/ledger.js";
import { eventScopeId, evidenceScopeId, receiptScopeId } from "../state/manifest.js";
import { detailDeadline } from "../state/optional-details.js";
import type { RunObjectEntry } from "../state/rc.js";
import type { StateStore } from "../state/s3.js";
import { storedCondition } from "../state/stored-merge.js";
import { signedPlanKey } from "../verifier/plan/at-rest.js";
import { planHashOf } from "../verifier/plan/challenge.js";
import { casePointer } from "../verifier/plan/rebuild.js";
import { parsePlan } from "../verifier/plan/records.js";
import { citedAuditGroups, isKubeAudit } from "./case-audit.js";
import { actorNames, caseName, estateName, lineChips, reachGaps, refParts, sentenceOf } from "./case-names.js";
import { bucketOfArn, bucketReads, bucketReadsSentence } from "./case-reach.js";
import {
  archiveEvidence,
  fullRows,
  MAX_EVIDENCE,
  mergedEvidence,
  projectedEvidence,
  restoreEvidence,
} from "./case-review.js";
import { caseNames, caseWithoutDecoys, previewWithoutDecoys } from "./decoy-names.js";
import { blastViewOf, caseReach, objectReadsChecked, unionBy } from "./live-snapshot-reach.js";
import {
  FULL_SNAPSHOT_MAX_BYTES,
  type FullSnapshotStore,
  heldSnapshot,
  laterEventAt,
  snapshotBytes,
} from "./live-snapshot-store.js";
import { observedSettings } from "./observed-settings.js";
import { asksForPlan } from "./plan-proposals.js";
import { withRoleCreation } from "./role-creation.js";
import { scanReadPass } from "./scan-read.js";
import type { CaseRecord, CasesResult, EarlierView, PhaseMend } from "./steps/common.js";

// (wiring audit 2, A8 and D2): the run's cases as the console reads them. Two products, both code:

const MAX_CASES = 50;
const MAX_TIMELINE = 500;
const MAX_ACTORS = 200;

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The view of a case a check with a narrower read raised (steps/cases.ts narrowedCases), laid over the view Now last
 * showed: the raise's status, phase, dark sources and last record, its severity and headline where it raised them, and
 * every actor, step, finding, record and line either view holds. A kept actor keeps its place in the case and its earliest sighting; nothing the
 * earlier view showed is taken away.
 */
export function keptView(was: ConsoleCase, next: ConsoleCase): ConsoleCase {
  const actors = unionBy(was.actors, next.actors, (a) => a.actor_id, MAX_ACTORS).map((a) => {
    const n = next.actors.find((x) => x.actor_id === a.actor_id);
    if (n === undefined) return a;
    return {
      ...a,
      first_seen: Date.parse(n.first_seen) < Date.parse(a.first_seen) ? n.first_seen : a.first_seen,
      last_seen: Date.parse(n.last_seen) > Date.parse(a.last_seen) ? n.last_seen : a.last_seen,
      state: n.state,
    };
  });
  const text = (x: unknown) => JSON.stringify(x);
  const { active_since: _since, episodes: _episodes, ...base } = was;
  const records = mergedEvidence(was, next);
  const shown = new Set(records.evidence.map((e) => e.id));
  const exposedCount = Math.max(was.exposed_count ?? 0, next.exposed_count ?? 0);
  return {
    ...base,
    ...(next.active_since === undefined ? {} : { active_since: next.active_since }),
    ...(next.episodes === undefined ? {} : { episodes: next.episodes }),
    ...(next.history === undefined ? {} : { history: next.history }),
    ...(next.response?.scan === undefined ? {} : { response: next.response }),
    status: next.status,
    merged_from: next.merged_from,
    phase: next.phase,
    severity: next.severity.word === was.severity.word ? was.severity : next.severity,
    headline: next.status === was.status ? was.headline : next.headline,
    updated_at: Date.parse(next.updated_at) > Date.parse(was.updated_at) ? next.updated_at : was.updated_at,
    actors,
    timeline: unionBy(
      was.timeline,
      next.timeline.filter((t) => t.cites.every((id) => shown.has(id))),
      (t) => t.id,
      MAX_TIMELINE,
    ).sort((a, b) => Date.parse(a.at) - Date.parse(b.at) || cmp(a.id, b.id)),
    blast_radius: caseReach(was, next),
    object_reads_checked: was.object_reads_checked && next.object_reads_checked,
    findings: unionBy(was.findings, next.findings, (f) => f, 500),
    ...records,
    could_not_check: unionBy(was.could_not_check, next.could_not_check, text, 16),
    still_exposed: unionBy(was.still_exposed, next.still_exposed, text, 16),
    ...(exposedCount > 0 ? { exposed_count: exposedCount } : {}),
    ...(next.dark === undefined ? {} : { dark: next.dark }),
  };
}

export interface RestartStep {
  readonly evidence: Evidence;
  readonly sentence: Sentence;
}

/** The step for the start call `tid`: a successful StartLogging, with who made it; null for anything else. */
export function restartStepOf(tid: string, store: EvidenceStore, handles: Expand): RestartStep | null {
  const e = store.events.get(tid as never);
  if (e === undefined || e.event_name !== "StartLogging" || e.error_code !== undefined) return null;
  const evidence = evidenceOf(tid, store, []);
  if (evidence === null) return null;
  const [a, b, c] = BLIND_WORDS.restarted;
  const parts: SentencePart[] = [{ text: a }, { ref: tid }, { text: b }, { ref: e.principal.handle }, { text: c }];
  return { evidence, sentence: sentenceOf(parts, handles, store) };
}

function withRestarts(view: ConsoleCase, gaps: readonly PhaseGap[], step: (tid: string) => RestartStep | null) {
  let out = view;
  for (const tid of new Set(gaps.flatMap((g) => (g.start === undefined ? [] : [g.start])))) {
    const from = new Set(gaps.filter((g) => g.start === tid).map((g) => Date.parse(g.from)));
    const stops = view.evidence.filter((e) => TRAIL_STOP_CALLS.has(e.name) && from.has(Date.parse(e.at)));
    const s = step(tid);
    const id = `t/back-${tid.slice(2)}`.slice(0, 66);
    if (s === null) {
      if (!(fullRows(out) ?? out.evidence).some((row) => row.id === evidenceIdOf(tid)))
        out = { ...out, ...projectedEvidence(out.evidence, false) };
      continue;
    }
    if (out.timeline.some((t) => t.id === id)) continue;
    const records = mergedEvidence(out, projectedEvidence([s.evidence], true));
    out = { ...out, ...records };
    if (!out.evidence.some((row) => row.id === s.evidence.id)) continue;
    out = {
      ...out,
      timeline: [
        ...out.timeline,
        {
          id,
          at: s.evidence.at,
          sentence: s.sentence,
          cites: [s.evidence.id, ...stops.map((e) => e.id)].slice(0, 16),
          actor_ids: [],
          proposed_by: "code" as const,
        },
      ].slice(-MAX_TIMELINE),
    };
  }
  return out;
}

/**
 * A view with what a check with a narrower read learned of the case's coverage (steps/cases.ts mendOf): its phase, only
 * the sources still dark, a line for each closed window not told on it yet, each window once, and a timeline step for
 * the start that closed it.
 */
export function mendedView(
  view: ConsoleCase,
  m: PhaseMend,
  step: (tid: string) => RestartStep | null = () => null,
): ConsoleCase {
  const { dark: was, ...rest } = view;
  // Each source dark now, from the view when it names it since the same instant, else as the check read it.
  const darkOf = (id: string): ConsoleCase["dark"] => {
    const since = m.held?.find((h) => h.source === id)?.since;
    const shown = (was ?? []).filter((d) => d.name.estate === id && (since === undefined || d.from === since));
    if (shown.length > 0 || since === undefined) return shown;
    return [{ kind: "trail", name: estate(id), from: since, by_case_actor: false, fallback: null }];
  };
  const dark = m.phase !== "blind" ? [] : m.dark.length === 0 ? (was ?? []) : m.dark.flatMap((id) => darkOf(id) ?? []);
  // A historical line without seconds identifies the whole ending minute. New short
  // windows preserve seconds, so disjoint gaps in the same minute stay distinct.
  const toldWindows = view.could_not_check.flatMap((x) => {
    const sources = x.flatMap((part) => (typeof part === "string" ? [] : [part.estate]));
    const at = /was off from (.+?, )(\d\d:\d\d(?::\d\d)? UTC) to ((?:.+?, )?\d\d:\d\d(?::\d\d)? UTC)/u.exec(
      x.filter((p) => typeof p === "string").join(""),
    );
    if (sources.length === 0 || !at?.[1] || !at[2] || !at[3]) return [];
    const from = Date.parse(at[1] + at[2]);
    const end = at[3].includes(",") ? at[3] : at[1] + at[3];
    const to = Date.parse(end) + (/\d\d:\d\d:\d\d UTC$/.test(end) ? 999 : 59_999);
    return sources.map((id) => ({ id, from, to }));
  });
  const fresh = m.gaps.filter(
    (g) => !toldWindows.some((w) => w.id === g.id && w.from <= Date.parse(g.from) && Date.parse(g.to) <= w.to),
  );
  const lines = gapLines(fresh, caseShort(view), m.dark);
  // Each earlier gap line is worded by the sources dark now: not logging while its source is dark, logging once back.
  const gapOf = (x: Sentence) => x.some((p) => typeof p === "string" && p.includes("was off from"));
  const darkIn = (x: Sentence) => x.some((p) => typeof p !== "string" && m.dark.includes(p.estate));
  const worded = view.could_not_check.map((x) =>
    !gapOf(x)
      ? x
      : x.map((p) =>
          typeof p !== "string" ? p : darkIn(x) ? BLIND_WORDS.gapDarkAgain(p) : BLIND_WORDS.gapBackAgain(p),
        ),
  );
  // A window told while dark and again after reads the same once worded: told once.
  const earlier = worded.filter((x, i) => worded.findIndex((y) => JSON.stringify(y) === JSON.stringify(x)) === i);
  const at = earlier.filter((x) => JSON.stringify(x).includes("was off from")).length;
  const laid: ConsoleCase = {
    ...rest,
    phase: m.phase,
    ...(dark.length === 0 ? {} : { dark }),
    could_not_check: [...earlier.slice(0, at), ...lines, ...earlier.slice(at)].slice(0, 16),
  };
  return withRestarts(laid, m.gaps, step);
}

/** Each view a check with a narrower read learned something of (`mended`), with it (mendedView). */
export function withMended(
  views: readonly ConsoleCase[],
  mended: ReadonlyMap<string, PhaseMend> | undefined,
  step?: (tid: string) => RestartStep | null,
): ConsoleCase[] {
  return views.map((c) => {
    const m = mended?.get(c.case_id);
    return m === undefined ? c : mendedView(c, m, step);
  });
}

/**
 * A case decided again without its calls read again (steps/cases.ts earlierViewsOf): this run's status, phase,
 * severity, dark sources and response over the earlier view's actors, timeline, records, reach and confidence, with one
 * line naming this run's read first among what cannot be seen.
 */
export function earlierView(
  was: ConsoleCase,
  next: ConsoleCase,
  e: Pick<EarlierView, "read" | "again" | "check">,
): ConsoleCase {
  const laid = keptView(was, next);
  const check = BLIND_WORDS.check(e.check.kind, dateTimeWords(Date.parse(e.check.started)));
  const span = (r: NonNullable<EarlierView["read"]>) =>
    [dateTimeWords(Date.parse(r.from)), dateTimeWords(Date.parse(r.to))] as const;
  const line: Sentence = [
    e.again === true
      ? e.read === null
        ? BLIND_WORDS.againNone(check)
        : BLIND_WORDS.again(check, ...span(e.read))
      : e.read === null
        ? BLIND_WORDS.earlierNone(check)
        : BLIND_WORDS.earlier(check, ...span(e.read)),
  ];
  const told = (x: Sentence) => BLIND_WORDS.isEarlier(x.filter((p) => typeof p === "string").join(""));
  const text = (x: unknown) => JSON.stringify(x);
  const gaps = next.could_not_check.filter((x) => text(x).includes("was off from"));
  const reach = was.object_reads_checked && !laid.object_reads_checked ? reachGaps(laid) : [];
  const prior = was.could_not_check.filter((x) => !told(x));
  // Only the sources this run read dark or not in full.
  const { unread: _unread, dark: _dark, ...rest } = laid;
  return {
    ...rest,
    ...(e.again === true ? {} : { evidence_review: undefined }),
    // A heading this run built from actors it read is its own; one built with no actor read keeps the earlier one.
    headline: next.actors.length === 0 ? laid.headline : next.headline,
    // Never lowered by a run that did not read the calls.
    severity: rankOf(next.severity.word) > rankOf(was.severity.word) ? next.severity : was.severity,
    response: next.response,
    agent: next.agent,
    holds_expire_at: next.holds_expire_at,
    ...(next.unread === undefined ? {} : { unread: next.unread }),
    ...(next.dark === undefined ? {} : { dark: next.dark }),
    could_not_check: [line, ...unionBy(unionBy(reach, prior, text, 15), gaps, text, 15)],
  };
}

const rankOf = (word: ConsoleCase["severity"]["word"]): number => SEVERITIES.length - SEVERITIES.indexOf(word);

export function withEarlier(
  built: readonly ConsoleCase[],
  earlier: ReadonlyMap<string, EarlierView> | undefined,
): ConsoleCase[] {
  return built.map((c) => {
    const e = earlier?.get(c.case_id);
    return e === undefined ? c : earlierView(e.view, c, e);
  });
}

/** The built views, each case a check with a narrower read raised laid over the view Now last showed (keptView). */
export function withKept(
  built: readonly ConsoleCase[],
  kept: ReadonlyMap<string, ConsoleCase> | undefined,
): ConsoleCase[] {
  return built.map((c) => {
    const was = kept?.get(c.case_id);
    return was === undefined ? c : keptView(was, c);
  });
}

/**
 * A blind case's dark sources as its index line keeps them. More than the line holds is not kept at all: such a line
 * closes nothing at a later narrow check, and the next wider check decides it.
 */
export function heldLine(held: CaseIndexEntry["dark"]): { dark?: NonNullable<CaseIndexEntry["dark"]> } {
  return held === undefined || held.length === 0 || held.length > CASE_DARK_MAX ? {} : { dark: held };
}

const CASE_INDEX_BYTES = 4 * 1024 * 1024;

// The index and case notice readers both cap this object at 4 MiB. Keep current case rows and their episode
// references first, then closed case rows, then the newest changes that fit for each case.
function caseRowsWithinLimit(index: Omit<CaseIndex, "cases">, current: CaseIndexEntry[], closed: CaseIndexEntry[]) {
  const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value), "utf8");
  const rows = [...current, ...closed].slice(0, CASE_INDEX_MAX);
  const limit = CASE_INDEX_BYTES;
  if (bytes({ ...index, cases: rows }) <= limit) return rows;
  let available = limit - bytes({ ...index, cases: [] });
  const core = rows.flatMap(({ history, ...row }, position) => {
    const minimum =
      history !== undefined && history.changes.length > 0
        ? { ...history, trimmed: true as const, changes: [] }
        : history;
    const base = minimum === undefined ? row : { ...row, history: minimum };
    const minimumBytes = bytes(base);
    const size = minimumBytes + Number(position > 0);
    if (position >= current.length && size > available) return [];
    available -= size;
    return [{ base, minimumBytes, history }];
  });
  let histories = core.filter(({ history }) => history?.changes.length).length;
  return core.map(({ base, minimumBytes, history }) => {
    if (!history?.changes.length) return base;
    const share = Math.floor(available / histories--);
    for (let skip = 0; skip < history.changes.length; skip++) {
      const kept = skip === 0 ? history : { ...history, trimmed: true as const, changes: history.changes.slice(skip) };
      const candidate = { ...base, history: kept };
      const extra = bytes(candidate) - minimumBytes;
      if (extra <= share) {
        available -= extra;
        return candidate;
      }
    }
    return base;
  });
}

/** The run's case index: the identity fields of each case, in case id order. */
export function caseIndexOf(run_id: RunId, at: IsoDateTime, cases: CasesResult): CaseIndex {
  const decided = cases.cases.map((r) => ({
    case_id: r.case.case_id,
    ...(r.case.origin === undefined ? {} : { origin: r.case.origin }),
    merged_from: [...r.case.merged_from],
    opened_at: r.case.opened_at,
    updated_at: r.case.updated_at,
    seed_fingerprints: r.case.origin === "model-found" ? [r.case.case_id] : [...r.case.seed_fingerprints],
    status: r.case.status,
    phase: r.case.phase,
    severity: r.case.severity,
    case_sha256: r.case_sha256,
    ...(r.episodes === undefined ? {} : { episodes: r.episodes }),
    ...(r.history === undefined ? {} : { history: r.history }),
    ...(r.case.phase === "blind" ? heldLine(r.held) : {}),
  }));
  // The cases carried from earlier runs keep their lines, so the next run reads them again.
  const ids = new Set(decided.flatMap((e) => [e.case_id, ...e.merged_from]));
  const carried = (cases.carried ?? []).map((c) => c.entry).filter((e) => !ids.has(e.case_id));
  const closed = [...(cases.closed ?? [])].sort(
    (a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at) || cmp(a.case_id, b.case_id),
  );
  const index = { v: 1 as const, run_id, at, ...(cases.prior_unread && { prior_unread: true as const }) };
  const current = [...decided, ...carried].sort((a, b) => cmp(a.case_id, b.case_id));
  return {
    ...index,
    cases: caseRowsWithinLimit(index, current, closed).sort((a, b) => cmp(a.case_id, b.case_id)),
  };
}

/** Publish the same bounded history in the code and agent snapshots as in the sealed index. */
export function indexedHistories(result: CasesResult, index: CaseIndex): CasesResult {
  const trimmed = new Map(
    index.cases.flatMap((row) => (row.history?.trimmed ? [[row.case_id, row.history] as const] : [])),
  );
  if (!trimmed.size) return result;
  const cases = result.cases.map((record) => {
    const history = trimmed.get(record.case.case_id);
    return history ? { ...record, history } : record;
  });
  const carried = result.carried?.map((record) => {
    const history = trimmed.get(record.entry.case_id);
    return history
      ? { ...record, entry: { ...record.entry, history }, view: record.view && { ...record.view, history } }
      : record;
  });
  return { ...result, cases, ...(carried ? { carried } : {}) };
}

// ---- estate names ----

type Expand = Pick<HandleTable, "expand">;

/** One line per closed gap over the case's covering sources: each window once, however many sources shared it. */
function gapLines(gaps: readonly PhaseGap[], ref: string, dark: readonly string[] = []): Sentence[] {
  const byWindow = new Map<string, PhaseGap[]>();
  for (const g of gaps) byWindow.set(`${g.from}|${g.to}`, [...(byWindow.get(`${g.from}|${g.to}`) ?? []), g]);
  const lines: Sentence[] = [];
  for (const same of byWindow.values()) {
    const first = same[0];
    if (!first) continue;
    const sources = [...new Set(same.map((g) => g.id))];
    // Keep every source in the saved sentence so a later refresh can check each id.
    // Sixteen names and their separators fit the forty-part sentence limit.
    for (let i = 0; i < sources.length && lines.length < 16; i += 16) {
      const batch = sources.slice(i, i + 16);
      const words = BLIND_WORDS.gap(
        first.from,
        first.to,
        batch.length - 1,
        ref,
        batch.some((id) => dark.includes(id)),
      );
      const line = say`${DARK_WORDS.trail} ${estate(batch[0] ?? first.id)} ${words}`;
      if (batch.length > 1) {
        line.push(batch.length === 2 ? " The other source was " : " The other sources were ");
        for (const [index, id] of batch.slice(1).entries()) {
          if (index > 0) line.push(", ");
          line.push(estate(id));
        }
        line.push(".");
      }
      lines.push(line);
    }
  }
  return lines;
}

/** A handle as the reader is shown it: the side table's display name as an estate part, else the handle itself. */
function estateOf(handles: Expand, ref: string): { estate: string } {
  return estateName(handles, ref);
}

function partsSentence(parts: readonly SentencePart[], handles: Expand, store?: EvidenceStore): Sentence {
  return sentenceOf(parts, handles, store);
}

/** A case title without the account number it was written with: the case page's facts name the account. */
function titleOf(head: Sentence): Sentence {
  const out = head.map((p) => (typeof p === "string" ? p.replace(/\s*\(\d{12}\)/g, "") : p));
  return out.some((p) => typeof p !== "string" || p !== "") ? (out as Sentence) : head;
}

function refSentence(ref: SentenceRef | null, handles: Expand, fallback: Sentence, store?: EvidenceStore): Sentence {
  if (ref === null) return fallback;
  try {
    return partsSentence(renderSentence(ref.id, ref.slots), handles, store);
  } catch {
    return fallback;
  }
}

// ---- evidence ----

export { evidenceIdOf };

function evidenceOf(ref: string, store: EvidenceStore, actorIds: readonly string[]): Evidence | null {
  const id = evidenceIdOf(ref);
  if (id === null) return null;
  const name = (n: string): string => caseName(n, "unnamed");
  if (ref.startsWith("t/")) {
    const e = store.events.get(ref as never);
    if (e === undefined) return null;
    return {
      id,
      at: e.time,
      source: "cloudtrail",
      account: e.account,
      region: e.region,
      name: name(e.event_name),
      event_id: ref.slice(2),
      says:
        e.error_code === undefined
          ? say`CloudTrail recorded ${name(e.event_name)} in account ${e.account}, ${e.region}.`
          : say`CloudTrail recorded a refused ${name(e.event_name)} call in account ${e.account}, ${e.region}.`,
      fields: [{ field: "outcome", value: estate(e.error_code === undefined ? "succeeded" : "refused") }],
      actor_ids: actorIds.slice(0, 40),
    };
  }
  const r = store.evidence.get(ref as never);
  if (r === undefined || isKubeAudit(r)) return null;
  return {
    id,
    at: r.observed_at,
    source: "inventory",
    account: r.source.account,
    region: r.source.region,
    name: name(r.source.api),
    event_id: null,
    says: say`Warden read this ${r.kind} record with ${name(r.source.api)} in account ${r.source.account}.`,
    fields: [],
    actor_ids: actorIds.slice(0, 40),
  };
}

// ---- the case ----

const ACTOR_WHAT: Readonly<Record<ActorKind, string>> = {
  principal: "IAM principal",
  session: "Session",
  access_key: "Access key",
  source_ip: "Source address",
  asn: "Network",
  user_agent: "User agent",
  workload: "Workload",
};

/** A narrative sentence that passed both gates, with its references left for the surface and the records it cites. */
export interface ShownNarrative {
  readonly case_id: string;
  readonly sentences: readonly { readonly parts: readonly SentencePart[]; readonly refs: readonly string[] }[];
}

export interface CaseProjection {
  readonly store: EvidenceStore;
  readonly handles: Expand;
  readonly defend_on: boolean;
  readonly plan: PlanView | null;
  /** The agents' narrative for this case, or null when the agents did not run for it. */
  readonly narrative: ShownNarrative | null;
  /** Why the case has no narrative, when it has none. */
  readonly narrative_off: Sentence;
  readonly dark_since: IsoDateTime | null;
}

/** The finding a "severity.finding" reason names: of that rule, at the case's severity. */
function worstFindingOf(c: Case, store: EvidenceStore): NonNullable<ConsoleCase["severity"]["finding"]> | null {
  const rule = c.severity_because?.id === "severity.finding" ? c.severity_because.slots.rule : undefined;
  if (typeof rule !== "string") return null;
  const f = [...c.findings]
    .sort()
    .map((id) => store.findings.get(id))
    .find((x) => x !== undefined && x.rule_id === rule && x.severity.assigned === c.severity);
  return f === undefined ? null : { id: f.finding_id, rule: f.rule_id, title: f.title };
}

function severityShown(c: Case, p: CaseProjection, confidence: ConsoleCase["confidence"]): ConsoleCase["severity"] {
  const worst = worstFindingOf(c, p.store);
  if (worst !== null) {
    const because = say`${PW.severity_finding} ${worst.title} (${worst.rule}).`;
    return { word: c.severity, because, confidence, finding: worst };
  }
  const because = refSentence(c.severity_because, p.handles, say`Code decided this severity from the case's findings.`);
  return { word: c.severity, because, confidence };
}

function startedGaps(r: CaseRecord): PhaseGap[] {
  return (r.phase.gaps ?? []).filter((g) => g.start !== undefined);
}

function actorStateOf(c: Case): ConsoleActor["state"] {
  if (c.status === "contained") return "contained";
  return c.phase === "quiet" || c.status === "closed" ? "quiet" : "active";
}

const DELETIONS = new WeakMap<EvidenceStore, ReadonlyMap<string, { tid: Tid; at: string }>>();

function keyDeletions(store: EvidenceStore) {
  const previous = DELETIONS.get(store);
  if (previous !== undefined) return previous;
  const found = new Map<string, { tid: Tid; at: string }>();
  for (const tid of store.byEventName.get("DeleteAccessKey") ?? []) {
    const e = store.events.get(tid);
    if (e === undefined || e.event_source !== "iam.amazonaws.com" || e.error_code !== undefined) continue;
    const key = KeyedHash.safeParse(e.request.accessKeyId);
    if (!key.success) continue;
    const id = `${e.account}/${actorIdOf("access_key", key.data)}`;
    const prior = found.get(id);
    if (prior === undefined || Date.parse(e.time) > Date.parse(prior.at)) found.set(id, { tid: e.tid, at: e.time });
  }
  DELETIONS.set(store, found);
  return found;
}

// The case's timeline from its stored evidence: every call its findings cite has a line saying who made it, where and
// when, as its record holds it. A confirmed statement about a call (a signed network or deployer list's label among
// them) stands in its place; a list that is absent, and so confirms nothing, never takes a call's line away.
function callLine(e: EventRecord, actorIds: readonly string[]): CaseEvent {
  return {
    at: e.time,
    sentence: {
      id: e.error_code === undefined ? "claim.did" : "claim.attempted",
      slots: { at: e.time, actor: e.principal.handle, account: e.account, action: admitValue(e.event_name) },
    },
    cites: [e.tid],
    actor_ids: actorIds as ActorId[],
    proposed_by: "code",
  };
}

function timelineLines(c: Case, store: EvidenceStore, actorsByRef: ReadonlyMap<string, string[]>): CaseEvent[] {
  const lines: CaseEvent[] = [];
  const uses = new Set<string>();
  const calls = new Set<string>();
  for (const line of c.timeline.slice(0, MAX_TIMELINE)) {
    if (!["claim.minted", "claim.did", "claim.attempted"].includes(line.sentence.id)) {
      lines.push(line);
      continue;
    }
    for (const ref of line.cites) uses.add(ref);
    const first = line.cites[0];
    const event = store.events.get(first as Tid);
    if (!event || calls.has(event.tid)) continue;
    calls.add(event.tid);
    lines.push(callLine(event, actorsByRef.get(event.tid) ?? []));
  }
  const said = new Set(lines.flatMap((line) => line.cites));
  const refs = [...uses, ...c.findings.flatMap((id) => store.findings.get(id)?.evidence.map(({ ref }) => ref) ?? [])];
  for (const ref of refs) {
    if (lines.length >= MAX_TIMELINE) break;
    const e = ref.startsWith("t/") ? store.events.get(ref as Tid) : undefined;
    if (e === undefined || said.has(e.tid)) continue;
    said.add(e.tid);
    lines.push(callLine(e, actorsByRef.get(e.tid) ?? []));
  }
  return lines.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}

const ON_DECOY = ` It was made on ${DECOY}.`;

function consoleCaseHeadline(c: Case, p: CaseProjection): Sentence {
  const head = refSentence(c.headline, p.handles, say`A case code opened from this run's findings.`, p.store);
  if (c.headline.id !== "headline.finding_only") return titleOf(head);
  let caller: EventRecord["principal"] | undefined;
  for (const id of c.findings) {
    const finding = p.store.findings.get(id);
    for (const { ref } of finding?.evidence ?? []) {
      const event = p.store.events.get(ref as Tid);
      if (!event || !finding || !verifiedTrailEvent(finding, event)) continue;
      const observed = event.principal;
      if (caller !== undefined && (caller.arn_h !== observed.arn_h || caller.handle !== observed.handle))
        return titleOf(head);
      caller ??= observed;
    }
  }
  if (caller === undefined || p.handles.expand(caller.handle) === undefined) return titleOf(head);
  return titleOf([...head, " · ", ...refParts(p.handles, caller.handle)]);
}

/** The intel case as the console draws it. Estate names are Estate parts; ids and times are code's. */
export function consoleCaseOf(r: CaseRecord, input: CaseProjection): ConsoleCase {
  const c = r.case;
  const speaksOfDecoys = c.findings.some((id) => aboutDecoy(input.store.findings.get(id) ?? { rule_id: "" }));
  const p = { ...input, handles: caseNames(c.findings, input.store, input.handles) };
  const objectReads = !r.evidence_unread && objectReadsChecked(c, p.store);
  const evidence = new Map<string, Evidence>();
  const audit = citedAuditGroups(c.findings, p.store, p.handles);
  const actorsByRef = new Map<string, string[]>();
  for (const a of c.actors)
    for (const ref of a.evidence) actorsByRef.set(ref, [...(actorsByRef.get(ref) ?? []), a.actor_id]);
  const displayed = new Set<string>();
  const failed = new Set(failedReads(p.store.coverage.receipts).map(receiptScopeId));
  let complete = !r.evidence_unread && !r.phase.unread?.length;
  const rejected = changedCitedRefs(
    c.findings.flatMap((id) => p.store.findings.get(id) ?? []),
    p.store,
  );
  const cite = (ref: string): string | null => {
    if (rejected.has(ref)) {
      complete = false;
      return null;
    }
    const group = audit.get(ref);
    const id = group?.id ?? evidenceIdOf(ref);
    if (id === null) {
      if (ref.startsWith("e/") || ref.startsWith("t/")) complete = false;
      return null;
    }
    if (evidence.has(id)) return displayed.has(id) ? id : null;
    const e =
      group ??
      withRoleCreation(evidenceOf(ref, p.store, actorsByRef.get(ref) ?? []), p.store.events.get(ref as Tid), p.handles);
    if (e === null) {
      complete = false;
      return null;
    }
    if (failed.size > 0) {
      const inv = p.store.evidence.get(ref as never);
      const event = p.store.events.get(ref as Tid);
      const scope = inv ? evidenceScopeId(inv) : event ? eventScopeId(event) : null;
      if (scope !== null && failed.has(scope)) complete = false;
    }
    evidence.set(id, e);
    if (displayed.size >= MAX_EVIDENCE) return null;
    displayed.add(id);
    return id;
  };
  const cites = (refs: readonly string[], max: number): string[] =>
    [...new Set(refs.flatMap((x) => cite(x) ?? []))].slice(0, max);

  for (const record of [r.episodes?.onset, r.episodes?.reopened]) {
    if (record !== undefined) cite(record.event);
  }

  for (const change of r.history?.changes ?? []) {
    if ("event" in change && change.event !== undefined) cite(change.event);
  }

  const accountOf = (a: Actor): string | null => {
    for (const ref of a.evidence) {
      const e = ref.startsWith("t/") ? p.store.events.get(ref as never) : undefined;
      if (e !== undefined) return e.account;
    }
    return null;
  };
  const shown = actorNames(p.handles, c.actors, p.store);
  const shownBase = new Map([...shown].map(([id, x]) => [id, x.base]));
  const actors: ConsoleActor[] = [];
  for (const a of c.actors.slice(0, MAX_ACTORS)) {
    const account = accountOf(a);
    const deleted = a.kind === "access_key" ? keyDeletions(p.store).get(`${account}/${a.actor_id}`) : undefined;
    const deletion = deleted === undefined ? null : cite(deleted.tid);
    const ev = cites(deletion === null || deleted === undefined ? a.evidence : [deleted.tid, ...a.evidence], 64);
    if (ev.length === 0) continue;
    actors.push({
      actor_id: a.actor_id,
      kind: a.kind,
      value: shown.get(a.actor_id)?.value ?? estateOf(p.handles, a.value),
      what: ACTOR_WHAT[a.kind],
      account,
      first_seen: a.first_seen,
      last_seen: a.last_seen,
      entry: a.entry,
      role_in_case: a.role_in_case,
      generation: a.generation ?? null,
      parent: null,
      state: actorStateOf(c),
      evidence: ev,
    });
  }
  const onDecoy = (refs: readonly string[]) =>
    refs.some((ref) => touchesDecoy(p.store.events.get(ref as Tid) ?? {}, "target"));
  const timeline = timelineLines(c, p.store, actorsByRef).flatMap((t: CaseEvent, i: number) => {
    if (t.cites.some((ref) => rejected.has(ref))) return [];
    const ev = cites(t.cites, 16);
    if (ev.length === 0) return [];
    return [
      {
        id: `t/${i + 1}`,
        at: t.at,
        sentence: [
          ...refSentence(t.sentence, p.handles, say`A recorded call this case rests on.`, p.store).slice(0, 39),
          ...(speaksOfDecoys && onDecoy(t.cites) ? [ON_DECOY] : []),
        ],
        cites: ev,
        actor_ids: lineChips(actors, t.actor_ids, shownBase).slice(0, 40),
        proposed_by: t.proposed_by === "t4" ? ("agent" as const) : ("code" as const),
      },
    ];
  });
  const onTimeline = new Set(timeline.flatMap((t) => t.cites));
  for (const [ref, group] of audit) {
    if (cite(ref) === null || timeline.length >= MAX_TIMELINE || onTimeline.has(group.id)) continue;
    timeline.push({
      id: `t/${group.id.slice(3)}`,
      at: group.at,
      sentence: [CASE_AUDIT_WORDS.timeline],
      cites: [group.id],
      actor_ids: [],
      proposed_by: "code",
    });
  }
  if (audit.size > 0) timeline.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const byId = new Map(actors.map((a) => [a.actor_id, a]));
  const swarm =
    c.swarm === null
      ? null
      : {
          nodes: c.swarm.generations
            .flatMap((ids, g) =>
              ids.flatMap((id) => {
                const a = byId.get(id);
                return a === undefined
                  ? []
                  : [
                      {
                        actor_id: id,
                        generation: Math.min(g, 32),
                        state: a.state,
                        appeared_at: a.first_seen,
                        contained_at: null,
                      },
                    ];
              }),
            )
            .slice(0, 200),
          edges: [],
          generations: Math.min(c.swarm.generations.length, 32),
          still_growing: c.swarm.still_growing,
          coordination: [],
        };
  const narrative = (p.narrative?.sentences ?? []).flatMap((s) => {
    const ev = cites(s.refs, 8);
    return ev.length === 0 ? [] : [{ sentence: partsSentence(s.parts, p.handles, p.store), cites: ev }];
  });
  for (const ref of actorsByRef.keys()) cite(ref);
  for (const item of c.still_exposed) for (const ref of item.cites) cite(ref);
  for (const line of c.timeline) for (const ref of line.cites) cite(ref);
  for (const id of c.findings) {
    const finding = p.store.findings.get(id);
    if (finding === undefined) complete = false;
    for (const citation of finding?.evidence ?? []) cite(citation.ref);
  }
  const dark: DarkSource[] = r.phase.dark.slice(0, 12).map((id) => ({
    kind: "trail",
    name: estate(id),
    from: p.dark_since ?? c.updated_at,
    by_case_actor: false,
    fallback: null,
  }));
  const unread = (r.phase.unread ?? []).slice(0, 12).map((id) => ({ kind: "trail" as const, name: estate(id) }));
  // A queued proposal with no scanner item (a shared role or pod only the verifier can act for) is pending too.
  const requests = r.plan_request !== null && r.plan_request !== undefined && asksForPlan(r.plan_request) ? 1 : 0;
  const response: ConsoleCase["response"] =
    c.origin === "model-found"
      ? {
          state: "nothing_to_suggest",
          contain_plan_id: null,
          secure_plan_id: null,
          not_suggested: say`Review the evidence for this advisory case.`,
        }
      : p.plan !== null
        ? { state: "ready", contain_plan_id: p.plan.plan_id, secure_plan_id: null, not_suggested: null }
        : !p.defend_on
          ? {
              state: "nothing_to_suggest",
              contain_plan_id: null,
              secure_plan_id: null,
              not_suggested: say`Defend is off on this install.`,
            }
          : requests > 0
            ? { state: "preparing", contain_plan_id: null, secure_plan_id: null, not_suggested: null }
            : {
                state: "nothing_to_suggest",
                contain_plan_id: null,
                secure_plan_id: null,
                not_suggested: say`Code found no response that fits this whole case exactly. Where a finding in it offers one action, that finding's own page plans it.`,
              };
  const inferred = blastViewOf(c, p.handles, (arn, name, handle) => {
    if (bucketOfArn(arn) === null) return null;
    const got = bucketReads(p.store, arn, handle);
    return { says: bucketReadsSentence(got.state, name), evidence: cites(got.trails, 16) };
  });
  const timelineSources = new Set([...onTimeline].map((id) => evidence.get(id)?.source).filter(Boolean));
  const canonical = (handle: string) => String(p.handles.expand(handle as never)?.text ?? handle);
  const observedRows = c.still_exposed
    .filter((x) => x.kind === "secret")
    .map((x) => {
      const jewel = estateOf(p.handles, x.subject);
      return {
        id: sha256Hex(canonical(x.subject)),
        row: {
          jewel,
          class: "secret" as const,
          how: say`A read of ${jewel} was recorded.`,
          certainty: "seen" as const,
          since: p.store.events.get(x.cites[0] as Tid)?.time ?? c.updated_at,
          evidence: cites(x.cites, 16),
        },
      };
    });
  const principalIds = new Set<string>();
  const inferredRows = inferred.jewels.map((row, i) => {
    const handle = c.blast_radius?.jewels[i]?.jewel;
    if (!handle) throw new Error("Missing jewel identity");
    const arn = canonical(handle);
    const id = sha256Hex(arn);
    if (row.certainty === "allowed" && ["role", "user"].includes(kindOfArn(arn) ?? "")) principalIds.add(id);
    return { row, id };
  });
  const seenIds = new Set<string>();
  const unique = [...observedRows, ...inferredRows].filter((j) => {
    if (seenIds.has(j.id)) return false;
    seenIds.add(j.id);
    return true;
  });
  const observedIds = [...new Set(observedRows.map((j) => j.id))];
  const visible = unique.slice(0, 20);
  const hidden = unique.slice(20).map((j) => j.id);
  const blast = {
    ...inferred,
    jewels: visible.map((j) => j.row),
    ...(visible.length && { jewel_ids: visible.map((j) => j.id) }),
    ...(observedIds.length && { observed_ids: observedIds, observed_count: observedIds.length }),
    ...(principalIds.size && { principal_ids: [...principalIds] }),
    ...(hidden.length && { hidden_ids: hidden, hidden_count: hidden.length }),
    ...(!r.reach_tests &&
      c.blast_radius && {
        missing: [[noEvaluation] as Sentence, ...inferred.missing.slice(0, 11)],
      }),
    ...(r.reach_tests && {
      evaluations: r.reach_tests.evaluations,
      tested_count: r.reach_tests.tested,
      denied_count: r.reach_tests.denied,
    }),
  };
  const exposureWords: Readonly<Record<string, string>> = {
    access_key: "Access key",
    secret: "Secret",
    parameter: "Parameter",
  };
  const confidence: ConsoleCase["confidence"] = {
    level: c.confidence.level,
    basis: {
      ...c.confidence.basis,
      evidence_records: Math.max(c.confidence.basis.evidence_records, onTimeline.size),
      independent_sources: Math.max(c.confidence.basis.independent_sources, timelineSources.size),
    },
  };
  const view: ConsoleCase = {
    case_id: c.case_id,
    ...(c.origin === undefined ? {} : { origin: c.origin }),
    merged_from: [...c.merged_from].slice(0, 32),
    opened_at: c.opened_at,
    updated_at: c.updated_at,
    ...(r.active_since === null ? {} : { active_since: r.active_since }),
    ...(r.episodes === undefined ? {} : { episodes: r.episodes }),
    ...(r.history === undefined ? {} : { history: r.history }),
    status: c.status,
    phase: c.phase,
    severity: severityShown(c, p, confidence),
    headline: c.origin === "model-found" ? say`${MODEL_FOUND_CASE_WORDS}` : consoleCaseHeadline(c, p),
    narrative: narrative.slice(0, 24),
    narrative_off: narrative.length > 0 ? null : p.narrative_off,
    timeline,
    actors,
    swarm,
    // the reach the cases step worked out; a case without one says so.
    blast_radius: blast,
    confidence,
    // Every gap the page's strip names is listed here too, so "all checked" is said only when nothing is open.
    could_not_check: [
      ...gapLines(r.phase.gaps ?? [], caseShort(c), [...r.phase.dark, ...(r.phase.unread ?? [])]),
      ...reachGaps({ blast_radius: blast, object_reads_checked: objectReads }),
    ],
    ...(c.still_exposed.length > 16 ? { exposed_count: c.still_exposed.length } : {}),
    still_exposed: c.still_exposed.slice(0, 16).map((x) => ({
      what: say`${exposureWords[x.kind] ?? "Credential"} ${estateOf(p.handles, x.subject)} was in reach of this case's actors.`,
      do: say`Rotate it where it is used; Warden cannot rotate it for you.`,
    })),
    object_reads_checked: objectReads,
    holds_expire_at: c.holds_expire_at,
    ...(dark.length === 0 ? {} : { dark }),
    ...(unread.length === 0 ? {} : { unread }),
    findings: [...c.findings].slice(0, 500),
    ...projectedEvidence([...evidence.values()], complete),
    response,
    agent: {
      investigated: c.agent.investigated,
      turns: c.agent.turns,
      dropped: Object.fromEntries(
        Object.entries(c.agent.dropped).filter(([k, n]) => /^[a-z_]{1,32}$/.test(k) && Number.isInteger(n) && n >= 0),
      ),
      models: c.agent.models.slice(0, 8).map((m) => m.slice(0, 96)),
    },
  };
  return withRestarts(view, startedGaps(r), (tid) => restartStepOf(tid, p.store, p.handles));
}

// ---- the agents' work ----

const HARDEN_VIEW = new Set<string>(HARDEN_VIEW_KINDS);

/**
 * a vulnerability fix's words for the Harden row, from its typed fields only, once the renderer has held every field to
 * its grammar.
 */
export function vulnFixSentence(spec: VulnFixRecord): Sentence | null {
  if (renderVulnFix(spec as VulnFixSpec) === null) return null;
  if (spec.template === "vuln_upgrade_package") {
    return ["Upgrade ", estate(spec.name), ` to ${spec.to.version} (${spec.ecosystem}) and redeploy what runs it.`];
  }
  return [`Upgrade the ${spec.service} engine of `, estate(spec.resource), ` to ${spec.to_version}.`];
}

/** One HARDEN record as the Harden page draws it; only confirmed rule drafts can open the wizard. */
export function hardenViewOf(h: HardenRecord, store: EvidenceStore, handles: Expand): HardenView | null {
  if (!HARDEN_VIEW.has(h.kind) || (h.kind === "rule.draft" && (!h.rule_draft || !ruleDraftConfirmed(h.rule_draft))))
    return null;
  const contested = h.contested === true;
  // A posture fix carries its template's own words: why it matters and what to do, from the remediation template of the
  // findings the row fixes (render/templates.ts copyFor, with the check's own override).
  const first =
    h.kind === "posture.fix" ? h.findings.map((f) => store.findings.get(f)).find((f) => f !== undefined) : undefined;
  const copy = first === undefined ? null : copyFor(first);
  const subjectRef = h.findings
    .map((id) => store.findings.get(id))
    .flatMap((f) => (f === undefined ? [] : (nameable(f, f.resources)[0]?.handle ?? [])))[0];
  const view = {
    id: h.id,
    kind: h.kind as HardenView["kind"],
    findings: [...h.findings],
    why: copy === null ? [] : [[copy.why]],
    refuter: contested ? "contested" : h.contested === false ? "checked" : "not_checked",
    counter: contested ? [...(h.counter ?? [])] : [],
    requires_counter_ack: contested,
    rule: h.rule ?? null,
    subject:
      h.kind === "suppression"
        ? subjectRef !== undefined
          ? estateOf(handles, subjectRef)
          : h.subject_h === undefined
            ? null
            : estate(h.subject_h)
        : null,
    expires_days: h.kind === "suppression" ? (h.expires_days ?? null) : null,
    setting: h.kind === "rule.tighten" ? (h.setting ?? null) : null,
    value: h.kind === "rule.tighten" ? (h.value ?? null) : null,
    replay_count: h.kind === "rule.tighten" ? (h.replay_count ?? null) : null,
    fix:
      h.kind === "posture.fix" && h.vuln_fix !== undefined
        ? vulnFixSentence(h.vuln_fix)
        : copy === null
          ? null
          : [copy.fix],
  };
  const ok = HardenViewSchema.safeParse(view);
  return ok.success ? ok.data : null;
}

/** A triage call, as the agents step judged it (src/agent/jobs/triage.ts TriageVerdict) with its unit's findings. */
export interface TriageIn {
  readonly unit_key: string;
  readonly findings: readonly string[];
  readonly call: string;
  readonly fact: TriageRow["fact"];
  readonly contested: boolean;
}

export interface AgentsWork {
  readonly result: Omit<AgentsResult, "mac">;
  readonly narratives: readonly ShownNarrative[];
  readonly triage: readonly TriageIn[];
  /** The chained ledger's agents blocks of today, with this run's own block beside them. */
  readonly blocks: readonly AgentsBlockAt[];
  /** Each role whose model call AWS refused this run, with its sentence. */
  readonly denied?: readonly AgentDenied[];
}

/** A refused role and the sentence the Agents page says for it (src/console/words/agents.ts agentDeniedSentence). */
export interface AgentDenied {
  readonly role: "lead" | "triage" | "hunt" | "refuter";
  readonly sentence: string;
}

export interface AgentsSetting {
  readonly lanes?: LiveSnapshot["agent"]["lanes"];
  readonly signedLaneBudgets?: true;
  /** Whether any role has a signed model: false is a rules-only install. */
  readonly on: boolean;
  readonly models: readonly { readonly role: "lead" | "triage" | "hunt" | "refuter"; readonly model: string | null }[];
  readonly day_usd: number;
  readonly attack_reserve_usd: number;
  /** Today's spend before this run's agents, from the chained ledger; null when it could not be read. */
  readonly spent_today_usd: number | null;
  /**
   * Bedrock model-invocation logging in the region the agents call, as this run read it; "unknown" when it was not
   * read.
   */
  readonly logging: "on" | "off" | "unknown";
}

// ---- the snapshot ----

export interface LiveSnapshotInput {
  readonly run_id: RunId;
  readonly at: IsoDateTime;
  readonly cases: CasesResult;
  readonly store: EvidenceStore;
  readonly handles: Expand;
  readonly fold: FoldState | null;
  /** The current Defend plan of each case (defend/plans/current/<case>.json), checked by the console's own reader. */
  readonly plans: ReadonlyMap<string, PlanView>;
  readonly agents: AgentsSetting;
  readonly installedScanner?: true | undefined;
  /** Absent: the code-only snapshot persist_post writes before the agents step. */
  readonly work?: AgentsWork;
  readonly risks?: Pick<LiveSnapshot, "posture" | "risk_ranking"> | undefined;
  readonly pqReadiness?: LiveSnapshot["pq_readiness"] | undefined;
}

/** Whether an open blind case names a source that went dark, not only one that was not read. */
export function namedDark(cases: readonly ConsoleCase[]): boolean {
  return cases.some((c) => c.status !== "closed" && c.phase === "blind" && (c.dark?.length ?? 0) > 0);
}

export function nowHeadline(state: LiveSnapshot["now"]["state"], open: number, dark: boolean): Sentence {
  switch (state) {
    case "blinded":
      return dark ? say`A log source that covered an open case went dark.` : say`${BLIND_WORDS.snapshot}`;
    case "under_attack":
      return say`An attack is in progress.`;
    case "suspected":
      return say`${open} ${open === 1 ? "case is" : "cases are"} open and not yet confirmed.`;
    default:
      return say`Warden is watching. No case is open.`;
  }
}

export function agentLineOf(
  i: Pick<LiveSnapshotInput, "agents" | "installedScanner" | "work"> & Partial<Pick<LiveSnapshotInput, "fold">>,
): LiveSnapshot["agent"] {
  const models = i.agents.models.flatMap((m) =>
    m.model === null ? [] : [{ role: m.role, model: i.agents.lanes ? m.model : m.model.slice(0, 96) }],
  );
  const spentBefore = i.agents.spent_today_usd ?? 0;
  const today = spentBefore + (i.work?.result.spend.usd ?? 0);
  const base = {
    models,
    ...(i.agents.lanes ? { lanes: i.agents.lanes } : {}),
    today_usd: today,
    ceiling_day_usd: i.agents.day_usd,
  };
  if (!i.agents.on) {
    return {
      ...base,
      state: "rules_only",
      why: i.installedScanner
        ? installedAiWords(i.fold)
        : "No model is signed for the agents on this install, so code alone decides every case.",
    };
  }
  const r = i.work?.result;
  if (r === undefined) {
    return {
      ...base,
      state: "on",
      why: "The agents run after each full run is recorded; this view is from before they finished this run.",
    };
  }
  if (r.self_codes.includes("AGENT_NO_MODEL_GRANTED")) {
    // No model is granted, so no model is named as the one a role calls.
    return {
      ...base,
      models: [],
      state: "rules_only",
      off: "no_model_granted",
      why: `${NO_MODEL_GRANTED_WORDS.head}. ${NO_MODEL_GRANTED_WORDS.why} ${NO_MODEL_GRANTED_WORDS.how}`,
    };
  }
  if (r.trip !== undefined) {
    return {
      ...base,
      state: "tripped",
      why: "The agents are stopped: a run's agents acted on planted content, or the trip could not be read.",
    };
  }
  if (r.self_codes.includes("AGENT_BUDGET_REACHED")) {
    return {
      ...base,
      state: "budget_reached",
      why: "Today's agent ceiling is reached; code still decides every case.",
    };
  }
  const proof = r.memory?.route_proof;
  const now = proof?.run_id === r.run_id;
  if (proof !== undefined && now && (proof.outcome === "open" || proof.code === "GRANT_UNSETTLED")) {
    return { ...base, state: "rules_only", why: routeProofSentence(proof, true) };
  }
  const said = proof !== undefined && (now || proof.outcome === "open") ? ` ${routeProofSentence(proof, now)}` : "";
  const line = (first: string): string => (first.length + said.length <= 300 ? `${first}${said}` : first);
  if (r.self_codes.includes("AGENT_REFUTER_UNAVAILABLE")) {
    return {
      ...base,
      state: "refuter_unavailable",
      why: line("The second model could not check the agents this run; unchecked words are not shown."),
    };
  }
  if (i.agents.lanes?.length && i.agents.lanes.every((l) => l.status !== "ready"))
    return {
      ...base,
      state: "rules_only",
      why: "No signed lane was ready at the last scan. Check the probe and access details in Settings → Agents.",
    };
  const ran = "The agents ran after this run was recorded.";
  return { ...base, state: "on", why: line(r.denied === undefined ? ran : `${ran} ${AGENT_DENIED_WORDS.line}`) };
}

export function needsOf(cases: readonly ConsoleCase[]): NeedsYou[] {
  // In the order of Now's case cards, so the case a person should take first is the first row, and the 50 kept are
  // the worst.
  return rankCases(cases.filter((c) => c.status === "active_attack" || c.phase === "blind" || c.status === "suspected"))
    .slice(0, 50)
    .map((c) => ({
      id: `n/${c.case_id.slice(0, 32)}`,
      kind: "look_at_case",
      sentence: c.headline,
      why:
        c.status === "active_attack"
          ? say`An attack is in progress in this case; only a person can decide the response.`
          : c.phase === "blind"
            ? (c.dark?.length ?? 0) > 0
              ? say`A log source this case relies on went dark.`
              : say`${BLIND_WORDS.needs}`
            : say`Code could not confirm or rule out this case on its own.`,
      href: `/c/${c.case_id}`,
      // A High or Critical suspected case is one to look at now, as Now's first words say: one threshold for both.
      urgency: c.status === "active_attack" || c.phase === "blind" || urgentSeverity(c.severity.word) ? "now" : "today",
      case_id: c.case_id,
      // The wait counts from when the case first needed a person, its opening; a check that touches the case moves only
      // its last update, which the row says apart.
      since: c.opened_at,
    }));
}

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const MAX_PREVIEWS = 20;
const STATUS_ORDER = ["active_attack", "suspected", "contained", "closed"];

/**
 * The console's LiveSnapshot of this run, held to the console's strict seam. `ok: false` names the path the seam
 * refused: the caller writes nothing then and logs it by its closed code.
 */
/** The now line's state from the cases shown, and how many of them are open. */
function nowStateOf(cases: readonly ConsoleCase[]): { state: LiveSnapshot["now"]["state"]; open: number } {
  const open = cases.filter((c) => c.status !== "closed");
  const state = open.some((c) => c.phase === "blind")
    ? "blinded"
    : open.some((c) => c.status === "active_attack")
      ? "under_attack"
      : open.some((c) => c.status === "suspected")
        ? "suspected"
        : "watching";
  return { state, open: open.length };
}

function rankedCaseRecords(cases: CasesResult): CaseRecord[] {
  return [...cases.cases].sort(
    (a, b) =>
      STATUS_ORDER.indexOf(a.case.status) - STATUS_ORDER.indexOf(b.case.status) ||
      SEV_ORDER.indexOf(a.case.severity) - SEV_ORDER.indexOf(b.case.severity) ||
      cmp(a.case.case_id, b.case.case_id),
  );
}

/** Apply the snapshot's case and preview limits before either the snapshot or the sealed notice is written. */
export function snapshotPreviewsOf(cases: CasesResult): PreviewView[] {
  if (!cases.previews || cases.previews.size === 0) return [];
  return rankedCaseRecords(cases)
    .slice(0, MAX_CASES)
    .flatMap((r) => cases.previews?.get(r.case.case_id) ?? [])
    .slice(0, MAX_PREVIEWS);
}

export function responseModeOf(fold: FoldState | null): "watch" | "defend" {
  return fold !== null && defendOn(fold) ? "defend" : "watch";
}

export function responseScanOf(
  mode: "watch" | "defend",
  at: IsoDateTime,
  r: CaseRecord,
  cases: CasesResult,
): NonNullable<ConsoleCase["response"]["scan"]> {
  if (mode === "defend") return { mode, at };
  const parts = cases.previews?.get(r.case.case_id);
  return { mode, at, preview: parts === undefined ? "unavailable" : parts.length === 0 ? "empty" : "built" };
}

export function buildLiveSnapshot(i: LiveSnapshotInput, archives?: Map<string, Evidence[]>): SnapshotRead {
  const mode = responseModeOf(i.fold);
  const records = rankedCaseRecords(i.cases);
  const narratives = new Map((i.work?.narratives ?? []).map((n) => [n.case_id, n]));
  const blinded = new Map(
    i.cases.notices.filter((n) => n.kind === "blinded").map((n) => [n.case_id, n.since as IsoDateTime]),
  );
  const off: Sentence =
    i.installedScanner && !i.agents.on
      ? say`${installedAiWords(i.fold)}`
      : !i.agents.on
        ? say`The agents are off on this install, so this case has code's words only.`
        : i.work === undefined
          ? say`The agents have not written about this case yet; they run after the run is recorded.`
          : say`The agents wrote nothing about this case that passed both checks.`;
  const project = (r: CaseRecord) => {
    const view = consoleCaseOf(r, {
      store: i.store,
      handles: i.handles,
      defend_on: mode === "defend",
      plan: i.plans.get(r.case.case_id) ?? null,
      narrative: narratives.get(r.case.case_id) ?? null,
      narrative_off: off,
      dark_since: blinded.get(r.case.case_id) ?? null,
    });
    return { ...view, response: { ...view.response, scan: responseScanOf(mode, i.at, r, i.cases) } };
  };
  const built = records.slice(0, MAX_CASES).map(project);
  const advisory = (i.cases.advisory ?? []).slice(0, ADVISORY_CASE_MAX).map((r) => ({
    ...project(r),
    origin: "model-found" as const,
  }));

  // A case carried from an earlier run is shown as Now last showed it, with the status this run decided.
  const builtIds = new Set(built.map((c) => c.case_id));
  const raised = withKept(withEarlier(built, i.cases.earlier), i.cases.kept);
  const carried = withEarlier(
    (i.cases.carried ?? []).flatMap((c) => {
      if (!c.view || builtIds.has(c.view.case_id)) return [];
      return [c.observed ? { ...c.view, ...mergedEvidence(c.view, project(c.observed)) } : c.view];
    }),
    i.cases.earlier,
  );
  const views = withMended([...raised, ...carried], i.cases.mended, (tid) => restartStepOf(tid, i.store, i.handles));
  const ranked = carried.length === 0 ? views : byUrgency(views).slice(0, MAX_CASES);
  const cases = ranked
    .map((c) => caseWithoutDecoys(c, i.store, i.handles))
    .map((c) => (i.cases.prior_unread ? { ...c, evidence_review: undefined } : c));
  const plans = cases.flatMap((c) => {
    const p = i.plans.get(c.case_id);
    return p === undefined ? [] : [p];
  });
  // while Defend is off, the locked previews of the cases shown, never beside a plan the verifier built.
  const previews =
    mode === "defend"
      ? []
      : snapshotPreviewsOf(i.cases).flatMap((p) => {
          const shown = cases.find((c) => c.case_id === p.case_id);
          if (shown === undefined || plans.some((plan) => plan.case_id === p.case_id)) return [];
          return [previewWithoutDecoys(p, shown, i.store, i.handles)];
        });
  const { state, open } = nowStateOf(cases);
  const receipts = i.store.coverage.receipts;
  const lastEvent = [...i.store.events.values()].reduce<string | null>(
    (m, e) => (m === null || Date.parse(e.time) > Date.parse(m) ? e.time : m),
    null,
  );
  const agent = agentLineOf(i);
  const attackCeiling = i.agents.day_usd + i.agents.attack_reserve_usd;
  const w = i.work;
  const snap: LiveSnapshot = {
    v: 1,
    version: `${i.run_id}.${w === undefined ? "code" : "agents"}`,
    at: i.at,
    label: null,
    now: {
      state,
      since: null,
      headline: nowHeadline(state, open, namedDark(cases)),
      cause: null,
      fix: null,
      last_full_read_at: i.at,
      last_event_at: lastEvent,
      scope: {
        accounts: new Set(receipts.map((x) => x.account)).size,
        regions: new Set(receipts.flatMap((x) => (x.region === undefined || x.region === "global" ? [] : [x.region])))
          .size,
        clusters: new Set(receipts.flatMap((x) => (x.cluster === undefined ? [] : [x.cluster]))).size,
        // What the run read but did not finish, from the same receipts the Runs page's coverage line counts.
        not_visible: unreadSentences(receipts),
      },
    },
    cases,
    ...(advisory.length === 0 ? {} : { advisory_cases: advisory }),
    plans,
    ...(previews.length === 0 ? {} : { previews }),
    activity: [],
    needs_you: needsOf(cases),
    handled: [],
    ...(i.risks ?? { posture: [] }),
    ...(i.pqReadiness === undefined ? {} : { pq_readiness: i.pqReadiness }),
    footprint: {
      lines: [],
      usd_month_fixed: 0,
      usage_note: "The install's own running costs are priced from its inventory on Install › Footprint.",
      price_source: i.agents.signedLaneBudgets
        ? SIGNED_LANE_SPEND_UNAVAILABLE
        : "AI spend is at the release's baked list prices",
      models: {
        today_usd: agent.today_usd,
        ceiling_day_usd: i.agents.day_usd,
        attack_ceiling_day_usd: attackCeiling,
        month_estimate_usd: agent.today_usd * 30,
        estimate_basis: "today's model spend so far, times 30",
      },
    },
    features: observedSettings(i.store),
    agent,
    ...(w === undefined
      ? {}
      : {
          triage: w.triage
            .flatMap((t) => {
              const ok = TriageRowSchema.safeParse({
                unit_key: t.unit_key,
                finding_ids: [...t.findings].slice(0, 200),
                call: t.call,
                fact: t.fact,
                contested: t.contested,
              });
              return ok.success ? [ok.data] : [];
            })
            .slice(0, 500),
          harden: w.result.harden.flatMap((h) => hardenViewOf(h, i.store, i.handles) ?? []).slice(0, 32),
          agents_view: {
            roles: i.agents.models.map((m) => ({ role: m.role, model: m.model, logging: i.agents.logging })),
            ceilings: i.agents.signedLaneBudgets
              ? []
              : [
                  { ceiling: "day" as const, spent: agent.today_usd, limit: i.agents.day_usd },
                  { ceiling: "attack_day" as const, spent: agent.today_usd, limit: attackCeiling },
                ],
            ...agentsViewRunsOf(w.blocks),
            ...(w.denied === undefined || w.denied.length === 0 ? {} : { denied: [...w.denied] }),
            ...(w.result.trip === undefined ? {} : { trip: w.result.trip }),
          },
        }),
  };
  for (const view of [...cases, ...advisory]) {
    const review = view.evidence_review;
    if (review && review.count > view.evidence.length) {
      const rows = fullRows(view);
      if (rows) archives?.set(review.digest, rows);
    }
  }
  return readSnapshot(snap);
}

/** Add advisory views only to the snapshot published by this run. A newer writer wins the CAS. */
export async function writeAdvisorySnapshot(
  store: StateStore,
  run: RunId,
  records: readonly CaseRecord[],
  evidence: EvidenceStore,
  handles: Expand,
): Promise<void> {
  const key = store.liveSnapshotKey();
  const got = await scanReadPass("cases_and_render_state", () => store.getBytesWithEtag(key, FULL_SNAPSHOT_MAX_BYTES));
  if (got === null) return;
  const parsed = readStoredSnapshot(JSON.parse(Buffer.from(got.bytes).toString("utf8")));
  if (!parsed.ok || parsed.value.version !== `${run}.code`) return;
  const advisory = records.slice(0, ADVISORY_CASE_MAX).map((r) => ({
    ...consoleCaseOf(r, {
      store: evidence,
      handles,
      defend_on: false,
      plan: null,
      narrative: null,
      narrative_off: say`Review the cited events.`,
      dark_since: null,
    }),
    origin: "model-found" as const,
  }));
  for (const view of advisory) {
    const review = view.evidence_review;
    if (!review || review.count <= view.evidence.length) continue;
    const rows = fullRows(view);
    if (rows) await archiveEvidence(store, rows, review.digest);
  }
  const next = readStoredSnapshot(
    withAdvisoryCases(
      { ...parsed.value, version: `${run}.advisory`, advisory_cases: advisory },
      parsed.value.advisory_cases,
    ),
  );
  if (!next.ok) throw new Error("Advisory case snapshot refused");
  try {
    // The cases are untouched, so the reach details they point at stay the snapshot's own.
    await store.putBytesConditional(
      key,
      jsonWriteVersion(snapshotBytes(next.value)),
      "application/json",
      { ifMatch: got.etag },
      undefined,
      { ...(got.reach ? { reach: got.reach } : {}), ...(got.pq ? { pq: "1" } : {}) },
    );
  } catch (error) {
    if (!isStateError(error, "STATE_PRECONDITION_FAILED")) throw error;
  }
}

// ---- reading the plans and writing the snapshot ----

const PLAN_MAX_BYTES = 256 * 1024;

/** Read each open case's latest immutable pointer, then verify its plan against this install and case version. */
export async function currentPlansOf(
  state: Pick<StateStore, "withProfile">,
  cases: CasesResult,
  install: { readonly instance_id: string; readonly hub: string | null; readonly now_ms: number },
): Promise<Map<string, PlanView>> {
  const store = state.withProfile("full");
  const out = new Map<string, PlanView>();
  const rows = rankedCaseRecords(cases)
    .slice(0, MAX_CASES)
    .filter((r) => r.case.status !== "closed");
  const list = (dir: string) =>
    scanReadPass("cases_and_render_state", async () => {
      const listing = await store.listKeys(dir);
      if (!listing.complete) throw new Error("Incomplete listing of case plan pointers");
      return listing;
    });
  const read = (key: string, limit = PLAN_MAX_BYTES) =>
    scanReadPass("cases_and_render_state", () => store.getBytes(`${store.prefix}/${key}`, limit));
  for (const r of rows) {
    const pointer = await casePointer(r.case.case_id, `${store.prefix}/`, list, read);
    if (!pointer) continue;
    const bytes = await read(`defend/plans/${pointer.id}.json`);
    if (bytes === null) continue;
    const parsed = parsePlan(Buffer.from(bytes).toString("utf8"));
    if (!parsed.ok) continue;
    const plan = parsed.value;
    if (!pointer.matches(plan) || plan.instance_id !== install.instance_id) continue;
    if (install.hub !== null && plan.hub_account_id !== install.hub) continue;
    if (plan.case_sha256 !== r.case_sha256 || plan.drill || planWordsMismatch(plan) !== null) continue;
    const sha = planHashOf(plan);
    if (sha === null) continue;
    const expired = Date.parse(plan.expires_at) <= install.now_ms;
    const signed = !expired && (await read(signedPlanKey(plan, sha))) !== null;
    out.set(r.case.case_id, {
      plan_id: plan.plan_id,
      plan_sha256: sha,
      case_id: plan.case_id,
      stage: "contain",
      title: say`Contain this case's actors.`,
      plan,
      // A filed signature does not establish that any step has run.
      execution: {
        state: expired ? "expired" : signed ? "signed" : "drafted",
        signed_at: null,
        signed_by: null,
        steps: [],
        follow: null,
      },
      supersedes: null,
    });
  }
  return out;
}

/** Builds the snapshot and writes it to live/snapshot.json. */
export async function writeLiveSnapshot(
  state: Pick<StateStore, "putLiveSnapshotBytes"> &
    Partial<Pick<StateStore, "getBytesWithEtag" | "liveSnapshotKey" | "prefix" | "putBytesOnce">>,
  log: Pick<ObsLog, "info" | "error">,
  input: LiveSnapshotInput,
  full?: FullSnapshotStore,
  opts: { readonly firstFull?: boolean } = {},
): Promise<boolean> {
  try {
    const archives = new Map<string, Evidence[]>();
    const read = buildLiveSnapshot(input, archives);
    if (!read.ok) {
      log.error("live.snapshot.refused", { code: "LIVE_SNAPSHOT_REFUSED", path: untrusted(read.path) });
      return false;
    }
    const store = full ?? state;
    for (const [digest, rows] of archives) {
      try {
        if (!store.putBytesOnce || !store.prefix) throw new Error("Missing case evidence store");
        await archiveEvidence({ prefix: store.prefix, putBytesOnce: store.putBytesOnce.bind(store) }, rows, digest);
      } catch (e) {
        log.error("live.snapshot.failed", { code: "CASE_EVIDENCE_WRITE_FAILED", error: errorInfo(e) });
        for (const view of [...read.value.cases, ...(read.value.advisory_cases ?? [])]) {
          if (view.evidence_review?.digest === digest) delete view.evidence_review;
        }
      }
    }
    // A run of another profile writes nothing under its own scope (no reader looks there): its cases go into the
    // full snapshot the console reads.
    if (full !== undefined) return await mergeCasesIntoFull(full, log, read.value, opts.firstFull === true);
    // The header's clock keeps the later of this run's newest event and the one a tick wrote since.
    const deadline = detailDeadline();
    const held = await heldSnapshot(state, deadline);
    const last = laterEventAt(
      held.snapshot?.now.last_event_at ?? null,
      read.value.now.last_event_at,
      Date.parse(read.value.at),
    );
    const value = { ...read.value, now: { ...read.value.now, last_event_at: last } };
    const prior =
      held.snapshot && state.liveSnapshotKey && state.getBytesWithEtag
        ? await readReachForMerge(
            held.snapshot,
            state.liveSnapshotKey(),
            held.reference,
            async (key) =>
              (
                await scanReadPass("cases_and_render_state", () =>
                  state.getBytesWithEtag?.(key, FULL_SNAPSHOT_MAX_BYTES),
                )
              )?.bytes ?? null,
            deadline,
            { skipPq: true },
          )
        : undefined;
    const byId = new Map(prior?.snapshot.cases.map((c) => [c.case_id, c]));
    const cases = value.cases.map((c) => {
      const was = byId.get(c.case_id);
      return was ? { ...c, blast_radius: caseReach(was, c) } : c;
    });
    const projected = { ...value, cases };
    const touched = changedReachCases(projected, byId, new Set(cases.map((c) => c.case_id)));
    const stored = storedSnapshot(
      projected,
      state,
      held.snapshot && {
        snapshot: held.snapshot,
        reference: prior?.reference,
        touched,
      },
    );
    await state.putLiveSnapshotBytes(
      snapshotBytes(withAdvisoryCases(stored.snapshot, held.snapshot?.advisory_cases)),
      stored.reference,
      held.etag,
      stored.pqExpected,
    );
    log.info("live.snapshot.written", {
      cases: read.value.cases.length,
      plans: read.value.plans.length,
      ...(held.unreadable && { replaced: "unreadable_snapshot" }),
      agents: input.work !== undefined,
    });
    return true;
  } catch (e) {
    if (isStateError(e, "STATE_PRECONDITION_FAILED")) {
      log.info("live.snapshot.merged", { written: false, reason: "superseded" });
      return false;
    }
    log.error("live.snapshot.failed", { code: "LIVE_SNAPSHOT_WRITE_FAILED", error: errorInfo(e) });
    return false;
  }
}

// Shown cases, most urgent first: by status, then severity, then id.
function byUrgency(cases: readonly ConsoleCase[]): ConsoleCase[] {
  return [...cases].sort(
    (a, b) =>
      STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) ||
      SEV_ORDER.indexOf(a.severity.word) - SEV_ORDER.indexOf(b.severity.word) ||
      cmp(a.case_id, b.case_id),
  );
}

/** Bound a case read even when the transport ignores cancellation. */
export type CaseRead = <T>(get: (signal?: AbortSignal) => Promise<T>) => Promise<T>;

/**
 * The cases Now shows, by id: the full scope's live snapshot, which every run of either profile writes its cases into.
 * None yet, or one that cannot be read, is none and a logged code: a carried case then stays in the case index unseen
 * until a snapshot holds it again.
 */
export async function shownCasesOf(
  store:
    | (Pick<StateStore, "scope" | "withProfile" | "liveSnapshotKey" | "getBytes"> &
        Partial<Pick<StateStore, "prefix" | "getBytesWithEtag">>)
    | null,
  log: Pick<ObsLog, "warn">,
  onUnread?: (caseId?: string) => void,
  bounded: CaseRead = (get) => get(),
): Promise<ReadonlyMap<string, ConsoleCase>> {
  if (store === null) return new Map();
  try {
    const full = scopeProfile(store.scope) === "full" ? store : store.withProfile("full");
    const getBytes = (key: string, maxBytes?: number) =>
      bounded((signal) => scanReadPass("cases_and_render_state", () => full.getBytes(key, maxBytes, signal)));
    const withEtag = full.getBytesWithEtag?.bind(full);
    const got = withEtag
      ? await scanReadPass("cases_and_render_state", () =>
          bounded((signal) => withEtag(full.liveSnapshotKey(), FULL_SNAPSHOT_MAX_BYTES, false, signal)),
        )
      : null;
    const bytes = withEtag ? (got?.bytes ?? null) : await getBytes(full.liveSnapshotKey(), FULL_SNAPSHOT_MAX_BYTES);
    const read = bytes === null ? null : readSnapshot(JSON.parse(Buffer.from(bytes).toString("utf8")));
    if (read !== null && !read.ok) {
      onUnread?.();
      log.warn("cases.prior_unread", { code: "CASES_SHOWN_UNREAD" });
    }
    const cases = new Map<string, ConsoleCase>();
    for (const view of read?.ok
      ? (
          await restoreSnapshot(read.value, full.liveSnapshotKey(), got?.reach, (key) =>
            getBytes(key, FULL_SNAPSHOT_MAX_BYTES),
          )
        ).cases
      : []) {
      const restored = await restoreEvidence(view, { prefix: full.prefix ?? "", getBytes });
      if (view.evidence_review && !restored.evidence_review) onUnread?.(view.case_id);
      cases.set(view.case_id, restored);
    }
    return cases;
  } catch (e) {
    onUnread?.();
    log.warn("cases.prior_unread", { code: "CASES_SHOWN_UNREAD", error: errorInfo(e) });
    return new Map();
  }
}

/** Carry recent advisory links in their own space, without exceeding the reader's baseline byte limit. */
function withAdvisoryCases(snapshot: LiveSnapshot, held: LiveSnapshot["advisory_cases"]): LiveSnapshot {
  const { advisory_cases: fresh, ...baseline } = snapshot;
  if (!fresh?.length && !held?.length) return baseline;
  const available = Math.min(
    1024 * 1024,
    LIVE_SNAPSHOT_READ_MAX_BYTES - JSON_WRITE_VERSION_BYTES - snapshotBytes(baseline).length,
  );
  if (available <= 32) return baseline;
  let remaining = available - 32;
  const cutoff = Date.parse(snapshot.at) - 30 * 86_400_000;
  const views: NonNullable<LiveSnapshot["advisory_cases"]> = [];
  const ids = new Set<string>();
  // Reach details are stored apart for the run's own cases only; an advisory view keeps none inline.
  for (const view of [...(fresh ?? []), ...(held ?? [])].map(withoutReach)) {
    if (ids.has(view.case_id) || Date.parse(view.updated_at) < cutoff) continue;
    const size = Buffer.byteLength(canonicalJson(view as never)) + 1;
    if (size > remaining) continue;
    views.push(view);
    ids.add(view.case_id);
    remaining -= size;
    if (views.length === ADVISORY_CASE_MAX) break;
  }
  return views.length === 0 ? baseline : { ...baseline, advisory_cases: views };
}

/** A run of another profile writes its cases into the full scope's snapshot as well; a full run has nothing to merge. */
export function fullSnapshotStoreOf(store: Pick<StateStore, "scope" | "withProfile">): FullSnapshotStore | undefined {
  return scopeProfile(store.scope) === "full" ? undefined : store.withProfile("full");
}

/**
 * The full snapshot with an hourly run's cases folded in. Each case shows the newer verdict: the hourly run's, unless the
 * full snapshot was written after the hourly run decided (a full run that finished in between decided it later).
 */
export function withCasesOf(fullSnap: LiveSnapshot, own: LiveSnapshot): LiveSnapshot {
  const newer = hourlyCasesWin(fullSnap.at, own.at);
  const caseById = new Map(fullSnap.cases.map((c) => [c.case_id, c]));
  const ownIds = caseUpdates(own, caseById, newer);
  const newest = newer ? own.cases : fullSnap.cases;
  const redirected = new Set(newest.flatMap((c) => c.merged_from));
  const cases = byUrgency(
    [
      ...own.cases
        .filter((c) => ownIds.has(c.case_id))
        .map((c) => {
          const prior = caseById.get(c.case_id);
          return prior ? { ...c, blast_radius: caseReach(prior, c) } : c;
        }),
      ...fullSnap.cases.filter((c) => !ownIds.has(c.case_id)),
    ].filter((c) => !redirected.has(c.case_id)),
  ).slice(0, MAX_CASES);
  const shown = new Set(cases.map((c) => c.case_id));
  const pick = <T extends { readonly case_id: string }>(mine: readonly T[], theirs: readonly T[]): T[] =>
    [...mine.filter((x) => ownIds.has(x.case_id)), ...theirs.filter((x) => !ownIds.has(x.case_id))].filter((x) =>
      shown.has(x.case_id),
    );
  const plans = pick(own.plans, fullSnap.plans);
  const ownWithPreview = new Set((own.previews ?? []).map((p) => p.case_id));
  const sameScan = new Set(
    cases.flatMap((c) => {
      const at = c.response.scan?.mode === "watch" ? c.response.scan.at : undefined;
      const prior = caseById.get(c.case_id)?.response.scan;
      return at !== undefined && at !== own.at && prior?.mode === "watch" && prior.at === at ? [c.case_id] : [];
    }),
  );
  const previews = [
    ...(own.previews ?? []).filter((p) => ownIds.has(p.case_id)),
    ...(fullSnap.previews ?? []).filter(
      (p) => !ownIds.has(p.case_id) || (sameScan.has(p.case_id) && !ownWithPreview.has(p.case_id)),
    ),
  ]
    .filter((p) => shown.has(p.case_id))
    .slice(0, MAX_PREVIEWS);
  const { previews: _drop, ...rest } = fullSnap;
  const { state, open } = nowStateOf(cases);
  const pq_readiness = mergedPqReadiness(fullSnap, own);
  const { pq_readiness: _fullPq, ...restNoPq } = rest;
  return {
    ...restNoPq,
    ...(pq_readiness === undefined ? {} : { pq_readiness }),
    version: own.version,
    at: newer ? own.at : fullSnap.at,
    now: {
      ...fullSnap.now,
      state,
      headline: nowHeadline(state, open, namedDark(cases)),
      last_event_at: laterEventAt(
        fullSnap.now.last_event_at,
        own.now.last_event_at,
        Date.parse(newer ? own.at : fullSnap.at),
      ),
    },
    cases,
    plans,
    ...(previews.length === 0 ? {} : { previews }),
    needs_you: needsOf(cases),
  };
}

function caseUpdates(own: LiveSnapshot, prior: ReadonlyMap<string, ConsoleCase>, newer: boolean): Set<string> {
  return new Set(own.cases.filter((c) => newer || !prior.has(c.case_id)).map((c) => c.case_id));
}

/**
 * a log-profile run puts its cases where the console reads them without waiting for the next full run. With no full
 * snapshot yet while a full run has committed its record (`firstFull`: that run held its publication), the log run's
 * own snapshot is the first one, written only if none appeared meanwhile; the next full run writes over it.
 */
async function mergeCasesIntoFull(
  full: FullSnapshotStore,
  log: Pick<ObsLog, "info" | "error">,
  own: LiveSnapshot,
  firstFull: boolean,
): Promise<boolean> {
  const deadline = detailDeadline();
  const got = await heldSnapshot(full, deadline);
  if (!got.snapshot) {
    if (!firstFull && !got.unreadable) {
      log.info("live.snapshot.merged", { written: false, reason: "no_full_snapshot" });
      return false;
    }
    try {
      const stored = storedSnapshot(own, full);
      await full.putBytesConditional(
        full.liveSnapshotKey(),
        jsonWriteVersion(snapshotBytes(stored.snapshot)),
        "application/json",
        storedCondition(got.etag),
        undefined,
        { ...(stored.reference ? { reach: stored.reference } : {}), ...(stored.pqExpected ? { pq: "1" } : {}) },
      );
      log.info("live.snapshot.merged", {
        written: true,
        reason: got.unreadable ? "replaced_unreadable_snapshot" : "first",
      });
      return true;
    } catch (e) {
      if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
      log.info("live.snapshot.merged", { written: false, reason: "superseded" });
      return false;
    }
  }
  const { snapshot: restored, reference } = await readReachForMerge(
    got.snapshot,
    full.liveSnapshotKey(),
    got.reference,
    async (key) =>
      (await scanReadPass("cases_and_render_state", () => full.getBytesWithEtag(key, FULL_SNAPSHOT_MAX_BYTES)))
        ?.bytes ?? null,
    deadline,
    { pqExpected: got.pq === true, skipPq: own.pq_readiness !== undefined },
  );
  const combined = { ...withCasesOf(restored, own), advisory_cases: own.advisory_cases };
  const merged = readStoredSnapshot(withAdvisoryCases(combined, restored.advisory_cases));
  if (!merged.ok) {
    log.error("live.snapshot.refused", { code: "LIVE_SNAPSHOT_REFUSED", path: untrusted(merged.path) });
    return false;
  }
  try {
    const prior = new Map(restored.cases.map((c) => [c.case_id, c]));
    const touched = caseUpdates(own, prior, hourlyCasesWin(restored.at, own.at));
    const stored = storedSnapshot(merged.value, full, {
      snapshot: got.snapshot,
      reference,
      touched: changedReachCases(merged.value, prior, touched),
    });
    await full.putBytesConditional(
      full.liveSnapshotKey(),
      jsonWriteVersion(snapshotBytes(stored.snapshot)),
      "application/json",
      storedCondition(got.etag),
      undefined,
      { ...(stored.reference ? { reach: stored.reference } : {}), ...(stored.pqExpected ? { pq: "1" } : {}) },
    );
    log.info("live.snapshot.merged", { written: true, reason: "cases" });
    return true;
  } catch (e) {
    if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
    log.info("live.snapshot.merged", { written: false, reason: "superseded" });
    return false;
  }
}

/** Today's agents blocks from the chained ledger and the day's model spend they add up to; null spend when unread. */
export async function agentsToday(
  ledger: Pick<Ledger, "chainedSince"> | null,
  head: RunLedgerRecord | null,
  nowMs: number,
): Promise<{ readonly spent: number | null; readonly blocks: AgentsBlockAt[] }> {
  if (ledger === null) return { spent: null, blocks: [] };
  try {
    const window = await scanReadPass("cases_and_render_state", () => ledger.chainedSince(head, dayStartMs(nowMs)));
    const day = deriveDaySpend(window, nowMs);
    const blocks = window.records.flatMap((r) =>
      r.record.agents === undefined ? [] : [{ run_id: r.record.run_id, at: r.record.finished, block: r.record.agents }],
    );
    return { spent: day.ok ? day.usd : null, blocks };
  } catch {
    return { spent: null, blocks: [] };
  }
}

/**
 * Writes the run's case index once (runs/<run_id>.cases.json) and returns it as an early object for the run's objects
 * list, or null when the run has no cases step result or the write failed (CASES_INDEX_WRITE_FAILED, never fatal).
 */
export async function writeCaseIndex(
  state: Pick<StateStore, "putRunCases">,
  log: Pick<ObsLog, "error">,
  index: CaseIndex,
): Promise<(RunObjectEntry & { refused: boolean }) | null> {
  let object: (RunObjectEntry & { refused: boolean }) | null = null;
  try {
    if (Buffer.byteLength(JSON.stringify(index), "utf8") > CASE_INDEX_BYTES) {
      throw new Error("Case index exceeds its read limit");
    }
    await state.putRunCases(index, (o, outcome) => {
      object = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
    });
  } catch (e) {
    log.error("cases.index_failed", { code: "CASES_INDEX_WRITE_FAILED", error: errorInfo(e) });
    return null;
  }
  return object;
}

export { reachOf } from "./live-snapshot-reach.js";
export { advanceLastEvent, type FullSnapshotStore, laterEventAt, snapshotBytes } from "./live-snapshot-store.js";
