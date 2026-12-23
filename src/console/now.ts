import type { InstallStackObservation } from "../gate/journal.js";
import type { DaemonSetHealth } from "../model/daemonset-health.js";
import { type StepPastWall, watchingChanges } from "../obs/change-read.js";
import type { DefendSetup } from "../obs/health.js";
import { stepsPastWall } from "../obs/words.js";
import { RUN_LATE_GRACE_S } from "../plane/constants.js";
import { displayCause } from "./display-reads.js";
import {
  type Case,
  type DarkSource,
  type Estate,
  estate,
  investigatingCases,
  type LiveSnapshot,
  NOW_STATES,
  type NowState,
  nowStateOf,
  SEVERITIES,
  type Sentence,
  type Sev,
  say,
} from "./model/cases.js";
import { daemonSetFacts, stackHealthFacts } from "./model/own-health.js";
import type { ChangeMissed } from "./types.js";
import { BLIND_WORDS } from "./words/blind.js";
import { DEFEND_SETUP_WORDS } from "./words/defend-setup.js";
import { CHANGE_READ_WORDS, missedWhy } from "./words/hourly.js";
import { ALARM_SOURCE_WORDS, OBSERVED_WORDS } from "./words/install.js";
import type { ScanFailure } from "./words/run-gaps.js";
import { START_WORDS } from "./words/start.js";
import { dateTimeWords } from "./words/when.js";

// The Now state. The snapshot's own state is a floor for the two states the console
// cannot see for itself (Not watching, Blinded): a source that says it is blind is believed, and one that says all is
// well is not believed over the records.

export const BLINDING_CLAIMS: ReadonlySet<NowState> = new Set(["not_watching", "blinded"]);

// ---- time words ----

export function clockWords(t: number, seconds = false): string {
  const iso = new Date(t).toISOString();
  return `${iso.slice(11, seconds ? 19 : 16)} UTC`;
}

/**
 * A past instant as Now names it beside a running duration: the clock alone on the day of `at`, else the day too, so
 * "since 02:32 UTC, for 25 h 25 min" never names a time a day later than the instant counted from.
 */
export function clockOnWords(t: number, at: number): string {
  return Math.floor(t / 86_400_000) === Math.floor(at / 86_400_000) ? clockWords(t) : dateTimeWords(t);
}

/** "4 s", "3 min", "2 h 5 min", "3 days": a span, for "for …" and "… ago". */
export function spanWords(span: number): string {
  const s = Math.max(0, Math.floor(span / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 === 0 || m >= 10 ? `${m} min` : `${m} min ${s % 60} s`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 === 0 ? `${h} h` : `${h} h ${m % 60} min`;
  return `${Math.floor(h / 24)} days`;
}

function msOf(iso: string | null | undefined): number | null {
  if (iso === null || iso === undefined) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

// ---- not watching ----

/**
 * How late a full scan may finish past its interval before Now says the watch stopped: the late-run grace Health's
 * cadence check fails a full scan at, counted as Health counts it, from when the run finished.
 */
export const WATCH_LATE_MS = RUN_LATE_GRACE_S * 1000;

/** A paging alarm in alarm at its newest read, as the console's health read names it. */
export interface WatchAlarm {
  /** The alarm's AWS name. */
  name: string;
  since: string | null;
  /** When the run that read it read the alarms: the state is true as of then. */
  readAt: string;
  /** A dead-man alarm that has not yet counted the install's first full run. */
  starting: boolean;
  condition?: string;
  /** Defend's dead-man alarm while Defend is still being set up, and when a read still in alarm counts as failing. */
  setup?: { kind: DefendSetup; due: string };
  /** Defend's dead-man alarm read before Defend's first self-check reported, at this time. */
  reported?: string;
}

/** What the console knows about the watch itself, apart from the cases. */
export interface WatchFacts {
  readonly runListingWarning?: string;
  /** The wall clock the state is judged at (the snapshot's own time where there is one). */
  at: number;
  /** The full scan's interval, in ms. */
  tickMs: number;
  /** The last complete read (full tick), or null when there is none on record. */
  lastCompleteAt: string | null;
  /** Refresh Home when its health read fails or recovers, even if the live record is unchanged. */
  healthUnread?: true;
  /**
   * When the run that made the last complete read finished: the full scan is late once this is older than the interval
   * and WATCH_LATE_MS, as Health counts it. Absent or null: the read's own time stands in, which is earlier.
   */
  lastCompleteFinishedAt?: string | null;
  /**
   * Changes as Health judged them at `at`: the newest read of either kind (null: none), its kind and start, the late
   * mark, the hourly read's late steps and a newer hourly check that did not read. Absent where no hourly check has
   * run: the full scan alone is judged.
   */
  hourly?: {
    lateMs: number;
    lastAt: string | null;
    at?: number;
    by?: "full" | "change";
    started?: string;
    overran?: { started: string; limited: boolean; steps: readonly StepPastWall[] };
    missed?: ChangeMissed;
  };
  /** Paging alarms in alarm: named beside the state, never the state. Absent: none read. */
  alarms?: readonly WatchAlarm[];
  alarmUnreadAt?: string;
  pagerEmptyAt?: string;
  daemonSets?: DaemonSetHealth | null;
  stacks?: InstallStackObservation | null;
  /** Defend still being set up, as the console's health read says. Absent: it is not, or that was not read. */
  defendSetup?: DefendSetup;
  installedScanner?: boolean;
  /**
   * How many runs the state bucket lists, or null when that could not be read. 0 with no complete read is an install
   * whose first scan has not run; any other count with no complete read is a watch that is failing. Absent: not asked.
   */
  runs?: number | null;
  boardUnread?: true;
  /** Deadline for gathering the first full run record, when its absence and the hub start are known. */
  firstFullScanDue?: number;
  /** Recent runs that read and could not write their run record: no read. Absent: none known. */
  unrecorded?: number;
  failure?: { runId: string; stopped: boolean; record: ScanFailure };
  /**
   * The install's first full scan while it may still be running: no run has finished, failed or stopped, and the one
   * that started is inside the Job's deadline with the cluster reporting a Job active or not read. `running` is when it
   * started; `read` is when the newest change check that read in full or in part started, or null. Absent otherwise.
   */
  first?: { running: string; read: string | null };
}

export type NotWatchingCause =
  | "first_scan"
  | "first_scan_overdue"
  | "starting"
  | "no_full_read"
  | "read_overdue"
  | "hourly_overdue";

export type WatchVerdict = { watching: true } | { watching: false; cause: NotWatchingCause; since: string | null };

/**
 * Whether Warden is watching, from the console's own reads only: a full scan on record that finished within its
 * interval and the late-run grace, and the change check, once it has run, with a complete or partial read no older
 * than its own late mark. A failing Health check or a paging alarm is never read as the watch stopping: each is named
 * as itself.
 */
export function watchVerdict(f: WatchFacts): WatchVerdict {
  const last = msOf(f.lastCompleteAt);
  if (last === null) {
    if (f.firstFullScanDue !== undefined && f.at >= f.firstFullScanDue)
      return { watching: false, cause: "first_scan_overdue", since: new Date(f.firstFullScanDue).toISOString() };
    // A first scan still inside its deadline has failed nothing: the install is starting, not blind.
    if (f.first !== undefined && msOf(f.first.running) !== null)
      return { watching: false, cause: "starting", since: f.first.running };
    return { watching: false, cause: f.runs === 0 ? "first_scan" : "no_full_read", since: null };
  }
  const since = new Date(last).toISOString();
  const finished = Math.max(last, msOf(f.lastCompleteFinishedAt ?? null) ?? last);
  // A tick that is not a positive number cannot vouch for any read: the read is overdue by definition.
  if (!(f.tickMs > 0) || f.at - finished > f.tickMs + WATCH_LATE_MS)
    return { watching: false, cause: "read_overdue", since };
  if (f.hourly !== undefined) {
    const hourly = msOf(f.hourly.lastAt);
    if (!watchingChanges(hourly, f.hourly.at ?? f.at, f.hourly.lateMs))
      return {
        watching: false,
        cause: "hourly_overdue",
        since: hourly === null ? null : new Date(hourly).toISOString(),
      };
  }
  return { watching: true };
}

/**
 * One line per paging alarm in alarm at its newest read, by its own name and with when that read was: beside the
 * state, never the state, and never told as the present from a read that may be hours old.
 */
export function pagingLines(
  f: Pick<
    WatchFacts,
    | "installedScanner"
    | "alarms"
    | "at"
    | "defendSetup"
    | "alarmUnreadAt"
    | "pagerEmptyAt"
    | "daemonSets"
    | "runs"
    | "first"
    | "stacks"
  >,
): Sentence[] {
  const when = (iso: string | null): string => {
    const t = msOf(iso);
    return t === null ? "an unknown time" : clockOnWords(t, f.at);
  };
  const lines = (f.alarms ?? []).map((a) => {
    const at = when(a.readAt);
    const since = when(a.since);
    if (a.setup !== undefined && f.installedScanner) return say`${DEFEND_SETUP_WORDS.unread}`;
    if (a.condition !== undefined)
      return say`When CloudWatch was read at ${at}, ${a.name} was in alarm (since ${since}). ${a.condition.replace(/\.$/, "")}.`;
    if (a.setup !== undefined)
      return a.setup.kind === "owed"
        ? say`${DEFEND_SETUP_WORDS.alarm_owed(a.name, at, since)}`
        : say`${DEFEND_SETUP_WORDS.alarm(a.name, at, since, when(a.setup.due))}`;
    if (a.reported !== undefined) return say`${DEFEND_SETUP_WORDS.reported(a.name, at, since, when(a.reported))}`;
    return a.starting
      ? say`When Warden read it at ${at}, the dead-man alarm ${a.name} was in alarm (since ${since}, from before this install's first full scan started); it clears once CloudWatch counts that scan, and the next read says so.`
      : say`When Warden read it at ${at}, the paging alarm ${a.name} was firing (since ${since}). Health says what it watches; whether Warden is watching is judged from its own reads.`;
  });
  if (f.alarmUnreadAt !== undefined)
    lines.push(say`${ALARM_SOURCE_WORDS.read_failed(when(f.alarmUnreadAt), displayCause("installAlarms"))}`);
  if (f.pagerEmptyAt !== undefined)
    lines.push(say`Pager alarms reach nobody. SNS read no confirmed subscriptions at ${when(f.pagerEmptyAt)}.`);
  if (f.daemonSets === null && f.runs !== 0 && f.first === undefined)
    lines.push(say`${OBSERVED_WORDS.daemonsets_unread}`);
  else if (f.daemonSets != null)
    lines.push(...daemonSetFacts(f.daemonSets, when(f.daemonSets.at)).map((fact) => say`${fact}`));
  if (f.stacks === null) lines.push(say`${OBSERVED_WORDS.stacks_unread}`);
  if (f.stacks != null)
    lines.push(...stackHealthFacts(f.stacks, clockOnWords(f.stacks.at_ms, f.at)).map(({ text }) => say`${text}`));
  // Defend being set up with no alarm line to say it: said once, in the same words.
  if (f.defendSetup !== undefined && !(f.alarms ?? []).some((a) => a.setup !== undefined))
    lines.push(
      say`${f.installedScanner ? DEFEND_SETUP_WORDS.unread : f.defendSetup === "owed" ? DEFEND_SETUP_WORDS.owed : DEFEND_SETUP_WORDS.deploying}`,
    );
  return lines;
}

const UNTIL =
  "Until it reads again, it cannot tell you whether anything is happening. No usable current check. Review Runs.";

/** The newest hourly read with a step past its budget, beside the watch; none while not watching changes. */
export function changeCheckLine(f: WatchFacts): Sentence | null {
  const h = f.hourly;
  if (h === undefined || !watchingChanges(msOf(h.lastAt), h.at ?? f.at, h.lateMs)) return null;
  const missed = missedLine(h.missed, f.at);
  if (missed !== null) return say`${missed} ${newestLine(h, f.at)}`;
  const o = h.overran;
  const started = msOf(o?.started ?? null);
  if (o === undefined || started === null || o.steps.length === 0) return null;
  return say`${CHANGE_READ_WORDS.overran(clockOnWords(started, f.at), o.limited, stepsPastWall(o.steps))}`;
}

function missedLine(m: ChangeMissed | undefined, at: number): string | null {
  const started = msOf(m?.started ?? null);
  return m === undefined || started === null ? null : CHANGE_READ_WORDS.missed(clockOnWords(started, at), missedWhy(m));
}

function newestLine(h: NonNullable<WatchFacts["hourly"]>, at: number): string {
  const ended = msOf(h.lastAt);
  const started = msOf(h.started ?? null) ?? ended;
  if (ended === null || started === null) return "";
  return CHANGE_READ_WORDS.newest(h.by === "full", clockOnWords(started, at), clockOnWords(ended, at));
}

function hourlyCause(f: WatchFacts | undefined, at: number): Sentence {
  return say`${missedLine(f?.hourly?.missed, at) ?? (msOf(f?.hourly?.lastAt ?? null) === null ? CHANGE_READ_WORDS.none : CHANGE_READ_WORDS.since)}`;
}

function notWatchingWords(
  v: Exclude<WatchVerdict, { watching: true }>,
  at: number,
  runs: number | null | undefined = undefined,
  unrecorded = 0,
  changeRead: string | null = null,
  f?: WatchFacts,
): { headline: Sentence; cause: Sentence | null; fix: Sentence | null } {
  const last = msOf(v.since);
  const unrecordedCause =
    unrecorded > 0
      ? unrecorded === 1
        ? say`1 scan ran but could not write its run record, so it does not count as a read.`
        : say`${plural(unrecorded, "scan", "scans")} ran but could not write their run record, so none counts as a read.`
      : null;
  const unrecordedFix = say`Health names the failed write; Runs lists the scans that were not recorded.`;
  const read = last === null ? "" : `last full read ${clockWords(last)} (${spanWords(at - last)} ago). `;
  switch (v.cause) {
    case "hourly_overdue":
      return {
        headline: say`Warden is not watching changes: ${last === null ? "nothing has read changes. " : `the newest read of changes ended ${clockWords(last)} (${spanWords(at - last)} ago). `}${UNTIL}`,
        cause: hourlyCause(f, at),
        fix: say`Runs shows whether the last change check failed or never started; Health names the part that stopped.`,
      };
    case "starting": {
      const read = msOf(changeRead);
      return {
        headline: say`${START_WORDS.headline(last === null ? "an unknown time" : clockOnWords(last, at), spanWords(at - (last ?? at)))}`,
        cause: say`${read === null ? START_WORDS.nothingRead : START_WORDS.changeRead(clockOnWords(read, at))}`,
        fix: say`${START_WORDS.fix}`,
      };
    }
    case "first_scan_overdue":
      return {
        headline: say`The first full scan was due by ${dateTimeWords(last ?? at)} and no run was recorded, so open Runs to see what happened.`,
        cause: null,
        fix: null,
      };
    case "first_scan":
      return {
        headline: say`Warden has not read your accounts yet. Until its first full scan finishes, it cannot tell you whether anything is happening. The first scan is incomplete. Open Runs to follow it.`,
        cause: say`No scan has run on this install yet. A new install waits for its first scheduled scan.`,
        fix: say`Install lists what is still missing; Runs shows the scan once it starts.`,
      };
    case "no_full_read":
      return {
        headline:
          runs === null
            ? say`Whether Warden has read every account is unknown.`
            : say`Warden is not watching: no scan has read every account. Until one does, it cannot tell you whether anything is happening. Coverage is incomplete. Check the unread accounts in Runs.`,
        cause:
          unrecordedCause ??
          (f?.boardUnread
            ? say`The latest scan board was not read. The board request failed. Reload Runs.`
            : typeof runs === "number" && runs > 0
              ? say`${plural(runs, "scan", "scans")} ran; none read every account.`
              : say`${START_WORDS.list_failed(dateTimeWords(at))}`),
        fix:
          unrecordedCause === null
            ? f?.boardUnread
              ? say`Retry the scan board from this page.`
              : runs === null
                ? say`Open Runs to retry the run list.`
                : say`Runs shows which reads failed; Health names the part that stopped.`
            : unrecordedFix,
      };
    case "read_overdue":
      return {
        headline: say`Warden is not watching: ${read}${UNTIL}`,
        cause:
          unrecordedCause ??
          say`The last full scan finished longer ago than its interval and ${spanWords(WATCH_LATE_MS)}.`,
        fix:
          unrecordedCause === null
            ? say`Runs shows whether the last run failed or never started; Health names the part that stopped.`
            : unrecordedFix,
      };
  }
}

// ---- blinded ----

export const DARK_WORDS: Readonly<Record<DarkSource["kind"], string>> = {
  trail: "Your CloudTrail trail",
  data_events: "The CloudTrail data events of",
  eks_audit: "The EKS audit log of cluster",
  flow_logs: "The VPC flow logs of",
  detector: "The GuardDuty detector",
  recorder: "The AWS Config recorder",
  event_lane: "The live-event reader",
};

/** "k/0123abcd": a case named by code, in product words. Case ids are sha256 hex by schema. */
export function caseShort(c: Pick<Case, "case_id">): string {
  return `k/${c.case_id.slice(0, 8)}`;
}

/** Sentences and their parts as one sentence, estate names kept as their own parts. */
function joinSay(...parts: readonly (string | Estate | Sentence)[]): Sentence {
  const out: (string | Estate)[] = [];
  for (const p of parts) {
    if (Array.isArray(p)) out.push(...p);
    else if (p !== "") out.push(p as string | Estate);
  }
  return out.length === 0 ? [""] : out;
}

/**
 * A case named by its headline, the words its card and its page carry: 'the case "Open case: ‹res-97›"'. The
 * headline's own closing stop is left out, so the name sits inside a sentence.
 */
export function caseNamed(c: Pick<Case, "headline">): Sentence {
  const head = [...c.headline];
  const last = head[head.length - 1];
  if (typeof last === "string") head[head.length - 1] = last.replace(/\.\s*$/, "");
  return joinSay("the case \u201c", head, "\u201d");
}

/** Whether any of these cases holds a response a person can sign now: only then do the words ask for a signature. */
export function signable(cases: readonly Pick<Case, "response">[]): boolean {
  return cases.some((c) => c.response.state === "ready" || c.response.state === "secure_ready");
}

export interface BlindLine {
  case_id: string;
  from: string | null;
  sentence: Sentence;
  /** A source not read in full, not one that went dark. */
  unread: boolean;
}

// A trail the record names only by its closed source id ("trail:<account>:<region>") is said by its Region: the id is
// Warden's own key, not the trail's name.
const TRAIL_SOURCE_ID = /^trail:\d{12}:([a-z]{2}(?:-[a-z]+)+-\d|global)$/;

/** A source as its sentence names it: its own name, or for a trail known only by its source id, where it is. */
export function sourceNamed(kind: DarkSource["kind"], name: string): (string | Estate)[] {
  const id = kind === "trail" ? TRAIL_SOURCE_ID.exec(name) : null;
  if (id === null) return [`${DARK_WORDS[kind]} `, estate(name)];
  return [id[1] === "global" ? DARK_WORDS.trail : `${DARK_WORDS.trail} in ${id[1]}`];
}

/** One line per covering source the case names as not read in full. */
export function notReadLines(c: Case): BlindLine[] {
  return (c.unread ?? []).map((u) => ({
    case_id: c.case_id,
    from: null,
    sentence: joinSay(
      ...sourceNamed(u.kind, u.name.estate),
      ` ${BLIND_WORDS.notRead[0]}`,
      caseNamed(c),
      BLIND_WORDS.notRead[1],
    ),
    unread: true,
  }));
}

/** An open case Warden saw whole but whose covering read was capped: worth a look, never Blinded. */
export function attentionLines(cases: readonly Case[]): BlindLine[] {
  return cases.filter((c) => c.status !== "closed" && c.phase !== "blind").flatMap(notReadLines);
}

/**
 * One line per dark source of a blind case, earliest first; a blind case with none named gets one unnamed line. A time
 * on another day than `at` names its day.
 */
export function blindLines(cases: readonly Case[], at: number = Number.NaN): BlindLine[] {
  const out: BlindLine[] = [];
  for (const c of cases) {
    if (c.status === "closed" || c.phase !== "blind") continue;
    const dark = c.dark ?? [];
    if (dark.length === 0) {
      const unread = c.unread ?? [];
      if (unread.length === 0) {
        out.push({
          case_id: c.case_id,
          from: null,
          sentence: joinSay(BLIND_WORDS.uncovered[0], caseNamed(c), BLIND_WORDS.uncovered[1]),
          unread: true,
        });
      }
      out.push(...notReadLines(c));
      continue;
    }
    for (const d of dark) {
      const t = msOf(d.from);
      const clock = t === null ? "" : Number.isFinite(at) ? clockOnWords(t, at) : clockWords(t);
      const when = t === null ? "at an unknown time" : `at ${clock}`;
      const after = t === null ? "since" : `after ${clock}`;
      const fallback =
        d.fallback === "event_history" ? " It is watching the account through Event history, slower." : "";
      // The case is named once, by its headline: by the actor that stopped the source when it is one of the case's,
      // else by what Warden cannot see.
      const how = d.by_case_actor
        ? joinSay(
            `was stopped ${when} by an actor in `,
            caseNamed(c),
            `; Warden cannot see what the case's actors did ${after}.`,
          )
        : joinSay(`went dark ${when}; Warden cannot see what the actors in `, caseNamed(c), ` did ${after}.`);
      out.push({
        case_id: c.case_id,
        from: t === null ? null : new Date(t).toISOString(),
        sentence: joinSay(...sourceNamed(d.kind, d.name.estate), " ", how, fallback),
        unread: false,
      });
    }
  }
  return out.sort((a, b) => (msOf(a.from) ?? Number.POSITIVE_INFINITY) - (msOf(b.from) ?? Number.POSITIVE_INFINITY));
}

// ---- under attack: the order and the bands ----

/** How deep the case's lineage goes: the swarm's generations, or the deepest actor's generation. */
export function lineageDepth(c: Case): number {
  const actors = c.actors.reduce((d, a) => Math.max(d, a.generation ?? 0), 0);
  return Math.max(c.swarm?.generations ?? 0, actors);
}

/** Worst first: critical 0 ... info 4. */
export function severityRank(w: Sev): number {
  return SEVERITIES.indexOf(w);
}

/** Whether the case names who acted: an origin, something it made, or a member, never only infrastructure. */
export function namesActor(c: Pick<Case, "actors">): boolean {
  return c.actors.some((a) => a.role_in_case !== "infrastructure");
}

/**
 * When the case's actors were last seen acting: the newest record on its timeline that is not Warden's own act, or
 * the newest sighting of an actor; the case's own update time when it holds neither. A check that touches every case
 * moves each case's update time alike, so that time alone does not tell the cases apart.
 */
export function lastActivity(c: Pick<Case, "timeline" | "actors" | "updated_at">): number {
  let t = Number.NEGATIVE_INFINITY;
  for (const e of c.timeline) if (e.proposed_by !== "defend") t = Math.max(t, msOf(e.at) ?? t);
  for (const a of c.actors) if (a.role_in_case !== "infrastructure") t = Math.max(t, msOf(a.last_seen) ?? t);
  return Number.isFinite(t) ? t : (msOf(c.updated_at) ?? 0);
}

/**
 * Case order, on Now's bands and cards and on Cases: what can be reached, then severity, then a case that names who
 * acted before one that names no one, then a swarm still growing and the depth of its lineage, then the newest
 * activity, then the longest open, then the id.
 */
export function caseOrder(a: Case, b: Case): number {
  return (
    b.blast_radius.jewels.length - a.blast_radius.jewels.length ||
    severityRank(a.severity.word) - severityRank(b.severity.word) ||
    Number(namesActor(b)) - Number(namesActor(a)) ||
    Number(b.swarm?.still_growing ?? false) - Number(a.swarm?.still_growing ?? false) ||
    lineageDepth(b) - lineageDepth(a) ||
    lastActivity(b) - lastActivity(a) ||
    (msOf(a.opened_at) ?? 0) - (msOf(b.opened_at) ?? 0) ||
    // Total: two cases equal on every measure keep one order on every render.
    (a.case_id < b.case_id ? -1 : a.case_id > b.case_id ? 1 : 0)
  );
}

export function rankCases(cases: readonly Case[]): Case[] {
  return [...cases].sort(caseOrder);
}

/** An actor as the same thing across cases: what it is, where, and its AWS-side value. */
function actorKey(a: Case["actors"][number]): string {
  return JSON.stringify([a.kind, a.account, a.value.estate]);
}

export interface Band {
  /** The band's case drawn in full: the first of its cases in band order. */
  lead: Case;
  /** The other cases that share an actor with it, directly or through each other, in band order. */
  related: Case[];
}

/** Active cases as bands: cases that share any actor are one band; bands in the order of their lead cases. */
export function bandsOf(active: readonly Case[]): Band[] {
  const ranked = rankCases(active);
  const parent = ranked.map((_, i) => i);
  const find = (i: number): number => {
    let r = i;
    while (parent[r] !== r) r = parent[r] as number;
    return r;
  };
  const owner = new Map<string, number>();
  for (const [i, c] of ranked.entries()) {
    for (const a of c.actors) {
      const k = actorKey(a);
      const j = owner.get(k);
      if (j === undefined) owner.set(k, i);
      else {
        // Union toward the better-ranked root, so each band's root is its lead.
        const [x, y] = [find(i), find(j)];
        if (x !== y) parent[Math.max(x, y)] = Math.min(x, y);
      }
    }
  }
  const bands = new Map<number, Band>();
  for (const [i, c] of ranked.entries()) {
    const r = find(i);
    const band = bands.get(r);
    if (band === undefined) bands.set(r, { lead: c, related: [] });
    else band.related.push(c);
  }
  return [...bands.values()];
}

const JEWEL_WORDS: Readonly<Record<Case["blast_radius"]["jewels"][number]["class"], string>> = {
  data: "your data",
  signing_key: "your signing key",
  audit_log: "your audit log",
  admin_principal: "an admin identity",
  funds: "your funds",
  secret: "your secrets",
};

/** The first line under attack: every active case counted, and why the first band is first. */
export function firstLine(active: number, bands: readonly Band[]): Sentence {
  const lead = bands[0]?.lead;
  const jewel = lead?.blast_radius.jewels[0];
  const groups = bands.length < active ? ` in ${plural(bands.length, "group", "groups")} of related cases` : "";
  const count = active === 1 ? "1 attack in progress" : `${active} attacks in progress${groups}`;
  if (active <= 1 || jewel === undefined) {
    return say`${count}${active > 1 ? "; the most urgent is first" : ""}.`;
  }
  return say`${count}; the one that can reach ${JEWEL_WORDS[jewel.class]} ${estate(jewel.jewel.estate)} is first.`;
}

// ---- suspected ----

/** The worst severity among these cases, or null when there are none. */
export function worstSeverity(cases: readonly Pick<Case, "severity">[]): Sev | null {
  let worst: Sev | null = null;
  for (const c of cases)
    if (worst === null || severityRank(c.severity.word) < severityRank(worst)) worst = c.severity.word;
  return worst;
}

/** High or Critical: an open suspected case at that severity is told as one to look at now, never as a quiet day. */
export function urgentSeverity(w: Sev | null): boolean {
  return w === "critical" || w === "high";
}

/**
 * Suspected: what is open and how severe, never what is absent. "8 suspected cases, 2 critical and 3 high. Not yet
 * confirmed: look at them now." A case rated below High is one to look at today. Needs you labels each row by the same
 * threshold (urgentSeverity), so the first words and the rows never disagree. The attack words stay out: they belong
 * beside an attack only (words/plain.ts ATTACK_WORD).
 */
export function suspectedHeadline(cases: readonly Pick<Case, "severity">[]): Sentence {
  const n = cases.length;
  const worst = worstSeverity(cases);
  const count = (w: Sev) => cases.filter((c) => c.severity.word === w).length;
  const them = n === 1 ? "it" : "them";
  let open: string;
  if (n === 1) open = `1 suspected case, rated ${worst ?? "low"}.`;
  else if (urgentSeverity(worst)) {
    const parts = (["critical", "high"] as const).flatMap((w) => (count(w) > 0 ? [`${count(w)} ${w}`] : []));
    open = `${n} suspected cases, ${parts.join(" and ")}.`;
  } else open = `${n} suspected cases, the worst rated ${worst ?? "low"}.`;
  const look = urgentSeverity(worst) ? `look at ${them} now` : `look at ${them} today`;
  return say`${open} Not yet confirmed: ${look}.`;
}

// ---- the state ----

export interface ComputedNow {
  state: NowState;
  /** Since when the state holds, where code knows it. */
  since: string | null;
  headline: Sentence;
  cause: Sentence | null;
  fix: Sentence | null;
  /** Blinded: one line per dark source, also drawn above the bands when the state is Not watching. */
  blind: BlindLine[];
  /** A capped read under an open case that is not blind: attention lines, never the headline. */
  attention: BlindLine[];
  /**
   * Not watching only because the first scan has not finished: "due" before it starts, "running" while it may still be
   * running. Drawn as a calm band that waits, not an alarm.
   */
  waiting?: "due" | "running";
  /** Paging alarms in alarm, one line each by name; never the state. */
  paging: Sentence[];
  /** The newest hourly check that read, with a step past its budget (changeCheckLine); absent otherwise. */
  changeCheck?: Sentence;
  /** Under attack: the bands, ranked; every active case is in exactly one. */
  bands: Band[];
  active: number;
  suspected: Case[];
  contained: Case[];
}

const PRECEDENCE = (s: NowState): number => NOW_STATES.indexOf(s);

/**
 * What a contained case leaves for a person: the source's Needs-you items for it, and never fewer than the things
 * still exposed. Now's headline, Now's card and the case's bar all say this one number.
 */
export function leftForYou(s: LiveSnapshot, cases: readonly Case[]): number {
  const ids = new Set(cases.map((c) => c.case_id));
  const needs = s.needs_you.filter((n) => n.case_id !== null && ids.has(n.case_id)).length;
  return Math.max(
    needs,
    cases.reduce((k, c) => k + c.still_exposed.length, 0),
  );
}

/** The Now state for a snapshot and the watch facts. Pure and total. */
export function computeNow(s: LiveSnapshot, f: WatchFacts): ComputedNow {
  const open = s.cases.filter((c) => c.status !== "closed");
  const investigating = investigatingCases(s);
  const active = investigating.filter((c) => c.status === "active_attack");
  const verdict = watchVerdict(f);
  const fromRecords = nowStateOf({ watching: verdict.watching, cases: open });
  const claimed = s.now.state;
  const claimWins = BLINDING_CLAIMS.has(claimed) && PRECEDENCE(claimed) < PRECEDENCE(fromRecords);
  const state = claimWins ? claimed : fromRecords;
  const blind = blindLines(open, f.at);
  const bands = bandsOf(active);
  const base = {
    state,
    blind,
    attention: attentionLines(open),
    paging: pagingLines(f),
    ...withChangeCheck(f),
    bands,
    active: active.length,
    suspected: rankCases(investigating.filter((c) => c.status === "suspected")),
    contained: open.filter((c) => c.status === "contained"),
  };
  const earliest = (xs: readonly (string | null)[]): string | null => {
    const t = xs.map(msOf).filter((x): x is number => x !== null);
    return t.length === 0 ? null : new Date(Math.min(...t)).toISOString();
  };
  if (claimWins) {
    // The source's own words for a state only it could see; they are sentences, estate names quarantined.
    return { ...base, since: s.now.since, headline: s.now.headline, cause: s.now.cause, fix: s.now.fix };
  }
  switch (state) {
    case "not_watching": {
      const v = verdict as Exclude<WatchVerdict, { watching: true }>;
      const w = notWatchingWords(v, f.at, f.runs, f.unrecorded, f.first?.read ?? null, f);
      const waiting = waitingOf(v.cause);
      return {
        ...base,
        ...(waiting === undefined ? {} : { waiting }),
        since: (verdict as { since: string | null }).since,
        headline: w.headline,
        // The source's cause and fix speak to Not watching only when that is what it said.
        cause: (claimed === "not_watching" ? s.now.cause : null) ?? w.cause,
        fix: (claimed === "not_watching" ? s.now.fix : null) ?? w.fix,
      };
    }
    case "blinded": {
      const dark = blind.filter((b) => !b.unread);
      const lines = dark.length > 0 ? dark : blind;
      const first = lines[0];
      const headline =
        lines.length === 1 && first !== undefined
          ? first.sentence
          : dark.length > 0
            ? say`${plural(dark.length, "log source", "log sources")} that covered open cases went dark; Warden cannot see everything their actors did since.`
            : say`${BLIND_WORDS.headline(plural(blind.length, "log source", "log sources"))}`;
      // A fix is something a person does: turning a dark source back on, or signing a response the cases hold. A source
      // only not read in full has nothing to turn back on, so that is said as the cause, and with no response to
      // sign there is no fix to name.
      const sign = signable(open.filter((c) => c.phase === "blind"));
      return {
        ...base,
        since: earliest(blind.map((b) => b.from)),
        headline,
        cause: dark.length > 0 ? null : say`${BLIND_WORDS.notOff}`,
        fix:
          dark.length > 0
            ? sign
              ? say`Turn the source back on; until it is, sign the case's response from what Warden could see.`
              : say`Turn the source back on.`
            : sign
              ? say`${BLIND_WORDS.signUnread}`
              : null,
      };
    }
    case "under_attack":
      return {
        ...base,
        since: earliest(active.map((c) => c.opened_at)),
        headline: firstLine(active.length, bands),
        cause: null,
        fix: null,
      };
    case "suspected":
      return {
        ...base,
        since: earliest(base.suspected.map((c) => c.opened_at)),
        headline: suspectedHeadline(base.suspected),
        cause: null,
        fix: null,
      };
    case "watching": {
      // A contained case is still on the page: the headline names it and what is left for a person, the same count as
      // the Needs-you list, so the line never denies the card under it.
      const left = leftForYou(s, base.contained);
      return {
        ...base,
        since: null,
        headline:
          base.contained.length === 0
            ? say`No active or suspected case.`
            : left === 0
              ? say`No active or suspected case. ${plural(base.contained.length, "case", "cases")} contained.`
              : say`No active or suspected case. ${plural(base.contained.length, "case", "cases")} contained; ${plural(left, "thing", "things")} left for you.`,
        cause: null,
        fix: null,
      };
    }
  }
}

const withChangeCheck = (f: WatchFacts): { changeCheck?: Sentence } => {
  const line = changeCheckLine(f);
  return line === null ? {} : { changeCheck: line };
};

/** The calm band's kind for a cause that is the install starting, or undefined for a watch that stopped. */
function waitingOf(cause: NotWatchingCause): ComputedNow["waiting"] {
  return cause === "first_scan" ? "due" : cause === "starting" ? "running" : undefined;
}

/** Not watching with no live snapshot: the scheduled run's facts alone. Null while the watch reads on time. */
export function notWatchingAlone(f: WatchFacts): ComputedNow | null {
  const verdict = watchVerdict(f);
  if (verdict.watching) return null;
  const w = notWatchingWords(verdict, f.at, f.runs, f.unrecorded, f.first?.read ?? null, f);
  const waiting = waitingOf(verdict.cause);
  return {
    state: "not_watching",
    ...(waiting === undefined ? {} : { waiting }),
    since: verdict.since,
    headline: w.headline,
    cause: w.cause,
    fix: w.fix,
    blind: [],
    attention: [],
    paging: pagingLines(f),
    bands: [],
    active: 0,
    suspected: [],
    contained: [],
  };
}

// ---- GET /api/now ----

/** What /api/now answers: closed words and counts only, never an estate name (A3.1 "Live"; 10). */
export interface NowJson {
  v: 1;
  /**
   * "off": no live source and the watch reads on time; "unread": a source is wired and could not be read; "starting":
   * the first full scan is running and nothing has failed.
   */
  state: NowState | "off" | "unread" | "starting";
  since: string | null;
  active: number;
  bands: number;
  suspected: number;
  contained: number;
  blind: number;
  /** Changes whenever the state block would draw differently in kind or count; the client swaps on a change. */
  key: string;
}

export function nowJson(n: ComputedNow | null, kind: "off" | "unread" = "off"): NowJson {
  const state = n === null ? kind : n.waiting === "running" ? "starting" : n.state;
  const counts = {
    active: n?.active ?? 0,
    bands: n?.bands.length ?? 0,
    suspected: n?.suspected.length ?? 0,
    contained: n?.contained.length ?? 0,
    blind: n?.blind.length ?? 0,
  };
  // The worst suspected severity is in the key: a suspected case that turns critical changes the headline and its tint.
  const worst = worstSeverity(n?.suspected ?? []);
  const parts: (string | number)[] = [
    n?.waiting === "due" ? "first_due" : state,
    counts.active,
    counts.bands,
    counts.suspected,
    counts.contained,
    counts.blind,
  ];
  if (worst !== null) parts.push(worst);
  const key = parts.join(".");
  return { v: 1, state, since: n?.since ?? null, ...counts, key };
}
