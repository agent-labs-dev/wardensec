import type { ObservedDefend } from "../defend-deployment.js";
import {
  DEFEND_STATE_LABELS,
  dayClockWords,
  footWords,
  type GAP_WORDS,
  longAgo,
  STATE_LINES,
  type StateLine,
  sinceWords,
  VERDICT_STRIP_LABELS,
  PART_WORDS as W,
} from "../words/verdict.js";
import { isoDateTimeWords } from "../words/when.js";
import { type Sentence, sentenceText } from "./cases.js";
import type { InstallWindowKind } from "./install-window.js";
import type { LiveLaneState } from "./live.js";
import { LANE_STALE_MS } from "./live-audit.js";

export const VERDICT_KINDS = ["action_needed", "working_with_gaps", "not_yet_watching", "working"] as const;
export type VerdictKind = (typeof VERDICT_KINDS)[number];

/**
 * The states Warden can be in. Facts decide, in this order, and the first that holds wins. Only what `tampered` finds
 * comes before all of them.
 */
export const WARDEN_STATES = [
  "starting",
  "not-watching",
  "alerts-reach-nobody",
  "check-install",
  "unknown",
  "gaps",
  "working",
] as const;
export type WardenState = (typeof WARDEN_STATES)[number];

const KIND_OF: Readonly<Record<WardenState, VerdictKind>> = {
  starting: "not_yet_watching",
  "not-watching": "action_needed",
  "alerts-reach-nobody": "action_needed",
  "check-install": "action_needed",
  unknown: "working_with_gaps",
  gaps: "working_with_gaps",
  working: "working",
};

const TONE_OF: Readonly<Record<WardenState, VerdictTone>> = {
  starting: "neutral",
  "not-watching": "bad",
  "alerts-reach-nobody": "bad",
  "check-install": "bad",
  unknown: "neutral",
  gaps: "warn",
  working: "ok",
};

export type DefendCanonicalState =
  | "not_included"
  | "licensed_not_deployed"
  | "deploying"
  | "ready_no_orders"
  | "protecting"
  | "read_failed";

export type VerdictTone = "ok" | "warn" | "bad" | "neutral";

export interface VerdictStripItem {
  readonly key: "event_lane" | "regions" | "defend" | "install_window";
  readonly label: string;
  readonly value: string;
  readonly tone: VerdictTone;
  readonly href: string;
}

/** One thing Warden should have checked and did not. */
export interface VerdictGap {
  /** What it is about: "kind", "software", "account", "regions", "history", "reads", or a part of the coverage. */
  readonly key: string;
  readonly words: Sentence;
  /** The same words as text. */
  readonly impact: string;
  readonly href: string;
  readonly actionLabel: string;
}

export interface VerdictAction {
  readonly href: string;
  readonly label: string;
}

/** Something Warden does not check, by the owner's choice or because this version cannot. It is never a gap. */
export interface NotChecked {
  readonly words: Sentence;
  readonly href: string;
  readonly why: keyof typeof GAP_WORDS.why;
  /** How many findings the words stand for, when they speak of findings the last scan did not look at again. */
  readonly again?: number;
}

/** One of the four parts Health lists: what it does now, and when that was so. */
export interface WardenPart {
  readonly key: "live" | "scan" | "alerts" | "record";
  readonly tone: VerdictTone;
  readonly words: string;
  readonly when: string | null;
  readonly act: VerdictAction | null;
}

export interface ConsoleVerdict {
  readonly state: WardenState;
  readonly kind: VerdictKind;
  /** The one group of words at the foot of the menu: "Warden: working, 3 gaps". */
  readonly label: string;
  /** The state as text, for /live.json. It holds no age, so an unchanged state stays an unchanged answer. */
  readonly summary: string;
  readonly line: StateLine;
  /** The newest event, drawn as an age beside the line of a state that watches. */
  readonly event: { readonly at: string; readonly ago: string } | null;
  /** Set when the records could not be read just now, and this is the last state that was: when that was. */
  readonly heldFrom: string | null;
  readonly tone: VerdictTone;
  readonly asOf: string | null;
  readonly asOfIso: string | null;
  readonly strip: readonly [VerdictStripItem, VerdictStripItem, VerdictStripItem, VerdictStripItem];
  readonly gaps: readonly VerdictGap[];
  readonly primaryAction: VerdictAction | null;
  /** What Health says below the state: the four parts, what is not checked by choice, and alarms that change nothing. */
  readonly parts: readonly WardenPart[];
  readonly choices: readonly NotChecked[];
  readonly quietAlarms: string | null;
  /** An approver's pause of Defend that stands now, in words. A pause stops acting, not watching: it is no gap. */
  readonly paused?: string | null;
  /** How many things wait for a person, for the menu. It is no part of the state. */
  readonly needsYou?: number;
  /** How many findings are open, for the menu too. */
  readonly openFindings?: number;
  /** Results of the change checks since the last full scan could not be read, so a newer problem may be missing. */
  readonly changesUnread?: true;
}

/**
 * The only alarms of Warden's own that change its state. Every other one is Health's to list: a slow step or a late
 * check that came back asks nobody to act, and the facts below already say when Warden stops watching.
 */
export const STATE_ALARMS = {
  "wardensec-unexpected-write": "unexpected_write",
  "wardensec-self-critical-new": "self_critical",
  "wardensec-authority-alarm": "record",
} as const;

export interface VerdictFacts {
  readonly nowMs: number;
  readonly asOf?: string | null;
  readonly firstScanDone: boolean;
  /** When the first full scan began, while it runs. */
  readonly firstScanStarted?: string | null;
  /** Set when the first full scan is late: when it was due. */
  readonly firstScanLate?: { readonly due: string | null } | null;
  /** When the first full scan ended. What began before it belongs to setup, but never what `tampered` finds. */
  readonly firstScanEnded?: string | null;
  readonly installWindow?: {
    readonly kind: InstallWindowKind;
    readonly cause?: import("../words/read-failures.js").ReadCause;
    readonly readAt?: string | null;
    readonly liveValue?: string | null;
  } | null;
  /** Warden's own alarms that ring, with when each began. */
  readonly alarms?: readonly { readonly name: string; readonly since: string | null }[];
  /** The list of alarms could not be read, so nothing here says that none of them rings. */
  readonly alarmsUnread?: boolean;
  /** The Watchdog is silent since then; null when its report came and does not verify. Absent: it reports. */
  readonly watchdogSilent?: { readonly since: string | null };
  /** The signed record, or the running version, is not what was signed: found by the last scan, or by this page. */
  readonly signedFault?: "record" | "record_here" | "release" | null;
  /** A critical problem with Warden itself is still open. Its alarm rings an hour. */
  readonly selfCritical?: boolean;
  readonly storeReadFailed?: boolean;
  /** Since when a record this state needs could not be read. */
  readonly unreadSince?: string | null;
  readonly lane?: {
    readonly state: LiveLaneState;
    readonly lastCycleAt?: string | null;
    readonly oldestAgeS?: number | null;
    /** The reader's record was read, and it holds no finished cycle at all. */
    readonly never?: boolean;
  } | null;
  readonly lastEventAt?: string | null;
  readonly forwarding?: {
    readonly receiving: number;
    readonly covered?: number;
    readonly total: number;
    readonly unread?: number;
  } | null;
  /** The newest full scan or change check that failed or is late, and the newest end on record. */
  readonly scan?: {
    readonly fault: "failed" | "late" | "change_late";
    readonly at: string | null;
    /** The run that did not finish, where the list of runs names it. */
    readonly run?: string;
  } | null;
  /** The last full scan by its name, which is when it began, as Runs and Findings list it. And when it ended. */
  readonly lastFullScan?: string | null;
  readonly lastFullScanEnded?: string | null;
  /** The last full scan made every read it tried. */
  readonly allRead?: boolean;
  readonly alerts?: "confirmed" | "nobody" | "unread";
  readonly alertsTo?: number;
  readonly alertsReadAt?: string | null;
  readonly record?: "unsigned" | "ok" | "unread";
  readonly recordCheckedAt?: string | null;
  /** When the alarms that setup rang are due to clear, where that is known for all of them. */
  readonly alarmsClearAt?: string | null;
  readonly choices?: readonly NotChecked[];
  readonly defend?: {
    readonly state: DefendCanonicalState;
    readonly readAt?: string | null;
    /** An approver's pause that stands now, in words. */
    readonly pause?: string | null;
  } | null;
  /** The live record itself says that nothing watches. */
  readonly notWatching?: boolean;
  /** What the last scan and the Region records say was not checked, the biggest first. */
  readonly found?: readonly VerdictGap[];
}

export function defendCanonicalState(input: {
  readonly licensed: boolean;
  readonly deployment: ObservedDefend | null;
  readonly ordersInForce?: number;
  readonly defendOn?: boolean;
}): DefendCanonicalState {
  if (!input.licensed) return "not_included";
  const d = input.deployment;
  if (d !== null) {
    if (d.kind === "read_failed") return "read_failed";
    if (d.kind === "absent" || d.kind === "requested") return "licensed_not_deployed";
    if (d.kind === "partial" || d.kind === "verifying" || d.kind === "refused") return "deploying";
    if (d.kind === "active") return (input.ordersInForce ?? 0) > 0 ? "protecting" : "ready_no_orders";
  }
  if (input.defendOn === true) return (input.ordersInForce ?? 0) > 0 ? "protecting" : "ready_no_orders";
  return "licensed_not_deployed";
}

function laneStrip(lane: VerdictFacts["lane"]): VerdictStripItem {
  const s = lane?.state ?? "unknown";
  const map: Record<LiveLaneState, { value: string; tone: VerdictTone }> = {
    ok: { value: VERDICT_STRIP_LABELS.lane_ok, tone: "ok" },
    incomplete: { value: VERDICT_STRIP_LABELS.lane_incomplete, tone: "warn" },
    stalled: { value: VERDICT_STRIP_LABELS.lane_stalled, tone: "bad" },
    behind: { value: VERDICT_STRIP_LABELS.lane_behind, tone: "warn" },
    unread: { value: VERDICT_STRIP_LABELS.lane_unread, tone: "warn" },
    unknown: { value: VERDICT_STRIP_LABELS.lane_unknown, tone: "neutral" },
  };
  return {
    key: "event_lane",
    label: VERDICT_STRIP_LABELS.event_lane,
    value: map[s].value,
    tone: map[s].tone,
    href: "/install#health-detail",
  };
}

function regionsStrip(forwarding: VerdictFacts["forwarding"]): VerdictStripItem {
  if (forwarding == null || forwarding.total <= 0) {
    return {
      key: "regions",
      label: VERDICT_STRIP_LABELS.regions,
      value: VERDICT_STRIP_LABELS.regions_unchecked,
      tone: "neutral",
      href: "/install#health-detail",
    };
  }
  const covered = forwarding.covered ?? forwarding.receiving;
  const ok = covered >= forwarding.total;
  return {
    key: "regions",
    label: VERDICT_STRIP_LABELS.regions,
    value: `${covered}/${forwarding.total}`,
    tone: ok ? "ok" : "warn",
    href: "/install#health-detail",
  };
}

function defendStrip(defend: VerdictFacts["defend"]): VerdictStripItem {
  const s: DefendCanonicalState = defend?.state ?? "not_included";
  const tone: VerdictTone =
    s === "protecting" || s === "ready_no_orders" ? "ok" : s === "not_included" ? "neutral" : "warn";
  return {
    key: "defend",
    label: VERDICT_STRIP_LABELS.defend,
    value: DEFEND_STATE_LABELS[s],
    tone,
    href: "/defend",
  };
}

function windowStrip(win: VerdictFacts["installWindow"]): VerdictStripItem {
  const k = win?.kind ?? "unknown";
  const map: Record<InstallWindowKind, { value: string; tone: VerdictTone }> = {
    closed: { value: VERDICT_STRIP_LABELS.window_closed, tone: "ok" },
    open: { value: VERDICT_STRIP_LABELS.window_open, tone: "bad" },
    expired_marker_unclosed: { value: VERDICT_STRIP_LABELS.window_expired, tone: "bad" },
    read_failed: { value: VERDICT_STRIP_LABELS.window_read_failed, tone: "warn" },
    unknown: { value: VERDICT_STRIP_LABELS.window_unknown, tone: "neutral" },
  };
  return {
    key: "install_window",
    label: VERDICT_STRIP_LABELS.install_window,
    value: map[k].value,
    tone: map[k].tone,
    href: "/install/reference/parameters",
  };
}

type Judged = { readonly state: WardenState; readonly line: StateLine };

/** Nothing reads the account: the live reader, every Region, or the scheduled scans. */
function stopped(f: VerdictFacts): StateLine | null {
  const cycle = Date.parse(f.lane?.lastCycleAt ?? "");
  const age = f.nowMs - cycle;
  if (age >= LANE_STALE_MS) return STATE_LINES.reader_stopped(sinceWords(f.lane?.lastCycleAt, f.nowMs), age);
  // A reader that has never finished a cycle gets the same quarter of an hour, from the end of the last full scan.
  if (f.lane?.never === true && f.nowMs - Date.parse(f.lastFullScanEnded ?? "") >= LANE_STALE_MS)
    return STATE_LINES.reader_stopped(null, 0);
  const fwd = f.forwarding;
  if (fwd != null && fwd.total > 0 && (fwd.covered ?? fwd.receiving) === 0 && (fwd.unread ?? 0) === 0)
    return STATE_LINES.no_region();
  const live = Number.isFinite(cycle);
  const at = dayClockWords(f.scan?.at, f.nowMs);
  if (f.scan?.fault === "failed") return STATE_LINES.scan_failed(at, live, f.scan.run);
  if (f.scan?.fault === "late") return STATE_LINES.scan_late(at, live);
  if (f.scan?.fault === "change_late") return STATE_LINES.change_late(at, live);
  return f.notWatching === true ? STATE_LINES.no_scan() : null;
}

// Setup makes changes and problems of its own. What began before the first full scan ended is not news. A time that was
// not recorded is never an excuse.
const isNews = (f: VerdictFacts, since: string | null): boolean =>
  !(Date.parse(since ?? "") <= Date.parse(f.firstScanEnded ?? ""));

/**
 * Warden's own alarms for tampering, and a record or version that is not what was signed. They count whenever they hold,
 * from the first minute and before every other state, with no excuse: on the first day no mail can say it, because the
 * alert address is held until setup is finished.
 */
function tampered(f: VerdictFacts): StateLine | null {
  const rings = (name: keyof typeof STATE_ALARMS) => (f.alarms ?? []).some((a) => a.name === name);
  if (rings("wardensec-unexpected-write")) return STATE_LINES.unexpected_write();
  if (rings("wardensec-authority-alarm")) return STATE_LINES.record("Warden");
  if (f.signedFault === "record") return STATE_LINES.record("The last scan");
  if (f.signedFault === "record_here") return STATE_LINES.record("This page");
  if (f.signedFault === "release") return STATE_LINES.release();
  return rings("wardensec-self-critical-new") || f.selfCritical === true ? STATE_LINES.self_critical() : null;
}

/** Nobody would notice if something were wrong with this install. */
function broken(f: VerdictFacts): StateLine | null {
  if (f.watchdogSilent !== undefined && isNews(f, f.watchdogSilent.since))
    return STATE_LINES.watchdog(sinceWords(f.watchdogSilent.since, f.nowMs));
  return f.installWindow?.kind === "expired_marker_unclosed" ? STATE_LINES.setup_access() : null;
}

function judge(f: VerdictFacts, gaps: readonly VerdictGap[]): Judged {
  const foul = tampered(f);
  if (foul !== null) return { state: "check-install", line: foul };
  if (!f.firstScanDone) {
    return f.firstScanLate == null
      ? { state: "starting", line: STATE_LINES.starting(sinceWords(f.firstScanStarted, f.nowMs)) }
      : { state: "not-watching", line: STATE_LINES.first_scan_late(dayClockWords(f.firstScanLate.due, f.nowMs)) };
  }
  const stop = stopped(f);
  if (stop !== null) return { state: "not-watching", line: stop };
  if (f.alerts === "nobody") return { state: "alerts-reach-nobody", line: STATE_LINES.alerts() };
  const fault = broken(f);
  if (fault !== null) return { state: "check-install", line: fault };
  const since = sinceWords(f.unreadSince, f.nowMs);
  if (f.storeReadFailed === true) return { state: "unknown", line: STATE_LINES.unknown(since) };
  if (f.alerts === "unread") return { state: "unknown", line: STATE_LINES.alerts_unread(since) };
  if (f.installWindow?.kind === "read_failed") return { state: "unknown", line: STATE_LINES.setup_unread(since) };
  const [first] = gaps;
  if (first === undefined)
    return {
      state: "working",
      line: STATE_LINES.working(dayClockWords(f.lastFullScan, f.nowMs), f.allRead === true),
    };
  return {
    state: "gaps",
    line:
      gaps.length === 1
        ? STATE_LINES.gap(first.words, { href: first.href, label: first.actionLabel })
        : STATE_LINES.gaps(gaps.length, first.words),
  };
}

const at = (iso: string | null | undefined, nowMs: number, words: (when: string) => string): string | null => {
  const when = dayClockWords(iso, nowMs);
  return when === null ? null : words(when);
};

function livePart(f: VerdictFacts): Omit<WardenPart, "key"> {
  const cycle = f.lane?.lastCycleAt;
  const when = at(cycle, f.nowMs, W.live_at);
  const repair = { href: "/runbooks/R-14#live-event-reader-stalled", label: W.see };
  if (f.lane?.never === true && f.firstScanDone) return { tone: "bad", words: W.live_stopped, when, act: repair };
  if (!Number.isFinite(Date.parse(cycle ?? "")))
    return f.firstScanDone || f.lane?.state === "unread"
      ? { tone: "neutral", words: W.unread, when, act: null }
      : { tone: "neutral", words: W.live_waits, when, act: null };
  if (f.nowMs - Date.parse(cycle ?? "") >= LANE_STALE_MS)
    return { tone: "bad", words: W.live_stopped, when, act: repair };
  const total = f.forwarding?.total ?? 0;
  const covered = f.forwarding?.covered ?? f.forwarding?.receiving ?? 0;
  if (total > 0 && covered === 0 && (f.forwarding?.unread ?? 0) === 0)
    return { tone: "bad", words: W.live_none, when, act: null };
  return { tone: covered < total ? "warn" : "ok", words: W.live_from(covered, total), when, act: null };
}

function scanPart(f: VerdictFacts): Omit<WardenPart, "key"> {
  const runs = { href: "/runs", label: W.why };
  if (!f.firstScanDone) {
    if (f.firstScanLate != null)
      return {
        tone: "bad",
        words: W.scan_overdue,
        when: at(f.firstScanLate.due, f.nowMs, W.scan_due),
        act: { href: "/runs", label: W.see },
      };
    return f.firstScanStarted == null
      ? { tone: "neutral", words: W.scan_waits, when: null, act: null }
      : { tone: "neutral", words: W.scan_runs, when: at(f.firstScanStarted, f.nowMs, W.scan_since), act: null };
  }
  const when = (words: (at: string) => string) => at(f.scan?.at, f.nowMs, words);
  if (f.scan?.fault === "failed") {
    const { run } = f.scan;
    return {
      tone: "bad",
      words: W.scan_failed,
      when: when(run === undefined ? W.scan_stopped : W.scan_began),
      act: run === undefined ? runs : { ...runs, href: `/runs/${run}` },
    };
  }
  if (f.scan?.fault === "late") return { tone: "bad", words: W.scan_late, when: when(W.scan_last), act: runs };
  const last = at(f.lastFullScanEnded, f.nowMs, W.scan_at);
  if (f.scan?.fault === "change_late") return { tone: "bad", words: W.change_late, when: last, act: runs };
  return last === null
    ? { tone: "neutral", words: W.unread, when: null, act: null }
    : { tone: "ok", words: W.scan_done, when: last, act: null };
}

function alertsPart(f: VerdictFacts): Omit<WardenPart, "key"> {
  const when = at(f.alertsReadAt, f.nowMs, W.alerts_at);
  const act = { href: "/settings#alerts", label: W.confirm };
  if (f.alerts === "nobody") return { tone: "bad", words: W.alerts_nobody, when, act };
  return f.alerts === "confirmed"
    ? { tone: "ok", words: W.alerts_to(f.alertsTo), when, act: null }
    : { tone: "neutral", words: f.alerts === undefined ? W.not_yet : W.unread, when, act: null };
}

function recordPart(f: VerdictFacts): Omit<WardenPart, "key"> {
  const when = at(f.recordCheckedAt, f.nowMs, W.record_at);
  if (f.signedFault === "record" || f.signedFault === "record_here")
    return { tone: "bad", words: W.record_fault, when, act: { href: "/ledger", label: W.problem } };
  if (f.record === "unsigned")
    return { tone: "neutral", words: W.record_none, when: null, act: { href: "/genesis", label: W.approver } };
  return f.record === "ok"
    ? { tone: "ok", words: W.record_ok, when, act: null }
    : { tone: "neutral", words: W.unread, when, act: null };
}

/** An alarm that the first full scan rang begins some minutes after that scan ended. */
const SETUP_TAIL_MS = 15 * 60_000;

/** The alarms of Warden's own that ring and change nothing, in one sentence. */
function quietAlarms(f: VerdictFacts, state: WardenState): string | null {
  if (state !== "working" && state !== "gaps") return null;
  const ringing = f.alarms ?? [];
  const until = Date.parse(f.firstScanEnded ?? "") + SETUP_TAIL_MS;
  const setup = ringing.filter((a) => Date.parse(a.since ?? "") <= until).length;
  const later = ringing.length - setup;
  if (later > 0) return W.other_alarms(ringing.length);
  return setup === 0 ? null : W.setup_alarms(setup, sinceWords(f.alarmsClearAt, f.nowMs));
}

/** Warden's one state, shared by Home, the menu, Health, Defend, Cases and /live.json. */
export function verdictOf(facts: VerdictFacts): ConsoleVerdict {
  const gaps = facts.found ?? [];
  const { state, line } = judge(facts, gaps);
  const asOfIso =
    facts.asOf ??
    facts.lane?.lastCycleAt ??
    facts.installWindow?.readAt ??
    facts.defend?.readAt ??
    new Date(facts.nowMs).toISOString();
  return {
    state,
    kind: KIND_OF[state],
    label: footWords(state, gaps.length),
    summary: `${line.lead} ${sentenceText(line.rest)}`.trim(),
    line,
    event:
      state === "working" && facts.lastEventAt != null
        ? { at: facts.lastEventAt, ago: longAgo(facts.nowMs - Date.parse(facts.lastEventAt)) }
        : null,
    heldFrom: null,
    tone: TONE_OF[state],
    asOf: isoDateTimeWords(asOfIso),
    asOfIso,
    strip: [
      laneStrip(facts.lane),
      regionsStrip(facts.forwarding),
      defendStrip(facts.defend),
      windowStrip(facts.installWindow),
    ],
    gaps: state === "gaps" || KIND_OF[state] === "action_needed" ? gaps : [],
    primaryAction: line.act,
    parts: [
      { key: "live", ...livePart(facts) },
      { key: "scan", ...scanPart(facts) },
      { key: "alerts", ...alertsPart(facts) },
      { key: "record", ...recordPart(facts) },
    ],
    choices: facts.choices ?? [],
    quietAlarms: quietAlarms(facts, state),
    paused: facts.defend?.pause ?? null,
  };
}
