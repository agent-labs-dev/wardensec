import { alarmNameOf } from "../../obs/plane.js";
import type { ObservedDefend } from "../defend-deployment.js";
import { STATUS_WORDS } from "../words/status.js";
import {
  DEFEND_STATE_LABELS,
  VERDICT_GAPS,
  VERDICT_LABELS,
  VERDICT_STRIP_LABELS,
  VERDICT_SUMMARIES,
} from "../words/verdict.js";
import { isoDateTimeWords } from "../words/when.js";
import type { InstallWindowKind } from "./install-window.js";
import type { LiveLaneState } from "./live.js";

export const VERDICT_KINDS = ["action_needed", "working_with_gaps", "not_yet_watching", "working"] as const;
export type VerdictKind = (typeof VERDICT_KINDS)[number];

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

export interface VerdictGap {
  readonly key: string;
  readonly impact: string;
  readonly href: string;
  readonly actionLabel: string;
}

export interface VerdictAction {
  readonly href: string;
  readonly label: string;
}

export interface ConsoleVerdict {
  readonly kind: VerdictKind;
  readonly label: string;
  readonly summary: string;
  readonly tone: VerdictTone;
  readonly asOf: string | null;
  readonly asOfIso: string | null;
  readonly liveDetectionDegraded: boolean;
  readonly strip: readonly [VerdictStripItem, VerdictStripItem, VerdictStripItem, VerdictStripItem];
  readonly gaps: readonly VerdictGap[];
  readonly primaryAction: VerdictAction | null;
}

export type CheckGrade = typeof STATUS_WORDS.failing | typeof STATUS_WORDS.look | typeof STATUS_WORDS.unknown | null;

export interface VerdictFacts {
  readonly checkGrade?: CheckGrade;
  readonly nowMs: number;
  readonly asOf?: string | null;
  readonly firstScanDone: boolean;
  readonly installWindow?: {
    readonly kind: InstallWindowKind;
    readonly cause?: import("../words/read-failures.js").ReadCause;
    readonly readAt?: string | null;
    readonly liveValue?: string | null;
  } | null;
  readonly criticalAlarmFiring?: boolean;
  readonly alarmNames?: readonly string[];
  readonly storeReadFailed?: boolean;
  readonly lane?: {
    readonly state: LiveLaneState;
    readonly lastCycleAt?: string | null;
    readonly oldestAgeS?: number | null;
  } | null;
  readonly forwarding?: { readonly receiving: number; readonly covered?: number; readonly total: number } | null;
  readonly defend?: { readonly state: DefendCanonicalState; readonly readAt?: string | null } | null;
  readonly notWatching?: boolean;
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

function verdictTone(kind: VerdictKind): VerdictTone {
  switch (kind) {
    case "action_needed":
      return "bad";
    case "working_with_gaps":
      return "warn";
    case "not_yet_watching":
      return "neutral";
    case "working":
      return "ok";
  }
}

/** Single computed install-condition verdict shared by Home, Install, Health, Defend, Cases and /live.json. */
export function verdictOf(facts: VerdictFacts): ConsoleVerdict {
  const gaps: VerdictGap[] = [];
  const winKind = facts.installWindow?.kind ?? "unknown";
  const laneState = facts.lane?.state ?? "unknown";
  const defendState = facts.defend?.state ?? "not_included";

  const hasUnclosedMarker =
    facts.installWindow?.liveValue === "yes" || winKind === "open" || winKind === "expired_marker_unclosed";
  // A new installation's full-scan alarm has nothing to count until the first scan finishes.
  const firing = (facts.alarmNames ?? []).filter((name) => facts.firstScanDone || name !== alarmNameOf("deadman_full"));
  const hasCriticalAlarm = facts.criticalAlarmFiring === true && (!facts.alarmNames?.length || firing.length > 0);
  const hasStoreFailure = facts.storeReadFailed === true;

  if (hasUnclosedMarker) {
    gaps.push({
      key: "install_window",
      impact: winKind === "expired_marker_unclosed" ? VERDICT_GAPS.window_expired : VERDICT_GAPS.window_open,
      href: "/install/reference/parameters",
      actionLabel: VERDICT_GAPS.window_open_action,
    });
  } else if (winKind === "read_failed") {
    gaps.push({
      key: "install_window",
      impact: VERDICT_GAPS.window_read_failed(facts.installWindow?.cause),
      href: "/install/reference/parameters",
      actionLabel: VERDICT_GAPS.window_read_failed_action,
    });
  }

  if (hasCriticalAlarm) {
    gaps.push({
      key: "alarm",
      impact: VERDICT_GAPS.alarm_firing(firing),
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.alarm_action,
    });
  }

  if (hasStoreFailure) {
    gaps.push({
      key: "store_read",
      impact: VERDICT_GAPS.store_read_failed,
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.store_read_failed_action,
    });
  }

  let liveDetectionDegraded = facts.notWatching === true;
  if (laneState === "stalled") {
    liveDetectionDegraded = true;
    gaps.push({
      key: "event_lane",
      impact: VERDICT_GAPS.lane_stalled,
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.lane_action,
    });
  } else if (laneState === "incomplete") {
    liveDetectionDegraded = true;
    gaps.push({
      key: "event_lane",
      impact: VERDICT_GAPS.lane_incomplete,
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.lane_action,
    });
  } else if (laneState === "behind") {
    liveDetectionDegraded = true;
    gaps.push({
      key: "event_lane",
      impact: VERDICT_GAPS.lane_behind,
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.lane_action,
    });
  } else if (laneState === "unread") {
    liveDetectionDegraded = true;
    gaps.push({
      key: "event_lane",
      impact: VERDICT_GAPS.lane_unread,
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.lane_action,
    });
  }

  const fwd = facts.forwarding;
  const hasRegionGap = fwd != null && fwd.total > 0 && (fwd.covered ?? fwd.receiving) < fwd.total;
  if (hasRegionGap) {
    liveDetectionDegraded = true;
    gaps.push({
      key: "regions",
      impact: VERDICT_GAPS.regions_gap(fwd.covered ?? fwd.receiving, fwd.total),
      href: "/install#health-detail",
      actionLabel: VERDICT_GAPS.regions_action,
    });
  }

  const hasDefendGap =
    defendState === "licensed_not_deployed" || defendState === "deploying" || defendState === "read_failed";
  if (defendState === "licensed_not_deployed") {
    gaps.push({
      key: "defend",
      impact: VERDICT_GAPS.defend_not_deployed,
      href: "/defend",
      actionLabel: VERDICT_GAPS.defend_action,
    });
  } else if (defendState === "deploying") {
    gaps.push({
      key: "defend",
      impact: VERDICT_GAPS.defend_deploying,
      href: "/defend",
      actionLabel: VERDICT_GAPS.defend_check_action,
    });
  } else if (defendState === "read_failed") {
    gaps.push({
      key: "defend",
      impact: VERDICT_GAPS.defend_read_failed,
      href: "/defend",
      actionLabel: VERDICT_GAPS.defend_check_action,
    });
  }

  if (facts.notWatching === true) {
    gaps.unshift({
      key: "not_watching",
      impact: VERDICT_GAPS.not_watching,
      href: "/runs",
      actionLabel: VERDICT_GAPS.not_watching_action,
    });
  }

  let kind: VerdictKind;
  if (
    facts.notWatching === true ||
    hasUnclosedMarker ||
    hasCriticalAlarm ||
    hasStoreFailure ||
    facts.checkGrade === STATUS_WORDS.failing
  ) {
    kind = "action_needed";
  } else if (!facts.firstScanDone) {
    kind = "not_yet_watching";
  } else if (liveDetectionDegraded || hasDefendGap || winKind === "read_failed" || facts.checkGrade) {
    kind = "working_with_gaps";
  } else {
    kind = "working";
  }

  const asOfIso =
    facts.asOf ??
    facts.lane?.lastCycleAt ??
    facts.installWindow?.readAt ??
    facts.defend?.readAt ??
    new Date(facts.nowMs).toISOString();
  const asOf = asOfIso === null ? null : isoDateTimeWords(asOfIso);

  const primaryAction: VerdictAction | null =
    gaps[0] !== undefined
      ? { href: gaps[0].href, label: gaps[0].actionLabel }
      : kind === "not_yet_watching"
        ? { href: "/runs", label: VERDICT_GAPS.first_scan_action }
        : null;

  return {
    kind,
    label: kind === "working_with_gaps" && facts.checkGrade ? facts.checkGrade : VERDICT_LABELS[kind],
    summary:
      facts.checkGrade && gaps.length === 0 && kind === "working_with_gaps"
        ? "Review the install checks."
        : VERDICT_SUMMARIES[kind],
    tone: verdictTone(kind),
    asOf,
    asOfIso,
    liveDetectionDegraded,
    strip: [
      laneStrip(
        facts.notWatching === true && (facts.lane == null || facts.lane.state === "ok")
          ? { state: "unknown", lastCycleAt: facts.lane?.lastCycleAt ?? null }
          : facts.lane,
      ),
      regionsStrip(facts.forwarding),
      defendStrip(facts.defend),
      windowStrip(facts.installWindow),
    ],
    gaps,
    primaryAction,
  };
}
