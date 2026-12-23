import type { DefendCanonicalState, VerdictKind } from "../model/verdict.js";
import { failureCopy } from "./failure-copy.js";
import { type ReadCause, readFailures } from "./read-failures.js";
import { CASE_STATUS_WORDS } from "./status.js";

export const OPERATING_GAP = "Working with gaps";

/** Fixed owner-facing words for the single install verdict shared across Home, Install, Health, Defend and Cases. */
export const VERDICT_LABELS: Readonly<Record<VerdictKind, string>> = Object.freeze({
  action_needed: "Action needed",
  working_with_gaps: OPERATING_GAP,
  not_yet_watching: "Not yet watching",
  working: "Working",
});

export const VERDICT_SUMMARIES: Readonly<Record<VerdictKind, string>> = Object.freeze({
  action_needed: "Action needed — Warden needs attention before protection is complete.",
  working_with_gaps: "Warden is partly working — protection is incomplete.",
  not_yet_watching: "First scan pending — not watching yet.",
  working: "Warden is working.",
});

export const DEFEND_STATE_LABELS: Readonly<Record<DefendCanonicalState, string>> = Object.freeze({
  not_included: "Not included",
  licensed_not_deployed: "Licensed (not deployed)",
  deploying: "Deploying",
  ready_no_orders: "Ready (standing orders off)",
  protecting: "Protecting",
  read_failed: failureCopy`Read failed`,
});

export const VERDICT_STRIP_LABELS = Object.freeze({
  event_lane: "Live events",
  regions: "Regions forwarding",
  defend: "Defend",
  install_window: "Install window",
  lane_ok: "Working",
  lane_incomplete: "Incomplete",
  lane_stalled: "Stalled",
  lane_behind: "Behind",
  lane_unread: failureCopy`Read failed`,
  lane_unknown: "Not yet",
  regions_unchecked: "Not checked",
  window_closed: CASE_STATUS_WORDS.closed,
  window_open: "Open",
  window_expired: "Expired · setting still on",
  window_read_failed: failureCopy`Read failed`,
  window_unknown: "Unknown",
});

export const VERDICT_GAPS = Object.freeze({
  window_open: "Setup access is still enabled in the install settings. Check the access deadline in Parameters.",
  window_expired: "Unsigned setup access expired. The install settings still show it as enabled.",
  window_open_action: "Review install window",
  window_read_failed: (cause?: ReadCause) => readFailures.window(cause ?? "incomplete"),
  window_read_failed_action: "Review Parameters",
  alarm_firing: (names: readonly string[]): string =>
    names.length === 0
      ? "A Warden self-health alarm is firing: real-time or scheduled checks may be degraded."
      : `Warden self-health alarm firing (${names.slice(0, 2).join(", ")}): monitoring may be degraded.`,
  alarm_impact: "A Warden health alarm is active. Monitoring may be degraded.",
  alarm_action: "Check Install Health",
  store_read_failed: failureCopy`A required store read failed: current status or finding counts cannot be verified.`,
  store_read_failed_action: "Check Install Health",
  lane_stall_impact: "Warden detected a stall in live monitoring. Scheduled scans continue.",
  lane_stalled: "Live detection has stopped while scheduled hourly and daily scans continue.",
  lane_incomplete: "Gaps in live events can delay alerts while scheduled scans continue.",
  lane_behind: "Live events are arriving late, delaying alerts while scheduled scans continue.",
  lane_unread: failureCopy`Live detection status is unknown after a failed check, and scheduled scans still run.`,
  not_watching: "Not watching: the live record is stale, so current activity is unknown.",
  not_watching_action: "Check Runs",
  lane_action: "Check live detection",
  regions_gap: (covered: number, total: number): string =>
    `Live forwarding covers ${covered} of ${total} watched Regions. Check forwarding for the others.`,
  regions_action: "Review Region forwarding",
  defend_not_deployed: "Defend is licensed but not deployed: watch and alert only.",
  defend_deploying: "Defend deployment is in progress: containment actions stay off until deployment finishes.",
  get defend_read_failed() {
    return readFailures.deploymentState();
  },
  defend_action: "Turn on Defend",
  defend_check_action: "Open Defend",
  first_scan_action: "View Runs",
  working_action: "Open Findings",
  as_of: (when: string): string => `As of ${when}`,
  cases_degraded_quiet: (impact: string): string => `Quiet Cases may be incomplete. ${impact}`,
});
