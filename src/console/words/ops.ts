import { releaseCommand } from "../../release/command.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
import { ACCOUNT_STATUS_WORDS } from "./status.js";

/** Plain-English owner copy for Install pieces, Health diagnostics, Version, Parameters and Settings tabs. */

export const HEALTH_SUMMARY_WORDS = Object.freeze({
  diagnostics_summary: "Diagnostics for support",
  from_one_run: (secs: string) => `${secs} (from 1 run)`,
  capped_badge: "Counter capped",
  capped_warning: (items: readonly string[]) =>
    `Counter cap reached on ${items.join(", ")}: some observations were truncated at the safety limit.`,
  live_input_missing: (scope: string) =>
    `Live-event input in ${scope} has not received events yet. Check regional forwarding.`,
  get board_failed() {
    return readFailures.board();
  },
  live_input_act: "Review live detection",
  defend_act: "Open Defend",
  defend_status_needed: "Defend deployment needs attention before containment is active.",
});

export const PIECES_SUMMARY_WORDS = Object.freeze({
  heading: "What Warden can do in your account",
  lede: "Warden reads your AWS configuration and event logs, writes findings only to its own state bucket, leaves Defend off unless you deploy and sign for it, and sends telemetry nowhere outside your account.",
  col_category: "Capability",
  col_scope: "What Warden does",
  reads_label: "What Warden reads",
  reads_value: "Read-only AWS APIs, CloudTrail events, and cluster metadata in watched scopes.",
  writes_label: "What Warden can change",
  writes_value:
    "Writes only to Warden's own state bucket and stacks. Defend changes account resources only after you deploy it and sign a plan or standing order.",
  readonly_label: "What stays read-only",
  readonly_value: "Your workloads, IAM policies, network rules, and data stay untouched while Defend is off.",
  architecture_fold: "Architecture and stack inventory",
});

export const VERSION_VERDICT_WORDS = Object.freeze({
  heading: "Genuine and current release?",
  yes: "Yes",
  no: "No",
  unknown: "Cannot verify",
  genuine_current: (ver: string, sigs: string) =>
    `${ver} is genuine and current (${sigs}). No newer stable release is waiting.`,
  current_unknown: (ver: string, sigs: string, reason: string) =>
    `${ver} is genuine (${sigs}). Warden cannot verify whether it is current. ${reason}`,
  adoption_mismatch: "The running and adopted releases differ. Compare their fingerprints below.",
  genuine_behind: (ver: string, latest: string, sigs: string) =>
    `${ver} is genuine (${sigs}), and newer release ${latest} is available.`,
  unverified: (ver: string) => `The release signatures for ${ver} are unconfirmed. Check the signing details below.`,
  sigs_verified: (signed: number, required: number) => `${signed} of ${required} release signatures verified`,
  sigs_unread: failureCopy`signature count unread`,
  upgrade_heading: "How to upgrade",
  upgrade_organization:
    "Upgrading an organization-scoped install requires a new installation. Coordinate removal and management-account cleanup with your AWS Organizations administrator before installing the new release.",
  upgrade_source: "Source: your install's signed release bucket.",
  upgrade_command_label: "Command:",
  upgrade_command: releaseCommand("upgrade"),
  upgrade_delay: (duration?: string) =>
    duration === undefined
      ? "Check the adoption delay when you review the upgrade."
      : `Root adoption delay: ${duration} after approval (any approver can cancel during the wait).`,
  upgrade_rollback: "Rollback: cancel before the wait ends, or re-adopt the previous signed release.",
  signing_fold: "Signing keys and trust details",
});

export const PARAM_TIER_WORDS = Object.freeze({
  security: "Security & Sign-in",
  scope: "Detection Scope",
  schedule: "Schedule & Retention",
  display: "Display & Other",
  security_badge: "Security-critical",
  security_confirm: "Requires explicit reason and signed approval wait before taking effect.",
});

export const SETTINGS_TABS_WORDS = Object.freeze({
  aria_label: "Settings sections",
  all: "All sections",
  watching: ACCOUNT_STATUS_WORDS.watching,
  alerts: "Alerts",
  defend: "Defend",
  people: "People",
  licence: "License",
  waits: "Exceptions & Waits",
  agents: "Agents",
  health_moved: "Live-event lag, read coverage, and cluster status moved to Install › Health.",
  footprint_moved: "Running costs and optional feature recommendations live on Footprint.",
  open_health: "Open Install › Health",
  open_footprint: "Open Footprint",
});
