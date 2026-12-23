import { failureCopy } from "./failure-copy.js";
import { CASE_STATUS_WORDS } from "./status.js";

export const CASE_HISTORY_WORDS = {
  history: "Earlier case changes",
  decisive: "Write calls",
  other_events: "Other events",
  what_happened: "What happened",
  events: "Recorded events",
  empty: "Nothing recorded yet.",
  no_call: "See the recorded evidence for this case.",
  repeated: (count: number, call: string) => `${count} ${call} calls`,
  show_all: "Show all",
  trimmed: "Older case changes were trimmed.",
  onset: "First qualifying event",
  reopened: "Event that reopened this case",
  recorded: (label: string, at: string) => `${label} · ${at}`,
};

const STATUS = {
  active_attack: "Confirmed",
  suspected: CASE_STATUS_WORDS.suspected,
  contained: CASE_STATUS_WORDS.contained,
  closed: CASE_STATUS_WORDS.closed,
};

const PHASE = { blind: CASE_STATUS_WORDS.blind, live: "Live", quiet: "Quiet" };

const BASIS = {
  anchor: "Records corroborated the activity.",
  signal: "A recorded signal met the case threshold.",
  carried: "The earlier verdict still applies.",
  contained: "The blocks were confirmed.",
  suspected: "The evidence supported further review.",
  signed_close: "A signed close took effect.",
  signed_downgrade: "A signed downgrade took effect.",
  quiet_close: "The required quiet period was covered by reads.",
  finding_changed: "A finding that supported the prior verdict changed.",
  dark: "A covering log source went dark.",
  unread: failureCopy`Warden could not verify coverage.`,
  restored: "A later read closed a recorded coverage gap.",
  activity: "The check recorded activity.",
  quiet: "The check showed no recent activity.",
  finding: "Warden selected a finding for the title.",
  pattern: "Confirmed records supported the new title.",
  scope: "The observed case details changed the title.",
};

export function caseChangeWords(change: import("../../model/case-index.js").CaseChange): string {
  switch (change.kind) {
    case "status":
      return `${STATUS[change.to]} · ${BASIS[change.basis]}`;
    case "phase":
      return `${PHASE[change.to]} · ${BASIS[change.basis]}`;
    case "title":
      return BASIS[change.basis];
    case "merge":
      return change.overlap === undefined
        ? "Warden combined related cases."
        : "The new grouping included a finding from the combined case.";
  }
}

export const CASE_CHANGE_WORDS = {
  case: "Case",
  event: "Evidence recorded",
  finding: "Finding",
  merged: "Combined case",
  shared: "Shared finding fingerprint",
  source: "Source",
  through: "Signed through",
  record: "Signed case record",
};
