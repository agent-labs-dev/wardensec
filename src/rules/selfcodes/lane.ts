import type { DeclaredSelfCodeSpec } from "./index.js";

// The event lane worker's own codes.
export const LANE_CODES = {
  LANE_REJECT_HIGH_SIGNAL: {
    band: ["high", "high"],
    degrades: true,
    title: "Live-event reader rejected a high-signal event",
    runbook: "R-14",
    channel: "pager",
  },
  // A high-signal event with a field off its shape: the rules ran on the minimal core, and a fetch was made.
  LANE_PARTIAL_HIGH_SIGNAL: {
    band: ["high", "high"],
    degrades: true,
    title: "Live-event reader read a high-signal event only in part",
    runbook: "R-14",
    channel: "pager",
  },
  // A lane rule threw on an event; the other rules' hits were still handed off.
  LANE_RULE_FAULT: {
    band: ["high", "high"],
    degrades: true,
    title: "A live-event rule failed on an event",
    runbook: "R-14",
    channel: "pager",
  },
  // the carried window dropped entries at its ceilings, with the count, once per cycle.
  LANE_WINDOW_EVICTED: {
    band: ["high", "high"],
    degrades: true,
    title: "Live-event window dropped entries at its ceiling",
    runbook: "R-14",
    channel: "pager",
  },
  // The window the previous cycle named could not be read back exactly: the cycle started fresh, so a redelivered event
  // may be kept twice and the burst counters restart.
  LANE_WINDOW_LOST: {
    band: ["medium", "medium"],
    degrades: true,
    title: "Live-event reader started a cycle without its carried window",
    runbook: "R-14",
    channel: "page",
  },
} as const satisfies Record<string, DeclaredSelfCodeSpec>;
