import { LaneCustomHitsRecord } from "../model/lane-custom-hits.js";
import type { ContractMetric, ObsContract } from "../obs/contract.js";
import { DETECTED_BY } from "../verifier/plan/timeline.js";
import { REJECT_REASONS } from "./event.js";
import { CallToPlanRecord, ContainTimelineRecord, LANE_SEGMENTS } from "./latency.js";
import { LANE_OUTCOMES } from "./obs.js";
import { RECEIPT_FAULT_KINDS } from "./receipt.js";
import { LANE_RULE_IDS } from "./rules/lr-shared.js";

// The event lane: every signal it adds (observability design section 4).

// The lane's metrics come from what the lane wrote (its receipts and call-to-plan records), projected by the metrics
// pod (component `obs`, src/lane/obs.ts). Its listener is a pod's exposition: dashboards and alarms, never a health
// check, a verdict or a service level.
function laneMetric(m: Omit<ContractMetric, "source" | "readers" | "producer" | "oracleSafe">): ContractMetric {
  return {
    ...m,
    oracleSafe: false,
    source: { kind: "listener", component: "obs" },
    readers: ["dashboard", "alarm_presence", "alarm_convenience"],
    producer: "src/lane/obs.ts",
  };
}

function timelineMetric(m: Pick<ContractMetric, "otel" | "buckets" | "help">): ContractMetric {
  return {
    ...m,
    kind: "histogram",
    unit: "s",
    labels: ["act_source"],
    family: "defend",
    oracleSafe: false,
    source: { kind: "listener", component: "obs" },
    readers: ["dashboard", "alarm_presence", "alarm_convenience"],
    producer: "src/verifier/plan/timeline.ts",
  };
}

export const CONTRACT = {
  subsystem: "lane",
  // Each repeats its catalogue entry (src/obs/catalog.ts), which the contract test holds equal.
  metrics: [
    laneMetric({
      otel: "wardensec.lane.events",
      kind: "counter",
      unit: "{event}",
      labels: ["lane_outcome"],
      family: "detail",
      help: "Live events by what became of them, and the live-event reader's faults.",
    }),
    laneMetric({
      otel: "wardensec.lane.event_age",
      kind: "gauge",
      unit: "s",
      labels: [],
      family: "detail",
      help: "Age of the oldest message the newest live-event cycle received.",
    }),
    laneMetric({
      otel: "wardensec.lane.hits",
      kind: "counter",
      unit: "{event}",
      labels: ["lane_rule"],
      family: "detail",
      help: "Live-event rule hits since install.",
    }),
    // the contain timeline's figures, produced by the verifier at a plan's terminal state from AWS's marks.
    timelineMetric({
      otel: "wardensec.defend.detect_to_plan",
      buckets: "dur_s",
      help: "Time from the triggering event reaching the live-event reader to its plan, for live-event cases.",
    }),
    timelineMetric({
      otel: "wardensec.defend.sign_to_now_tranche",
      buckets: "dur_s",
      help: "Time from a plan's signature to its now batch in effect, less throttle wait.",
    }),
    timelineMetric({
      otel: "wardensec.defend.time_to_contain",
      buckets: "ttx_s",
      help: "Time from an event to its containing act.",
    }),
    laneMetric({
      otel: "wardensec.defend.call_to_plan",
      kind: "histogram",
      unit: "s",
      labels: ["lane_segment"],
      family: "defend",
      buckets: "dur_s",
      help: "Time from a recorded call to its plan request, by segment.",
    }),
  ],
  // The closed words the lane counts by.
  enums: {
    LaneOutcome: LANE_OUTCOMES,
    LaneRuleId: LANE_RULE_IDS,
    LaneSegment: LANE_SEGMENTS,
    LaneRejectReason: REJECT_REASONS,
    LaneFaultKind: RECEIPT_FAULT_KINDS,
    // how a case was detected (the contain timeline's `detected_by`).
    DetectedBy: DETECTED_BY,
  },
  steps: [],
  // one call-to-plan record per lane case whose request the lane wrote, written once beside the cycle's objects.
  records: [
    {
      key_pattern: "lane/latency/<yyyy>/<mm>/<dd>/<hh>/<id>.json",
      schema: CallToPlanRecord,
      sealed_by: "objects",
    },
    // An event's customer rule hits, read alongside the older per-cycle objects.
    {
      key_pattern: "lane/custom/<yyyy>/<mm>/<dd>/<hh>/<delivery>-<account>-<event>-<rules>.json",
      schema: LaneCustomHitsRecord,
      sealed_by: "objects",
    },
    // the record extended to the plan's terminal state, written once by the verifier.
    { key_pattern: "defend/timeline/<plan12>.json", schema: ContainTimelineRecord, sealed_by: "objects" },
  ],
  // (WIRING-AUDIT W16): what the lane raises as it drains (src/rules/selfcodes/lane.ts).
  self_codes: [
    { code: "LANE_REJECT_HIGH_SIGNAL", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_PARTIAL_HIGH_SIGNAL", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_RULE_FAULT", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_WINDOW_EVICTED", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_WINDOW_LOST", band: "medium", runbook: "R-14", owner_channel: "page", oracleSafe: false },
  ],
  // The lane's block on /health is observability's own page; the lane declares no tile of its own yet (no Health
  // check id reads it).
  health: [],
  // the lane worker (src/lane/run.ts), one line per cycle and per lease change; counts and closed members.
  log_events: [
    "lane.started",
    "lane.lease.waiting",
    "lane.lease.held",
    "lane.lease.lost",
    "lane.cycle.prepare_failed",
    "lane.cycle.failing",
    "lane.cycle.recovered",
    "lane.cycle.startup",
    "lane.cycle.finished",
    "lane.counted.result",
    "lane.window.lost",
    "lane.window.evicted",
    "lane.custom.skipped",
    "lane.custom.refused",
    "lane.custom.failed",
    "lane.baseline.unreadable",
    "lane.custom.unreadable",
    "lane.custom.hits",
    "lane.custom.hits_unwritten",
    "lane.custom.noisy",
    "preview.idle",
    "preview.waiting",
    "preview.written",
    "preview.failed",
    "preview.request.refused",
    "preview.requests.incomplete",
    "lane.finding",
    "lane.handoff.finished",
    "lane.investigate.failed",
    "lane.memory.ceiling",
    "lane.stopped",
    // the lane and preview workers' health file (src/runtime/health-beat.ts).
    "health.beat.unwritten",
    // the sweep's gap, stall and tamper checks of the lane (src/run/lane-checks.ts).
    "selfcheck.lane",
    "selfcheck.lane.unread",
    "selfcheck.lane.failed",
    // the event read the sweep and the change check make; each rule's input is on rules.totals.
    "collect.events.read",
    // a change check a tick started reads the lane's objects for its events, once (run/collect.ts laneEventsCell).
    "collect.lane.read",
    "collect.lane.unread",
    // a full scan's read of the change checks' boards in its window, so it never announces their findings again; a
    // change check's read of the full scan's newest board (profile "full"), so it never tells a repeat that board told.
    "baseline.log_boards.read",
  ],
  console_routes: [],
} as const satisfies ObsContract;
