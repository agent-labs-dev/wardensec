import { gunzipSync } from "node:zlib";
import { z } from "zod";
import { LANE_OBJECT_MAX_BYTES } from "../../src/collectors/aws/trail-stream.js";
import { parseUnknown } from "../../src/json/parse.js";
import { trailNormaliser } from "../../src/lane/custom.js";
import { type LaneScope, parseLaneMessage, sentTimestamp, type TrailEvent } from "../../src/lane/event.js";
import { selectedReadKey } from "../../src/model/lane-forward.js";
import type { EventContext } from "../../src/normalise/events.js";
import { eventAhash } from "../../src/rules/build.js";
import { laneHitFingerprint } from "../../src/rules/custom/lane-findings.js";
import type { FindingsBoard } from "../../src/state/s3.js";

export interface ClockMark {
  readonly at_ms: number;
  /** Absolute error bound, including timestamp precision and clock offset. */
  readonly uncertainty_ms: number;
  readonly provenance: string;
}

export interface WatchEvent {
  readonly event_id: string;
  readonly account: string;
  readonly region: string;
  readonly source_region: string | null;
  readonly eventbridge_source: string;
  readonly service: string;
  readonly action: string;
  readonly request_id: string | null;
  readonly source_time: string | null;
}

export interface Trial {
  readonly session: string;
  readonly event: WatchEvent;
  readonly source: ClockMark | null;
  readonly deadline_ms: number;
  readonly expect_detection: boolean;
  /** Names any gaps in the declared fixture's event/decision observation window. */
  readonly gaps: readonly string[];
}

export interface DurableObject {
  readonly key: string;
  readonly last_modified: ClockMark | null;
}

export interface Arrival extends WatchEvent {
  readonly object: DurableObject;
  readonly queue: "lane" | "priority";
  readonly message_id: string;
  readonly sent_ms: number | null;
  readonly eventbridge_id: string | null;
  readonly citation_hash: string | null;
}

export interface BoardObservation extends DurableObject {
  readonly board: FindingsBoard;
}

export interface Detector {
  readonly rule_id: string;
  readonly version: number;
  readonly enabled_by: string;
}

export function selectedWatchEvent(body: string, scope: LaneScope): WatchEvent | null {
  const parsed = parseLaneMessage(body, scope);
  return parsed.ok ? selectedEvent(parsed.event) : null;
}

function selectedEvent(e: TrailEvent): WatchEvent | null {
  if (e.readOnly !== true) return null;
  const source = e.record.structure("source");
  const category = e.record.structure("detail", "eventCategory");
  if (
    typeof source !== "string" ||
    selectedReadKey(source, e.detailType, e.eventSource, e.eventName, category) === null
  )
    return null;
  return {
    event_id: e.eventId,
    account: e.account,
    region: e.region,
    source_region: e.awsRegion,
    eventbridge_source: source,
    service: e.eventSource,
    action: e.eventName,
    request_id: e.record.shaped(/^[a-zA-Z0-9-]{1,80}$/, "detail", "requestID"),
    source_time: e.eventTime,
  };
}

const LaneRow = z.object({
  v: z.literal(1),
  queue: z.enum(["lane", "priority"]),
  message_id: z.string().regex(/^[a-zA-Z0-9-]{1,100}$/),
  sent_ms: z.unknown().optional(),
  event: z.json(),
});

/** Read the same envelope that the lane committed. Only closed join fields leave the object. */
export function readArrivals(
  object: DurableObject,
  bytes: Uint8Array,
  scope: LaneScope,
  context: EventContext,
): Arrival[] {
  const normalise = trailNormaliser(context);
  const rows = gunzipSync(bytes, { maxOutputLength: LANE_OBJECT_MAX_BYTES }).toString("utf8").split("\n");
  return rows.filter(Boolean).flatMap((line) => {
    const row = LaneRow.parse(parseUnknown(line));
    const body = JSON.stringify(row.event);
    const parsed = parseLaneMessage(body, scope);
    if (!parsed.ok) throw new Error("Invalid lane envelope in qualification evidence");
    const event = selectedEvent(parsed.event);
    if (event === null) return [];
    const record = normalise(parsed.event);
    const eventbridgeId = parsed.event.record.shaped(/^[a-zA-Z0-9-]{1,80}$/, "id");
    return [
      {
        ...event,
        object,
        queue: row.queue,
        message_id: row.message_id,
        sent_ms: sentTimestamp(row.sent_ms),
        eventbridge_id: eventbridgeId,
        citation_hash: record === null ? null : eventAhash(record),
      },
    ];
  });
}

function sameEvent(a: WatchEvent, b: WatchEvent): boolean {
  return (
    a.event_id === b.event_id &&
    a.account === b.account &&
    a.region === b.region &&
    a.source_region === b.source_region &&
    a.eventbridge_source === b.eventbridge_source &&
    a.service === b.service &&
    a.action === b.action &&
    a.request_id === b.request_id &&
    a.source_time === b.source_time
  );
}

function first(marks: readonly (ClockMark | null)[]) {
  if (
    marks.length === 0 ||
    marks.some(
      (m) =>
        m === null || !Number.isSafeInteger(m.at_ms) || !Number.isSafeInteger(m.uncertainty_ms) || m.uncertainty_ms < 0,
    )
  )
    return null;
  const known = marks.filter((m) => m !== null);
  return {
    earliest_ms: Math.min(...known.map((m) => m.at_ms - m.uncertainty_ms)),
    latest_ms: Math.min(...known.map((m) => m.at_ms + m.uncertainty_ms)),
  };
}

function span(from: ReturnType<typeof first>, to: ReturnType<typeof first>) {
  return from === null || to === null
    ? null
    : {
        min_ms: to.earliest_ms - from.latest_ms,
        max_ms: to.latest_ms - from.earliest_ms,
      };
}

function decisionObservations(arrivals: readonly Arrival[], boards: readonly BoardObservation[], detector: Detector) {
  const event = arrivals[0];
  if (event?.citation_hash == null || arrivals.some((a) => a.citation_hash !== event.citation_hash)) return null;
  const ref = `t/${event.event_id}`;
  const prefixes = new Set(arrivals.map((a) => a.object.key.split("/events/")[0]));
  if (prefixes.size !== 1) return null;
  const [prefix] = prefixes;
  const fingerprint = laneHitFingerprint(detector.rule_id, detector.version, ref, event.account);
  return boards.flatMap(({ key, last_modified, board }) =>
    key !== `${prefix}/findings/${board.run_id}.json.gz` &&
    key !== `${prefix}/profiles/log/findings/${board.run_id}.json.gz`
      ? []
      : board.findings.flatMap((f) =>
          f.fingerprint === fingerprint &&
          f.rule_id === detector.rule_id &&
          f.account === event.account &&
          ["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"].includes(f.state) &&
          f.facts.before_install !== true &&
          f.facts.source === "lane" &&
          f.facts.custom_rule_version === detector.version &&
          f.facts.custom_enabled_by === detector.enabled_by &&
          f.evidence.some((c) => c.ref === ref && c.ahash_at_eval === event.citation_hash)
            ? [{ key, last_modified, finding_id: f.finding_id, run_id: board.run_id }]
            : [],
        ),
  );
}

export function measureWatch(
  trials: readonly Trial[],
  arrivals: readonly Arrival[],
  boards: readonly BoardObservation[],
  detector: Detector,
  observedThroughMs: number,
) {
  const rows = trials.map((trial) => {
    const receipts = arrivals.filter((a) => sameEvent(a, trial.event));
    const joined = decisionObservations(receipts, boards, detector);
    const decisions = joined ?? [];
    const sourceMs = trial.event.source_time === null ? NaN : Date.parse(trial.event.source_time);
    const ts = trial.source?.at_ms === sourceMs ? first([trial.source]) : null;
    const ti = first(receipts.map((a) => a.object.last_modified));
    const td = first(decisions.map((d) => d.last_modified));
    const sourceToReceipt = span(ts, ti);
    const receiptToDecision = span(ti, td);
    const sourceToDecision = span(ts, td);
    let outcome: string;
    if (!trial.expect_detection && decisions.length > 0) outcome = "unexpected_detection";
    else if (trial.gaps.length > 0) outcome = "incomplete_coverage";
    else if (observedThroughMs < trial.deadline_ms) outcome = "window_open";
    else if (receipts.length === 0) outcome = "missing_receipt";
    else if (joined === null) outcome = "ambiguous_receipt";
    else if (ts === null || ti === null) outcome = "missing_clock";
    else if ([sourceToReceipt, receiptToDecision].some((s) => s !== null && s.max_ms < 0)) outcome = "clock_inverted";
    else if ([sourceToReceipt, receiptToDecision].some((s) => s !== null && s.min_ms < 0)) outcome = "clock_uncertain";
    else if (decisions.length === 0) outcome = trial.expect_detection ? "missing_detection" : "control_clear";
    else if (td === null) outcome = "missing_clock";
    else if (td.earliest_ms > trial.deadline_ms) outcome = "late";
    else if (td.latest_ms > trial.deadline_ms) outcome = "clock_uncertain";
    else outcome = "on_time";
    return {
      ...trial,
      receipts,
      decisions,
      marks: { ts, ti, td },
      spans: {
        source_to_receipt: sourceToReceipt,
        receipt_to_decision: receiptToDecision,
        source_to_decision: sourceToDecision,
      },
      outcome,
    };
  });
  const expected = rows.filter((r) => r.expect_detection);
  const onTime = expected.filter((r) => r.outcome === "on_time").length;
  const measured = expected.flatMap((r) => {
    const span = r.spans.receipt_to_decision;
    return (r.outcome === "on_time" || r.outcome === "late") && span !== null ? [span.max_ms] : [];
  });
  return {
    rows,
    summary: {
      expected_detections: expected.length,
      on_time: onTime,
      misses: expected.length - onTime,
      controls: rows.length - expected.length,
      outcomes: Object.fromEntries(
        [...new Set(rows.map((r) => r.outcome))]
          .sort()
          .map((status) => [status, rows.filter((r) => r.outcome === status).length]),
      ),
      // All per-trial bounds, including late ones, are above. The max has an explicit denominator.
      ordered_detection_samples: measured.length,
      max_receipt_to_decision_upper_ms: measured.length === 0 ? null : Math.max(...measured),
    },
  };
}
