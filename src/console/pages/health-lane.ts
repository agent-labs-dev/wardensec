// Lane restart and fault helpers for the console Health / Install lane block.

import { RESTART_LOOP_THRESHOLD } from "../../install/ecs-ready.js";
import type { LaneSegment } from "../../lane/latency.js";
import type { RECEIPT_FAULT_KINDS } from "../../lane/receipt.js";
import { escHtml } from "../../render/escape.js";
import { fmtInt } from "../../render/layouts.js";
import { plural } from "./findings.js";

export interface LaneRestartHealth {
  readonly count: number;
  readonly windowMinutes: number;
  readonly lastExitReason: string | null;
  readonly logGroup?: string | undefined;
}

export const FAULT_WORDS: Readonly<Record<(typeof RECEIPT_FAULT_KINDS)[number], string>> = {
  receive: "receive",
  persist: "write",
  delete: "delete",
  fetch: "fetch",
};

export const SEGMENT_WORDS: Readonly<Record<LaneSegment, string>> = {
  aws_delivery: "AWS delivery, call to the queue",
  queue_to_request: "Warden, queue to plan request",
  call_to_request: "Call to plan request",
};

export const laneMinutes = (ms: number): string => plural(Math.floor(ms / 60_000), "minute");

export interface LaneRestartRender {
  readonly bannerHtml: string;
  readonly tableRow: readonly [string, string] | null;
  readonly faultEntry: string | null;
}

/** Render lane restart count, last exit reason, and restart-loop warning for console Health/Install. */
export function renderLaneRestarts(restarts: LaneRestartHealth | undefined): LaneRestartRender {
  if (restarts === undefined || !Number.isSafeInteger(restarts.count) || restarts.count < 0) {
    return { bannerHtml: "", tableRow: null, faultEntry: null };
  }
  const mins = Number.isSafeInteger(restarts.windowMinutes) && restarts.windowMinutes > 0 ? restarts.windowMinutes : 15;
  const reason = (restarts.lastExitReason ?? "").trim();
  const reasonText = reason === "" ? "unknown reason" : reason;
  if (restarts.count === 0) {
    return { bannerHtml: "", tableRow: ["Restarts", `0 in last ${mins} min`], faultEntry: null };
  }
  const detail = `${fmtInt(restarts.count)} in last ${mins} min (last exit: ${reasonText})`;
  const faultEntry = `${fmtInt(restarts.count)} ${restarts.count === 1 ? "restart" : "restarts"} (${reasonText})`;
  const logPart = restarts.logGroup ? ` Check logs in ${restarts.logGroup}.` : "";
  const bannerHtml =
    restarts.count >= RESTART_LOOP_THRESHOLD
      ? `<p class="warn">Live-event reader is restarting: ${escHtml(detail)}.${escHtml(logPart)}</p>`
      : "";
  return { bannerHtml, tableRow: ["Restarts", detail], faultEntry };
}

export interface LaneHealthRead {
  readonly now_ms: number;
  readonly receipts: readonly string[];
  readonly warnings?: readonly string[];
  readonly receiptsIncomplete?: boolean;
  readonly latencyIncomplete?: boolean;
  readonly latency: readonly { readonly text: string; readonly request_written_ms: number | null }[];
  /** Recent non-deployment restarts of wardensec-lane, when observed. */
  readonly restarts?: LaneRestartHealth | undefined;
}
