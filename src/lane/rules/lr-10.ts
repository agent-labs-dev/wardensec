// LR-10 (medium): enumeration burst (recon rule on).

import { RECON_KEYS } from "../../model/lane-forward.js";
import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { hit, type LaneHit, type LaneRuleContext, MINUTE, principalOf, timeOf } from "./lr-shared.js";

export const LR10_SPAN_MS = 10 * MINUTE;
const discovery = new Set(RECON_KEYS);
export const LR10_NAMES = discovery.size;

export function lr10(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  const operation = `${e.eventSource}|${e.eventName}`;
  if (e.readOnly !== true || e.eventTime === null || !discovery.has(operation)) return [];
  const p = principalOf(e);
  if (p === null || e.userIdentity.type === "AWSService") return [];
  const t = timeOf(e, ctx);
  const bucket = `discovery:${e.account}:${p}`;
  w.add(bucket, operation, t);
  if (w.burst(bucket, t, LR10_SPAN_MS) >= LR10_NAMES && w.mark(`lr10:${e.account}:${p}`, t)) {
    return [hit("LR-10", "medium", e, "read_burst")];
  }
  return [];
}
