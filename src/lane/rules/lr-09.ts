// LR-09 (medium): region spread. One session calling in 6 or more regions in any 5 minutes, raised once per session per
// window.

import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { hit, type LaneHit, type LaneRuleContext, MINUTE, sessionOf, timeOf } from "./lr-shared.js";

export const LR09_SPAN_MS = 5 * MINUTE;
export const LR09_REGIONS = 6;

export function lr09(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  const s = sessionOf(e);
  if (s === null || e.userIdentity.type === "AWSService") return [];
  const t = timeOf(e, ctx);
  const bucket = `regions:${s}`;
  w.add(bucket, e.awsRegion ?? e.region, t);
  if (w.burst(bucket, t, LR09_SPAN_MS) >= LR09_REGIONS && w.mark(`lr09:${s}`, t)) {
    return [hit("LR-09", "medium", e, "session_regions")];
  }
  return [];
}
