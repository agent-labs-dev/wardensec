// LR-08 (high): root user activity, console sign-in without MFA, sign-in failure bursts.

import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { hit, type LaneHit, type LaneRuleContext, MINUTE, timeOf } from "./lr-shared.js";

export const LR08_SPAN_MS = 10 * MINUTE;
export const LR08_FAILURES = 5;

export function lr08(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  const u = e.userIdentity;
  if (u.type === "Root" && u.invokedBy === null) return [hit("LR-08", "high", e, "root_activity")];
  if (e.eventName !== "ConsoleLogin" || e.eventSource !== "signin.amazonaws.com") return [];
  const outcome = e.responseElements?.shaped(/^(Success|Failure)$/, "ConsoleLogin") ?? null;
  const refused = outcome === "Failure" || e.errorCode !== null || e.record.text("detail", "errorMessage") !== null;
  if (outcome === "Success" && !refused) {
    const mfa = e.additionalEventData?.shaped(/^(Yes|No)$/, "MFAUsed") ?? null;
    return (u.type === "IAMUser" || u.type === "Root") && mfa === "No"
      ? [hit("LR-08", "high", e, "console_no_mfa")]
      : [];
  }
  if (refused) {
    const t = timeOf(e, ctx);
    const bucket = `signin_fail:${e.account}`;
    w.add(bucket, e.eventId, t);
    if (w.burst(bucket, t, LR08_SPAN_MS) >= LR08_FAILURES && w.mark(`lr08:${e.account}`, t)) {
      return [hit("LR-08", "high", e, "signin_failures")];
    }
  }
  return [];
}
