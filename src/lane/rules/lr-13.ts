// LR-13 (critical / high / medium): Bedrock abuse.

import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { callerIn, hit, type LaneHit, type LaneRuleContext, principalOf, succeeded, timeOf } from "./lr-shared.js";

const LOGGING_CHANGES: ReadonlySet<string> = new Set([
  "PutModelInvocationLoggingConfiguration",
  "DeleteModelInvocationLoggingConfiguration",
]);

export function lr13(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  if (e.eventSource !== "bedrock.amazonaws.com" || e.userIdentity.type === "AWSService") return [];
  if (callerIn(e, ctx.ownPrincipalArns)) return [];
  if (LOGGING_CHANGES.has(e.eventName)) {
    if (!succeeded(e)) return [hit("LR-13", "critical", e, "invocation_logging_refused")];
    return e.eventName === "DeleteModelInvocationLoggingConfiguration"
      ? [hit("LR-13", "critical", e, "invocation_logging_cut")]
      : [hit("LR-13", "critical", e, "invocation_logging_configured")];
  }
  if (!succeeded(e)) return [];
  if (e.eventName === "PutUseCaseForModelAccess") {
    return callerIn(e, ctx.installerArns) ? [] : [hit("LR-13", "high", e, "model_access_use_case")];
  }
  const p = principalOf(e);
  if (p === null || ctx.bedrockBaseline === undefined || ctx.bedrockBaseline(p, e) !== "new") return [];
  return w.mark(`bedrock:${p}`, timeOf(e, ctx)) ? [hit("LR-13", "medium", e, "first_bedrock_use")] : [];
}
