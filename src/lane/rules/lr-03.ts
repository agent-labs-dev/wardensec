// LR-03 (high): identity mint by a principal for another.

import type { TrailEvent } from "../event.js";
import { hit, IAM_NAME, type LaneHit, principalOf, succeeded } from "./lr-shared.js";

function forOther(e: TrailEvent): boolean {
  const rp = e.requestParameters;
  if (rp === null || !rp.has("userName")) return false; // no userName: the caller's own key
  const target = rp.shaped(IAM_NAME, "userName");
  if (target === null) return true;
  return principalOf(e) !== `user:${e.account}:${target}`;
}

export function lr03(e: TrailEvent): readonly LaneHit[] {
  if (!succeeded(e) || e.eventSource !== "iam.amazonaws.com") return [];
  switch (e.eventName) {
    case "CreateAccessKey":
      return forOther(e) ? [hit("LR-03", "high", e, "key_for_other")] : [];
    case "CreateLoginProfile":
      return forOther(e) ? [hit("LR-03", "high", e, "login_profile_for_other")] : [];
    case "UpdateLoginProfile":
      return [hit("LR-03", "high", e, "login_profile_update")];
    default:
      return [];
  }
}
