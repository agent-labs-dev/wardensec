import { RELEASE_MODELS_LOCK } from "../checks/models.js";
import { DRAFTING_ROLES, type ModelRole } from "../model/config.js";
import { type LaneChoice, laneCall } from "./model-refusal.js";
import type { PreflightRow } from "./preflight.js";

// A00's model row: from the release's own model table and the hub's Region alone, with no Bedrock call (setup sends
// no model probe and lists no model). A lane with no route is said, and setup goes on: Warden watches and acts without
// a model, and no other model is called in the lane's place.

const LANES: readonly ModelRole[] = [...DRAFTING_ROLES, "refuter"];

export function modelPreflightRows(f: { readonly region: string }, choice: LaneChoice = {}): PreflightRow[] {
  return LANES.flatMap((role) => {
    const { refusal } = laneCall(RELEASE_MODELS_LOCK, role, f.region, choice);
    return refusal === null
      ? []
      : [{ id: "MODEL_NOT_CALLABLE" as const, status: "posture" as const, sentence: refusal }];
  });
}
