// What the forwarders send and what they leave out (5.). The member template renders these lists literally
// (infra/cloudformation/wardensec-member.yaml and wardensec-hub.yaml); src/lane/noise.test.ts holds the templates to
// them, so the lists here and the patterns there cannot drift.

import { HIGH_SIGNAL_NAMES } from "./event.js";

// The forwarders' noise and recon lists, and what they carry, live in the model (L0) so the lane's object reader
// (src/collectors/aws/trail-stream.ts) can read them; they are re-exported here, where the templates are held to them.
export { LANE_UNCARRIED_NAMES, laneCarries, NOISE_NAMES, RECON_NAMES } from "../model/lane-forward.js";

export const INTEGRITY_RULE_NAMES: readonly string[] = Object.freeze([
  "PutRule",
  "DeleteRule",
  "DisableRule",
  "PutTargets",
  "RemoveTargets",
]);
export const INTEGRITY_TRAIL_NAMES: readonly string[] = Object.freeze([
  "StopLogging",
  "DeleteTrail",
  "UpdateTrail",
  "PutEventSelectors",
]);
export const INTEGRITY_NAMES: readonly string[] = Object.freeze([...INTEGRITY_RULE_NAMES, ...INTEGRITY_TRAIL_NAMES]);

/** The names the hub's priority rule routes to `wardensec-lane-priority`, sorted: high-signal plus integrity. */
export function priorityNames(): string[] {
  return [...new Set([...HIGH_SIGNAL_NAMES, ...INTEGRITY_NAMES])].sort();
}
