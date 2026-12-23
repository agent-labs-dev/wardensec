import { collectK8sStage } from "../collect.js";
import type { Stage } from "../lifecycle.js";
import type { StageDeps } from "./common.js";

// Step 4: the resident cluster's collector (run/collect.ts).
export function stage(deps: StageDeps): Stage {
  return collectK8sStage(deps);
}
