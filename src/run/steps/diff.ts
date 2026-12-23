import { diffStage } from "../analyse.js";
import type { Stage } from "../lifecycle.js";

// Step 6: the differ and the aggregates roll (run/analyse.ts). The work stays in analyse.ts; this file is the step's
// one entry point.
export function stage(): Stage {
  return diffStage();
}
