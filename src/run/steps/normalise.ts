import { normaliseStage } from "../collect.js";
import type { Stage } from "../lifecycle.js";

// Step 5: the normaliser and the field policy (run/collect.ts). The work stays in collect.ts; this file is the step's
// one entry point.
export function stage(): Stage {
  return normaliseStage();
}
