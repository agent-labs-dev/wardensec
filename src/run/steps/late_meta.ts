import { priorSignals } from "../agents/result.js";
import { lateMetaStage } from "../analyse.js";
import { compositionOf, hasComposition } from "../composition.js";
import type { Stage } from "../lifecycle.js";
import { loadPriorAgents } from "./common.js";

// Late meta: V-025 again, after the model step, over the late signals only.
export function stage(): Stage {
  const late = lateMetaStage();
  return async (ctx, a) => {
    if (hasComposition(a)) {
      const c = compositionOf(a);
      const prior = await loadPriorAgents(ctx, c);
      const hub = a.hub?.account;
      if (hub !== undefined) c.signals.push(...priorSignals(prior, hub));
    }
    return await late(ctx, a);
  };
}
