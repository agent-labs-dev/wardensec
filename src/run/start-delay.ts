import { randomInt } from "node:crypto";
import { START_DELAY_MAX_S } from "../model/manifest.js";
import type { RunProfile } from "../model/profile.js";
import { START_DELAY_DRAW_MAX_S } from "../model/scan-deadline.js";
import type { GateVerdict } from "./gate.js";
import type { RunGate } from "./lifecycle.js";

export { START_DELAY_MAX_S };

// ---- the start delay ----

export { START_DELAY_DRAW_MAX_S };

// Whole seconds from 0 to START_DELAY_DRAW_MAX_S, from the crypto RNG: the schedule is public, the delay is not.
export function drawStartDelaySeconds(int: (min: number, max: number) => number = randomInt): number {
  return int(0, START_DELAY_DRAW_MAX_S + 1);
}

// Scheduled full runs wait after the first install scan.
export function startDelayApplies(verdict: GateVerdict, profile: RunProfile): boolean {
  return verdict.run && verdict.trigger === "scheduled" && verdict.initial !== true && profile === "full";
}

// Wraps the tick gate: once it has committed to a scheduled full run (and written the start marker, so the console
// shows a run in flight for the whole wait), the run waits the drawn delay on its own clock and carries the delay to
// the manifest.
export function withStartDelay(gate: RunGate, draw: () => number = drawStartDelaySeconds): RunGate {
  return async (ctx) => {
    const verdict = await gate(ctx);
    if (!startDelayApplies(verdict, ctx.run.config.config.scan.profile)) return verdict;
    const seconds = draw();
    if (!Number.isInteger(seconds) || seconds < 0 || seconds > START_DELAY_DRAW_MAX_S) {
      throw new Error(`start delay out of bounds: ${String(seconds)}`);
    }
    ctx.run.start_delay_s = seconds;
    if (seconds > 0) await ctx.run.clock.sleep(seconds * 1000);
    return verdict;
  };
}
