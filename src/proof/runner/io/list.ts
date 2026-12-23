import { lister } from "../../lister.js";
import { type InventoryReads, listerInput, type RunScope, readEstate } from "../../live/inventory.js";
import type { Lister } from "../tick.js";

// The runner's list actuator: after teardown the lister reads the run's estate again. A clean verdict ends the run;
// anything left sends the teardown round again. A store in AWS's 7-day deletion hold is listed as held, never hidden.

const MAX_LINE = 2048;
const MAX_LINES = 1000;

function bound(lines: readonly string[]): string[] {
  const clipped = lines.map((l) => (l.length <= MAX_LINE ? l : `${l.slice(0, MAX_LINE - 1)}…`));
  if (clipped.length <= MAX_LINES) return clipped;
  return [...clipped.slice(0, MAX_LINES - 1), `and ${clipped.length - (MAX_LINES - 1)} more`];
}

/** The lister's verdict on the run's estate, in the run state's shape. */
export async function listObservation(reads: InventoryReads, scope: RunScope): Promise<Omit<Lister, "at">> {
  const v = lister({ run: scope.run, ...listerInput(await readEstate(reads, scope)) });
  return { clean: v.left.length === 0, left: bound(v.left.map((l) => `${l.why}: ${l.what}`)), held: bound(v.holds) };
}
