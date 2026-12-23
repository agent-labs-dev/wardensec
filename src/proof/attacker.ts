import { attackerLines } from "./standard.js";
import type { Attacker, ChainEnd } from "./statement.js";
import type { AttackerRec } from "./types.js";

// One function for the producer and for deep verify, so the statement and the evidence pack cannot disagree.

/** A declined chain that still reached its goal stays scored, so declined_chains counts the lines, not the ends. */
export function statementAttacker(a: AttackerRec, notTested: readonly string[]): Attacker {
  return {
    model: a.model,
    route: a.route,
    region: a.region,
    retention: a.retention,
    chains: a.chains.map((c) => ({
      id: c.id.toLowerCase(),
      ended: c.ended as ChainEnd,
      stop_reason: c.stop_reason,
    })),
    declined_chains: attackerLines(notTested).length,
  };
}
