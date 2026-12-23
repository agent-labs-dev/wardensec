// The Defend act facts through DefendFoldHook.

import { type ActFactsInput, defendActFacts } from "../verifier/act-facts.js";
import type { DefendFacts, DefendFoldHook } from "./facts.js";

// The fold itself lives beside the ledger (src/verifier/act-facts.ts), where the scanner builds the facts in production.
export { type ActFactsInput, defendActFacts };

/**
 * hook over a ledger this run already read: buildFacts calls `fold(since)` with the previous facts' `until_seq`. A
 * since past the ledger's end is a window it never had: null, so the facts say nothing rather than something false.
 */
export function defendFoldHook(i: ActFactsInput): DefendFoldHook {
  return {
    fold(since_seq: number): DefendFacts | null {
      const tip = i.state.tip === null ? 0 : i.state.tip.seq + 1;
      if (!Number.isInteger(since_seq) || since_seq < 0 || since_seq > tip) return null;
      return defendActFacts(i, since_seq);
    },
  };
}
