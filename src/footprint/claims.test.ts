import { describe, expect, it } from "vitest";
import { whyIds, whySentence } from "./why.js";

// The footprint is read by an installer before anything is measured: no sentence may claim a response time or that
// Warden stops automated attackers.

const FORBIDDEN: readonly RegExp[] = [
  /\bstops?\b[^.]*\b(?:automated|agents?|swarms?|bots?)\b/i,
  /\b(?:automated|agent-driven|agent|swarm|bot)s?\b[^.]*\b(?:stopped|blocked|prevented|defeated)\b/i,
  /\bautomatic defen[cs]e\b/i,
  /\b(?:with)?in (?:a few |\d+ )?(?:seconds?|milliseconds?)\b/i,
  /\bfaster than\b/i,
  /\bzero false\b/i,
];

describe("the footprint's sentences", () => {
  it("make no response-time claim and no claim about stopping automated attackers", () => {
    for (const id of whyIds()) {
      const text = whySentence(id);
      for (const re of FORBIDDEN) expect(re.test(text), `${id}: ${re}`).toBe(false);
    }
  });

  it("are checked by patterns that catch the claims they name", () => {
    for (const c of [
      "Judges a standing order's events within seconds of their arrival.",
      "Acts in 5 seconds.",
      "Warden stops automated attackers.",
      "Swarms are blocked before damage.",
    ]) {
      expect(
        FORBIDDEN.some((re) => re.test(c)),
        c,
      ).toBe(true);
    }
  });
});
