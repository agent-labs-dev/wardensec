import { describe, expect, it } from "vitest";
import { allFinished, itemFinished } from "./step.js";

// A job's item counts as run, for the next step's schedule, only when nothing cut it short.

describe("an item that ran to its end", () => {
  it("is one that stopped done, at its turn limit or with no new work", () => {
    for (const stop of ["done", "turn_limit", "no_new_work"]) expect(itemFinished({ stop }, false)).toBe(true);
  });

  it("is not one a ceiling, a canary or a provider error stopped", () => {
    for (const stop of ["ceiling", "canary", "provider_error"]) expect(itemFinished({ stop }, false)).toBe(false);
  });

  it("is one that made no call for a reason of its own, but not one a trip stopped", () => {
    expect(itemFinished(null, false)).toBe(true);
    expect(itemFinished(null, true)).toBe(false);
  });
});

describe("a job that ran", () => {
  it("is one whose every item ran to its end, none left for a trip or the wall", () => {
    expect(allFinished([true, true], 2)).toBe(true);
    expect(allFinished([], 0)).toBe(true);
    expect(allFinished([true], 2)).toBe(false);
    expect(allFinished([true, false], 2)).toBe(false);
  });
});
