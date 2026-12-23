import { describe, expect, it } from "vitest";
import type { CoverageSource, PhaseResult } from "../../intel/coverage-phase.js";
import type { AccountId } from "../../model/primitives.js";
import { withGapStarts } from "./cases.js";

// A closed window one read holds both ends of: the start that closed it is the read's start of the stopped trail at the
// window's end, so the case gets the same start step as a window an earlier check held.

const T = (m: number) => new Date(Date.parse("2026-11-14T12:41:51Z") + m * 60_000).toISOString();
const ID = "trail:111122223333:us-east-1";

function source(over: Partial<CoverageSource> = {}): CoverageSource {
  return {
    id: ID,
    account: "111122223333" as AccountId,
    region: "us-east-1",
    read_from: T(-60),
    read_through: T(5),
    dark: [{ from: T(0), to: T(1.5) }],
    stops: [{ at: T(0), trail: "trail-a", tid: "t/stop-a" }],
    starts: [{ at: T(1.5), trail: "trail-a", tid: "t/start-a" }],
    ...over,
  };
}
const phase = (gaps: PhaseResult["gaps"]): PhaseResult => ({ phase: "live", dark: [], ...(gaps ? { gaps } : {}) });
const gap = { id: ID, from: T(0), to: T(1.5) };

describe("withGapStarts", () => {
  it("gives a window the start of the trail whose stop opened it, at the window's end", () => {
    expect(withGapStarts(phase([gap]), [source()]).gaps).toEqual([{ ...gap, start: "t/start-a" }]);
  });

  it("gives none for another trail's start, a start not at the window's end, or a stop not at its start", () => {
    const other = source({ starts: [{ at: T(1.5), trail: "trail-b", tid: "t/start-b" }] });
    expect(withGapStarts(phase([gap]), [other]).gaps).toEqual([gap]);
    const early = source({ starts: [{ at: T(1), trail: "trail-a", tid: "t/start-a" }] });
    expect(withGapStarts(phase([gap]), [early]).gaps).toEqual([gap]);
    const stopLater = source({ stops: [{ at: T(0.5), trail: "trail-a", tid: "t/stop-a" }] });
    expect(withGapStarts(phase([gap]), [stopLater]).gaps).toEqual([gap]);
    // A window closed by the trail's status, with no start read, and a start with no record id.
    expect(withGapStarts(phase([gap]), [source({ starts: [] })]).gaps).toEqual([gap]);
    const noTid = source({ starts: [{ at: T(1.5), trail: "trail-a" }] });
    expect(withGapStarts(phase([gap]), [noTid]).gaps).toEqual([gap]);
    // Another source's start.
    expect(withGapStarts(phase([gap]), [source({ id: "trail:111122223333:eu-west-1" })]).gaps).toEqual([gap]);
  });

  it("keeps the start a held window already has, and a phase with no window as it is", () => {
    const held = { ...gap, start: "t/held" };
    expect(withGapStarts(phase([held]), [source()]).gaps).toEqual([held]);
    const none = phase(undefined);
    expect(withGapStarts(none, [source()])).toBe(none);
  });
});
