import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { estate } from "../model/cases.js";
import { liveSections } from "./now.js";

// Regression: "Blinded since 02:32 UTC, for 25 h 25 min" should not count from the very
// instant the line names: on the same day 02:32 -> 03:57 is 1 h 25 min; a source dark since the day before names
// that day, so the clock it shows and the span it counts never disagree.

const NOW = Date.parse("2026-11-08T03:57:25Z");

async function blindedAt(from: string): Promise<string> {
  const sc = new DemoScenario("attack", { wall: () => NOW });
  const s = structuredClone(await sc.snapshot());
  const c = s.cases[0];
  if (c === undefined) throw new Error("no case");
  s.cases = [
    {
      ...c,
      status: "active_attack",
      phase: "blind",
      dark: [
        {
          kind: "trail",
          name: estate("trail:444455556666:ap-northeast-1"),
          from,
          by_case_actor: false,
          fallback: null,
        },
      ],
    },
  ];
  s.now.state = "blinded";
  return liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(NOW) });
}

describe("Now's Blinded line", () => {
  it("counts the duration from the instant it names: 02:32 to 03:57 is 1 h 25 min", async () => {
    const html = await blindedAt("2026-11-08T02:32:00Z");
    expect(html).toMatch(/since 02:32 UTC, for <b class="tick" data-for="2026-11-08T02:32:00.000Z">1 h 25 min<\/b>/);
    expect(html).not.toContain("25 h 25 min");
  });

  it("names the day of an instant on another day, beside the day-long span it counts", async () => {
    const html = await blindedAt("2026-11-07T02:32:00Z");
    expect(html).toContain("since 7 Nov 2026, 02:32 UTC, for");
    expect(html).toContain(">25 h 25 min</b>");
    expect(html).not.toMatch(/since 02:32 UTC/);
    // The source's own line names the day too.
    expect(html).toContain("went dark at 7 Nov 2026, 02:32 UTC");
  });
});
