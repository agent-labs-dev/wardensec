import { describe, expect, it } from "vitest";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import {
  groupKey,
  isOpen,
  matchesFilters,
  parseFindingsQuery,
  STATE_FILTERS,
  standingOf,
  worstFirst,
} from "./findings.js";

// A row a rule in shadow would have fired (policy/shadow.ts) is stored and shown, never open: it has its own
// standing, after learning and before suppressed, and its own filter.
describe("the findings list on a shadow row", () => {
  it("is not open, stands under 'Would have fired (shadow)' after learning rows, and answers state=shadow", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.severity === "critical" && f.state === "NEW");
    if (seed === undefined) throw new Error("fixture has a new critical");
    input.findings.push({ ...seed, fid: dashFid(92), state: "SHADOW" });
    input.findings.push({ ...seed, fid: dashFid(93), state: "LEARNING" });
    const b = sweepDashboardInput(DashboardInput.parse(input));
    const shadow = b.findings.find((f) => f.state === "SHADOW");
    if (shadow === undefined) throw new Error("the sweep kept the row");
    expect(isOpen(shadow)).toBe(false);
    expect(standingOf(shadow)).toBe("shadow");
    expect(groupKey(shadow)).toBe("shadow-critical");
    expect(STATE_FILTERS.shadow.states).toEqual(["SHADOW"]);
    const only = b.findings.filter((f) =>
      matchesFilters(f, parseFindingsQuery(new URLSearchParams("state=shadow")).filters),
    );
    expect(only.map((f) => f.state)).toEqual(["SHADOW"]);
    const open = b.findings.filter((f) =>
      matchesFilters(f, parseFindingsQuery(new URLSearchParams("state=open")).filters),
    );
    expect(open.some((f) => f.state === "SHADOW")).toBe(false);
    const sorted = [...b.findings].sort(worstFirst).map((f) => f.state);
    expect(sorted.indexOf("SHADOW")).toBeGreaterThan(sorted.indexOf("LEARNING"));
    expect(sorted.indexOf("SHADOW")).toBeLessThan(sorted.indexOf("SUPPRESSED"));
  });
});
