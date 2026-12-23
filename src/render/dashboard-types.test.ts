import { describe, expect, it } from "vitest";
import { dashboardInput } from "./__fixtures__/dashboard.js";
import { DashboardInput } from "./dashboard-types.js";

describe("DashboardInput.setup_open_since", () => {
  it("parses an input written before the install, one with null, and one with an ISO time", () => {
    const before = dashboardInput();
    expect("setup_open_since" in before).toBe(false);
    expect(DashboardInput.parse(before)).toEqual(before);
    expect(DashboardInput.parse({ ...before, setup_open_since: null }).setup_open_since).toBeNull();
    expect(DashboardInput.parse({ ...before, setup_open_since: "2026-09-12T10:04:00.000Z" }).setup_open_since).toBe(
      "2026-09-12T10:04:00.000Z",
    );
  });

  it("refuses more than 40 characters or a non-string", () => {
    expect(DashboardInput.safeParse({ ...dashboardInput(), setup_open_since: "x".repeat(41) }).success).toBe(false);
    expect(DashboardInput.safeParse({ ...dashboardInput(), setup_open_since: 1757671440 }).success).toBe(false);
  });
});
