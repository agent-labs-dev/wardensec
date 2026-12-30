import { describe, expect, it, vi } from "vitest";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness } from "./__fixtures__/signing.js";
import { swept, sweptWholeBoard } from "./finding-record.js";
import { estateBoard, isOwnHealth, ownHealthOf } from "./model/own-health.js";
import { handleConsoleRequest } from "./server.js";

vi.mock("../render/dashboard.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../render/dashboard.js")>();
  return { ...actual, sweepDashboardInput: vi.fn(actual.sweepDashboardInput) };
});

const sweeps = vi.mocked(sweepDashboardInput);

describe("the shared board sweep", () => {
  it.each(["the whole board", "the estate's view"])("sweeps a board once for both views, %s first", (first) => {
    const raw = dashboardInput();
    expect(raw.findings.some(isOwnHealth)).toBe(true);
    const fresh = sweepDashboardInput(raw);
    sweeps.mockClear();
    if (first === "the estate's view") swept(raw);
    const whole = sweptWholeBoard(raw);
    const estate = swept(raw);

    expect(whole).toEqual(fresh);
    expect(whole.findings.filter(isOwnHealth)).toEqual(fresh.findings.filter(isOwnHealth));
    expect(estate).toEqual(estateBoard(fresh));
    expect(estate.findings).toEqual(fresh.findings.filter((f) => !isOwnHealth(f)));
    expect(ownHealthOf(estate)).toEqual(whole.findings.filter(isOwnHealth));

    expect(sweptWholeBoard(raw)).toBe(whole);
    expect(swept(raw)).toBe(estate);
    expect(sweeps).toHaveBeenCalledTimes(1);
  });

  it("hands out one board for both views when none of its findings are Warden's own", () => {
    const board = dashboardInput();
    const raw = { ...board, findings: board.findings.filter((f) => !isOwnHealth(f)) };
    expect(swept(raw)).toBe(sweptWholeBoard(raw));
  });

  it("serves the findings page and the live poll from one sweep of the store's board", async () => {
    const h = await consoleHarness();
    h.deps.live = new DemoScenario("attack", { wall: () => Date.parse("2026-10-19T14:00:00Z") });
    const raw = await h.deps.store.dashboard();
    if (raw === null) throw new Error("the harness seeds a board");
    h.deps.store.dashboard = async () => raw;
    sweeps.mockClear();
    for (const url of ["/live.json", "/findings", "/live.json"]) {
      const headers = browserHeaders(h.deps.identity, ALICE, "GET", url);
      expect((await handleConsoleRequest({ method: "GET", url, headers, body: "" }, h.deps)).status).toBe(200);
    }
    expect(sweeps.mock.calls.filter(([board]) => board === raw)).toHaveLength(1);
  });
});
