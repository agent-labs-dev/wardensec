import { describe, expect, it } from "vitest";
import { dashboardHistory, dashboardInput, dashRunId } from "../../render/__fixtures__/dashboard.js";
import type { DashboardHistory } from "../../render/dashboard-types.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";

// Runs reads each listed change check's start marker and the boards of those since the full scan. Each load of the
// page must not read them all again: a start marker never changes, and a board is held for one second.

describe("Runs' reads of the change checks", () => {
  it("continues to older records after six unavailable boards", async () => {
    const h = await consoleHarness();
    const board = dashboardInput();
    const base = dashboardHistory().runs.at(-1) as DashboardHistory["runs"][number];
    const runs = Array.from({ length: 8 }, (_, i) => ({
      ...base,
      state: "COMPLETE" as const,
      run_id: dashRunId(100 + i),
      started: new Date(Date.parse(board.run.finished) + (i + 1) * 60_000).toISOString(),
    }));
    const log = h.state.withProfile("log");
    h.state.withProfile = () => log;
    let reads = 0;
    log.getDashboardRunInput = (id) => {
      reads++;
      return Promise.resolve(id === runs[0]?.run_id ? { ...board, run: { ...board.run, run_id: id } } : null);
    };
    const hourly = { board: null, history: { schema_version: 1 as const, runs } };
    expect((await h.store.earlierChangeBoards(board.run.finished, hourly)).boards).toHaveLength(0);
    expect(reads).toBe(6);
    h.clock.now = new Date(h.clock.now.getTime() + 1000);
    const next = await h.store.earlierChangeBoards(board.run.finished, hourly);
    expect(next.boards.map((b) => b.run.run_id)).toEqual([runs[0]?.run_id]);
    expect(next.incomplete).toBe(true);
    expect(reads).toBeLessThanOrEqual(12);
  });

  it("reads each start marker once and each board once a second, at most 24 and 6 on a load", async () => {
    const h = await consoleHarness();
    const full = dashboardInput();
    const base = dashboardHistory().runs.at(-1) as DashboardHistory["runs"][number];
    const seeded = await h.deps.store.dashboard();
    const after = Date.parse(seeded?.run.finished ?? full.run.finished);
    const runs = Array.from({ length: 30 }, (_, i) => ({
      ...base,
      run_id: dashRunId(100 + i),
      started: new Date(after + (i + 1) * 60_000).toISOString(),
    }));
    let starts = 0;
    let boards = 0;
    const withProfile = h.state.withProfile.bind(h.state);
    h.state.withProfile = (profile) => {
      const st = withProfile(profile);
      if (profile !== "log") return st;
      st.getDashboardHistory = () => Promise.resolve({ schema_version: 1, runs });
      st.getRunStart = (id) => {
        starts += 1;
        return Promise.resolve({
          v: 1,
          run_id: id,
          instance_id: "wardensec",
          started: runs[0]?.started,
          trigger: "tick",
        } as never);
      };
      st.getDashboardRunInput = (id) => {
        boards += 1;
        return Promise.resolve({ ...full, run: { ...full.run, run_id: id } });
      };
      return st;
    };
    expect((await h.get(VIEWER, "/runs")).status).toBe(200);
    expect(starts).toBeGreaterThan(0);
    expect(starts).toBeLessThanOrEqual(24);
    expect(boards).toBeGreaterThan(0);
    expect(boards).toBeLessThanOrEqual(6);
    const [s1, b1] = [starts, boards];
    expect((await h.get(VIEWER, "/runs")).status).toBe(200);
    expect([starts, boards]).toEqual([s1, b1]);
    // Past the hold the boards are read again; a start marker never is.
    h.clock.now = new Date(h.clock.now.getTime() + 1_000);
    expect((await h.get(VIEWER, "/runs")).status).toBe(200);
    expect(starts).toBe(s1);
    expect(boards).toBeGreaterThan(b1);
  });
});
