import { describe, expect, it } from "vitest";
import { ulid } from "../../model/ulid.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import type { AgentsRunView } from "../model/cases.js";
import { agentsDetailHtml } from "./agents.js";
import { renderFindings, utcWords } from "./findings.js";
import { doingSection } from "./now.js";

// A run and a principal each have one name on every page. A run is named by when it started, as Runs lists it; the
// time its agents' record was written is later and is not its name. A role session is named as the case names it,
// never as a raw ARN with the run's internal handle after it.

describe("a run's name on Agents", () => {
  it("is when the run started, as Runs names it, not when its agents' record was written", async () => {
    const s = structuredClone(await new DemoScenario("quiet").snapshot());
    const start = Date.parse("2026-11-02T16:10:12.001Z");
    const written = start + 13 * 60_000;
    const view = s.agents_view;
    if (view === undefined) throw new Error("no agents view");
    const run: AgentsRunView = {
      ...(view.runs[0] as AgentsRunView),
      run_id: ulid(start, new Uint8Array(10)),
      at: new Date(written).toISOString(),
    };
    const html = agentsDetailHtml({ ...s, agents_view: { ...view, runs: [run] } });
    expect(html).toContain(`Run of ${escHtml(utcWords(new Date(start).toISOString()))}`);
    expect(html).not.toContain(`Run of ${escHtml(utcWords(new Date(written).toISOString()))}`);
  });
});

describe("a role session's name on Findings", () => {
  it("is the case's: role session ‹role/session›, with no account number and no internal handle", () => {
    const b = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const row = b.findings[0] as DashboardInput["findings"][number];
    const observed =
      "IAM role created by a non-deployer principal ‹arn:aws:sts::123456789012:assumed-role/ops-admin/alice›(user-186) res-21";
    const board = { ...b, findings: [{ ...row, observed }] };
    const body = renderFindings(board, new URLSearchParams({ view: "all" })).body;
    expect(body).toContain("role session ‹ops-admin/alice›");
    expect(body).not.toContain("arn:aws:sts");
    expect(body).not.toContain("(user-186)");
  });
});

describe("the full scan's name on Runs' card of what Warden is doing", () => {
  it("is when it started, as Runs lists it, never when it finished", async () => {
    const now = Date.parse("2026-09-10T04:27:30Z");
    const s = await new DemoScenario("quiet", { wall: () => now }).snapshot();
    const b = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const board = { ...b, run: { ...b.run, started: "2026-09-10T04:00:00Z", finished: "2026-09-10T04:27:00Z" } };
    const html = doingSection(s, board, now);
    const scanLabel = html.match(/<dt>Full scan<\/dt><dd><a href="\/runs">([^<]*)<\/a>/)?.[1];
    expect(scanLabel).toContain(escHtml(utcWords(board.run.started)));
    expect(scanLabel).not.toContain(escHtml(utcWords(board.run.finished)));
  });
});
