import { describe, expect, it } from "vitest";
import { REPLAY_COVERAGE } from "../replay/coverage.js";
import { dashboardInput } from "./__fixtures__/dashboard.js";
import { renderDashboard } from "./dashboard.js";
import { DashboardInput } from "./dashboard-types.js";

describe("the board's attack-replay line", () => {
  it("says how many steps of the replayed intrusion this build detects, and names the gaps", () => {
    const input = dashboardInput();
    input.coverage.attack_replay = {
      scenario: REPLAY_COVERAGE.scenario,
      detected: REPLAY_COVERAGE.detected,
      total: REPLAY_COVERAGE.total,
      gaps: [...REPLAY_COVERAGE.gaps],
    };
    const { index } = renderDashboard(DashboardInput.parse(input));
    expect(index).toContain(
      `attack replay: ${REPLAY_COVERAGE.detected} of ${REPLAY_COVERAGE.total} steps of the replayed intrusion detected by this build`,
    );
    for (const gap of REPLAY_COVERAGE.gaps) expect(index).toContain(gap);
  });

  it("says nothing on a board written before the harness", () => {
    const { index } = renderDashboard(DashboardInput.parse(dashboardInput()));
    expect(index).not.toContain("attack replay:");
  });
});
