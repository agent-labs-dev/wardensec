import { expect, it } from "vitest";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import type { EvidenceView } from "../../rules/evidence-view.js";
import { NOW } from "./__fixtures__/console.js";
import { BURST_WHEN_WORDS as W } from "./burst-when.js";
import { renderFinding } from "./finding.js";

const view = (facts: Record<string, string>): EvidenceView => ({
  scope: null,
  facts: Object.entries(facts).map(([field, value]) => ({ field, value })),
  records: [],
  notes: [],
  sessions: [],
});

// A burst finding labels each of its times and links the run whose board it stands on.
it("labels a burst finding's activity window, first sighting and run, and adds nothing to another finding", () => {
  const b = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
  const f = b.findings.find((x) => x.fid === dashFid(2));
  if (f === undefined) throw new Error("fixture finding");
  const page = (evidence: EvidenceView) =>
    renderFinding({ board: b, finding: f, runs: [], role: "viewer", intent: null, now: NOW, evidence }).body;
  const burst = page(
    view({ first_burst_at: "2026-11-30T10:00:00Z", last_burst_at: "2026-11-30T10:04:00Z", window_minutes: "5" }),
  );
  expect(burst).toContain(`<dt>${W.activity}</dt>`);
  expect(burst).toContain('datetime="2026-11-30T10:00:00Z"');
  expect(burst).toContain(W.window("5"));
  expect(burst).toContain(`<dt>${W.first_seen}</dt>`);
  expect(burst).toContain(`href="/runs/${encodeURIComponent(b.run.run_id)}"`);
  expect(page(view({ calls: "3" }))).not.toContain("data-burst-when");
});
