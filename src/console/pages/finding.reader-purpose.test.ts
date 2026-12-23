import { expect, it } from "vitest";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { FINDING_EXCEPTION_WORDS as W } from "../words/exceptions.js";
import { NOW } from "./__fixtures__/console.js";
import { renderFinding } from "./finding.js";

// A secret reader's finding is quieted by a signed exception that records what the reader is for.
it("asks a signed exception on a secret-read finding for the reader's expected purpose, and keeps Why elsewhere", () => {
  const b = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
  const f = b.findings.find((x) => x.fid === dashFid(2));
  if (f === undefined) throw new Error("fixture finding");
  const page = (rule_id: string) =>
    renderFinding({ board: b, finding: { ...f, rule_id }, runs: [], role: "keeper", intent: "review", now: NOW }).body;
  const reader = page("V-018");
  expect(reader).toContain('<form method="post" action="/authority/suppress/draft">');
  expect(reader).toContain(`<label for="suppress-note">${W.reader_purpose}</label>`);
  expect(page("V-010")).toContain(`<label for="suppress-note">${W.reason}</label>`);
});
