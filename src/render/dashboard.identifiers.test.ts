import { describe, expect, it } from "vitest";
import { DASH_ACCT_A, dashboardInput } from "./__fixtures__/dashboard.js";
import { renderDashboard, sweepDashboardInput } from "./dashboard.js";
import { DashboardInput } from "./dashboard-types.js";

// The board's own two sweeps (each string on its own, then the assembled page) and AWS identifiers: an identifier
// stays readable on the rendered page, while a key id, an opaque token or a password inside one is withheld.

const ROLE = `arn:aws:iam::${DASH_ACCT_A}:role/service-role/AWSCodePipelineServiceRole-us-east-1-prod`;
const FINDING = `arn:aws:guardduty:us-east-1:${DASH_ACCT_A}:detector/12abc34d567e8fa901bc2d34e56789f0/finding/a8c2d1e3f4b5a6c7d8e9f0a1b2c3d4e5`;
const NAME = "AWSCodePipelineServiceRole-us-east-1-prod";
// Assembled at run time, so no scanner reads the source as holding one.
const KEY_ID = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const TOKEN = ["Zx9Qw2Lm7Rt4", "Yp1Vb8Nc3Kd6Hf5Gs0Ja"].join("");

function board(names: readonly { type: string; name: string }[]): DashboardInput {
  const base = dashboardInput();
  const first = base.findings[0];
  if (first === undefined) throw new Error("fixture has a finding");
  return DashboardInput.parse({
    ...base,
    findings: [{ ...first, resources: names.map((r, i) => ({ ...r, handle: `res-${900 + i}` })) }],
  });
}

describe("AWS identifiers on the board", () => {
  const input = board([
    { type: "AWS::IAM::Role", name: ROLE },
    { type: "AWS::GuardDuty::Finding", name: FINDING },
    { type: "AWS::IAM::Role", name: NAME },
    { type: "AWS::IAM::User", name: `arn:aws:iam::${DASH_ACCT_A}:user/${KEY_ID}` },
    { type: "AWS::IAM::Role", name: `deploy-${TOKEN}` },
  ]);

  it("keeps identifiers through the per-string sweep and withholds the secrets inside one", () => {
    const names = sweepDashboardInput(input).findings[0]?.resources.map((r) => r.name);
    expect(names?.slice(0, 3)).toEqual([ROLE, FINDING, NAME]);
    expect(names?.[3]).not.toContain(KEY_ID);
    expect(names?.[4]).toBe("[redacted high_entropy]");
  });

  it("keeps them through the sweep of the assembled page too", () => {
    const { run } = renderDashboard(input);
    for (const shown of [FINDING, NAME]) expect(run).toContain(shown);
    for (const hidden of [KEY_ID, TOKEN]) expect(run).not.toContain(hidden);
  });
});
