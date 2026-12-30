import { expect, it } from "vitest";
import { STACK_NAMES } from "../install/contract.js";
import { WINDOW_CLOSE_BUDGET_MS } from "../install/deploy-window-caller.js";
import { forgetRoundTrips, recordRoundTrip } from "../install/network-profile.js";
import { regionalAuditIntent } from "./audit-regions.js";
import { installEstimateMinutes, type PlanAct } from "./go-plan.js";
import { HELD_PLAN } from "./plan.js";
import { APPROVED_ROUND_TRIP } from "./session-budget.js";
import { defendActivationWait, durationEstimateLine, estimateRunDuration, setupWorkMs } from "./time-estimate.js";
import { usualRemovalMs } from "./uninstall/session-end.js";

const MINUTE = 60_000;
const step = (id: string, fields: Partial<PlanAct> = {}): PlanAct => ({
  id,
  title: id,
  does: "stack",
  committed: {},
  derived: [],
  irreversible: [],
  usd_per_month: 0,
  ...fields,
});

it.each(["ecs", "eks"] as const)("include every step, settle and renewal in the %s budget", (hosting) => {
  const cluster = hosting === "ecs" ? "A05e" : "A05";
  const acts = [
    step("A02"),
    step(cluster, { deploy_window: HELD_PLAN }),
    step("A06", { deploy_window: HELD_PLAN }),
    step("A09", { does: "delegation", committed: { whereDnsLives: "elsewhere" } }),
    step("A11 close", { does: "close" }),
  ];
  const typical = new Map([
    [cluster, 12 * MINUTE],
    ["A06", 8 * MINUTE],
  ]);
  const estimate = estimateRunDuration({ acts }, hosting, "this-account", typical);
  expect(estimate.stepMs).toBe(estimate.steps.reduce((sum, act) => sum + act.workMs, 0));
  expect(estimate.steps.find(({ id }) => id === "A11 close")?.workMs).toBeGreaterThan(0);
  expect(estimate.steps.map((step) => step.settles)).toEqual([6, 0, 1, 0, 0]);
  expect(estimate.settleMs).toBe(7 * WINDOW_CLOSE_BUDGET_MS);
  expect(estimate.renewalMs).toBe(hosting === "ecs" ? 5 * MINUTE : 0);
  expect(estimate.totalMs).toBe(estimate.stepMs + estimate.settleMs + estimate.renewalMs);
  expect(estimate.human).toEqual({ dns: true, alerts: true, defendMs: 0 });
  const minutes = Math.ceil(estimate.totalMs / MINUTE);
  expect(durationEstimateLine(estimate)).toContain(
    minutes < 60 ? `Allow about ${minutes} min` : `Allow about ${Math.floor(minutes / 60)} h ${minutes % 60} min`,
  );
});

it.each(["ecs", "eks"] as const)(
  "shows %s setup's time on this network, and approves one that no network moves",
  (hosting) => {
    const close = hosting === "ecs" ? "A11e close" : "A11 close";
    const acts = [step("A06", { deploy_window: HELD_PLAN }), step(close, { does: "close" })];
    const typical = new Map([
      ["A06", 8 * MINUTE],
      [close, 5 * MINUTE],
    ]);
    const approved = () => [
      estimateRunDuration({ acts }, hosting, "this-account", typical, APPROVED_ROUND_TRIP).totalMs,
      installEstimateMinutes(hosting, typical, APPROVED_ROUND_TRIP),
    ];
    const shown = () => estimateRunDuration({ acts }, hosting, "this-account", typical).totalMs;
    const near = { approved: approved(), shown: shown() };
    try {
      for (let i = 0; i < 5; i++) recordRoundTrip(1500);
      expect(approved()).toEqual(near.approved);
      expect(shown()).toBeGreaterThan(near.shown);
    } finally {
      forgetRoundTrips();
    }
  },
);

it("labels an unknown duration without inventing an estimate", () => {
  const estimate = estimateRunDuration({ acts: [step("A15")] }, "eks", "organization");
  expect(durationEstimateLine(estimate)).toBe("This plan has no measured duration.");
});

it("discloses the fixed Defend activation wait and counts it when the run includes Defend", () => {
  const estimate = estimateRunDuration({ acts: [step("A17")] }, "ecs", "this-account");
  expect(estimate.human.defendMs).toBe(0);
  expect(estimate.totalMs).toBe(estimate.human.defendMs);
  expect(defendActivationWait()).toContain("at once after the required approvals");
});

it("keeps the removal warning within ten percent of the measured full removal and remaining work", () => {
  for (const [stacks, minutes] of [
    [[STACK_NAMES.defend, STACK_NAMES.hub], 80],
    [[STACK_NAMES.hub], 80 - 22.4],
    [[], 80 - 22.4 - 21.4],
  ] as const) {
    const elapsed = minutes * MINUTE;
    expect(Math.abs(usualRemovalMs(stacks) - elapsed) / elapsed).toBeLessThanOrEqual(0.1);
  }
});

it("uses measured EKS organization steps and regional forwarding inside one hour and one close", () => {
  const ids = ["A02", "A03", "A05", "A06", "A06c", "A07", "A08", "A09", "A10", "A10b", "A11", "A11 close"];
  const acts = ids.map((id) =>
    step(id, {
      ...(["A03", "A09", "A11"].includes(id) ? {} : { deploy_window: HELD_PLAN }),
      ...(id === "A11 close" ? { does: "close" } : {}),
    }),
  );
  const regional_audit = regionalAuditIntent({
    enabled: ["us-west-2", "eu-west-1", "ap-south-1", "ap-northeast-1"],
    home: "eu-central-1",
    optedOut: [],
    partition: "aws",
    account: "111122223333",
    templateSha256: "a".repeat(64),
  });
  const estimate = estimateRunDuration({ acts, regional_audit }, "eks", "organization");
  expect(estimate.steps.map((s) => s.workMs / MINUTE)).toEqual([15, 1, 4, 6, 2, 2, 1, 1, 5, 1, 1, 1]);
  expect(estimate.steps.find((s) => s.id === "A06")?.regionalMs).toBe(4 * 0.125 * MINUTE);
  expect(setupWorkMs("eks", "organization", "A06", 0)).toBe(6 * MINUTE);
  expect(estimate).toMatchObject({ partial: false, settleCount: 1, renewalMs: 0 });
  expect(estimate.totalMs).toBeLessThan(60 * MINUTE);
});

it("accounts for cap rollover and closes on either side of an external delegation", () => {
  const acts = ["unmeasured-1", "unmeasured-2", "unmeasured-3"].map((id) => step(id, { deploy_window: HELD_PLAN }));
  const typical = new Map(acts.map((act) => [act.id, 20 * MINUTE]));
  expect(estimateRunDuration({ acts }, "eks", "organization", typical).settleCount).toBe(2);
  acts.splice(2, 0, step("A09", { does: "delegation", committed: { whereDnsLives: "elsewhere" } }));
  expect(estimateRunDuration({ acts }, "eks", "this-account").settleCount).toBe(2);
});
