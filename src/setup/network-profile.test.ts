import { afterEach, expect, it } from "vitest";
import { forgetRoundTrips, measuresNetwork, networkRoundTripMs, recordRoundTrip } from "../install/network-profile.js";
import {
  CLOSE_ROUND_TRIPS,
  closeBudgetMs,
  OPEN_ROUND_TRIPS,
  proposalBudgetMs,
  SETUP_PROPOSAL_ESTIMATE_MS,
  WINDOW_CLOSE_BUDGET_MS,
} from "./session-budget.js";

afterEach(forgetRoundTrips);
const measured = (...ms: number[]) => {
  forgetRoundTrips();
  for (const each of ms) recordRoundTrip(each);
  return networkRoundTripMs();
};

it("takes the median of five small reads, and nothing before the fifth", () => {
  expect(measured(270, 280, 260, 5_000)).toBeNull();
  expect(measured(270, 280, 260, 5_000, 265)).toBe(270);
});

it("widens the budgets when the link slows down during the run, and narrows them only after a long good spell", () => {
  const read = (count: number, ms: number) => {
    for (let i = 0; i < count; i++) recordRoundTrip(ms);
    return networkRoundTripMs();
  };
  const near = closeBudgetMs(measured(50, 50, 50, 50, 50));
  // Every later small read is timed too, and two slow ones are still only odd.
  expect(measuresNetwork("sts:GetCallerIdentity")).toBe(true);
  expect(read(2, 900)).toBe(50);
  expect(closeBudgetMs()).toBe(near);
  expect(read(1, 900)).toBe(900);
  expect(closeBudgetMs()).toBe(closeBudgetMs(900));
  expect(closeBudgetMs()).toBeGreaterThan(near);
  // A window opened while it was slow may still have to close: twenty good reads do not shrink its budget.
  expect(read(20, 50)).toBe(900);
  expect(read(5, 50)).toBe(50);
});

it("keeps one odd reading from setting an absurd budget", () => {
  expect(measured(1, 1, 1, 1, 1)).toBe(40);
  expect(measured(60_000, 60_000, 60_000, 60_000, 60_000)).toBe(1_500);
  expect(measured(Number.NaN, -1)).toBeNull();
  forgetRoundTrips();
  expect(measuresNetwork("cloudformation:DescribeStackEvents")).toBe(false);
  expect(measuresNetwork("sts:GetCallerIdentity")).toBe(true);
});

it("gives a far network longer and a near one never less than before", () => {
  for (const ms of [null, 20, 40]) {
    expect(proposalBudgetMs(ms)).toBe(SETUP_PROPOSAL_ESTIMATE_MS);
    expect(closeBudgetMs(ms)).toBe(WINDOW_CLOSE_BUDGET_MS);
  }
  expect(proposalBudgetMs(270)).toBe(Math.ceil(OPEN_ROUND_TRIPS * 270 * 1.5) + 30_000);
  expect(closeBudgetMs(270)).toBe(Math.ceil(CLOSE_ROUND_TRIPS * 270 * 1.5) + 121_000);
  expect(measured(270, 270, 270, 270, 270)).toBe(270);
  expect(closeBudgetMs()).toBe(closeBudgetMs(270));
});
