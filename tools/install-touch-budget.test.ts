import { describe, expect, it } from "vitest";
import { checkInstallTouches, expectedInstallTouches } from "./install-touch-budget.js";

const remote = { externalDns: true, pendingAlarm: true };

describe("install intervention ledger", () => {
  it.each([
    [true, true, 6],
    [true, false, 5],
    [false, true, 5],
    [false, false, 4],
  ])("budgets external DNS %s and pending alarms %s at %i interventions", (externalDns, pendingAlarm, count) => {
    const path = { externalDns, pendingAlarm };
    const expected = expectedInstallTouches(path);
    expect(expected).toHaveLength(count);
    expect(checkInstallTouches(path, expected)).toEqual([]);
  });

  it("fails an extra confirmation without a stated threat, even below six interventions", () => {
    const path = { externalDns: false, pendingAlarm: false };
    const observed = [...expectedInstallTouches(path), { step: "confirm again", threat: " " }];
    expect(checkInstallTouches(path, observed)).toEqual([
      "The observed path has a missing or extra intervention",
      "No threat named for confirm again",
      "Unexpected intervention confirm again",
    ]);
  });

  it("rejects a second provider confirmation as a separate intervention", () => {
    const observed = expectedInstallTouches(remote);
    const second = { step: "Defend confirmation", threat: "Defend cannot reach the approver" };
    expect(checkInstallTouches(remote, [...observed, second])).toContain("More than six interventions");
  });

  it("rejects repeating a valid approval even when its threat is named", () => {
    const observed = expectedInstallTouches(remote);
    expect(checkInstallTouches(remote, [...observed, ...observed.slice(1, 2)])).toContain(
      "More than six interventions",
    );
  });
});
