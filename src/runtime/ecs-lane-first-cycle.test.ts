import { describe, expect, it } from "vitest";
import { chartManifest } from "../../tools/ecs-template.js";
import {
  type CfnResource,
  ECS_FIRST_CYCLE_AGE_BUDGET_S,
  ecsFirstCycle,
  ecsLaneStartsWithWorkload,
  ecsWorkloadResources,
  firstCycleWithinBudget,
} from "./ecs-workload-render.js";

describe("the ECS lane's first cycle", () => {
  it.each([
    [0, true],
    [1, true],
    [599, true],
    [600, false],
    [601, false],
    [-1, false],
    [1.5, false],
    [Number.NaN, false],
    [null, false],
    [undefined, false],
  ] as const)("age %s within budget is %s, with the budget strictly below 600", (age, want) => {
    expect(ECS_FIRST_CYCLE_AGE_BUDGET_S).toBe(600);
    expect(firstCycleWithinBudget(age)).toBe(want);
  });

  it("starts the lane in the same stack state as the scanner schedule in the signed manifest render", () => {
    const resources = ecsWorkloadResources(chartManifest());
    expect(ecsLaneStartsWithWorkload(resources)).toBe(true);
    expect(resources.LaneService?.Condition).toBe(resources.ScannerSchedule?.Condition);
  });

  it.each([
    ["the lane service is missing", (r: Record<string, CfnResource>) => delete r.LaneService],
    ["the schedule is missing", (r: Record<string, CfnResource>) => delete r.ScannerSchedule],
    [
      "the lane waits on a later condition",
      (r: Record<string, CfnResource>) => {
        if (r.LaneService) r.LaneService.Condition = "LaterOn";
      },
    ],
    [
      "the lane has no desired count",
      (r: Record<string, CfnResource>) => {
        const props = r.LaneService?.Properties as Record<string, unknown> | undefined;
        if (props) delete props.DesiredCount;
      },
    ],
    [
      "the lane wants no task",
      (r: Record<string, CfnResource>) => {
        const props = r.LaneService?.Properties as Record<string, unknown> | undefined;
        if (props) props.DesiredCount = 0;
      },
    ],
    [
      "one footprint wants no lane task",
      (r: Record<string, CfnResource>) => {
        const props = r.LaneService?.Properties as Record<string, unknown> | undefined;
        if (props) props.DesiredCount = { "Fn::If": ["SmallFootprint", 0, 1] };
      },
    ],
    [
      "the scanner schedule is disabled",
      (r: Record<string, CfnResource>) => {
        const props = r.ScannerSchedule?.Properties as Record<string, unknown> | undefined;
        if (props) props.State = "DISABLED";
      },
    ],
    [
      "the scanner schedule has no state",
      (r: Record<string, CfnResource>) => {
        const props = r.ScannerSchedule?.Properties as Record<string, unknown> | undefined;
        if (props) delete props.State;
      },
    ],
  ])("does not pass when %s", (_name, spoil) => {
    const resources = ecsWorkloadResources(chartManifest());
    spoil(resources as Record<string, CfnResource>);
    expect(ecsLaneStartsWithWorkload(resources)).toBe(false);
  });

  it.each([
    [{ oldest_age_s: 0 }, "within"],
    [{ oldest_age_s: 599 }, "within"],
    [{ oldest_age_s: 600 }, "late"],
    [{ oldest_age_s: 3600 }, "late"],
    [{ oldest_age_s: -1 }, "unread"],
    [{ oldest_age_s: 1.5 }, "unread"],
    [{ oldest_age_s: "42" }, "unread"],
    [{}, "unread"],
    [null, "unread"],
    [undefined, "unread"],
  ] as const)("reads a first-cycle receipt as %s -> %s, never calling unread within", (receipt, want) => {
    expect(ecsFirstCycle(receipt as never)).toBe(want);
  });
});
