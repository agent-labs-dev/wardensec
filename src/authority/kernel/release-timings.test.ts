import { expect, it } from "vitest";
import { FLOORS, holdSeconds, timing } from "./classes.js";
import { NIGHT_WATCH_BOUNDS } from "./kinds/order.js";
import * as shipped from "./release-timings.js";

it("pins the shipped release clock and preserves the authority floor table", () => {
  expect({ ...shipped }).toEqual({
    AUTHORITY_LOCK_CAP_S: Infinity,
    AUTHORITY_SETTLE_S: 300,
    CONSOLE_HEALTH_S: 1_800,
    DEFEND_HOLD_CAP_S: Infinity,
    NIGHT_WATCH_REHEARSAL_S: 604_800,
  });
  expect(timing("settle_s")).toBe(FLOORS.timing.settle_s);
  expect(NIGHT_WATCH_BOUNDS.min_rehearsal_s).toBe(604_800);
  for (const id of Object.keys(FLOORS.holds) as (keyof typeof FLOORS.holds)[])
    expect(holdSeconds(id)).toBe(FLOORS.holds[id].hold_s);
});
