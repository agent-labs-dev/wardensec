import { describe, expect, it } from "vitest";
import { CLOUDTRAIL_EVENTS_RPS, Semaphore } from "../aws/ratelimit.js";
import { LOOKUP_SECONDS_DEFAULT } from "../model/config.js";
import {
  eventsCellCalls,
  readOnReserve,
  SAMPLE_STEP_MARGIN_MS,
  sampleOverrunFor,
  secondWaveReserve,
} from "./collect.js";

// The write sample reads on past its slice only into what the collection step does not need: the step's time less the
// minute its own end takes, while no other events read waits for a slot, and never into the calls the account's other
// unfinished events reads need.

const DEADLINE = Date.parse("2026-09-08T06:10:00.000Z");

describe("the write sample's read-on", () => {
  it("ends a minute before the step's deadline, the time the step's lane checks and footprint take after its cells", () => {
    expect(SAMPLE_STEP_MARGIN_MS).toBe(60_000);
    expect(sampleOverrunFor(DEADLINE, [], () => 0).until_ms).toBe(DEADLINE - 60_000);
  });

  it("is idle only while no events read waits for a slot of the pod or of the account", async () => {
    const pod = new Semaphore(1);
    const account = new Semaphore(1);
    const overrun = sampleOverrunFor(DEADLINE, [pod, account], () => 0);
    expect(overrun.idle()).toBe(true);
    const held = await account.acquire();
    expect(overrun.idle()).toBe(true);
    const waiting = account.acquire();
    expect(overrun.idle()).toBe(false);
    held();
    (await waiting)();
    expect(overrun.idle()).toBe(true);
  });

  it("keeps a seventeen-region account's other sixteen events reads their calls, and nothing once they finish", () => {
    const perCell = eventsCellCalls({ lookup_seconds_per_scope: LOOKUP_SECONDS_DEFAULT }, CLOUDTRAIL_EVENTS_RPS);
    // The same calls the second wave's reserve sets aside for each events read.
    const cells = Array.from({ length: 17 }, () => ({
      collector: "cloudtrail-events" as const,
      account: "123456789012",
    }));
    const reserve = secondWaveReserve(
      cells,
      { lookup_seconds_per_scope: LOOKUP_SECONDS_DEFAULT, api_calls_per_account: 1_000_000 },
      CLOUDTRAIL_EVENTS_RPS,
    );
    expect(reserve.get("123456789012")).toBe(17 * perCell);
    expect(readOnReserve(17, perCell)).toBe(16 * perCell);
    expect(readOnReserve(1, perCell)).toBe(0);
    expect(readOnReserve(0, perCell)).toBe(0);
    let left = 17;
    const overrun = sampleOverrunFor(DEADLINE, [], () => readOnReserve(left, perCell));
    expect(overrun.reserve()).toBe(16 * perCell);
    left = 3;
    expect(overrun.reserve()).toBe(2 * perCell);
  });
});
