import { describe, expect, it } from "vitest";
import { foldWith } from "../__fixtures__/fold.js";
import { effectiveState } from "../effective.js";
import { FLOWLOGS } from "./flowlogs.js";
import { DERIVERS } from "./index.js";

// the flow-log sensor on or off from sensors.flowlogs, on the hub. Off withdraws the hub's grants to the bucket and
// Athena; it deletes no stack (the bell never deletes), and on again is the same parameter.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const REC = "c".repeat(64);
const flow = (value: unknown, expires_ms?: number) =>
  foldWith([
    { key: "sensors.flowlogs", value: value as never, by: REC, ...(expires_ms === undefined ? {} : { expires_ms }) },
  ]);
const sensor = (fold: ReturnType<typeof foldWith>) =>
  effectiveState(fold, NOW, {}, [FLOWLOGS]).params.find((p) => p.name === "FlowLogsSensor");

describe("the flow-log sensor", () => {
  it("is on in the hub when sensors.flowlogs is on, with the row as its source", () => {
    expect(sensor(flow({ on: true, regions: ["eu-west-1"], max_gb_per_run: 20 }))).toEqual({
      stack: "hub",
      name: "FlowLogsSensor",
      value: "on",
      rows: ["sensors.flowlogs"],
    });
  });

  it("is off by the release's default, and off again when an on that was time-boxed lapses", () => {
    expect(sensor(foldWith())?.value).toBe("off");
    expect(sensor(flow({ on: true, regions: [], max_gb_per_run: 20 }, NOW))?.value).toBe("off");
  });

  // The release's default is off, and genesis does not carry the sensor. An install whose launcher named a flow-log
  // bucket must not have its network sensor switched off by the bell's first run, which no keeper record asked for and
  // no drift would report.
  it("leaves the sensor alone while the row was never signed and the live hub names a flow-log bucket", () => {
    const live = (hub_live: Record<string, string> | null) =>
      effectiveState(foldWith(), NOW, { hub_live }, [FLOWLOGS]).params.find((p) => p.name === "FlowLogsSensor");
    expect(live({ FlowLogBucket: "flow-logs-bucket", FlowLogsSensor: "on" })).toBeUndefined();
    // Unknown live state: nothing is derived either, rather than a guess.
    expect(live(null)).toBeUndefined();
    // No bucket: off is harmless and stays the default.
    expect(live({ FlowLogBucket: "", FlowLogsSensor: "on" })?.value).toBe("off");
  });

  it("follows the row once a keeper signed it, bucket or not, including an on that lapsed", () => {
    const hub_live = { FlowLogBucket: "flow-logs-bucket", FlowLogsSensor: "on" };
    const of = (fold: ReturnType<typeof foldWith>) =>
      effectiveState(fold, NOW, { hub_live }, [FLOWLOGS]).params.find((p) => p.name === "FlowLogsSensor")?.value;
    expect(of(flow({ on: false, regions: [], max_gb_per_run: 20 }))).toBe("off");
    expect(of(flow({ on: true, regions: [], max_gb_per_run: 20 }))).toBe("on");
    expect(of(flow({ on: true, regions: [], max_gb_per_run: 20 }, NOW))).toBe("off");
  });

  it("is registered with the gate", () => {
    expect(DERIVERS).toContain(FLOWLOGS);
  });
});
