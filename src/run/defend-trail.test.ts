import { describe, expect, it } from "vitest";
import type { CloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { VirtualClock } from "../collectors/aws/__fixtures__/virtual-clock.js";
import type { OwedCall } from "../defend/audit.js";
import { createObsLogger } from "../log.js";
import type { AccountId, Region, RunId } from "../model/index.js";
import { DEFEND_LOOKUP_CONCURRENCY, DEFEND_LOOKUP_MAX_KEYS, lookupDefendKeys } from "./defend-trail.js";

const NOW = Date.parse("2026-10-19T14:00:00Z");
const LOOKUP_MS = 1_000;

function source(clock: VirtualClock, refuse: ReadonlySet<string> = new Set(), live = new Map<string, number>()) {
  const peak = { per_region: 0 };
  return {
    peak,
    ports: {
      lane: { list: async () => [], get: async () => new Uint8Array() },
      lookup: async (account: string, region: string) =>
        ({
          lookupAll: async (input: { attribute?: { value?: string } }) => {
            const k = `${account}/${region}`;
            live.set(k, (live.get(k) ?? 0) + 1);
            peak.per_region = Math.max(peak.per_region, live.get(k) ?? 0);
            await clock.sleep(LOOKUP_MS);
            live.set(k, (live.get(k) ?? 0) - 1);
            const key = input.attribute?.value ?? "";
            return refuse.has(key)
              ? { outcome: "refused" as const, code: "AccessDenied" }
              : { outcome: "read" as const, events: [] };
          },
        }) as unknown as Pick<CloudTrailClient, "lookupAll">,
    },
    window_hours: 3,
    clock,
    log: createObsLogger({ level: "silent" }),
    run_id: "run-1" as RunId,
    hub: { account: "111111111111" as AccountId, region: "eu-west-1" as Region },
  };
}

// Owed keys gather in few regions: most Defend calls go through the IAM region.
const REGIONS = ["us-east-1", "eu-west-1"];
const owed = (n: number): OwedCall[] =>
  Array.from({ length: n }, (_, i) => ({
    account: "444455556666",
    region: REGIONS[i % REGIONS.length],
    key: `ASIAEXAMPLE${String(i).padStart(9, "0")}`,
    at: NOW - 3_600_000,
  })) as unknown as OwedCall[];

describe("lookupDefendKeys", () => {
  it("looks up one region's keys in turn and a few regions at once, in the owed order, up to the cap", async () => {
    const clock = new VirtualClock(NOW);
    const calls = owed(DEFEND_LOOKUP_MAX_KEYS + 5);
    const refused = new Set([calls[3]?.key ?? ""]);
    const src = source(clock, refused);
    const got = await clock.drive(lookupDefendKeys(src, calls, NOW));
    // LookupEvents allows two calls a second per account and region: never two of one region's at once.
    expect(src.peak.per_region).toBe(1);
    expect(got.map((g) => g.key)).toEqual(calls.slice(0, DEFEND_LOOKUP_MAX_KEYS).map((c) => c.key));
    expect(got[3]?.read).toEqual({ status: "refused", reason: "AccessDenied" });
    const perRegion = DEFEND_LOOKUP_MAX_KEYS / REGIONS.length;
    expect(clock.now() - NOW).toBe(Math.ceil(REGIONS.length / DEFEND_LOOKUP_CONCURRENCY) * perRegion * LOOKUP_MS);
  });

  it("starts no lookup once the run's signal has fired", async () => {
    const clock = new VirtualClock(NOW);
    const stop = new AbortController();
    stop.abort();
    expect(await clock.drive(lookupDefendKeys(source(clock), owed(3), NOW, stop.signal))).toEqual([]);
  });
});
