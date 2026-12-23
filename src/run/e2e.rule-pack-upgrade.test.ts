import { describe, expect, it, vi } from "vitest";
import { makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";
import { TICK_PERIOD_MS } from "./tick.js";

// An upgrade through the production stages: an install runs under one pack, then under a later pack that adds V-005.
// The later pack is stood in for by the catalogue's own exports; everything else is the release's.
const pack = vi.hoisted(() => ({ current: "v0.1.0" }));
vi.mock("../rules/index.js", async (importOriginal) => {
  const m = await importOriginal<typeof import("../rules/index.js")>();
  const added = { "V-005": "v0.1.1" };
  return {
    ...m,
    get RULEPACK_VERSION() {
      return pack.current;
    },
    rulesShippedBy: (p: string) => m.rulesShippedBy(p, m.RULES, added),
  };
});

const DAY = 86_400_000;
const TIMEOUT = 240_000;
type Run = Awaited<ReturnType<typeof liveRun>>;
const statusOf = (r: Run, id: string) => r.artifacts.manifest?.rules_status?.[id];
const shadowed = (r: Run) =>
  Object.entries(r.artifacts.manifest?.rules_status ?? {})
    .filter(([, s]) => s.status === "shadow")
    .map(([id]) => id);
const tick = (now: number) => {
  const mark = Math.floor(now / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  return { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null };
};

describe("an upgrade to a pack that adds a rule", () => {
  it(
    "both chains shadow only the added rule from their first run under it, unevaluated, then promote it together",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(15 * 60_000);
      await liveRun(estate, 2, { again: true, profile: "log", tick: tick(estate.clock.now()) });
      estate.clock.advance(DAY);

      pack.current = "v0.1.1";
      // A triggered check runs before the first full run under the new pack.
      const triggered = await liveRun(estate, 3, { again: true, profile: "log", tick: tick(estate.clock.now()) });
      expect(triggered.artifacts.manifest?.rulepack_version).toBe("v0.1.1");
      expect(shadowed(triggered)).toEqual(["V-005"]);
      estate.clock.advance(15 * 60_000);
      const full = await liveRun(estate, 4, { again: true });
      expect(shadowed(full)).toEqual(["V-005"]);
      expect(statusOf(full, "V-005")).toMatchObject({ because: "introduced" });
      estate.clock.advance(15 * 60_000);
      const hourly = await liveRun(estate, 5, { again: true, profile: "log" });
      expect(shadowed(hourly)).toEqual(["V-005"]);

      estate.clock.advance(7 * DAY);
      const later = await liveRun(estate, 6, { again: true });
      expect(statusOf(later, "V-005")).toMatchObject({ status: "live", because: "promoted" });
      estate.clock.advance(15 * 60_000);
      const check = await liveRun(estate, 7, { again: true, profile: "log" });
      expect(statusOf(check, "V-005")).toMatchObject({ status: "live" });
      expect(shadowed(check)).toEqual([]);
    },
    TIMEOUT,
  );
});
