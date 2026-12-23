import { describe, expect, it } from "vitest";
import type { Finding } from "../model/finding.js";
import { IAM_BURST_FIRST_ID, IAM_BURST_NAMES, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// An install with no history: a person lists the account's IAM fifteen ways within five minutes between two scans,
// while the install's own read session lists the same names. The next hourly check reads the listings by LookupEvents
// and files one enumeration burst for the person, citing each listing, and none for the install.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;

const uuid = (n: number): string => {
  const hex = String(n).padStart(8, "0");
  return `${hex}-0000-4000-8000-${hex.padStart(12, "0")}`;
};

const bursts = (findings: readonly Finding[]) =>
  findings.filter((f) => f.rule_id === "V-043" && f.facts.check === "ENUMERATION_BURST");

describe("an IAM enumeration burst on an install with no history", () => {
  it(
    "is filed by the next hourly check with the person's listings cited, and the install's own are not",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      const before = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(bursts(before.artifacts.findings)).toEqual([]);

      estate.clock.advance(HOUR);
      estate.scenario.iamBurst = { at: new Date(estate.clock.now() - 30 * 60_000).toISOString() };
      const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
      const found = bursts(hourly.artifacts.findings);
      expect(found.map((f) => f.state)).toEqual(["NEW"]);
      const [f] = found;
      expect(f?.facts).toMatchObject({
        distinct_names: IAM_BURST_NAMES.length,
        events: IAM_BURST_NAMES.length,
        before_install: false,
      });
      expect(f?.severity.assigned).toBe("medium");
      expect(f?.evidence.map((e) => e.ref).sort()).toEqual(
        IAM_BURST_NAMES.map((_, i) => `t/${uuid(IAM_BURST_FIRST_ID + i)}`).sort(),
      );
    },
    TIMEOUT,
  );

  it(
    "shows a burst made before the install's first run at INFO, which never pages",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.iamBurst = { at: new Date(estate.clock.now() - 3 * HOUR).toISOString() };
      const first = await liveRun(estate, 1);
      const [f] = bursts(first.artifacts.findings);
      expect(f?.facts).toMatchObject({ before_install: true, distinct_names: IAM_BURST_NAMES.length });
      expect(f?.severity.assigned).toBe("info");
    },
    TIMEOUT,
  );

  it(
    "files nothing for a single ListRoles, or for the same fifteen listings made from the console in a browser",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      estate.clock.advance(HOUR);
      estate.scenario.iamBurst = { at: new Date(estate.clock.now() - 30 * 60_000).toISOString(), names: ["ListRoles"] };
      const one = await liveRun(estate, 3, { again: true, profile: "log" });
      expect(bursts(one.artifacts.findings)).toEqual([]);
      estate.clock.advance(HOUR);
      estate.scenario.iamBurst = { at: new Date(estate.clock.now() - 30 * 60_000).toISOString(), console: true };
      const page = await liveRun(estate, 4, { again: true, profile: "log" });
      expect(bursts(page.artifacts.findings)).toEqual([]);
    },
    TIMEOUT,
  );
});
