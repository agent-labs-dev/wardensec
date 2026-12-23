import { describe, expect, it } from "vitest";
import { readSnapshot } from "../console/model/cases.js";
import type { Finding } from "../model/finding.js";
import { stateKeys } from "../model/index.js";
import { BURST_MINUTES, TITLES } from "../rules/core/V-018.js";
import { DAY_MS, makeOfflineEstate, type SecretReader, secretReadEventId } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// A secret sweep on an install with no history, through the production stages. Within five minutes a person's session
// reads twelve different secrets, while the install's own secret reader reads twelve and a rotation function reads one
// secret fifteen times; all along, a customer's sync controller has re-read the same twelve secrets every hour.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;

const refsOf = (who: SecretReader, n: number): string[] =>
  Array.from({ length: n }, (_, i) => `t/${secretReadEventId(who, i)}`);

const bursts = (findings: readonly Finding[]) =>
  findings.filter((f) => f.rule_id === "V-018" && f.facts.code === "SECRET_BURST");

describe("a burst of secret reads on a fresh install", () => {
  it(
    "is filed by the next hourly check with its reads cited; the install's reader, a rotation job and a periodic controller are not",
    async () => {
      const estate = makeOfflineEstate();
      const controllerFrom = new Date(estate.clock.now() - 3 * DAY_MS).toISOString();
      estate.scenario.secretBurst = { at: new Date(estate.clock.now() - 4 * DAY_MS).toISOString(), controllerFrom };
      const first = await liveRun(estate, 1);
      expect(bursts(first.artifacts.findings)).toEqual([]);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      estate.clock.advance(HOUR);
      estate.scenario.secretBurst = { at: new Date(estate.clock.now() - 20 * 60_000).toISOString(), controllerFrom };

      const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
      const found = bursts(hourly.artifacts.findings);
      expect(found).toHaveLength(1);
      const [f] = found;
      expect(f).toMatchObject({
        state: "NEW",
        mode: "log",
        title: TITLES.SECRET_BURST,
        facts: { calls: 12, distinct: 12, window_minutes: BURST_MINUTES },
      });
      expect(f?.evidence.map((e) => e.ref).sort()).toEqual(refsOf("person", 12).sort());
      // The planted case keeps its severity: a second rule on the same reads is its corroboration.
      const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      expect(snap.ok).toBe(true);
      const opened = snap.ok ? snap.value.cases.find((c) => c.findings.includes(f?.finding_id ?? "")) : undefined;
      expect(opened).toMatchObject({ status: "suspected", severity: { word: "critical" } });
    },
    TIMEOUT,
  );

  it(
    "found only in the history before the install, it is BASELINE on the first run and never NEW after",
    async () => {
      const estate = makeOfflineEstate();
      const controllerFrom = new Date(estate.clock.now() - 3 * DAY_MS).toISOString();
      estate.scenario.secretBurst = { at: new Date(estate.clock.now() - 3 * HOUR).toISOString(), controllerFrom };
      const first = await liveRun(estate, 1);
      expect(bursts(first.artifacts.findings).map((f) => f.state)).toEqual(["BASELINE"]);
      estate.clock.advance(HOUR / 4);
      const log1 = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(bursts(log1.artifacts.findings).map((f) => f.state)).toEqual(["BASELINE"]);
      estate.clock.advance(HOUR);
      const log2 = await liveRun(estate, 3, { again: true, profile: "log" });
      expect(bursts(log2.artifacts.findings).some((f) => f.state === "NEW")).toBe(false);
    },
    TIMEOUT,
  );
});
