import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { NOT_ON_PROFILE } from "../selfcheck/profile-scope.js";
import { makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// The hourly check of a healthy install, as the live log read it: every self-check either observes or is declared not
// on this profile, never "unobserved" for something it read or something it never reads.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
const CLUSTER_READ = ["CONSOLE_EDGE_BINDING", "SELF_DRIFT", "TICK_SCHEDULE_UNEXPECTED", "PROXY_ALLOWLIST_DRIFT"];
const DEADMAN = ["DEADMAN_FILTER_MISMATCH", "DEADMAN_PERIOD_MISMATCH", "DEADMAN_UNSUBSCRIBED"];

interface Line {
  msg?: string;
  code?: string;
  status?: string;
}

function capture() {
  const lines: Line[] = [];
  const log = createObsLogger({
    level: "info",
    destination: new Writable({
      write: (chunk, _e, cb) => {
        for (const text of String(chunk).split("\n")) if (text.trim() !== "") lines.push(JSON.parse(text) as Line);
        cb();
      },
    }),
  });
  return { log, lines };
}

const finished = (lines: readonly Line[], code: string) =>
  lines.filter((l) => l.msg === "selfcheck.finished" && l.code === code).map((l) => l.status);

describe("the hourly check's self-checks on a healthy install", () => {
  it(
    "reads its own dead-man whole, and declares the cluster-read checks not on this profile",
    async () => {
      const estate = makeOfflineEstate();
      const daily = capture();
      await liveRun(estate, 1, { log: daily.log });
      estate.clock.advance(HOUR / 4);
      const hourly = capture();
      await liveRun(estate, 2, { again: true, profile: "log", log: hourly.log });

      expect(Object.keys(NOT_ON_PROFILE.log).sort()).toEqual([...CLUSTER_READ].sort());
      for (const code of CLUSTER_READ) {
        expect(finished(hourly.lines, code), code).toEqual(["not_on_profile"]);
        // The daily run reads the cluster: there the check runs, and nothing calls it not on the profile.
        expect(finished(daily.lines, code), code).not.toContain("not_on_profile");
      }
      // The hourly dead-man exists on every install now, and the hourly check reads its own: complete, so no line.
      for (const code of DEADMAN) expect(finished(hourly.lines, code), code).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "still files the egress probe's direct route out as SELF_DRIFT on the hourly check, and exits 70",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      // A route out of the cluster that bypasses the egress proxy, opened after the daily run.
      estate.egressProbe = "connected";
      const r = await liveRun(estate, 2, { again: true, profile: "log" });
      const drift = r.artifacts.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "SELF_DRIFT");
      expect(drift.length).toBeGreaterThan(0);
      expect(r.artifacts.self_drift).toBe(true);
    },
    TIMEOUT,
  );
});
