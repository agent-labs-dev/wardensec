import { describe, expect, it } from "vitest";
import {
  agoWords,
  freshnessFromRead,
  freshnessOf,
  LATE_GRACE_MS,
  nextRunWords,
  type ScanInterval,
  type ScheduleRead,
} from "./freshness.js";
import { readFailed, readOk } from "./model/read-model.js";

// Four states, and the rule that holds them apart: unknown is not healthy, stale is not fresh, and a suspended schedule
// is named as suspended. No two cases below may render as the same shade of grey.

const NOW = new Date("2026-09-12T10:00:00Z");
// The CronJob fires a tick; how often a run is due is the ConfigMap's `scan` block, which is what every sentence about
// the next run is now measured against.
const TICK = "*/2 * * * *";
const EVERY_DAY: ScanInterval = { seconds: 86400, anchor_utc: "06:00", source: "release default" };
const DAILY: ScheduleRead = { kind: "ok", schedule: TICK, suspended: false, interval: EVERY_DAY };
const run = (finished: string, state = "COMPLETE") => ({ finished, state });

describe("the freshness verdict", () => {
  it("is current while the next run is not yet due, and stays current inside the dead-man's grace", () => {
    const fresh = freshnessOf({ schedule: DAILY, run: run("2026-09-12T06:04:10Z"), now: NOW });
    expect(fresh).toEqual({ verdict: "current", notices: [] });

    // The run of 06:04 makes the next one due at 06:00 the following day; at exactly the grace it is still current.
    const atGrace = new Date(Date.parse("2026-09-13T06:00:00Z") + LATE_GRACE_MS);
    expect(freshnessOf({ schedule: DAILY, run: run("2026-09-12T06:04:10Z"), now: atGrace }).verdict).toBe("current");
    const past = new Date(atGrace.getTime() + 60_000);
    expect(freshnessOf({ schedule: DAILY, run: run("2026-09-12T06:04:10Z"), now: past }).verdict).toBe("late");
  });

  it("is late once the run its own schedule was due has not arrived, and says how late in words", () => {
    const late = freshnessOf({ schedule: DAILY, run: run("2026-09-10T06:04:10Z"), now: NOW });
    expect(late.verdict).toBe("late");
    expect(late.notices).toEqual([
      "The last full scan finished 2 days ago and the next one was due 28 hours ago. Everything below is what that scan saw.",
    ]);

    const ancient = freshnessOf({ schedule: DAILY, run: run("2026-09-03T06:04:10Z"), now: NOW });
    expect(ancient.notices[0]).toBe(
      "The last full scan finished 9 days ago and the next one was due 8 days ago. Everything below is what that scan saw.",
    );
  });

  it("names a suspended schedule as suspended rather than as a board that happens to be old", () => {
    const suspended = freshnessOf({
      schedule: { kind: "ok", schedule: TICK, suspended: true, interval: EVERY_DAY },
      run: run("2026-09-10T06:04:10Z"),
      now: NOW,
    });
    expect(suspended.verdict).toBe("suspended");
    expect(suspended.notices).toEqual([
      "The scan schedule is suspended, so no new full scan will start. The last full scan finished 2 days ago, and everything below is what it saw.",
    ]);
    // Suspended with no board yet still says the thing that matters: nothing is coming.
    expect(
      freshnessOf({
        schedule: { kind: "ok", schedule: TICK, suspended: true, interval: EVERY_DAY },
        run: null,
        now: NOW,
      }),
    ).toEqual({ verdict: "suspended", notices: ["The scan schedule is suspended, so no new full scan will start."] });
  });

  it("is unknown, never current, when the schedule could not be read or understood", () => {
    const board = run("2026-08-01T06:04:10Z");
    for (const schedule of [
      { kind: "unreadable", why: "no-reader" } as const,
      { kind: "unreadable", why: "read-failed" } as const,
      { kind: "absent" } as const,
      // The cadence is its own ignorance now: the CronJob reads perfectly and the interval is still unknown.
      { kind: "ok", schedule: TICK, suspended: false, interval: null } as const,
    ]) {
      const out = freshnessOf({ schedule, run: board, now: NOW });
      expect(out.verdict, JSON.stringify(schedule)).toBe("unknown");
      expect(out.notices).toEqual([]);
    }
    // A board with no run behind it cannot be measured either, however well the schedule reads.
    expect(freshnessOf({ schedule: DAILY, run: null, now: NOW }).verdict).toBe("unknown");
    expect(freshnessOf({ schedule: DAILY, run: run("not a time"), now: NOW }).verdict).toBe("unknown");
  });

  it("says a failed run failed, whatever the schedule did next", () => {
    const failed = freshnessOf({ schedule: DAILY, run: run("2026-09-12T06:04:10Z", "FAILED"), now: NOW });
    expect(failed.verdict).toBe("current");
    expect(failed.notices).toEqual([
      "The last full scan failed, so what is below is only what it saw before it stopped.",
    ]);

    const post = freshnessOf({ schedule: DAILY, run: run("2026-09-12T06:04:10Z", "FAILED_POST"), now: NOW });
    expect(post.notices[0]).toContain("could not reach the push destination this install has");

    // Failed and overdue is two sentences, the failure first.
    const both = freshnessOf({ schedule: DAILY, run: run("2026-09-10T06:04:10Z", "FAILED"), now: NOW });
    expect(both.verdict).toBe("late");
    expect(both.notices).toHaveLength(2);
    expect(both.notices[0]).toContain("The last full scan failed");
    expect(both.notices[1]).toContain("was due 28 hours ago");

    for (const state of ["COMPLETE", "PARTIAL", "DEGRADED"]) {
      expect(freshnessOf({ schedule: DAILY, run: run("2026-09-12T06:04:10Z", state), now: NOW }).notices).toEqual([]);
    }
  });

  // (open item): during a signed pause the status bar says who paused watching and until when, from the fold's
  // schedule, rather than a next run the tick will not start; a suspended or unread schedule still says so.
  it("names a signed pause instead of a next run", () => {
    const paused = "Paused by AB until 12 Sep 2026, 12:00 UTC.";
    expect(nextRunWords(DAILY, "2026-09-13 06:00 UTC", "in 20 h", paused)).toBe(paused);
    expect(nextRunWords(DAILY, null, "", paused)).toBe(paused);
    expect(nextRunWords({ kind: "ok", schedule: TICK, suspended: true, interval: EVERY_DAY }, null, "", paused)).toBe(
      "suspended",
    );
    expect(nextRunWords({ kind: "unreadable", why: "no-reader" }, null, "", paused)).toBe(paused);
    expect(nextRunWords(DAILY, "2026-09-13 06:00 UTC", "in 20 h", null)).toBe("2026-09-13 06:00 UTC (in 20 h)");
  });

  it("gives the status bar a reason for every unknown instead of the bare word", () => {
    expect(nextRunWords(DAILY, "2026-09-13 06:00 UTC", "in 20 h")).toBe("2026-09-13 06:00 UTC (in 20 h)");
    expect(nextRunWords({ kind: "ok", schedule: TICK, suspended: true, interval: EVERY_DAY }, null, "")).toBe(
      "suspended",
    );
    expect(nextRunWords(DAILY, null, "")).toBe("unknown (the schedule was not understood)");
    // A CronJob that reads and an interval that does not are two different faults and get two different sentences.
    expect(nextRunWords({ kind: "ok", schedule: TICK, suspended: false, interval: null }, null, "")).toBe(
      "unknown (the scan interval could not be read). The result is incomplete. Check the scan interval in Settings.",
    );
    expect(nextRunWords({ kind: "absent" }, null, "")).toBe("unknown (no wardensec CronJob)");
    expect(nextRunWords({ kind: "unreadable", why: "no-reader" }, null, "")).toBe("unknown (no Kubernetes reader)");
    expect(nextRunWords({ kind: "unreadable", why: "read-failed" }, null, "")).toBe(
      "unknown (the schedule could not be read). The result is incomplete. Check the scan interval in Settings.",
    );
  });

  it("counts an age in the unit a person would use", () => {
    expect(agoWords(30_000)).toBe("1 minute ago");
    expect(agoWords(45 * 60_000)).toBe("45 minutes ago");
    expect(agoWords(3 * 3600_000)).toBe("3 hours ago");
    expect(agoWords(47 * 3600_000)).toBe("47 hours ago");
    expect(agoWords(50 * 3600_000)).toBe("2 days ago");
    expect(agoWords(9 * 24 * 3600_000)).toBe("9 days ago");
  });

  it("freshnessFromRead renders source and readAt on failure and never reports current", () => {
    const err = Object.assign(new Error("timeout"), { name: "TimeoutError" });
    const schedFailed = freshnessFromRead(
      readFailed("kube.cronJob", err, NOW),
      readOk("store.dashboard", run("2026-09-12T06:04:10Z"), NOW),
      NOW,
    );
    expect(schedFailed.verdict).toBe("unknown");
    expect(schedFailed.failed).toBe(true);
    expect(schedFailed.source).toBe("kube.cronJob");
    expect(schedFailed.readAt).toBe(NOW.toISOString());
    expect(schedFailed.notices[0]).toContain("Read failed at ");
    expect(schedFailed.notices[0]).toContain("timed out");

    const ok = freshnessFromRead(
      readOk("kube.cronJob", DAILY, NOW),
      readOk("store.dashboard", run("2026-09-12T06:04:10Z"), NOW),
      NOW,
    );
    expect(ok.verdict).toBe("current");
    expect(ok.failed).toBe(false);
    expect(ok.source).toBe("store.dashboard");
    expect(ok.readAt).toBe(NOW.toISOString());
  });
});
