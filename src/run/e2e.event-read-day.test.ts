import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/manifest.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// A healthy single-account install whose home region writes about a thousand events an hour (one cluster's network
// interfaces), with the install's own day beside them. The full scan's events reads start in its second wave, about
// 135 s into its collection step, as a live estate's do. Its event history reads whole: the write sample, the scope's
// last read, reads on into the collection step's idle time, and the full scan's collection step has the time for it, so
// the full scan and every hourly check end COMPLETE, and do at twice that rate. The next day's full scan finds the
// previous scan's IAM read by its name, behind the thousands of calls that scan's session made after it. A trail too
// busy for the step still ends PARTIAL, naming the oldest part it did not read, and stays PARTIAL hour after hour. A
// name past its page cap reads on in the time left, so an administrator's busy day of read-only calls reads whole too.

const QUARTER_HOUR = 15 * 60 * 1000;
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const OWN_DAY = ["AssumeRole", "GetParameter", "ListAttachedRolePolicies"] as const;
const TIMEOUT = 600_000;
// Under load the busy-trail case took 621.7 s. The full scan and both hourly checks exhaust a collection budget.
const BUSY_TRAIL_TIMEOUT = 1_900_000;
// Every call the previous scan's session made after its IAM read: more than the control's ten pages hold.
const SESSION_TAIL = 700;
// The live install's first wave: its events reads started 133 s into the collection step.
const FIRST_WAVE_MS = 135_000;

interface Line {
  msg?: string;
  [k: string]: unknown;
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

type Run = Awaited<ReturnType<typeof liveRun>>;

// The start marker the gate writes as a run commits, naming what started it; the harness runs past the gate.
function scheduled(estate: ReturnType<typeof makeOfflineEstate>, r: Run): Run {
  const scope = { instance_id: r.summary.instance_id, profile: "log" as const };
  estate.bucket.putJson(stateKeys.runStart(scope, r.run_id), {
    v: 1,
    run_id: r.run_id,
    instance_id: r.summary.instance_id,
    started: r.summary.started,
    trigger: "scheduled",
    profile: "log",
  });
  return r;
}

const homeEvents = (r: Run): CollectorReceipt | undefined =>
  r.artifacts.receipts.find(
    (x) => x.collector === "cloudtrail-events" && x.account === HUB && x.region === HOME_REGION,
  );

const control = (r: Run, id: string) => homeEvents(r)?.controls.find((c) => c.control_id === id);

const homeRead = (lines: readonly Line[]) =>
  lines.find((l) => l.msg === "collect.events.read" && l.region === HOME_REGION);

function healthy(perHour: number) {
  const estate = makeOfflineEstate();
  estate.scenario.singleAccount = { idcOwner: "management" };
  estate.scenario.ownBusy = OWN_DAY;
  estate.scenario.writeDay = { perHour };
  estate.scenario.sessionTail = SESSION_TAIL;
  estate.scenario.firstWaveMs = FIRST_WAVE_MS;
  return estate;
}

const collectState = (r: Run) => r.summary.steps.find((x) => x.name === "collect_aws")?.state;

// The collection step's start, from the run's own step records.
const collectStarted = (r: Run): number => {
  const before = r.summary.steps.filter((s) => s.step < 3).reduce((n, s) => n + (s.duration_ms ?? 0), 0);
  return Date.parse(r.summary.started) + before;
};

describe("a healthy install's event history reads whole", () => {
  it(
    "the full scan and three hourly checks in a row end COMPLETE, and the next day's scan finds its own IAM read",
    async () => {
      const estate = healthy(1000);
      const seen = capture();
      const full = await liveRun(estate, 1, { log: seen.log });
      // The home region's read finished well after the first wave: its events reads waited behind it.
      expect(Date.parse(String(homeRead(seen.lines)?.time)) - collectStarted(full)).toBeGreaterThan(FIRST_WAVE_MS);
      expect(homeEvents(full)).toMatchObject({ status: "OK", next_token_exhausted: true });
      expect(full.state).toBe("COMPLETE");

      estate.clock.advance(QUARTER_HOUR);
      for (const index of [2, 3, 4]) {
        if (index > 2) estate.clock.advance(HOUR);
        const hourly = scheduled(estate, await liveRun(estate, index, { again: true, profile: "log" }));
        expect(homeEvents(hourly), `hourly ${index}`).toMatchObject({ status: "OK" });
        expect(hourly.state, `hourly ${index}`).toBe("COMPLETE");
      }

      estate.clock.advance(DAY - QUARTER_HOUR - 2 * HOUR);
      const next = await liveRun(estate, 5, { again: true });
      expect(control(next, "C2")).toMatchObject({ status: "PASS", observed: { matched: 1 } });
      expect(homeEvents(next)).toMatchObject({ status: "OK" });
      expect(next.state).toBe("COMPLETE");
    },
    TIMEOUT,
  );

  it(
    "two read-only names past their page caps read on whole: the full scan and the hourly check end COMPLETE",
    async () => {
      // An administrator's day: AssumeRole and a role-policy listing once a minute, past each name's cap.
      const estate = healthy(1000);
      estate.scenario.busy = ["AssumeRole", "ListRolePolicies"];
      const seen = capture();
      const full = await liveRun(estate, 1, { log: seen.log });
      expect(homeRead(seen.lines)).toMatchObject({ status: "OK", names_capped: 0 });
      expect(homeEvents(full)).toMatchObject({ status: "OK", next_token_exhausted: true });
      expect(full.state).toBe("COMPLETE");
      // The rules that read those names see them whole.
      const status = (lines: readonly Line[]) =>
        (lines.find((l) => l.msg === "rules.totals")?.rules_status ?? []) as { rule: string; names_capped?: number }[];
      for (const rule of ["V-043", "V-045"])
        expect(
          status(seen.lines).find((s) => s.rule === rule),
          rule,
        ).toMatchObject({ names_capped: 0 });

      estate.clock.advance(QUARTER_HOUR);
      const hourlyLog = capture();
      const hourly = scheduled(estate, await liveRun(estate, 2, { again: true, profile: "log", log: hourlyLog.log }));
      expect(homeRead(hourlyLog.lines)).toMatchObject({ status: "OK", names_capped: 0 });
      expect(hourly.state).toBe("COMPLETE");
    },
    TIMEOUT,
  );

  it(
    "at twice that rate the full scan still reads its home region whole, and its collection ends COMPLETE",
    async () => {
      const full = await liveRun(healthy(2000), 1);
      expect(homeEvents(full)).toMatchObject({ status: "OK", next_token_exhausted: true });
      expect(collectState(full)).toBe("COMPLETE");
      expect(full.summary.coverage?.receipts).toMatchObject({ partial: 0, failed: 0, suspect_zero: 0 });
      // Over 50,000 events every event is still grouped and no group is cut: nothing is skipped, so nothing degrades.
      expect(full.state).toBe("COMPLETE");
      expect(full.summary.steps.filter((x) => x.note === "GRAPH_BUDGET")).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "a quiet day's next full scan finds the previous scan's IAM read behind every call its session made after it",
    async () => {
      const estate = healthy(100);
      expect((await liveRun(estate, 1)).state).toBe("COMPLETE");
      estate.clock.advance(DAY);
      const next = await liveRun(estate, 2, { again: true });
      expect(control(next, "C2")).toMatchObject({ status: "PASS", observed: { matched: 1 } });
      expect(homeEvents(next)).toMatchObject({ status: "OK" });
      expect(next.state).toBe("COMPLETE");
    },
    TIMEOUT,
  );

  it(
    "the previous scan's IAM read missing from the trail is still a suspect zero",
    async () => {
      const estate = healthy(100);
      expect((await liveRun(estate, 1)).state).toBe("COMPLETE");
      estate.clock.advance(DAY);
      estate.scenario.iamReadMissing = true;
      const next = await liveRun(estate, 2, { again: true });
      expect(control(next, "C2")).toMatchObject({ status: "FAIL", observed: { matched: 0, exhausted: true } });
      expect(homeEvents(next)).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed" });
      expect(next.state).toBe("PARTIAL");
    },
    TIMEOUT,
  );

  it(
    "a trail too busy for the step ends PARTIAL BudgetExhausted, and stays PARTIAL hour after hour with its gap named",
    async () => {
      const estate = healthy(6000);
      const full = await liveRun(estate, 1);
      const home = homeEvents(full);
      expect(home).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
      expect(collectState(full)).toBe("PARTIAL");
      // The sample read on past its share of the scope's seconds (two calls a second for 300 s), into the step's time.
      expect(home?.pages).toBeGreaterThan(2 * 300);

      estate.clock.advance(QUARTER_HOUR);
      for (const index of [2, 3]) {
        if (index > 2) estate.clock.advance(HOUR);
        const seen = capture();
        const hourly = scheduled(estate, await liveRun(estate, index, { again: true, profile: "log", log: seen.log }));
        expect(collectState(hourly), `hourly ${index}`).toBe("PARTIAL");
        expect(homeEvents(hourly), `hourly ${index}`).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
        // Newest first: the read names where it reached; the window's part before it, from the window's start, is
        // the part not read, and no earlier read is taken to cover it.
        const read = homeRead(seen.lines);
        const reached = Date.parse(String(homeEvents(hourly)?.reached_from));
        expect(read, `hourly ${index}`).toMatchObject({ status: "PARTIAL" });
        expect(read?.gap_to, `hourly ${index}`).toBeUndefined();
        expect(reached).toBeGreaterThan(Date.parse(String(read?.from)));
        expect(reached).toBeLessThan(Date.parse(String(read?.to)));
      }
    },
    BUSY_TRAIL_TIMEOUT,
  );
});
