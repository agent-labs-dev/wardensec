import { describe, expect, it } from "vitest";
import { licenseCheckStatus } from "../obs/health.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../run/gate.js";
import type { RunListing } from "../state/s3.js";
import { firstScanPending, firstScanRunning, firstScanStage, jobRuns, readFirstScan } from "./first-scan.js";
import { sentenceText } from "./model/cases.js";
import { computeNow, notWatchingAlone, nowJson, type WatchFacts, watchVerdict } from "./now.js";
import { liveHead, notRunningSection } from "./pages/now.js";

// A new install's first full scan, from its start to its bound: the install is starting while that scan may still be
// running and nothing has failed; a scan that failed, stopped or ran past the Job's deadline is Not watching.

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function runIdAt(ms: number): string {
  let t = ms;
  let head = "";
  for (let i = 0; i < 10; i++) {
    head = CROCKFORD[t % 32] + head;
    t = Math.floor(t / 32);
  }
  return `${head}0000000000000000`;
}

const SIGNED = Date.parse("2026-11-13T04:04:00Z");
const STARTED = SIGNED + 60_000;
const MIN = 60_000;
const marker = (at: number, over: Partial<RunListing> = {}): RunListing =>
  ({ run_id: runIdAt(at), manifest: false, post: false, started: true, ...over }) as RunListing;

describe("the first full scan while it may still be running", () => {
  it("is running: one start marker, inside the Job's deadline, the cluster reporting a Job or not read", () => {
    const at = new Date(STARTED).toISOString();
    expect(firstScanRunning([marker(STARTED)], true, STARTED + 15 * MIN)).toBe(at);
    expect(firstScanRunning([marker(STARTED)], null, STARTED + 15 * MIN)).toBe(at);
    // The boundary: the Job's active deadline, past which the cluster has killed it.
    expect(firstScanRunning([marker(STARTED)], true, STARTED + RUN_ACTIVE_DEADLINE_MS - 1)).toBe(at);
    expect(firstScanRunning([marker(STARTED)], true, STARTED + RUN_ACTIVE_DEADLINE_MS)).toBeNull();
  });

  it("is not running once the cluster says no Job is active, or a run finished, failed or stopped", () => {
    const now = STARTED + 15 * MIN;
    expect(firstScanRunning([marker(STARTED)], false, now)).toBeNull();
    expect(firstScanRunning([marker(STARTED, { manifest: true })], true, now)).toBeNull();
    expect(firstScanRunning([marker(STARTED, { post: true })], true, now)).toBeNull();
    expect(firstScanRunning([marker(STARTED, { died: true })], true, now)).toBeNull();
    expect(firstScanRunning([marker(STARTED, { unrecorded: true })], true, now)).toBeNull();
    expect(firstScanRunning([marker(STARTED, { started: false })], true, now)).toBeNull();
    // An older marker beside it is a run that stopped before it wrote anything.
    expect(firstScanRunning([marker(STARTED), marker(STARTED - 70 * MIN)], true, now)).toBeNull();
    expect(firstScanRunning([], true, now)).toBeNull();
  });
});

describe("Now while the first full scan runs", () => {
  const facts = (over: Partial<WatchFacts> = {}): WatchFacts => ({
    at: SIGNED + 17 * MIN,
    tickMs: 24 * 3600_000,
    lastCompleteAt: null,
    runs: 1,
    first: { running: new Date(STARTED).toISOString(), read: null },
    ...over,
  });

  it("says Warden is starting, since when, that nothing failed, in a calm band; the header says the same", () => {
    const v = watchVerdict(facts());
    expect(v).toEqual({ watching: false, cause: "starting", since: "2026-11-13T04:05:00.000Z" });
    const n = notWatchingAlone(facts());
    expect(n?.waiting).toBe("running");
    expect(sentenceText(n?.headline ?? [])).toBe(
      "Warden is starting: its first full scan has been running since 04:05 UTC, for 16 min. Nothing has failed.",
    );
    expect(sentenceText(n?.cause ?? [])).toContain("Nothing is read in full yet.");
    const band = notRunningSection(false, n, SIGNED + 17 * MIN, null);
    expect(band).toContain('class="band-word">Starting<');
    expect(band).toContain("state-waiting");
    expect(band).not.toContain('role="alert"');
    expect(band).not.toContain("Not watching");
    expect(band).not.toContain("Agent not running");
    expect(band).not.toContain("Fix");
    expect(liveHead(null, SIGNED + 17 * MIN, false, "running")).toContain("Starting");
    expect(liveHead(null, SIGNED + 17 * MIN, false, "running")).not.toContain("Agent not running");
    expect(nowJson(n).key).toBe("starting.0.0.0.0.0");
  });

  it("names what a change check already read", () => {
    const n = notWatchingAlone(
      facts({ first: { running: new Date(STARTED).toISOString(), read: "2026-11-13T04:10:00Z" } }),
    );
    expect(sentenceText(n?.cause ?? [])).toBe(
      "A change check read your accounts' recent events at 04:10 UTC; the rest is read when the full scan finishes.",
    );
  });

  it("keeps Not watching for a first scan that failed or stopped: no start, runs on record, no read", () => {
    const n = notWatchingAlone(facts({ first: undefined }));
    expect(n?.waiting).toBeUndefined();
    expect(sentenceText(n?.headline ?? [])).toContain("Warden is not watching: no scan has read every account.");
    expect(notRunningSection(false, n, SIGNED + 17 * MIN, null)).toContain("Not watching");
    expect(nowJson(n).key).toBe("not_watching.0.0.0.0.0");
  });

  it("draws the same calm band over a live snapshot that has no full read yet", async () => {
    const { DemoScenario } = await import("./__fixtures__/scenarios.js");
    const s = await new DemoScenario("quiet").snapshot();
    const quiet = { ...s, cases: [], now: { ...s.now, last_full_read_at: null } };
    const n = computeNow(quiet, facts({ at: Date.parse(quiet.at) }));
    expect(n.state).toBe("not_watching");
    expect(n.waiting).toBe("running");
    expect(sentenceText(n.headline)).toContain("Warden is starting");
  });
});

describe("a paging alarm Health names", () => {
  it("is named on Now in every state, never only inside the closed fold under an attack", async () => {
    const { DemoScenario } = await import("./__fixtures__/scenarios.js");
    const { stateSection } = await import("./pages/now.js");
    const START = Date.parse("2026-10-19T14:00:00Z");
    let wall = START;
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 40 * 1000;
    const s = await sc.snapshot();
    const at = Date.parse(s.at);
    const watch: WatchFacts = {
      at,
      tickMs: 24 * 3600_000,
      lastCompleteAt: s.now.last_full_read_at,
      alarms: [
        {
          name: "wardensec-defend-deadman",
          since: new Date(at - 20 * MIN).toISOString(),
          readAt: new Date(at - 10 * MIN).toISOString(),
          starting: false,
        },
      ],
    };
    const html = stateSection(s, at, watch);
    expect(html).toContain("state-under_attack");
    const line = html.indexOf("the paging alarm wardensec-defend-deadman was firing");
    expect(line).toBeGreaterThan(-1);
    const fold = html.indexOf('<details class="scope-more"');
    expect(fold === -1 || line < fold).toBe(true);
  });
});

describe("which Job is the first scan's", () => {
  it("counts only a Job that started at or before the run, and a Job with no start time is not read", () => {
    const at = (ms: number) => ({ startTime: new Date(ms).toISOString() });
    expect(jobRuns([at(STARTED - 30_000)], STARTED)).toBe(true);
    expect(jobRuns([at(STARTED + 2 * MIN)], STARTED)).toBe(true);
    // Inverted: a tick's Job that started after the scan is not the scan alive.
    expect(jobRuns([at(STARTED + 20 * MIN)], STARTED)).toBe(false);
    expect(jobRuns([{ startTime: null }], STARTED)).toBeNull();
    expect(jobRuns([], STARTED)).toBe(false);
  });

  it("names a change check that read, never one that failed", async () => {
    const hourly = (rows: { state: string; started: string }[]) => ({
      store: {
        state: { listRuns: () => Promise.resolve([marker(STARTED)]) },
        hourly: () => Promise.resolve({ history: { schema_version: 1, runs: rows }, board: null }),
      },
      kube: {
        cronJob: () => Promise.resolve(null),
        activeJobs: () => Promise.resolve([{ startTime: new Date(STARTED).toISOString() }]),
      },
      log: { debug: () => undefined },
    });
    const ok = { state: "PARTIAL", started: "2026-11-13T04:10:00Z" };
    const failed = { state: "FAILED", started: "2026-11-13T04:15:00Z" };
    expect((await readFirstScan(hourly([ok, failed]) as never, STARTED + 15 * MIN))?.read).toBe(ok.started);
    expect((await readFirstScan(hourly([failed]) as never, STARTED + 15 * MIN))?.read).toBeNull();
  });
});

describe("a license with days left but not valid", () => {
  it("asks for a look whatever the days left", () => {
    expect(licenseCheckStatus("invalid", 300)).toBe("attention");
    expect(licenseCheckStatus("revoked", 300)).toBe("attention");
    expect(licenseCheckStatus("expired", 300)).toBe("attention");
  });
});

it("distinguishes a failed listing from empty, active and finished scans", async () => {
  const now = STARTED + 5 * MIN;
  const since = new Date(STARTED).toISOString();
  let calls = 0;
  const deps = {
    store: {
      state: {
        listRuns: () => {
          calls++;
          return Promise.reject(new Error("Denied"));
        },
      },
    },
    log: { debug: () => undefined },
  } as never;
  expect(await firstScanStage(deps, now)).toEqual({
    kind: "failed",
    at: new Date(now).toISOString(),
    failure: "unavailable",
  });
  expect(await firstScanStage(deps, now, [])).toEqual({ kind: "before" });
  expect(await firstScanStage(deps, now, [marker(STARTED)])).toEqual({ kind: "running", since });
  expect(await firstScanStage(deps, now, [marker(STARTED, { manifest: true })])).toEqual({
    kind: "later",
    hasReceipt: true,
  });
  expect(calls).toBe(1);
});

describe("what has no verdict is not due yet only while the install is starting", () => {
  it("before any run, while the first scan runs, and never after a scan stopped", async () => {
    const deps = (runs: RunListing[], jobs: number) =>
      ({
        store: {
          state: { listRuns: () => Promise.resolve(runs) },
          hourly: () => Promise.resolve({ history: null, board: null }),
        },
        kube: {
          cronJob: () => Promise.resolve(null),
          activeJobs: () =>
            Promise.resolve(Array.from({ length: jobs }, () => ({ startTime: new Date(STARTED).toISOString() }))),
        },
        log: { debug: () => undefined },
      }) as never;
    expect(await firstScanPending(deps([], 0), STARTED + 5 * MIN)).toBe(true);
    expect(await firstScanPending(deps([marker(STARTED)], 1), STARTED + 15 * MIN)).toBe(true);
    // Inverted: the one run stopped (no Job), and a day later.
    expect(await firstScanPending(deps([marker(STARTED)], 0), STARTED + 15 * MIN)).toBe(false);
    expect(await firstScanPending(deps([marker(STARTED)], 1), STARTED + 25 * 60 * MIN)).toBe(false);
  });
});
