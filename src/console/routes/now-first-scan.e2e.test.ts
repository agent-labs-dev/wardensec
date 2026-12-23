import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { SILENCE_COUNTS_FROM } from "../../install/contract.js";
import { Facts } from "../../model/finding.js";
import { RunId } from "../../model/primitives.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import type { TrustedTime } from "../../time/trusted.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { liveSourceOf } from "../live-source.js";
import { consoleReaders } from "../readers.js";
import { dateTimeWords } from "../words/when.js";
import { watchFacts } from "./now.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A fresh install's first hour, read through the console's own readers and routes: before its first full scan, while
// that scan runs (a start marker and an active Job, nothing finished or failed), and after it. Now, the header and the
// rail say Warden is starting while the scan runs; a scan that stopped is Not watching.

const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});

const MIN = 60_000;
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

async function consoleOn(estate: ReturnType<typeof makeOfflineEstate>, jobs: () => number, hubStart?: number) {
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  h.clock.now = new Date(estate.clock.now());
  const readers = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(false),
    dashboard: () => h.deps.store.dashboard(),
    nowMs: () => h.clock.now.getTime(),
    awsTime: () => Promise.resolve(awsAt(h.clock.now.getTime())),
    witnessBound: () => Promise.resolve(false),
  });
  h.deps.health = readers.health;
  h.deps.healthDetail = readers.healthDetail;
  h.deps.live = liveSourceOf(h.state);
  h.deps.kube = {
    cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: false, lastScheduleTime: null }),
    activeJobs: () =>
      Promise.resolve(Array.from({ length: jobs() }, (_, i) => ({ name: `wardensec-${i}`, startTime: null }))),
  };
  if (hubStart !== undefined) {
    const shown = String(Math.floor(hubStart / 1000));
    h.deps.authority = {
      fold: () => Promise.reject(new Error("no ledger")),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      genesis: {
        founderEmail: "founder@example.com",
        hubAccountId: "111122223333",
        authorityBucket: "wardensec-authority-111122223333-abcdefgh-g01",
        generation: 1,
        release: {
          version: "v0.0.0-test",
          release_sha256: "a".repeat(64),
          kernel_sha256: "b".repeat(64),
          seq: 1,
          fold_rules: [],
        },
        params: [
          {
            stack: "hub",
            name: SILENCE_COUNTS_FROM,
            shown,
            value_sha256: createHash("sha256").update(shown).digest("hex"),
          },
        ],
        acceptedGaps: [],
      },
    };
  }
  return h;
}

const text = (html: string) =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ");

async function startMarker(h: Awaited<ReturnType<typeof consoleOn>>, at: number): Promise<void> {
  await h.state.putRunStart({
    v: 1,
    run_id: runIdAt(at) as never,
    instance_id: h.deps.config.config.instance_id,
    started: new Date(at).toISOString(),
    trigger: "scheduled",
  });
}

describe("a fresh install's first hour on Now, the header and the rail", () => {
  it("shows the deadline and updates when it passes", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 0, Date.parse("2026-11-19T12:49:00Z"));
    const due = Date.parse("2026-11-19T14:30:00Z");
    h.clock.now = new Date(due - 1);
    expect(text((await h.get(ALICE, "/")).body)).toContain("The first full scan is due by 19 Nov 2026, 14:30 UTC.");
    const before = JSON.parse((await h.get(ALICE, "/api/now")).body).key;

    h.clock.now = new Date(due);
    const overdue =
      "The first full scan was due by 19 Nov 2026, 14:30 UTC and no run was recorded, so open Runs to see what happened.";
    expect(text((await h.get(ALICE, "/")).body)).toContain(overdue);
    expect(JSON.parse((await h.get(ALICE, "/api/now")).body).key).not.toBe(before);
    expect(text((await h.get(ALICE, "/now/live")).body)).toContain(overdue);
  });

  it("+5 min, no scan yet: waits for the first scan, calmly", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 0);
    h.clock.now = new Date(h.clock.now.getTime() + 5 * MIN);
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).toContain("Waiting for the first scan");
    expect(page).not.toContain("Not watching");
    expect(page).not.toContain("Agent not running");
  });

  it("+15 min, the first full scan running: Warden is starting, since when, nothing failed", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    let jobs = 1;
    const h = await consoleOn(estate, () => jobs);
    const started = h.clock.now.getTime() + 2 * MIN;
    await startMarker(h, started);
    h.clock.now = new Date(started + 13 * MIN);
    const body = (await h.get(ALICE, "/")).body;
    const page = text(body);
    const clock = new Date(started).toISOString().slice(11, 16);
    expect(page).toContain(`Warden is starting: its first full scan has been running since ${clock} UTC, for 13 min.`);
    expect(page).toContain("Nothing has failed.");
    expect(page).not.toContain("Not watching");
    expect(page).not.toContain("is not watching");
    expect(page).not.toContain("none read every account");
    expect(page).not.toContain("Agent not running");
    expect(body).not.toContain('role="alert"');
    // The rail: its own short words, never a verdict that could not be read.
    expect(page).toContain(`First scan started at ${clock} UTC`);
    expect(page).toContain("First scan running");
    expect(body).not.toContain("health-unknown");
    expect(page).not.toContain("Health not read.");
    expect(JSON.parse((await h.get(ALICE, "/api/now")).body).key).toBe("starting.0.0.0.0.0");
    // The boundary: the cluster says no Job is active, so the scan stopped before it wrote anything. Not watching.
    jobs = 0;
    const stopped = text((await h.get(ALICE, "/")).body);
    expect(stopped).toContain("Not watching");
    expect(stopped).not.toContain("Warden is starting");
    // And past the Job's deadline with a Job still reported, the marker is a run the cluster killed.
    jobs = 1;
    h.clock.now = new Date(started + 61 * MIN);
    expect(text((await h.get(ALICE, "/")).body)).toContain("Not watching");
  });

  it("shows the first scan's observed start and due time on Overview", async () => {
    const estate = makeOfflineEstate();
    const start = estate.clock.now();
    const h = await consoleOn(estate, () => 1, start);
    await startMarker(h, start);
    h.clock.now = new Date(start + 6 * MIN);
    const home = text((await h.get(ALICE, "/")).body);
    const authority = h.deps.authority;
    if (!authority) throw new Error("expected a schedule reader");
    const unavailable = text((await h.get(ALICE, "/overview")).body);
    expect(unavailable).toContain("the ledger schedule could not be read");
    expect(unavailable).not.toContain("After this scan, the next scheduled scan starts at");
    const { run, twoKeepers } = await import("../pages/__fixtures__/authority.js");
    const { L } = twoKeepers();
    authority.fold = () => Promise.resolve(run(L));
    const overview = text((await h.get(ALICE, "/overview")).body);
    const deadline = /The first full scan is due by [^.]+\./.exec(home)?.[0];
    expect(deadline).toBeDefined();
    expect(overview).toContain(deadline);
    expect(unavailable).toContain(deadline);
    expect(unavailable).toContain(`running since ${new Date(start).toISOString().slice(11, 16)} UTC`);
    expect(overview).toContain(`running since ${new Date(start).toISOString().slice(11, 16)} UTC`);
    expect(overview).toContain("After this scan, the next scheduled scan starts at");
  });

  it("+25 min and +1 h, the first full scan done: no start words, and no Not watching", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    const h = await consoleOn(estate, () => 0, estate.clock.now() - 120 * MIN);
    for (const after of [2 * MIN, 37 * MIN]) {
      h.clock.now = new Date(estate.clock.now() + after);
      const page = text((await h.get(ALICE, "/")).body);
      expect(page, `+${after / MIN} min`).not.toContain("Warden is starting");
      expect(page, `+${after / MIN} min`).not.toContain("Not watching");
      expect(page, `+${after / MIN} min`).not.toContain("First scan running");
      expect(page).not.toContain("no run was recorded");
    }
    delete h.deps.live;
    const finished = text((await h.get(ALICE, "/")).body);
    expect(finished).toMatch(/Full scan finished 8 Sep 2026, \d{2}:\d{2} UTC/);
    expect(finished).not.toContain("no run was recorded");
  });

  it("shows a full scan that failed before its manifest on Home and Runs", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    const first = await liveRun(estate, 1);
    expect(first.summary.exit_code).toBe(0);
    estate.clock.advance(24 * 60 * MIN);
    const failed = await liveRun(estate, 2, {
      around: (stages) => ({
        ...stages,
        rules: () => {
          Facts.parse({ carried: "policy,defend" });
          return Promise.resolve({});
        },
      }),
    });
    expect(failed.summary).toMatchObject({ state: "FAILED", failed_step: "rules" });
    const h = await consoleOn(estate, () => 1);
    expect(await h.state.getManifest(failed.run_id)).toBeNull();
    expect(await h.state.getManifest(first.run_id)).not.toBeNull();
    expect(await h.state.getRunFailure(failed.run_id)).toMatchObject({
      step: "rules",
      reason: "invalid_rules_input",
    });
    // A change check can refresh the live read after the failed full scan.
    const oldLive = h.deps.live;
    const snapshot = await oldLive?.snapshot();
    expect(snapshot).toBeTruthy();
    if (!snapshot) throw new Error("expected the first scan's snapshot");
    estate.clock.advance(10 * MIN);
    h.clock.now = new Date(estate.clock.now());
    h.deps.live = {
      version: () => Promise.resolve("newer"),
      snapshot: () =>
        Promise.resolve({
          ...snapshot,
          version: `${runIdAt(estate.clock.now())}.0`,
          now: { ...snapshot.now, last_full_read_at: h.clock.now.toISOString() },
        }),
    };
    for (const hosting of ["eks", "ecs"]) {
      if (hosting === "ecs") {
        h.deps.config.hosting = "ecs";
        delete h.deps.kube;
      }
      for (const path of ["/", "/runs", `/runs/${failed.run_id}`, "/now/live"]) {
        const page = await h.get(ALICE, path);
        expect(page.status, path).toBe(200);
        const shown = text(page.body);
        expect(shown, path).toContain("The scanner could not validate the data it prepared for its rules.");
        expect(shown, path).toContain("Check the scanner logs for this run before retrying.");
        expect(shown, path).not.toContain("has not written its manifest yet");
      }
      const home = await h.get(ALICE, "/");
      expect(text(home.body)).toContain(
        `Showing the full scan from ${dateTimeWords(Date.parse(first.summary.started))}`,
      );
      const key = JSON.parse((await h.get(ALICE, "/api/now")).body).key;
      expect(key).toContain(failed.run_id);
      expect(home.body).toContain(`data-now="${key}"`);
    }
    if (oldLive !== undefined) h.deps.live = oldLive;

    estate.clock.advance(24 * 60 * MIN);
    expect((await liveRun(estate, 3)).summary.exit_code).toBe(0);
    h.clock.now = new Date(estate.clock.now());
    expect(text((await h.get(ALICE, "/")).body)).not.toContain("Full scan failed");
    expect(JSON.parse((await h.get(ALICE, "/api/now")).body).key).not.toContain(failed.run_id);
    expect(text((await h.get(ALICE, "/runs")).body)).toContain(
      "The scanner could not validate the data it prepared for its rules.",
    );
  });

  it.each(["eks", "ecs"])("expires a missing result on %s and names a recorded cause", async (hosting) => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 1);
    if (hosting === "ecs") {
      h.deps.config.hosting = "ecs";
      delete h.deps.kube;
    }
    const started = h.clock.now.getTime();
    await startMarker(h, started);
    h.clock.now = new Date(started + 59 * MIN);
    expect(text((await h.get(ALICE, "/")).body)).not.toContain("Full scan stopped");
    h.clock.now = new Date(started + 60 * MIN);
    expect(text((await h.get(ALICE, "/")).body)).toContain("The scan left no result and the cause is unknown.");
    for (const path of ["/runs", `/runs/${runIdAt(started)}`]) {
      const page = await h.get(ALICE, path);
      expect(text(page.body)).toMatch(/stopped before it wrote its manifest/i);
      expect(text(page.body)).not.toContain("not finished");
    }
    if (hosting === "eks") {
      const runId = RunId.parse(runIdAt(started));
      await h.state.putDied(
        {
          v: 1,
          run_id: runId,
          profile: "full",
          started: new Date(started).toISOString(),
          found_by: RunId.parse(runIdAt(h.clock.now.getTime())),
          cause: "oom_killed",
          job_found: true,
        },
        runIdAt(h.clock.now.getTime()),
      );
      for (const path of ["/", "/runs", `/runs/${runId}`]) {
        expect(text((await h.get(ALICE, path)).body)).toContain("The scanner ran out of memory.");
      }
    }
  });

  it("a run that wrote its board and failed is no start, whatever its marker and Job say", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 1);
    const started = h.clock.now.getTime() + 2 * MIN;
    await startMarker(h, started);
    h.clock.now = new Date(started + 13 * MIN);
    const ctx = { deps: h.deps, now: h.clock.now } as never;
    expect((await watchFacts(ctx, null, null)).first).toBeDefined();
    const failed = {
      ...dashboardInput(),
      run: { ...dashboardInput().run, run_id: runIdAt(started), state: "FAILED" },
      history: { schema_version: 1, runs: [] },
    };
    expect((await watchFacts(ctx, null, failed as never)).first).toBeUndefined();
  });

  it("a day-old install whose scans all stopped shows no data on Install, never Not due yet", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 0);
    await startMarker(h, h.clock.now.getTime() - 25 * 60 * MIN);
    const install = text((await h.get(ALICE, "/install")).body);
    expect(install).toContain("no data");
    expect(install).not.toContain("Not due yet");
  });
});
