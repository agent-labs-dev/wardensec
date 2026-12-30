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
import { watchFacts } from "./now.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A fresh install's first hour, read through the console's own readers and routes: before its first full scan, while
// that scan runs (a start marker and an active Job, nothing finished or failed), and after it. Home and the menu say
// that Warden is starting while the scan runs. A scan that stopped is a red state, with a link to the reason.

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

/** Home as a person meets it: the title, Warden's one state with its sentence and link, and the menu's foot. */
function homeOf(html: string) {
  const line = /<p class="state-line"[\s\S]*?<\/p>/.exec(html)?.[0] ?? "";
  return {
    title: text(/<h1>([\s\S]*?)<\/h1>/.exec(html)?.[1] ?? "").trim(),
    state: /data-warden-state="([a-z-]+)"/.exec(line)?.[1],
    line: text(line).trim(),
    href: /<a[^>]* href="([^"]+)"/.exec(line)?.[1],
    foot: text(/data-rail-checks[^>]*>([\s\S]*?)<\/a>/.exec(html)?.[1] ?? "").trim(),
  };
}
const RUNNING = "Your first scan is running. Results come when it ends.";

async function startMarker(h: Awaited<ReturnType<typeof consoleOn>>, at: number): Promise<void> {
  await h.state.putRunStart({
    v: 1,
    run_id: runIdAt(at) as never,
    instance_id: h.deps.config.config.instance_id,
    started: new Date(at).toISOString(),
    trigger: "scheduled",
  });
}

describe("a fresh install's first hour on Home and in the menu", () => {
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
    const overdue = "The first full scan has not run. It was due today, 14:30 UTC.";
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home).toMatchObject({ state: "not-watching", foot: "Warden: not watching", href: "/runs" });
    expect(home.line).toContain(overdue);
    expect(JSON.parse((await h.get(ALICE, "/api/now")).body).key).not.toBe(before);
    expect(text((await h.get(ALICE, "/now/live")).body)).toContain(overdue);
  });

  it("+5 min, no scan yet: waits for the first scan, calmly", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 0);
    h.clock.now = new Date(h.clock.now.getTime() + 5 * MIN);
    const { body } = await h.get(ALICE, "/");
    expect(text(body)).toContain("Waiting for your first scan.");
    expect(homeOf(body)).toMatchObject({ state: "starting", foot: "Warden: starting" });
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
    const { body } = await h.get(ALICE, "/");
    const home = homeOf(body);
    const clock = new Date(started).toISOString().slice(11, 16);
    expect(home).toMatchObject({ title: RUNNING, state: "starting", foot: "Warden: starting", href: "/runs" });
    expect(home.line).toContain(`The first full scan began at ${clock} UTC.`);
    expect(body).not.toContain('role="alert"');
    expect(body).not.toContain("health-unknown");
    expect(JSON.parse((await h.get(ALICE, "/api/now")).body).key).toMatch(/^starting\.0\.0\.0\.0\.0\./);
    // The boundary: the cluster says no Job is active, so the scan stopped before it wrote anything.
    jobs = 0;
    const STOPPED = { state: "not-watching", foot: "Warden: not watching" };
    const stopped = homeOf((await h.get(ALICE, "/")).body);
    expect(stopped).toMatchObject(STOPPED);
    expect(stopped.line).toContain("The last full scan did not finish.");
    // And past the Job's deadline with a Job still reported, the marker is a run the cluster killed.
    jobs = 1;
    h.clock.now = new Date(started + 61 * MIN);
    expect(homeOf((await h.get(ALICE, "/")).body)).toMatchObject(STOPPED);
  });

  it("shows the first scan's observed start and due time on Overview", async () => {
    const estate = makeOfflineEstate();
    const start = estate.clock.now();
    const h = await consoleOn(estate, () => 1, start);
    await startMarker(h, start);
    h.clock.now = new Date(start + 6 * MIN);
    const authority = h.deps.authority;
    if (!authority) throw new Error("expected a schedule reader");
    const unavailable = text((await h.get(ALICE, "/overview")).body);
    expect(unavailable).toContain("the schedule of the signed record could not be read");
    expect(unavailable).not.toContain("After this scan, the next scheduled scan starts at");
    const { run, twoKeepers } = await import("../pages/__fixtures__/authority.js");
    const { L } = twoKeepers();
    authority.fold = () => Promise.resolve(run(L));
    const overview = text((await h.get(ALICE, "/overview")).body);
    const deadline = /The first full scan is due by [^.]+\./.exec(overview)?.[0];
    expect(deadline).toBeDefined();
    expect(unavailable).toContain(deadline);
    expect(unavailable).toContain(`running since ${new Date(start).toISOString().slice(11, 16)} UTC`);
    expect(overview).toContain(`running since ${new Date(start).toISOString().slice(11, 16)} UTC`);
    expect(overview).toContain("After this scan, the next scheduled scan starts at");
  });

  // Setup uses the administrator's session and the deploy role, never the role that Warden reads the account with. So an
  // alarm about that role is nobody's setup, whenever it began.
  it("says on Home that somebody used Warden's own access while setup ran", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    let jobs = 1;
    const h = await consoleOn(estate, () => jobs);
    const began = new Date(estate.clock.now() - 10 * MIN).toISOString();
    h.deps.installAlarms = () =>
      Promise.resolve({
        at: h.clock.now.toISOString(),
        alarms: [
          { name: "wardensec-unexpected-write", state: "ALARM" as const, since: began, pages: true, condition: null },
        ],
      });
    const RED = { state: "check-install", foot: "Warden: check the install", href: "/runbooks/SELF-revoke" };
    const look = async (when: string) => {
      const { body } = await h.get(ALICE, "/");
      const home = homeOf(body);
      expect(home, when).toMatchObject(RED);
      expect(home.line, when).toContain("own access was used for a change that neither Warden nor its setup makes");
      // One act, and no word on Health that setup did it.
      expect(/<p class="state-line"[\s\S]*?<\/p>/.exec(body)?.[0].match(/<a /g), when).toHaveLength(1);
      expect(text((await h.get(ALICE, "/install/reference/health")).body), when).not.toContain("Nothing is wrong");
      return home;
    };
    // The first full scan still runs.
    await startMarker(h, estate.clock.now());
    h.clock.now = new Date(estate.clock.now() + 5 * MIN);
    expect((await look("while the first scan runs")).title).toBe(RUNNING);
    // It has ended, after the alarm began.
    jobs = 0;
    await liveRun(estate, 1);
    h.clock.now = new Date(estate.clock.now() + 2 * MIN);
    await look("after the first scan");
  });

  it("+25 min and +1 h, the first full scan done: no start words, and no Not watching", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    const h = await consoleOn(estate, () => 0, estate.clock.now() - 120 * MIN);
    for (const after of [2 * MIN, 37 * MIN]) {
      h.clock.now = new Date(estate.clock.now() + after);
      const home = homeOf((await h.get(ALICE, "/")).body);
      expect(home.title, `+${after / MIN} min`).toMatch(/^No critical problems/);
      expect(["starting", "not-watching"], `+${after / MIN} min`).not.toContain(home.state);
    }
    delete h.deps.live;
    const finished = homeOf((await h.get(ALICE, "/")).body);
    expect(finished.title).toMatch(/^No critical problems/);
    expect(finished.line).not.toMatch(/has not run|starting/);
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
    const keys = new Set<string>();
    for (const hosting of ["eks", "ecs"]) {
      if (hosting === "ecs") {
        h.deps.config.hosting = "ecs";
        delete h.deps.kube;
      }
      for (const path of ["/runs", `/runs/${failed.run_id}`]) {
        const page = await h.get(ALICE, path);
        expect(page.status, path).toBe(200);
        const shown = text(page.body);
        expect(shown, path).toContain("The scanner could not validate the data it prepared for its rules.");
        expect(shown, path).toContain("Check the scanner logs for this run before retrying.");
        expect(shown, path).not.toContain("has not finished writing its run summary yet");
      }
      // Home and every other page say it, with a link to the run that holds the reason.
      for (const path of ["/", "/now/live"]) {
        const home = homeOf((await h.get(ALICE, path)).body);
        expect(home, path).toMatchObject({ state: "not-watching", href: `/runs/${failed.run_id}` });
        expect(home.line, path).toMatch(/^The last full scan did not finish \(today, \d\d:\d\d UTC\)\./);
        expect(home.title, path).toMatch(/^No critical problems in what Warden could read\./);
      }
      const cases = (await h.get(ALICE, "/cases")).body;
      expect(cases).toContain('data-warden-alert="not-watching"');
      expect(homeOf(cases).foot).toBe("Warden: not watching");
      const key = JSON.parse((await h.get(ALICE, "/api/now")).body).key;
      keys.add(key);
      expect((await h.get(ALICE, "/")).body).toContain(`data-now="${key}"`);
    }
    if (oldLive !== undefined) h.deps.live = oldLive;

    estate.clock.advance(24 * 60 * MIN);
    expect((await liveRun(estate, 3)).summary.exit_code).toBe(0);
    h.clock.now = new Date(estate.clock.now());
    expect(homeOf((await h.get(ALICE, "/")).body).line).not.toContain("did not finish");
    expect(keys).not.toContain(JSON.parse((await h.get(ALICE, "/api/now")).body).key);
    expect(text((await h.get(ALICE, "/runs")).body)).toContain(
      "The scanner could not validate the data it prepared for its rules.",
    );
  });

  it.each(["eks", "ecs"])("expires a missing result on %s, and Runs names a recorded cause", async (hosting) => {
    const estate = makeOfflineEstate();
    const h = await consoleOn(estate, () => 1);
    if (hosting === "ecs") {
      h.deps.config.hosting = "ecs";
      delete h.deps.kube;
    }
    const started = h.clock.now.getTime();
    await startMarker(h, started);
    h.clock.now = new Date(started + 59 * MIN);
    expect(homeOf((await h.get(ALICE, "/")).body)).toMatchObject({ title: RUNNING, state: "starting" });
    h.clock.now = new Date(started + 60 * MIN);
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home).toMatchObject({ state: "not-watching", href: "/runs" });
    expect(home.line).toContain("The last full scan did not finish.");
    for (const path of ["/runs", `/runs/${runIdAt(started)}`]) {
      const page = await h.get(ALICE, path);
      expect(text(page.body)).toMatch(/stopped before it wrote its run summary/i);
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
      for (const path of ["/runs", `/runs/${runId}`]) {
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
