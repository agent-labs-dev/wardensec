import { describe, expect, it, vi } from "vitest";
import { makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import { DeadlineExceeded, STEP_WALL_MS } from "../../run/budgets.js";
import { compositionOf, degrade } from "../../run/composition.js";
import type { RunStages } from "../../run/lifecycle.js";
import { TICK_PERIOD_MS } from "../../run/tick.js";
import type { TrustedTime } from "../../time/trusted.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { liveSourceOf } from "../live-source.js";
import { consoleReaders } from "../readers.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A day's change checks through the production stages, read by the console's own readers and routes. Whether Warden
// is watching changes is one rule, from what each hourly check's record says: one that made its reads and wrote its
// results counts, whatever step ran long; one that read nothing, or whose rules the run stopped waiting for, does not.
// Home's one state and Install say the same at one load. What a step did is told on Install and Runs, never on Home.

const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});

const MINUTE = 60_000;

async function consoleOn(estate: ReturnType<typeof makeOfflineEstate>) {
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
  return { h, readers };
}

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");

/** The one line the open health checks share; each check says below it whether it fails or needs a look. */
const ATTENTION = /\b\d+ health checks? needs? attention/;

type Around = (stages: RunStages) => RunStages;

/** The rules step returns, every rule evaluated, 0.8 s past its wall: today's hourly. */
const rulesLate =
  (estate: ReturnType<typeof makeOfflineEstate>): Around =>
  (stages) => ({
    ...stages,
    rules: async (ctx, a) => {
      const out = await stages.rules(ctx, a);
      estate.clock.advance(STEP_WALL_MS.rules + 848);
      return out;
    },
  });

/** The run stops waiting for the rules step before any rule is evaluated. */
const rulesCut =
  (estate: ReturnType<typeof makeOfflineEstate>): Around =>
  (stages) => ({
    ...stages,
    rules: () => {
      estate.clock.advance(STEP_WALL_MS.rules + 5_002);
      return Promise.reject(new DeadlineExceeded("rules", STEP_WALL_MS.rules));
    },
  });

/** The hourly check's read fails outright: it reads nothing and writes no findings. */
const readFails: Around = (stages) => ({
  ...stages,
  collect_aws: () => Promise.reject(new Error("trail read refused")),
});

/**
 * A full scan, an hourly check that reads complete half an hour later, and an hour after that the next hourly check,
 * wrapped as given. Returns the console and when the complete hourly check finished.
 */
async function day(newest: (estate: ReturnType<typeof makeOfflineEstate>) => Around) {
  const estate = makeOfflineEstate();
  await liveRun(estate, 1);
  estate.clock.advance(30 * MINUTE);
  const read = await liveRun(estate, 2, { profile: "log", again: true });
  expect(read.state).toBe("COMPLETE");
  const readAt = Date.parse(read.summary.finished);
  estate.clock.advance(60 * MINUTE);
  const last = await liveRun(estate, 3, { profile: "log", again: true, around: newest(estate) });
  const c = await consoleOn(estate);
  return { ...c, readAt, last };
}

async function pages(c: Awaited<ReturnType<typeof consoleOn>>, at: number) {
  c.h.clock.now = new Date(at);
  const home = (await c.h.get(ALICE, "/")).body;
  const install = (await c.h.get(ALICE, "/install")).body;
  const key = (JSON.parse((await c.h.get(ALICE, "/api/now")).body) as { key: string }).key;
  const health = await c.readers.health();
  return {
    // Warden's one state: its mark and its line on Home, and its words at the foot of the menu.
    state: /data-warden-state="([a-z-]+)"/.exec(home)?.[1],
    line: text(/<p class="state-line"[\s\S]*?<\/p>/.exec(home)?.[0] ?? ""),
    foot: text(/data-rail-checks[^>]*>([\s\S]*?)<\/a>/.exec(home)?.[1] ?? "").trim(),
    install,
    status: text(/<p class="verdict-headline">([\s\S]*?)<\/p>/.exec(install)?.[1] ?? ""),
    key,
    scanVerdict: health?.full.verdict,
    cadence: health?.full.checks.find((x) => x.id === "cadence.log")?.status,
  };
}

const LATE = { state: "not-watching", foot: "Warden: not watching" };

// The hourly verdict measures cadence. Install lists the checks that have no answer yet, and they change no state.
function checkUnanswered(p: Awaited<ReturnType<typeof pages>>, scan: "healthy" | "attention") {
  expect(p.scanVerdict).toBe(scan);
  expect(p.status).toMatch(ATTENTION);
  expect(p.install).toMatch(
    /<li class="need need-unknown" data-check="[^"]+"[^>]*><span class="need-status">Not checked/,
  );
  expect(p).toMatchObject({ state: "gaps", foot: "Warden: working, 2 gaps" });
}

const changeTile = (install: string) =>
  /<a class="tile tile-(\w+)"[^>]*><span class="tile-name">Change check<\/span>([\s\S]*?)<\/a>/.exec(install);

describe("whether Warden is watching changes, from each hourly check's own record", () => {
  it("an hourly check that read and ran its rules step past its wall is a read: Home and Install say so", {
    timeout: 180_000,
  }, async () => {
    const c = await day(rulesLate);
    expect(c.last.steps.find((s) => s.name === "rules")).toMatchObject({ outcome: "breached" });
    expect(c.last.steps.find((s) => s.name === "rules")?.error_code).toBeUndefined();
    // 91 minutes after the complete hourly check: only the late one can keep the watch.
    const p = await pages(c, c.readAt + 91 * MINUTE);
    expect(p.state).toBe("gaps");
    expect(p.line).not.toContain("rules step");
    expect(p.key).not.toMatch(/^not_watching/);
    // Install agrees at the same instant: the change check reads, and its tile says how long its rules step ran.
    expect(p.cadence).toBe("pass");
    expect(p.status).not.toContain("is failing");
    const tile = changeTile(p.install);
    expect(tile?.[1]).toBe("ok");
    expect(text(tile?.[2] ?? "")).toContain("its rules step ran longer than its budget (20.8 s of 20 s)");
    // Runs says on the check's own row how long its rules step ran.
    const runs = (await c.h.get(ALICE, "/runs")).body;
    const row = new RegExp(`<tr data-run="${c.last.run_id}">[\\s\\S]*?</tr>`).exec(runs)?.[0] ?? "";
    expect(text(row)).toContain("Its rules step ran longer than its budget (20.8 s of 20 s).");
  });

  it("an hourly check that read nothing is no read: Home says the next one is late and Install says the check fails", {
    timeout: 180_000,
  }, async () => {
    const c = await day(() => readFails);
    expect(c.last.state).toBe("FAILED");
    const late = await pages(c, c.readAt + 91 * MINUTE);
    expect(late).toMatchObject(LATE);
    // A run that failed before its record leaves none: the cause is the newest read's age, and only that.
    expect(late.line).toMatch(/The next change check is late\. The last one ended today, \d\d:\d\d UTC\. See why/);
    expect(late.key).toMatch(/^not_watching/);
    expect(late.cadence).toBe("fail");
    expect(late.status).toMatch(ATTENTION);
    expect(late.status).not.toMatch(/^ ?Watching/);
    expect(text(late.install)).toMatch(
      /No read of changes has ended since \d+ \w+ \d{4}, \d\d:\d\d UTC, over 90 minutes ago\./,
    );
    // Inverted: inside the late mark of the complete check, both say it reads on time.
    const inside = await pages(c, c.readAt + 89 * MINUTE);
    expect(inside.cadence).toBe("pass");
    checkUnanswered(inside, "healthy");
    // A minute past the mark, inside the health read's cache: Home judges at the instant Install's verdict was judged.
    await pages(c, c.readAt + 89.5 * MINUTE);
    const held = await pages(c, c.readAt + 90.5 * MINUTE);
    expect(held.cadence).toBe("pass");
    expect(held.state).toBe("gaps");
  });

  it("an hourly check whose rules the run stopped waiting for is no read, and Install names the rules step", {
    timeout: 180_000,
  }, async () => {
    const c = await day(rulesCut);
    expect(c.last.state).toBe("DEGRADED");
    const p = await pages(c, c.readAt + 91 * MINUTE);
    expect(p).toMatchObject(LATE);
    expect(text(p.install)).toMatch(
      /The change check of [^.]+ UTC did not make its reads: the run stopped waiting for its rules step at 25 s, past its 20 s budget, so its rules were not checked\./,
    );
    expect(p.cadence).toBe("fail");
    expect(p.status).toMatch(ATTENTION);
  });
});

/** The learn step's write fails after the rules: the run is DEGRADED with LEARN_FAILED, and its board is written. */
const learnFails: Around = (stages) => ({
  ...stages,
  learn: async (ctx, a) => {
    const out = await stages.learn(ctx, a);
    degrade(compositionOf(a), "DEGRADED", "LEARN_FAILED");
    return { ...out, state: "DEGRADED" };
  },
});

/** A fresh install: its first full scan, then eight minutes on its first hourly check, wrapped as given. */
async function firstHour(wrap: (estate: ReturnType<typeof makeOfflineEstate>) => Around) {
  const estate = makeOfflineEstate();
  const full = await liveRun(estate, 1);
  // A check of live events a tick started, five minutes in, as on every install.
  estate.clock.advance(5 * MINUTE);
  const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  const window = { from: mark - TICK_PERIOD_MS, to: mark };
  await liveRun(estate, 2, { profile: "log", tick: { mark, window, fresh: 1, last_triggered_mark: null } });
  estate.clock.advance(3 * MINUTE);
  const first = await liveRun(estate, 3, { profile: "log", again: true, around: wrap(estate) });
  const c = await consoleOn(estate);
  return { ...c, fullAt: Date.parse(full.summary.finished), first };
}

describe("the first hour: a full scan's read keeps the watch while the first hourly check finds its feet", () => {
  it("a first hourly check marked down after its reads, eight minutes in: cadence passes while other install checks remain unanswered", {
    timeout: 180_000,
  }, async () => {
    const c = await firstHour(() => learnFails);
    expect(c.first.state).toBe("DEGRADED");
    const p = await pages(c, Date.parse(c.first.summary.finished) + MINUTE);
    expect(p.cadence).toBe("pass");
    expect(p.status).not.toContain("is failing");
    expect(p.status).not.toContain("90 minutes");
    checkUnanswered(p, "healthy");
    // Inverted: with no read after it, its own read runs out at 90 minutes, and every surface says so.
    const late = await pages(c, Date.parse(c.first.summary.finished) + 91 * MINUTE);
    expect(late).toMatchObject(LATE);
    expect(late.cadence).toBe("fail");
  });

  it("a first hourly check whose rules the run stopped, eight minutes in: a Look on Install alongside the unanswered checks", {
    timeout: 180_000,
  }, async () => {
    const c = await firstHour(rulesCut);
    expect(c.first.state).toBe("DEGRADED");
    const p = await pages(c, Date.parse(c.first.summary.finished) + MINUTE);
    expect(text(p.install)).toMatch(
      /The change check of [^.]+ UTC did not make its reads: the run stopped waiting for its rules step at 25 s, past its 20 s budget, so its rules were not checked\. The newest read of changes is the full scan of [^.]+ UTC, ended [^.]+ UTC\./,
    );
    expect(p.cadence).toBe("attention");
    expect(p.status).toMatch(ATTENTION);
    expect(p.install).toMatch(/<li class="need need-look" data-check="alarms.pager"[^>]*>[\s\S]*?<a class="need-act"/);
    expect(text(p.install)).toMatch(/Look\s+The change check of /);
    expect(p.status).not.toContain("is failing");
    expect(p.status).not.toContain("90 minutes");
    checkUnanswered(p, "attention");
    // Inverted: 91 minutes after the full scan's read, nothing newer: late on Home, failing on Install.
    const late = await pages(c, c.fullAt + 91 * MINUTE);
    expect(late).toMatchObject(LATE);
    expect(late.cadence).toBe("fail");
    expect(late.status).toMatch(ATTENTION);
  });

  it("a first hourly check that failed before its record, eight minutes in: watching on the full scan's read", {
    timeout: 180_000,
  }, async () => {
    const c = await firstHour(() => readFails);
    expect(c.first.state).toBe("FAILED");
    const p = await pages(c, Date.parse(c.first.summary.finished) + MINUTE);
    expect(p.status).not.toContain("is failing");
    expect(p.status).not.toContain("90 minutes");
    checkUnanswered(p, "healthy");
    // Inverted: past the late mark of the tick's check and the full scan's read, nothing read since: late on Home,
    // failing on Install.
    const late = await pages(c, c.fullAt + 95 * MINUTE);
    expect(late).toMatchObject(LATE);
    expect(late.cadence).toBe("fail");
    expect(late.status).toMatch(ATTENTION);
  });
});
