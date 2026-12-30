import { describe, expect, it, vi } from "vitest";
import { stateKeys } from "../../model/manifest.js";
import type { RunId } from "../../model/primitives.js";
import { healthyDeadmanReads, makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../../run/__fixtures__/live-runs.js";
import type { TrustedTime } from "../../time/trusted.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { isOwnHealth } from "../model/own-health.js";
import { utcWords } from "../pages/findings.js";
import { consoleReaders } from "../readers.js";
import { footWords, STATE_LINES } from "../words/verdict.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every run after the day's first full scan is an hourly (log profile) run, and the console reads the
// full scope alone: Runs said "1 run", Findings stayed on the first board, and Health never saw an hourly run's
// telemetry. Nothing here is hand-made: the offline estate runs through the production stages into one bucket, and the
// console reads that bucket with its production routes and readers.

const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});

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
  return { h, readers };
}

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
/** Warden's one state: the mark behind Home's line, and the words at the foot of the menu. */
const stateOf = (html: string) => ({
  home: /data-warden-state="([^"]+)"/.exec(html)?.[1],
  foot: /data-rail-checks[^>]*>([^<]*)/.exec(html)?.[1],
});
const LATE = STATE_LINES.change_late(null, false).lead;

describe("the console after the first run", () => {
  // The dead-man reads the hourly lane: a late hourly read makes Now say not watching while the full scan is on time.
  // Without reading the hourly runs, cadence.log passed silently and this check could not fail.
  it("a late hourly read makes Now say not watching, and a fresh one does not", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    estate.clock.advance(30 * 60_000);
    await liveRun(estate, 2, { profile: "log", again: true });
    const { h, readers } = await consoleOn(estate);
    const fresh = await h.get(ALICE, "/");
    expect(stateOf(fresh.body)).toEqual({ home: "gaps", foot: footWords("gaps", 2) });
    expect(text(fresh.body)).not.toContain(LATE);
    expect((await readers.health())?.full.verdict).not.toBe("failing");

    h.clock.now = new Date(h.clock.now.getTime() + 2 * 3600_000);
    const health = await readers.health();
    const full = health?.full.checks.find((c) => c.id === "cadence.full");
    const log = health?.full.checks.find((c) => c.id === "cadence.log");
    expect(full?.status).toBe("pass");
    expect(log?.status).toBe("fail");
    expect(health?.full.verdict).toBe("failing");
    const late = await h.get(ALICE, "/");
    expect(stateOf(late.body)).toEqual({ home: "not-watching", foot: footWords("not-watching") });
    expect(text(late.body)).toContain(LATE);
    const api = JSON.parse((await h.get(ALICE, "/api/now")).body) as { key: string };
    expect(api.key).toMatch(/^not_watching/);
  });

  it("a second full scan that ends PARTIAL is the newest on Runs, Findings, Now and Health", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    const first = await liveRun(estate, 1);
    estate.clock.advance(60 * 60_000);
    estate.scenario.iamDenied = true;
    const second = await liveRun(estate, 2, { again: true });
    expect(second.state).toBe("PARTIAL");
    expect(second.summary.exit_code).toBe(2);
    expect(second.run_id > first.run_id).toBe(true);
    const { h, readers } = await consoleOn(estate);

    const runs = await h.get(ALICE, "/runs");
    expect(text(runs.body)).toContain("2 full scans, newest first");
    expect(runs.body.indexOf(second.run_id)).toBeLessThan(runs.body.indexOf(first.run_id));

    const started = (await h.state.getDashboardRunInput(second.run_id as RunId))?.run.started ?? "";
    expect(started).not.toBe("");
    const findings = await h.get(ALICE, "/findings");
    expect(text(findings.body)).toContain(`full scan of ${utcWords(started)}`);
    const board = await h.deps.store.dashboard();
    expect(board?.run.run_id).toBe(second.run_id);

    const now = await h.get(ALICE, "/");
    expect(now.status).toBe(200);
    expect(stateOf(now.body)).toEqual({ home: "gaps", foot: expect.stringMatching(/^Warden: working, \d+ gaps?$/) });
    expect(text(now.body)).not.toContain(LATE);
    const api = JSON.parse((await h.get(ALICE, "/api/now")).body) as { key: string };
    expect(api.key).not.toMatch(/^not_watching/);

    // The dead-man reads the newest run: its newest full telemetry is the second run's.
    const detail = await readers.healthDetail();
    expect((detail?.runs[0] as { run_id?: string } | undefined)?.run_id).toBe(second.run_id);
    const health = await readers.health();
    expect(health?.full.checks.find((c) => c.id === "cadence.full")?.status).toBe("pass");
  });

  it("hourly reads after the full scan show on Runs, Findings and Health", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    const full = await liveRun(estate, 1);
    estate.clock.advance(30 * 60_000);
    // After the full scan the pager topic loses its subscriber: what the hourly reads find and the full list does not.
    estate.deadman = {
      ...healthyDeadmanReads(),
      listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [] }),
    };
    const hourly1 = await liveRun(estate, 2, { profile: "log", again: true });
    estate.clock.advance(60 * 60_000);
    const hourly2 = await liveRun(estate, 3, { profile: "log", again: true });
    // The hourly runs keep their records under their own prefix.
    expect(
      estate.bucket.objects.has(
        stateKeys.manifest({ instance_id: LIVE_INSTANCE, profile: "log" }, hourly2.run_id as RunId),
      ),
    ).toBe(true);
    expect(estate.bucket.objects.has(stateKeys.manifest(LIVE_INSTANCE, hourly2.run_id as RunId))).toBe(false);
    const { h, readers } = await consoleOn(estate);

    const runs = await h.get(ALICE, "/runs");
    const section = runs.body.slice(runs.body.indexOf('id="hourly"'));
    expect(runs.body).toContain('id="hourly"');
    expect(section.indexOf(hourly2.run_id)).toBeGreaterThan(-1);
    expect(section.indexOf(hourly2.run_id)).toBeLessThan(section.indexOf(hourly1.run_id));
    expect(text(runs.body)).toContain("1 full scan");
    expect(runs.body).toContain(full.run_id);

    const findings = await h.get(ALICE, "/findings");
    expect(findings.body).toContain("data-hourly");
    expect(text(findings.body)).toContain("Latest change check:");

    // Health reads the hourly run's own telemetry and manifest: the log cadence is measured, not "never run".
    const health = await readers.health();
    const log = health?.full.checks.find((c) => c.id === "cadence.log");
    expect(log?.status).toBe("pass");
    expect(log?.value).not.toBeNull();
    expect(log?.value).toBeLessThan(3600);

    const now = await h.get(ALICE, "/");
    // The change checks are fresh. Home is red for what they found, a pager topic that reaches nobody, and for no delay.
    expect(stateOf(now.body)).toEqual({ home: "alerts-reach-nobody", foot: footWords("alerts-reach-nobody") });
    expect(text(now.body)).toContain(STATE_LINES.alerts().lead);
    expect(text(now.body)).not.toContain(LATE);

    // What the hourly reads found that the full scan's list does not hold is listed on Findings and opens on /f/.
    const logBoard = (await h.state.withProfile("log").getDashboardCurrent())?.input;
    const fullBoard = await h.deps.store.dashboard();
    expect(logBoard?.run.run_id).toBe(hourly2.run_id);
    const only = (logBoard?.findings ?? []).filter((f) => !fullBoard?.findings.some((g) => g.fid === f.fid));
    expect(only.length).toBeGreaterThan(0);
    const found = findings.body.slice(findings.body.indexOf("data-hourly-found"));
    // Warden's own self codes are Install's, never listed among the estate's findings; each still opens on /f/.
    for (const f of only) {
      if (isOwnHealth(f)) expect(found).not.toContain(`href="/${f.fid}"`);
      else expect(found).toContain(`href="/${f.fid}"`);
    }
    const opened = await h.get(ALICE, `/${only[0]?.fid ?? ""}`);
    expect(opened.status).toBe(200);
    expect(opened.body).toContain(only[0]?.rule_id ?? "-");
    // An hourly row opens its own run page, read from the hourly prefix.
    expect(section).toContain(`href="/runs/${hourly2.run_id}"`);
    const page = await h.get(ALICE, `/runs/${hourly2.run_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(hourly2.run_id);
  });
});
