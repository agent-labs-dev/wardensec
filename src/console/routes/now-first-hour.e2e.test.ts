import { describe, expect, it, vi } from "vitest";
import { RUN_LATE_GRACE_S } from "../../plane/constants.js";
import { healthyDeadmanReads, makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import type { DeadmanReads } from "../../selfcheck/deadman.js";
import type { TrustedTime } from "../../time/trusted.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { defendFirstDue } from "../defend-first-due.js";
import { liveSourceOf } from "../live-source.js";
import { consoleReaders } from "../readers.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The first hour of a fresh install, read through the production stages and the console's own readers and routes. The
// full-run dead-man alarm counts finished full runs per hour over 25 hours with missing data as breaching, so on a
// fresh install it is in alarm before the first full run has finished and stays there until CloudWatch counts that
// run's heartbeat. Now judges the watch from the console's own reads; the alarm is named as itself, with when it was
// read, never read as the watch stopping, and a newer read replaces an older one. A real stop still says Not watching.

const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});

const HOUR = 3600_000;

/** The estate's alarms, each named one in the given state since the given time; an alarm the estate lacks is added. */
function alarmsIn(states: Readonly<Record<string, { state: "ALARM" | "OK"; since: Date }>>): DeadmanReads {
  const healthy = healthyDeadmanReads();
  return {
    ...healthy,
    describeAlarms: async (input) => {
      const read = (await healthy.describeAlarms(input)) as { MetricAlarms?: { AlarmName?: string }[] };
      const rows: object[] = (read.MetricAlarms ?? []).map((a) => {
        const s = states[a.AlarmName ?? ""];
        return s === undefined ? a : { ...a, StateValue: s.state, StateUpdatedTimestamp: s.since };
      });
      const known = new Set((read.MetricAlarms ?? []).map((a) => a.AlarmName));
      for (const [name, s] of Object.entries(states)) {
        if (!known.has(name) && input.alarmNames.includes(name))
          rows.push({ AlarmName: name, StateValue: s.state, StateUpdatedTimestamp: s.since });
      }
      return { MetricAlarms: rows };
    },
  };
}

const deadmanIn = (state: "ALARM" | "OK", since: Date) => alarmsIn({ "wardensec-deadman": { state, since } });

/**
 * The console over the estate's bucket. `defendSince`: Defend on in the console's fold since then, by an applied enable,
 * with no verifier heartbeat yet; absent: Defend off.
 */
async function consoleOn(estate: ReturnType<typeof makeOfflineEstate>, defendSince?: number) {
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  h.clock.now = new Date(estate.clock.now());
  const fold = { defend: { on: { since_ms: defendSince ?? null } } } as never;
  const readers = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(defendSince !== undefined),
    defendFirstDue: () => defendFirstDue(fold, { reportedAt: async () => null }, h.clock.now.getTime()),
    dashboard: () => h.deps.store.dashboard(),
    nowMs: () => h.clock.now.getTime(),
    awsTime: () => Promise.resolve(awsAt(h.clock.now.getTime())),
    witnessBound: () => Promise.resolve(false),
  });
  h.deps.health = readers.health;
  h.deps.healthDetail = readers.healthDetail;
  // the live record the runs wrote, read as production reads it.
  h.deps.live = liveSourceOf(h.state);
  return { h, readers };
}

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

async function nowKey(h: Awaited<ReturnType<typeof consoleOn>>["h"]): Promise<string> {
  return (JSON.parse((await h.get(ALICE, "/api/now")).body) as { key: string }).key;
}

describe("the first hour of a fresh install: Now judges the watch from its own reads", () => {
  it("refreshes the alarm independently of the scan", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    const { h } = await consoleOn(estate);
    const at = h.clock.now.toISOString();
    let state: "ALARM" | "OK" = "ALARM";
    h.deps.installAlarms = async () => ({
      at,
      alarms: [
        {
          name: "wardensec-deadman-log",
          state,
          since: at,
          pages: true,
          condition: "No change check finished inside the alarm window",
        },
      ],
    });
    const alarmKey = await nowKey(h);
    expect(text((await h.get(ALICE, "/")).body)).toContain("No change check finished inside the alarm window");
    state = "OK";
    expect(await nowKey(h)).not.toBe(alarmKey);
    expect(text((await h.get(ALICE, "/")).body)).not.toContain("wardensec-deadman-log was in alarm");
  });

  it("a dead-man alarm in alarm since before the first full scan: watching, the alarm named as read, Health not failing", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    // In alarm ten minutes before the first full scan starts: the alarm was made with the hub, the scan came later.
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 20 * 60_000);
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).not.toContain("Not watching");
    expect(page).not.toContain("is not watching");
    expect(page).toMatch(
      /When Warden read it at \d\d:\d\d UTC, the dead-man alarm wardensec-deadman was in alarm \(since \d\d:\d\d UTC, from before this install(&#39;|')s first full scan started\)/,
    );
    expect(await nowKey(h)).not.toMatch(/^not_watching/);
    const health = await readers.health();
    expect(health?.full.verdict).not.toBe("failing");
    // Not yet answered, and said as not due yet: the alarm has not yet counted the first full scan.
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("unknown");
    expect(health?.unanswered?.find((u) => u.id === "alarms.pager")?.kind).toBe("not_due");
  });

  it("a newer read wins: the change check reads the alarm OK, and ten hours on Now names nothing and Health passes it", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    // CloudWatch has counted the first scan's heartbeat: the hourly change check reads the full scan's alarm OK.
    estate.deadman = deadmanIn("OK", new Date(estate.clock.now() - 5 * 60_000));
    await liveRun(estate, 2, { profile: "log", again: true });
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 10 * HOUR);
    // The change checks of those ten hours read it OK as well; the newest one is what the console holds.
    estate.clock.advance(10 * HOUR - 20 * 60_000);
    await liveRun(estate, 3, { profile: "log", again: true });
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).not.toContain("wardensec-deadman");
    expect(page).not.toContain("Not watching");
    expect((await readers.health())?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("pass");
  });

  it("no newer read: the full scan's read ten hours old is told as a read at its time, never as the present", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    await liveRun(estate, 1);
    const { h } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 10 * HOUR);
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).toContain("When Warden read it at");
    expect(page).toContain("the dead-man alarm wardensec-deadman was in alarm");
    expect(page).not.toContain("has been in alarm");
    expect(page).not.toContain("is firing");
  });

  it("the same alarm still in alarm at the second full scan: Health fails on it; no word on Now, rail included, says Not watching", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    await liveRun(estate, 1);
    estate.clock.advance(24 * HOUR);
    await liveRun(estate, 2, { again: true });
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 20 * 60_000);
    const health = await readers.health();
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
    expect(health?.full.verdict).toBe("failing");
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).not.toContain("Not watching");
    expect(page).not.toContain("is not watching");
    expect(page).toContain("the paging alarm wardensec-deadman was firing");
    // The rail says what failed: a check Warden runs on itself.
    expect(page).toContain("Failing");
    expect(page).toContain("A check Warden runs on itself is failing");
    expect(await nowKey(h)).not.toMatch(/^not_watching/);
  });

  it("names a paging alarm other than the dead-man by its AWS name, on Now and on Health", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = alarmsIn({
      "wardensec-dns-long-qname": { state: "ALARM", since: new Date(estate.clock.now() + 5 * 60_000) },
    });
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 20 * 60_000);
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).toContain("the paging alarm wardensec-dns-long-qname was firing");
    expect(page).not.toContain("Not watching");
    const health = await readers.health();
    expect(health?.paging?.map((a) => a.alarm)).toEqual(["dns_long_qname"]);
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
  });

  it("Defend's dead-man in alarm from after the first scan started: Now names what Health names, as itself", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = alarmsIn({
      "wardensec-defend-deadman": { state: "ALARM", since: new Date(estate.clock.now() + 5 * 60_000) },
    });
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 20 * 60_000);
    const health = await readers.health();
    const named = (health?.paging ?? []).map((a) => a.alarm);
    const page = text((await h.get(ALICE, "/")).body);
    expect(named).toEqual(["defend_deadman"]);
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
    expect(page).toContain("the paging alarm wardensec-defend-deadman was firing");
  });

  // Defend's dead-man alarm comes with Defend's own stack, which the guided Defend step creates after the first
  // signature, while the first full scan runs; that scan read the ledger before Defend came on. The alarm is in alarm
  // until Defend's first self-check reports, which it cannot before its stack stands.
  it("Defend on in the console's fold with its first self-check not due, its dead-man alarm in alarm: set up, not failing", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = alarmsIn({
      "wardensec-defend-deadman": { state: "ALARM", since: new Date(estate.clock.now() + 9 * 60_000) },
    });
    const on = estate.clock.now() + 3 * 60_000;
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate, on);
    h.clock.now = new Date(h.clock.now.getTime() + 17 * 60_000);
    const health = await readers.health();
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("unknown");
    expect(health?.full.verdict).not.toBe("failing");
    expect(health?.unanswered?.find((u) => u.id === "alarms.pager")?.kind).toBe("not_due");
    const page = text((await h.get(ALICE, "/")).body).replace(/&#39;/g, "'");
    expect(page).not.toContain("the paging alarm wardensec-defend-deadman was firing");
    expect(page).toMatch(
      /Defend is still being set up: when Warden read it at \d\d:\d\d UTC, its dead-man alarm wardensec-defend-deadman was in alarm \(since \d\d:\d\d UTC\), as it is until Defend's first self-check reports, due a minute after its stack stands; read still in alarm after \d\d:\d\d UTC, it counts as failing\./,
    );
    expect(page).not.toContain("A check Warden runs on itself is failing");
    const install = (await h.get(ALICE, "/install")).body;
    expect(text(install)).not.toContain("A paging alarm was firing");
    expect(text(install).replace(/&#39;/g, "'")).toContain("Defend is still being set up");
    // Delivery still needs a Pager test while Defend waits for its first self-check.
    const tile = (label: string) =>
      new RegExp(`<a class="tile tile-(\\w+)"[^>]*><span class="tile-name">${label}</span>`).exec(install)?.[1];
    expect(tile("Delivery")).toBe("look");
    expect(tile("Defend")).toBe("due");
  });

  it("the same alarm with Defend not chosen in the console's fold is firing, as before", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = alarmsIn({
      "wardensec-defend-deadman": { state: "ALARM", since: new Date(estate.clock.now() + 9 * 60_000) },
    });
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 17 * 60_000);
    expect((await readers.health())?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
    expect(text((await h.get(ALICE, "/")).body)).toContain("the paging alarm wardensec-defend-deadman was firing");
  });

  it("a full scan is late by the number Health fails it at: its interval and the late-run grace after it finished", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    const { h } = await consoleOn(estate);
    const board = await h.deps.store.dashboard();
    const finished = Date.parse(board?.run.finished ?? "");
    expect(Number.isFinite(finished)).toBe(true);
    const day = 24 * HOUR;
    h.clock.now = new Date(finished + day + RUN_LATE_GRACE_S * 1000 - 60_000);
    expect(await nowKey(h)).not.toMatch(/^not_watching/);
    h.clock.now = new Date(finished + day + RUN_LATE_GRACE_S * 1000 + 60_000);
    expect(await nowKey(h)).toMatch(/^not_watching/);
    h.clock.now = new Date(finished + 26 * HOUR);
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).toContain("Not watching");
    expect(page).toContain("Warden is not watching: last full read");
  });

  it("no read at all on a fresh install: Now waits for the first scan and says nothing is read yet", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    const { h } = await consoleOn(estate);
    const page = text((await h.get(ALICE, "/")).body);
    expect(page).toContain("Warden has not read your accounts yet");
    expect(page).not.toContain("is not watching:");
  });
});
