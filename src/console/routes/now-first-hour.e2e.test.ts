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
// run's heartbeat. Home judges the watch from the console's own reads, so a ringing alarm changes no word there. Health
// names it, with when it was read, and a newer read replaces an older one. A real stop still says so on Home.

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

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");
const mainOf = (html: string) => text(html.slice(html.indexOf("<main"), html.indexOf("</main>")));
/** Warden's one state on Home, by its mark, and Home's own words. */
const homeOf = (html: string) => ({
  state: /data-warden-state="([a-z-]+)"/.exec(html)?.[1],
  words: mainOf(html),
});

async function nowKey(h: Awaited<ReturnType<typeof consoleOn>>["h"]): Promise<string> {
  return (JSON.parse((await h.get(ALICE, "/api/now")).body) as { key: string }).key;
}

describe("the first hour of a fresh install: Home judges the watch from its own reads", () => {
  it("says the same on Home while an alarm of Warden's own rings as when it is quiet, and lists it on Health", {
    timeout: 120_000,
  }, async () => {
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
    const rings = homeOf((await h.get(ALICE, "/")).body);
    expect(rings.words).not.toContain("No change check finished inside the alarm window");
    expect(mainOf((await h.get(ALICE, "/install")).body)).toContain("No change check finished inside the alarm window");
    state = "OK";
    expect(await nowKey(h)).toBe(alarmKey);
    expect(homeOf((await h.get(ALICE, "/")).body)).toEqual(rings);
  });

  it("a dead-man alarm in alarm since before the first full scan: Home stays calm, Health names it and does not fail", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    // In alarm ten minutes before the first full scan starts: the alarm was made with the hub, the scan came later.
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 20 * 60_000);
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("gaps");
    expect(home.words).not.toContain("wardensec-deadman");
    expect(mainOf((await h.get(ALICE, "/install")).body)).toMatch(
      /When Warden read it at .{0,60} , wardensec-deadman was in alarm \(since [^)]+\), from before this install's first full scan started\./,
    );
    expect(await nowKey(h)).not.toMatch(/^not_watching/);
    const health = await readers.health();
    expect(health?.full.verdict).not.toBe("failing");
    // Not yet answered, and said as not due yet: the alarm has not yet counted the first full scan.
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("unknown");
    expect(health?.unanswered?.find((u) => u.id === "alarms.pager")?.kind).toBe("not_due");
  });

  it("a newer read wins: the change check reads the alarm OK, and ten hours on Health passes it", {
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
    expect(homeOf((await h.get(ALICE, "/")).body).state).toBe("gaps");
    expect((await readers.health())?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("pass");
  });

  it("no change check in the ten hours after the first full scan: Home says that it is late, not that all is well", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    await liveRun(estate, 1);
    const { h } = await consoleOn(estate);
    const scanned = h.clock.now.getTime();
    h.clock.now = new Date(scanned + HOUR);
    expect(homeOf((await h.get(ALICE, "/")).body).state).toBe("gaps");
    h.clock.now = new Date(scanned + 10 * HOUR);
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("not-watching");
    expect(home.words).toContain("The next change check is late. None has finished yet.");
    // Health still tells the scan's read of the alarm as a read at its time, never as the present.
    expect(mainOf((await h.get(ALICE, "/install")).body)).toMatch(/When Warden read it at .{0,60} , wardensec-deadman/);
  });

  it("the same alarm still in alarm at the second full scan: Health fails on it, and Home does not change", {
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
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("gaps");
    expect(home.words).not.toContain("wardensec-deadman");
    const install = mainOf((await h.get(ALICE, "/install")).body);
    expect(install).toContain("An alarm of Warden's own was ringing when Warden last read them.");
    expect(install).toContain("wardensec-deadman In alarm since");
    expect(await nowKey(h)).not.toMatch(/^not_watching/);
  });

  it("names a paging alarm other than the dead-man by its AWS name, on Health and not on Home", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = alarmsIn({
      "wardensec-dns-long-qname": { state: "ALARM", since: new Date(estate.clock.now() + 5 * 60_000) },
    });
    await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(h.clock.now.getTime() + 20 * 60_000);
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("gaps");
    expect(home.words).not.toContain("wardensec-dns-long-qname");
    expect(mainOf((await h.get(ALICE, "/install")).body)).toContain("wardensec-dns-long-qname In alarm since");
    const health = await readers.health();
    expect(health?.paging?.map((a) => a.alarm)).toEqual(["dns_long_qname"]);
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
  });

  it("Defend's dead-man in alarm from after the first scan started: Health names it, and Home does not change", {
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
    expect((health?.paging ?? []).map((a) => a.alarm)).toEqual(["defend_deadman"]);
    expect(health?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("gaps");
    expect(home.words).not.toContain("wardensec-defend-deadman");
    expect(mainOf((await h.get(ALICE, "/install")).body)).toContain("wardensec-defend-deadman In alarm since");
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
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("gaps");
    expect(home.words).not.toMatch(/Defend|alarm/);
    const install = (await h.get(ALICE, "/install")).body;
    expect(mainOf(install)).not.toContain("An alarm of Warden's own was ringing");
    expect(mainOf(install)).toMatch(
      /Defend is still being set up: when Warden read it at [^,]+, \d\d:\d\d UTC, its alarm wardensec-defend-deadman was on \(since [^)]+\)\. It clears after Defend's first check\. Still on after [^,]+, \d\d:\d\d UTC, it counts as failing\./,
    );
    // Delivery still needs a Pager test while Defend waits for its first self-check.
    const tile = (label: string) =>
      new RegExp(`<a class="tile tile-(\\w+)"[^>]*><span class="tile-name">${label}</span>`).exec(install)?.[1];
    expect(tile("Delivery")).toBe("look");
    expect(tile("Defend")).toBe("due");
  });

  it("the same alarm with Defend not chosen fails Health, and still changes nothing on Home", {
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
    expect(homeOf((await h.get(ALICE, "/")).body).state).toBe("gaps");
    expect(mainOf((await h.get(ALICE, "/install")).body)).toContain("wardensec-defend-deadman In alarm since");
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
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("not-watching");
    expect(home.words).toMatch(/The next full scan is late\. The last one ended yesterday, \d\d:\d\d UTC\./);
  });

  it("no read at all on a fresh install: Home waits for the first scan and says nothing is read yet", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    estate.deadman = deadmanIn("ALARM", new Date(estate.clock.now() - 10 * 60_000));
    const { h } = await consoleOn(estate);
    const home = homeOf((await h.get(ALICE, "/")).body);
    expect(home.state).toBe("starting");
    expect(home.words).toContain("Warden has not read your accounts yet");
  });
});
