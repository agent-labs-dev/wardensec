import { describe, expect, it, vi } from "vitest";
import { statePrefix } from "../../model/manifest.js";
import { healthyDeadmanReads, makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import type { DeadmanReads } from "../../selfcheck/deadman.js";
import type { TrustedTime } from "../../time/trusted.js";
import { probeKey } from "../../verifier/tick.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { defendReport, stateReports } from "../defend-first-due.js";
import { liveSourceOf } from "../live-source.js";
import { consoleReaders } from "../readers.js";
import { footWords } from "../words/verdict.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Defend's dead-man alarm counts the verifier's healthy ticks with missing data breaching, so it is in alarm from its
// stack's creation until the first sweep. A run that read it in alarm before Defend's first report read the set-up,
// not a stop, whenever the console reads it; one that read it in alarm after the report read a real alarm.

const MIN = 60_000;
const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});
const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");
/** What Health lists for the paging alarms: the status word of each row. */
const pagerRows = (html: string) =>
  [
    ...html.matchAll(
      /<li class="need [^"]*" data-check="alarms\.pager"[^>]*><span class="need-status">([^<]*)<\/span>/g,
    ),
  ].map((m) => m[1]);
/** Warden's one state in the menu, the same words on every page. */
const foot = (html: string) => /data-rail-checks[^>]*>([^<]*)/.exec(html)?.[1];
const tile = (html: string, name: string) =>
  text(
    new RegExp(`<a class="tile[^"]*"[^>]*><span class="tile-name">${name}</span>[\\s\\S]*?</a>`).exec(html)?.[0] ?? "",
  );

function defendDeadmanIn(since: number): DeadmanReads {
  const healthy = healthyDeadmanReads();
  return {
    ...healthy,
    describeAlarms: async (input) => {
      const read = (await healthy.describeAlarms(input)) as { MetricAlarms?: object[] };
      const name = "wardensec-defend-deadman";
      const own = input.alarmNames.includes(name)
        ? [{ AlarmName: name, StateValue: "ALARM", StateUpdatedTimestamp: new Date(since) }]
        : [];
      return { MetricAlarms: [...(read.MetricAlarms ?? []), ...own] };
    },
  };
}

/**
 * A second full scan reads Defend's dead-man alarm in alarm since `sinceMs` from its start; the verifier's first probe
 * is written `probeMs` from that start. The scan reads the alarm inside its own two minutes.
 */
async function world(sinceMs: number, probeMs: number) {
  const estate = makeOfflineEstate();
  await liveRun(estate, 1);
  estate.clock.advance(60 * MIN);
  const start = estate.clock.now();
  const on = start - 40 * MIN;
  estate.deadman = defendDeadmanIn(start + sinceMs);
  await liveRun(estate, 2, { again: true });
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  const key = `${statePrefix(h.state.scope)}/${probeKey(start + probeMs)}`;
  estate.bucket.objects.set(key, Buffer.from("{}"));
  estate.bucket.lastModified.set(key, start + probeMs);
  h.clock.now = new Date(Math.max(estate.clock.now(), start + probeMs) + 2 * MIN);
  const fold = { defend: { on: { since_ms: on } } } as never;
  const readers = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(true),
    defendReport: () => defendReport(fold, stateReports(h.state), h.clock.now.getTime()),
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

const SAID = "from before Defend's first check at";

async function settling(w: Awaited<ReturnType<typeof world>>) {
  const v = await w.readers.health();
  expect(v?.full.verdict).not.toBe("failing");
  expect(v?.full.checks.find((c) => c.id === "alarms.pager")?.status).not.toBe("fail");
  const html = (await w.h.get(ALICE, "/install")).body;
  expect(pagerRows(html)).toEqual(["Look", "Not due yet"]);
  expect(tile(html, "Delivery")).toBe(" Delivery Look ");
  expect(html).toContain(`<time datetime="${v?.full.as_of}">Health evaluation · just now</time></span>`);
  expect(html.indexOf(`<time datetime="${v?.full.as_of}">Health evaluation · just now</time>`)).toBeLessThan(
    html.indexOf('<section class="tile-row"'),
  );
  expect(html.match(/data-delivery="test_needed"/g)).toHaveLength(1);
  expect(text(html).match(/Pager test needed/g)).toHaveLength(1);
  expect(text(html)).not.toContain("Defend's verifier has gone quiet");
  expect(text(html)).toContain(SAID);
  // A Defend that is still being set up is no fault: Home names no alarm, and its state is not red. Its one gap is a
  // check of access keys.
  const home = (await w.h.get(ALICE, "/")).body;
  expect(home).toContain('data-warden-state="gaps"');
  expect(text(home)).not.toContain("wardensec-defend-deadman");
  for (const page of [home, html]) expect(foot(page)).toBe(footWords("gaps", 2));
}

async function failing(w: Awaited<ReturnType<typeof world>>) {
  expect((await w.readers.health())?.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
  const html = (await w.h.get(ALICE, "/install")).body;
  expect(pagerRows(html)).toEqual(["Failing", "Look"]);
  expect(tile(html, "Delivery")).toBe(" Delivery Failing ");
  expect(text(html)).toContain("wardensec-defend-deadman was firing");
  expect(text(html)).not.toContain(SAID);
}

describe("Defend's dead-man alarm in alarm since before Defend's first report", () => {
  it("is settling when read before the report: no page says Failing", { timeout: 120_000 }, async () => {
    await settling(await world(-10 * MIN, 5 * MIN));
  });

  it("is settling when read minutes after the report, while CloudWatch counts it", { timeout: 120_000 }, async () => {
    await settling(await world(-10 * MIN, -1 * MIN));
  });

  it("is firing when read past the report and its settle time: Defend never got healthy", {
    timeout: 120_000,
  }, async () => {
    await failing(await world(-30 * MIN, -20 * MIN));
  });
});

describe("Defend's dead-man alarm in alarm since after Defend's first report", () => {
  it("is firing at once: the verifier reported and went silent", { timeout: 120_000 }, async () => {
    await failing(await world(-1 * MIN, -5 * MIN));
  });
});
