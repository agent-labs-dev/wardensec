import { describe, expect, it } from "vitest";
import { ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import type { Case, LiveSnapshot } from "../model/cases.js";

// Cases and a case page keep the console's one clock: the time of the request, as Now does, never the time the live
// record was written. A case's "updated" is when the case last changed, not when a check last touched it.

const MIN = 60_000;

async function stale(minutes = 25, intervalS?: number) {
  const h = await consoleHarness();
  let wall = h.clock.now.getTime();
  const sc = new DemoScenario("suspected", { wall: () => wall });
  wall = sc.clock.start + 40_000;
  const s = structuredClone(await sc.snapshot()) as LiveSnapshot;
  // Written 25 minutes before the request; a check touched the case just before writing it.
  const now = Date.parse(s.at) + minutes * MIN;
  h.clock.now = new Date(now);
  const c = s.cases[0] as Case;
  c.updated_at = s.at;
  c.timeline = c.timeline.filter((t) => Date.parse(t.at) <= Date.parse(s.at) - 10 * MIN);
  const last = c.timeline.reduce((m, t) => (t.at > m ? t.at : m), c.opened_at);
  h.deps.live = { version: () => Promise.resolve(s.version), snapshot: () => Promise.resolve(s) };
  if (intervalS !== undefined) {
    // The install's own scan cadence, as its signed policy holds it.
    const fold = h.deps.authority?.fold;
    h.deps.authority = {
      ...(h.deps.authority as NonNullable<typeof h.deps.authority>),
      fold: async () => {
        const st = fold === undefined ? ({ policy: {} } as never) : await fold();
        return { ...st, policy: { ...st.policy, "scan.interval_seconds": intervalS } };
      },
    };
  }
  return { h, s, c, now, last };
}

const clock = (ms: number) => `${new Date(ms).toISOString().slice(11, 19)} UTC`;
// The clock that runs on the page: hours and minutes, as in the header.
const running = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;

describe("the clock on Cases and a case page", () => {
  it("is the request's time, and the last event is counted from it", async () => {
    const { h, s, c, now } = await stale();
    for (const path of ["/cases", `/c/${c.case_id}`]) {
      const body = (await h.get(ALICE, path)).body;
      expect(body, path).toContain(`data-now="${new Date(now).toISOString()}"`);
      expect(body, path).toContain(`data-live-clock>${running(now)}`);
      expect(body, path).not.toContain(`data-live-clock>${running(Date.parse(s.at))}`);
    }
  });

  it("says a case was updated when it last changed, not when a check last touched it", async () => {
    const { h, now, last } = await stale();
    const body = (await h.get(ALICE, "/cases")).body;
    const mins = Math.floor((now - Date.parse(last)) / MIN);
    expect(body).toMatch(new RegExp(`updated <[^>]*>${mins} min`));
    expect(body).not.toMatch(/updated <[^>]*>25 min/);
  });
});

describe("a live record older than the change-check interval", () => {
  it("says when it was read beside the clock, with no live dot, and /live.json does not answer live", async () => {
    const { h, s, c, now } = await stale(90);
    for (const path of ["/cases", `/c/${c.case_id}`]) {
      const body = (await h.get(ALICE, path)).body;
      if (path === "/cases") {
        expect(body, path).toContain(`Case record read ${clock(Date.parse(s.at))} (1 h ago)`);
        expect(body, path).not.toContain('class="record-read"');
      } else {
        expect(body, path).toContain(`record read ${clock(Date.parse(s.at)).slice(0, 5)} UTC, 1 h ago`);
      }
      expect(body, path).not.toContain('class="live-dot"');
      expect(body, path).toContain(`data-live-clock>${running(now)}`);
    }
    const live = JSON.parse((await h.get(ALICE, "/live.json")).body) as { live: boolean };
    expect(live.live).toBe(false);
  });

  it("within the interval, keeps its live dot and says nothing of the record's age", async () => {
    const { h, c } = await stale(10);
    for (const path of ["/cases", `/c/${c.case_id}`]) {
      const body = (await h.get(ALICE, path)).body;
      expect(body, path).toContain('class="live-dot"');
      expect(body, path).not.toContain("record read");
    }
    expect((JSON.parse((await h.get(ALICE, "/live.json")).body) as { live: boolean }).live).toBe(true);
  });
});

describe("when a live record counts as stale", () => {
  const stale$ = async (minutes: number, intervalS?: number) => {
    const { h } = await stale(minutes, intervalS);
    return (JSON.parse((await h.get(ALICE, "/live.json")).body) as { live: boolean }).live === false;
  };

  it("is after 15 minutes at the defaults", async () => {
    expect(await stale$(14)).toBe(false);
    expect(await stale$(16)).toBe(true);
  });

  it("does not move under a two-hour full-scan cadence", async () => {
    expect(await stale$(14, 7200)).toBe(false);
    expect(await stale$(16, 7200)).toBe(true);
  });
});

it("puts the dated stale verdict before the heading on every request", async () => {
  const { h } = await stale(25);
  for (let i = 0; i < 3; i++) {
    const body = (await h.get(ALICE, "/cases")).body;
    const stale = body.indexOf("<strong>Stale</strong> · Case record");
    expect(stale).toBeGreaterThan(0);
    expect(stale).toBeLessThan(body.indexOf("<h1>Cases</h1>"));
    expect(body.slice(stale, stale + 130)).toContain("25 min ago");
  }
});

it("dates the live-event cycle separately from the stale case record, and says a stall", async () => {
  const cycle = (ended: number) => {
    const start = ended - 30_000;
    const id = `${new Date(start).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z-00000000`;
    return serialiseReceipt(new ReceiptTally(id, start).finish(ended, { receive: 0, persist: 0, delete: 0, fetch: 0 }));
  };
  const { h, now } = await stale(40);
  h.deps.config.installedScanner = true;
  h.deps.laneHealth = async () => ({ now_ms: now, latency: [], receipts: [cycle(now - 60_000)] });
  const healthy = (await h.get(ALICE, "/cases")).body;
  expect(healthy).toContain("<strong>Stale</strong>");
  expect(healthy).toContain("Last cycle");
  expect(healthy).not.toContain("<span>Live</span>");
  h.deps.laneHealth = async () => ({ now_ms: now, latency: [], receipts: [cycle(now - 20 * MIN)] });
  const stalled = (await h.get(ALICE, "/cases")).body;
  expect(stalled).toContain("<strong>Stale</strong>");
  expect(stalled).toContain("Live events stalled since");
  expect(stalled).not.toContain("<span>Live</span>");
});
