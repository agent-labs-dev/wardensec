import { describe, expect, it, vi } from "vitest";
import { makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import type { TrustedTime } from "../../time/trusted.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { liveSourceOf } from "../live-source.js";
import { consoleReaders } from "../readers.js";
import { ConsoleStore } from "../store.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The health verdict is the newest full scan's telemetry, which the run writes before its manifest and its board. The
// console reads it through its deployed short caches: a page served while the scan ran must not keep that read past the
// scan's end, and a later scan's verdict replaces the older one on the first page that shows the later board.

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
const pill = (html: string) =>
  text(/<a class="pill health[^>]*data-rail-checks[^>]*>[\s\S]*?<\/a>/.exec(html)?.[0] ?? "").trim();

const newestRun = (d: { readonly runs: readonly unknown[] } | null) =>
  (d?.runs[0] as { run_id?: string } | undefined)?.run_id;

async function consoleOn(estate: ReturnType<typeof makeOfflineEstate>) {
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  h.clock.now = new Date(estate.clock.now());
  // The deployed store's minute for the board.
  h.deps.store = new ConsoleStore(h.state, h.deps.config, () => h.clock.now);
  // The deployed caches: no window is given, so the readers keep what they read as the deployed console does.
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

describe("the first health verdict, read through the console's deployed caches", () => {
  it("shows on the first page after the first full scan ends, though a page read the health while it ran", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    const { h } = await consoleOn(estate);
    // A page ten seconds before the scan ends (it runs two minutes on the estate's clock): no full scan has a record yet.
    h.clock.now = new Date(estate.clock.now() + 110_000);
    await h.get(ALICE, "/install");
    await liveRun(estate, 1);
    h.clock.now = new Date(estate.clock.now() + 20_000);
    const html = (await h.get(ALICE, "/install")).body;
    const page = text(html);
    expect(page).not.toContain("Warden cannot tell yet whether it is watching");
    expect(page).not.toContain("No full scan has finished");
    expect(page).not.toContain("no data no data");
    // The menu's foot knows the state, and it is not the one of a record that did not load.
    for (const body of [html, (await h.get(ALICE, "/")).body]) {
      expect(pill(body)).toMatch(/^Warden: /);
      expect(pill(body)).not.toContain("state unknown");
    }
  });

  it("a later full scan's verdict replaces the older one with the later board", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    const first = await liveRun(estate, 1);
    const { h, readers } = await consoleOn(estate);
    h.clock.now = new Date(estate.clock.now() + 20_000);
    await h.get(ALICE, "/");
    expect(newestRun(await readers.healthDetail())).toBe(first.run_id);
    estate.clock.advance(6 * 3_600_000);
    // A page ten seconds before the second scan ends holds the first scan's verdict.
    h.clock.now = new Date(estate.clock.now() + 110_000);
    await h.get(ALICE, "/");
    const second = await liveRun(estate, 2, { again: true });
    // The first load after it, inside the store's minute, reads the second scan's board, and the verdict follows.
    h.clock.now = new Date(estate.clock.now() + 20_000);
    await h.get(ALICE, "/");
    expect((await h.deps.store.dashboard())?.run.run_id).toBe(second.run_id);
    expect(newestRun(await readers.healthDetail())).toBe(second.run_id);
    expect((await readers.health())?.full.slots.full_ago_s ?? Number.POSITIVE_INFINITY).toBeLessThan(120);
  });

  it("keeps saying it cannot tell when the scan that ended left no verdict", { timeout: 120_000 }, async () => {
    const estate = makeOfflineEstate();
    const { h } = await consoleOn(estate);
    h.clock.now = new Date(estate.clock.now() + 110_000);
    await h.get(ALICE, "/install");
    const scan = await liveRun(estate, 1);
    for (const k of [...estate.bucket.objects.keys()])
      if (k.endsWith(".telemetry.json.gz")) estate.bucket.objects.delete(k);
    h.clock.now = new Date(estate.clock.now() + 20_000);
    const html = (await h.get(ALICE, "/install")).body;
    expect(text(html)).toContain(`Health result unavailable. The scan telemetry for run ${scan.run_id}`);
    expect(text(html)).toContain("is missing when the console checked");
    expect(text(html)).toContain("wardensec-verdict-read-failed");
    expect(pill(html)).toContain("Warden: state unknown");
  });
});
