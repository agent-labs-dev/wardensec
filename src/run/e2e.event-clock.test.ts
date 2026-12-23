import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { type LiveSnapshot, readSnapshot } from "../console/model/cases.js";
import { liveHead } from "../console/pages/now.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { createObsLogger } from "../log.js";
import { type AccountId, type IsoDateTime, type Region, type RunId, stateKeys } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { StateStore } from "../state/s3.js";
import { ESTATE_CONFIG_YAML, type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { laneReader } from "./lane-store.js";
import { laterEventAt, withCasesOf } from "./live-snapshot.js";
import { TICK_PERIOD_MS } from "./tick.js";
import { tickClock } from "./tick-build.js";
import { runTickWork, type TickWorkDeps } from "./tick-work.js";

// The header's "Last AWS event" clock over a fresh install's first hours: the full scan writes it, the five-minute tick
// moves it to the newest event the live-event reader kept, the hourly change check's merge never moves it back, and a
// reader that stops leaves it to grow old.

const log = createObsLogger({ level: "silent" });
const MIN = 60_000;
const TIMEOUT = 240_000;

const stamp = (ms: number) =>
  new Date(ms)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d{3}Z$/u, "Z");
const hourPath = (ms: number) => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/gu, "/");

// One drained object holding one write the reader kept.
function laneObject(at: number, n: number): Uint8Array {
  const id = n.toString(16).padStart(12, "0");
  const when = new Date(at).toISOString();
  const p = parseLaneMessage(
    JSON.stringify({
      version: "0",
      id: `a1b2c3d4-0000-4000-8000-${id}`,
      "detail-type": "AWS API Call via CloudTrail",
      source: "aws.ec2",
      account: HUB,
      time: when,
      region: HOME_REGION,
      resources: [],
      detail: {
        eventVersion: "1.09",
        eventID: `00000000-0000-4000-8000-${id}`,
        eventTime: when,
        eventName: "CreateTags",
        eventSource: "ec2.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        recipientAccountId: HUB,
        userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${HUB}:assumed-role/ops/alice` },
      },
    }),
    { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
  );
  if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
  return gzipSync(Buffer.from(`${objectLine(p.event, { queue: "lane", messageId: `m-${id}` })}\n`, "utf8"));
}

function stateOf(estate: Estate): StateStore {
  const config = loadConfig({
    paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
    env: {},
    needs: NEEDS_RUN,
  });
  return new StateStore({
    s3: estate.bucket.client,
    bucket: config.config.state.bucket,
    instance_id: config.config.instance_id,
    log,
  });
}

// The tick as the deployed one is wired for its lane read and its clock: the hub's state prefix for both.
function tick(estate: Estate, state: StateStore) {
  const now = estate.clock.now();
  const mark = Math.floor(now / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  const deps: TickWorkDeps = {
    clock: estate.clock,
    log,
    run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN" as RunId,
    hub: { account: HUB as AccountId, region: HOME_REGION as Region },
    lane: laneReader(state),
    scope: () => Promise.resolve({ regions_by_account: { [HUB]: [HOME_REGION as Region] }, clusters: [], held: null }),
    families: ["write_sample"],
    recon: false,
    eventContext: {
      keyed: keyedHasher(),
      handles: new HandleTable({ rng: seededRng(7) }),
      ipClass: IpClassifier.from([], [], [], [], []),
      orgAccounts: new Set([HUB]),
    },
    describe: () => Promise.resolve("found"),
    rules: () => ({ evaluated: 0, skipped: 0, unobserved: 0, findings: 0, errors: 0 }),
    lastEvent: tickClock(state, log),
  };
  return runTickWork(deps, {
    mark,
    window: { from: mark - TICK_PERIOD_MS, to: mark },
    in_process: false,
    signal: new AbortController().signal,
  });
}

function snapshot(estate: Estate): LiveSnapshot {
  const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!read.ok) throw new Error(`snapshot: ${read.path}`);
  return read.value;
}

describe("the header's last AWS event clock", () => {
  it(
    "follows the reader's newest event at each tick, never moves back at an hourly merge, and grows old when the reader stops",
    async () => {
      const estate = makeOfflineEstate();
      const state = stateOf(estate);
      await liveRun(estate, 1);
      const full = snapshot(estate).now.last_event_at;

      // The reader keeps a write two minutes before the tick: the header says two minutes.
      estate.clock.advance(20 * MIN);
      const kept = estate.clock.now() - 2 * MIN;
      const drained = kept + 30_000;
      estate.bucket.objects.set(
        `${state.prefix}/events/${hourPath(drained)}/${stamp(drained)}-0a0b0c0d-0000.ndjson.gz`,
        laneObject(kept, 0xc1),
      );
      const first = await tick(estate, state);
      expect(first.lane).toMatchObject({ events: 1, complete: true });
      const ticked = new Date(kept).toISOString();
      expect(snapshot(estate).now.last_event_at).toBe(ticked);
      expect(Date.parse(ticked)).toBeGreaterThan(Date.parse(full ?? ""));
      expect(liveHead(snapshot(estate), estate.clock.now())).toContain("Last AWS event");
      expect(liveHead(snapshot(estate), estate.clock.now())).toMatch(/>2 min ago</u);

      // The hourly change check reads Event history, which ends before the reader's newest event: its merge keeps the
      // later clock.
      estate.clock.advance(10 * MIN);
      const hourly = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(hourly.state).not.toBe("FAILED");
      const merged = snapshot(estate);
      expect(merged.version.startsWith(hourly.run_id)).toBe(true);
      expect(merged.now.last_event_at).toBe(ticked);

      // The merge itself, both ways round: the later of the two values whichever side holds it.
      const older = { ...merged, now: { ...merged.now, last_event_at: full } };
      expect(withCasesOf(merged, older).now.last_event_at).toBe(ticked);
      expect(withCasesOf(older, merged).now.last_event_at).toBe(ticked);

      // The reader stops: an hour of ticks finds nothing new, and the header's age grows with the hour.
      for (let i = 0; i < 12; i += 1) {
        estate.clock.advance(TICK_PERIOD_MS);
        const quiet = await tick(estate, state);
        expect(quiet.lane).toMatchObject({ complete: true });
      }
      expect(snapshot(estate).now.last_event_at).toBe(ticked);
      const head = liveHead(snapshot(estate), estate.clock.now());
      expect(head).toContain('class="beat quiet"');
      expect(head).toMatch(/>1 h \d+ min ago</u);

      // The next daily full scan reads Event history, older than what the reader kept: it keeps the later clock too.
      const daily = await liveRun(estate, 3, { again: true });
      expect(daily.state).not.toBe("FAILED");
      expect(snapshot(estate).version.startsWith(daily.run_id)).toBe(true);
      expect(snapshot(estate).now.last_event_at).toBe(ticked);
    },
    TIMEOUT,
  );
});

describe("the later of two clocks", () => {
  const NOW = Date.parse("2026-10-20T09:00:00Z");
  const at = (min: number) => new Date(NOW + min * MIN).toISOString() as IsoDateTime;

  it("is the later value whichever side holds it, and either when the other is none", () => {
    expect(laterEventAt(at(-30), at(-2), NOW)).toBe(at(-2));
    expect(laterEventAt(at(-2), at(-30), NOW)).toBe(at(-2));
    expect(laterEventAt(null, at(-30), NOW)).toBe(at(-30));
    expect(laterEventAt(at(-30), null, NOW)).toBe(at(-30));
    expect(laterEventAt(null, null, NOW)).toBeNull();
  });

  it("never keeps a time past the writer's clock and its skew: such a clock would never age", () => {
    expect(laterEventAt(at(-30), at(4), NOW)).toBe(at(4));
    expect(laterEventAt(at(-30), at(60), NOW)).toBe(at(-30));
    expect(laterEventAt(at(60), at(-30), NOW)).toBe(at(-30));
  });
});
