import { describe, expect, it } from "vitest";
import { cloudWatchClient } from "../awslite/svc/cloudwatch.js";
import { ReceiptTally, receiptKey, serialiseReceipt } from "../lane/receipt.js";
import { laneStalled } from "../selfcheck/lane.js";
import { Fake, jsonAnswer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import { lastReceiptEnd, olderReceiptKey, queueAges, readLaneHealth } from "./lane-health.js";
import { laneReader } from "./lane-store.js";

// The tick's feed for LANE_STALLED: the queues' ages from CloudWatch through the real client, and the newest lane
// receipt from the state bucket's keys, read as the lane wrote them.

const JSON10 = "application/x-amz-json-1.0";
const NOW = Date.parse("2026-10-20T09:00:00.000Z");
const HUB = "111122223333" as never;

function metrics(ages: { lane?: number[] | "partial"; priority?: number[] }, newestFirst = false, start = 1792000000) {
  const order = <T>(xs: T[]): T[] => (newestFirst ? [...xs].reverse() : xs);
  return new Fake(() =>
    jsonAnswer(
      {
        MetricDataResults: [
          {
            Id: "lane",
            Timestamps:
              ages.lane === "partial" || ages.lane === undefined ? [] : order(ages.lane.map((_, i) => start + i * 60)),
            Values: ages.lane === "partial" || ages.lane === undefined ? [] : order(ages.lane),
            StatusCode: ages.lane === "partial" ? "PartialData" : "Complete",
          },
          {
            Id: "priority",
            Timestamps: (ages.priority ?? []).map((_, i) => start + i * 60),
            Values: ages.priority ?? [],
            StatusCode: "Complete",
          },
        ],
      },
      200,
      JSON10,
    ),
  );
}
const cw = (fake: Fake) => cloudWatchClient(serviceOptions(fake.transport));

function receiptObject(startMs: number, endMs: number): { key: string; bytes: Uint8Array } {
  const id = `${new Date(startMs).toISOString().replace(/[-:]/g, "").slice(0, 15)}Z-0a1b2c3d`;
  const t = new ReceiptTally(id, startMs);
  return { key: receiptKey(id), bytes: Buffer.from(serialiseReceipt(t.finish(endMs))) };
}
function reader(objects: Record<string, Uint8Array>, failList = false) {
  return {
    list: (prefix: string) =>
      failList
        ? Promise.reject(new Error("x"))
        : Promise.resolve(Object.keys(objects).filter((k) => k.startsWith(prefix))),
    get: (key: string) => Promise.resolve(objects[key] as Uint8Array),
  };
}

describe("the lane's queue ages and last receipt", () => {
  it.each(["lane", "priority"] as const)(
    "dates the %s backlog from first service and still catches later peaks",
    async (queue) => {
      const first = NOW - 4 * 60_000;
      const latest = receiptObject(NOW - 60_000, NOW);
      const read = (ages: number[], start = first) =>
        readLaneHealth(
          {
            lane: reader({ [latest.key]: latest.bytes }),
            cloudwatch: cw(metrics({ [queue]: ages }, true, (first - 2 * 60_000) / 1000)),
          },
          NOW,
          start,
        );
      const drained = await read([0, 2900, 2969, 41, 7]);
      expect(drained.oldestAgeS[queue]).toBe(41);
      expect(drained.starting).not.toBe(true);
      const stalled = await read([0, 2900, 2969, 41, 970, 7]);
      expect(stalled.oldestAgeS[queue]).toBe(970);
      expect(stalled.starting).not.toBe(true);
      expect((await read([0, 2900, 2969])).starting).toBe(true);
      expect((await read([0, 2900, 2969], NOW - 16 * 60_000)).starting).not.toBe(true);
      expect((await read([0, 2900, 2969], NOW + 1)).starting).not.toBe(true);
    },
  );

  it("asks CloudWatch for the oldest message on both queues over the last quarter hour", async () => {
    const fake = metrics({ lane: [30, 90], priority: [] });
    const ages = await queueAges(cw(fake), NOW);
    expect(ages).toEqual({ lane: 90, priority: 0 });
    const body = fake.json() as {
      MetricDataQueries: {
        MetricStat: { Metric: { MetricName: string; Namespace: string; Dimensions: { Value: string }[] } };
      }[];
    };
    expect(
      body.MetricDataQueries.map((q) => [
        q.MetricStat.Metric.Namespace,
        q.MetricStat.Metric.MetricName,
        q.MetricStat.Metric.Dimensions[0]?.Value,
      ]),
    ).toEqual([
      ["AWS/SQS", "ApproximateAgeOfOldestMessage", "wardensec-lane"],
      ["AWS/SQS", "ApproximateAgeOfOldestMessage", "wardensec-lane-priority"],
    ]);
  });

  it("skips only a leading backlog the reader drained on starting, so a reader that is behind is not missed", async () => {
    // The first cycle after a start drained a queue whose oldest message had waited 929 s; every minute since, seconds.
    const drained = [929, 41, 3, 0, 2, 5, 1, 0, 4, 2, 0, 3, 1, 0, 2];
    for (const newestFirst of [false, true]) {
      const health = await readLaneHealth(
        { cloudwatch: cw(metrics({ lane: drained, priority: [] }, newestFirst)), lane: reader({}) },
        NOW,
      );
      expect(health.oldestAgeS).toEqual({ lane: 41, priority: 0 });
      expect(
        laneStalled({
          hub_account: HUB,
          home_region: "eu-west-1",
          now: NOW,
          oldestAgeS: health.oldestAgeS,
          lastReceiptEnded: NOW - 60_000,
        }).signals,
      ).toEqual([]);
    }
    // A reader that cannot keep up: the age grows past the bound and is still past it at the newest minute, the minute
    // it first passed, as soon as the quarter-hour maximum saw it.
    const behind = await queueAges(cw(metrics({ lane: [840, 870, 901], priority: [] }, true)), NOW);
    expect(behind).toEqual({ lane: 901, priority: 0 });
    expect(
      laneStalled({ hub_account: HUB, home_region: "eu-west-1", now: NOW, oldestAgeS: behind, lastReceiptEnded: NOW })
        .signals,
    ).toEqual([expect.objectContaining({ code: "LANE_STALLED", subject: "queue_backlog" })]);
  });

  it("sees a queue that passes the bound and drains again between scans, and a backlog that never drained", async () => {
    const stall = (oldestAgeS: { lane: number | null; priority: number | null }) =>
      laneStalled({ hub_account: HUB, home_region: "eu-west-1", now: NOW, oldestAgeS, lastReceiptEnded: NOW }).signals;
    // Past 15 minutes twice in the quarter hour, below it at the newest minute.
    for (const newestFirst of [false, true]) {
      const peaks = await queueAges(cw(metrics({ lane: [200, 950, 300, 960, 250], priority: [] }, newestFirst)), NOW);
      expect(peaks).toEqual({ lane: 960, priority: 0 });
      expect(stall(peaks)).toEqual([expect.objectContaining({ code: "LANE_STALLED", subject: "queue_backlog" })]);
    }
    // A start-up backlog drained, then a peak past the bound: the peak counts, the backlog does not.
    expect(await queueAges(cw(metrics({ lane: [1200, 980, 30, 905, 40], priority: [] })), NOW)).toEqual({
      lane: 905,
      priority: 0,
    });
    // Never below the bound: the newest.
    expect(await queueAges(cw(metrics({ lane: [1200, 950, 990], priority: [] })), NOW)).toEqual({
      lane: 990,
      priority: 0,
    });
  });

  it("does not call a series it did not read whole an age, and does not guess when CloudWatch refuses", async () => {
    expect(await queueAges(cw(metrics({ lane: "partial", priority: [4] })), NOW)).toEqual({ lane: null, priority: 4 });
    const refused = new Fake(() => jsonAnswer({ __type: "AccessDeniedException" }, 400, JSON10));
    expect(await queueAges(cw(refused), NOW)).toEqual({ lane: null, priority: null });
  });

  it("reads the newest receipt of this hour and the last, and the time its cycle ended", async () => {
    const older = receiptObject(NOW - 80 * 60_000, NOW - 75 * 60_000);
    const old = receiptObject(NOW - 20 * 60_000, NOW - 15 * 60_000);
    const newest = receiptObject(NOW - 5 * 60_000, NOW - 1 * 60_000);
    const lane = reader({ [older.key]: older.bytes, [old.key]: old.bytes, [newest.key]: newest.bytes });
    expect(await lastReceiptEnd(lane, NOW)).toEqual({ ended: NOW - 60_000, read: true });
    expect(await lastReceiptEnd(reader({ [older.key]: older.bytes }), NOW)).toEqual({
      ended: NOW - 75 * 60_000,
      read: true,
    });
    expect(await lastReceiptEnd(reader({}), NOW)).toEqual({ ended: null, read: true });
    expect(await lastReceiptEnd(reader({}, true), NOW)).toEqual({ ended: null, read: false });
    const garbage = reader({ [newest.key]: Buffer.from("not a receipt") });
    expect(await lastReceiptEnd(garbage, NOW)).toEqual({ ended: null, read: false });
  });

  it("a stopped drain (an old oldest message, or no receipt for a quarter hour) raises LANE_STALLED at the next tick", async () => {
    const stuck = await readLaneHealth(
      { cloudwatch: cw(metrics({ lane: [1200], priority: [] })), lane: reader({}) },
      NOW,
    );
    const r = laneStalled({
      hub_account: HUB,
      home_region: "eu-west-1",
      now: NOW,
      oldestAgeS: stuck.oldestAgeS,
      lastReceiptEnded: stuck.lastReceiptEnded ?? NOW,
    });
    expect(r.signals).toEqual([expect.objectContaining({ code: "LANE_STALLED", subject: "queue_backlog" })]);
    const old = receiptObject(NOW - 40 * 60_000, NOW - 35 * 60_000);
    const quiet = await readLaneHealth(
      { cloudwatch: cw(metrics({ lane: [], priority: [] })), lane: reader({ [old.key]: old.bytes }) },
      NOW,
    );
    expect(quiet.lastReceiptEnded).toBe(NOW - 35 * 60_000);
  });
});

it("seeks one occupied hour, ignores event-work and stops on the first empty probe", async () => {
  const a = receiptObject(NOW - 9000 * 3600000, NOW - 9000 * 3600000 + 1);
  const b = receiptObject(NOW - 120 * 60000, NOW - 120 * 60000 + 1);
  const c = receiptObject(NOW - 119 * 60000, NOW - 119 * 60000 + 1);
  const objects = { [a.key]: a.bytes, [b.key]: b.bytes, [c.key]: c.bytes };
  const range: string[] = [];
  const lane = {
    ...reader(objects),
    firstAfter: (prefix: string, after: string) => {
      expect(prefix).toBe("lane/receipts/");
      range.push(after);
      return Promise.resolve(
        [...Object.keys(objects), "lane/receipts/event-work/note.json"].sort().find((k) => k > after),
      );
    },
  };
  expect(await olderReceiptKey(lane, NOW)).toBe(c.key);
  expect(range.length).toBeLessThan(22);
  expect(range.length).toBeGreaterThan(1);
  let count = 0;
  await expect(
    olderReceiptKey(
      {
        ...lane,
        firstAfter: () => {
          count++;
          return Promise.resolve("lane/receipts/event-work/log.json");
        },
      },
      NOW,
    ),
  ).resolves.toBeUndefined();
  expect(count).toBe(1);
  expect(await olderReceiptKey({ ...lane, firstAfter: async () => undefined }, NOW)).toBeUndefined();
  for (const key of ["bad", "lane/receipts/2026/99/99/00/r.json"]) {
    await expect(olderReceiptKey({ ...lane, firstAfter: async () => key }, NOW)).rejects.toThrow("invalid receipt");
  }
  await expect(olderReceiptKey({ ...lane, list: async () => [] }, NOW)).rejects.toThrow("disappeared");
});

it("bounds each historical seek under this install and refuses a broken page", async () => {
  const seen: string[] = [];
  const prefix = "wardensec/install";
  const lane = laneReader({
    prefix,
    listKeys: (dir, options) => {
      expect(dir).toBe(`${prefix}/lane/receipts/`);
      expect(options?.maxPages).toBe(1);
      expect(options?.maxKeys).toBe(1);
      seen.push(options?.startAfter ?? "");
      return Promise.resolve({
        keys: [],
        complete: false,
        failure: { page: 1, reason: "missing continuation" as const },
      });
    },
    getBytes: async () => null,
  });
  await expect(olderReceiptKey(lane, NOW)).rejects.toThrow("listing incomplete");
  expect(seen).toEqual([`${prefix}/lane/receipts/1970/01/01/00/`]);
});

it("does not turn a failed fallback listing into first use", async () => {
  const current = receiptObject(NOW - 10_000, NOW);
  const read = reader({ [current.key]: current.bytes });
  const list = (prefix: string) =>
    prefix === "lane/receipts/" ? Promise.reject(new Error("denied")) : read.list(prefix);
  expect(await lastReceiptEnd({ ...read, list }, NOW)).toEqual({ read: true, ended: NOW });
  expect(await lastReceiptEnd({ ...read, list }, NOW + 4 * 3_600_000)).toEqual({ read: false, ended: null });
  expect(await olderReceiptKey(reader({ "lane/receipts/event-work/retry.json": current.bytes }), NOW)).toBeUndefined();
});

it.each([30, 62, 180])("skips refused cycles to recover valid receipt at %i minutes", async (age) => {
  const end = NOW - age * 60_000;
  const earlier = receiptObject(end - 30000, end);
  const bad = receiptObject(NOW - 20 * 60_000, NOW - 19 * 60_000);
  expect(await lastReceiptEnd(reader({ [earlier.key]: earlier.bytes, [bad.key]: Buffer.from("{}") }), NOW)).toEqual({
    ended: end,
    read: true,
  });
});

it.each(["dense", "sparse", "recent"])("bounds refused receipt work for %s directories", async (shape) => {
  const objects: Record<string, Uint8Array> = {};
  for (let i = 0; i < 64; i++) {
    const start = NOW - (shape === "recent" ? 60_000 : shape === "dense" ? 10800000 : (i + 3) * 3600000) - i * 1000;
    objects[receiptObject(start, start + 1000).key] = Buffer.from("{}");
  }
  const r = reader(objects);
  let lists = 0,
    gets = 0;
  const lane = {
    list: (dir: string) => {
      lists++;
      return r.list(dir);
    },
    firstAfter: (prefix: string, after: string) => {
      lists++;
      return Promise.resolve(
        Object.keys(objects)
          .sort()
          .find((k) => k.startsWith(prefix) && k > after),
      );
    },
    get: (key: string) => {
      gets++;
      return r.get(key);
    },
  };
  expect(await lastReceiptEnd(lane, NOW)).toEqual({ ended: null, read: false });
  expect(gets).toBe(shape === "sparse" ? 2 : 32);
  expect(lists).toBeLessThanOrEqual(46);
});
