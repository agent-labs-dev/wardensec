import type { CloudWatchClient } from "../awslite/svc/cloudwatch.js";
import { LANE_PRIORITY_QUEUE, LANE_QUEUE } from "../cli/lane.js";
import type { LaneObjectReader } from "../collectors/aws/trail-stream.js";
import { parseReceipt } from "../lane/receipt.js";
import { LANE_STALL_S } from "../selfcheck/lane.js";
import { scanReadPass } from "./scan-read.js";

// The tick's feed for LANE_STALLED: how old the oldest message on each lane queue is, and when the lane last finished a
// cycle.

export interface LaneHealth {
  /** ApproximateAgeOfOldestMessage per queue over the quarter hour (see queueAges), seconds; null when not read whole. */
  oldestAgeS: { lane: number | null; priority: number | null };
  /** When the newest lane receipt's cycle ended (epoch ms); null when there is none. */
  lastReceiptEnded: number | null;
  /** The receipts were listed and read; false leaves `lastReceiptEnded` unable to say the lane is quiet. */
  receiptsRead: boolean;
  /** At least one queue still shows only the backlog that predates the reader's first cycle. */
  starting?: boolean;
}

const WINDOW_MS = LANE_STALL_S * 1000;
const PERIOD_S = 60;
const HOUR_MS = 3_600_000;

const hourPrefix = (ms: number): string => {
  const d = new Date(ms).toISOString();
  return `lane/receipts/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`;
};

/**
 * How old the oldest message on each queue has been over the last quarter hour: the largest datapoint, except that a
 * leading run past the stall bound which later fell below it is the backlog the reader found on starting and drained, so
 * it is not read as a reader that is behind. A queue that passes the bound and drains again between scans is still seen,
 * since every later datapoint counts. When no datapoint is below the bound, the newest. No datapoint in the quarter hour
 * means nothing was queued.
 */
export async function queueAges(
  cloudwatch: Pick<CloudWatchClient, "getMetricData">,
  now: number,
): Promise<LaneHealth["oldestAgeS"]> {
  return (await queueWindow(cloudwatch, now, null)).oldestAgeS;
}

async function queueWindow(
  cloudwatch: Pick<CloudWatchClient, "getMetricData">,
  now: number,
  firstCycle: number | null,
) {
  const first = firstCycle !== null && firstCycle <= now ? firstCycle : null;
  const starting = first !== null && now - first < WINDOW_MS;
  let draining = false;
  let stalled = false;
  const query = (id: string, queue: string) => ({
    id,
    returnData: true,
    metricStat: {
      namespace: "AWS/SQS",
      metricName: "ApproximateAgeOfOldestMessage",
      dimensions: [{ name: "QueueName", value: queue }],
      period: PERIOD_S,
      stat: "Maximum",
    },
  });
  const out: { lane: number | null; priority: number | null } = { lane: null, priority: null };
  try {
    const series: Awaited<ReturnType<CloudWatchClient["getMetricData"]>>["items"][number][] = [];
    let token: string | null = null;
    do {
      const page: Awaited<ReturnType<CloudWatchClient["getMetricData"]>> = await scanReadPass("lane_checks", () =>
        cloudwatch.getMetricData(
          [query("lane", LANE_QUEUE), query("priority", LANE_PRIORITY_QUEUE)],
          new Date(now - WINDOW_MS),
          new Date(now),
          token,
        ),
      );
      series.push(...page.items);
      token = page.next;
    } while (token !== null);
    for (const key of ["lane", "priority"] as const) {
      const own = series.filter((s) => s.id === key);
      // A series that is not Complete was not read whole; a queue that published nothing had nothing queued.
      if (own.length === 0 || own.some((s) => s.statusCode !== "Complete")) continue;
      // One age per minute: the larger of two datapoints of one minute, as the period's Maximum would be.
      const byMinute = new Map<number, number>();
      for (const s of own)
        s.timestamps.forEach((t, n) => {
          const v = s.values[n];
          if (v === undefined || !Number.isFinite(v)) return;
          const ms = t.getTime();
          byMinute.set(ms, Math.max(v, byMinute.get(ms) ?? v));
        });
      // A low datapoint before the reader ever ran cannot establish that it had caught up. SQS
      // reports the maximum for a whole minute, including the one in which service began.
      const ages = [...byMinute]
        .filter(([at]) => first === null || at + PERIOD_S * 1000 > first)
        .sort(([a], [b]) => a - b)
        .map(([, v]) => v);
      const firstBelow = ages.findIndex((v) => v <= LANE_STALL_S);
      const established = first !== null && now - first >= 2 * WINDOW_MS;
      const age =
        established && ages.length > 0
          ? Math.max(...ages)
          : firstBelow === -1
            ? (ages.at(-1) ?? 0)
            : Math.max(...ages.slice(firstBelow));
      out[key] = Math.max(0, age);
      if (age > LANE_STALL_S) {
        if (starting && firstBelow === -1) draining = true;
        else stalled = true;
      }
    }
  } catch {
    // Both stay null: the check says it could not read the age.
  }
  return { oldestAgeS: out, starting: draining && !stalled };
}

type ReceiptReader = LaneObjectReader & {
  firstAfter?(prefix: string, after: string): Promise<string | undefined>;
};

/** Seek the last occupied hour when the recent window has no valid receipt. Dated keys sort before event-work/.
 * A one-key range probe halves the remaining interval, regardless of how long the reader was down.
 * The older receipt supplies liveness evidence only. Hourly counters still use the original window. */
async function olderHour(lane: ReceiptReader, before: number) {
  const root = "lane/receipts/";
  if (!lane.firstAfter) {
    const limit = hourPrefix(before * HOUR_MS);
    return {
      keys: (await lane.list(root))
        .filter((k) => k < limit && /^lane\/receipts\/\d{4}\/.*\.json$/.test(k))
        .sort()
        .reverse(),
      before: 0,
    };
  }
  let lower = 0;
  let upper = before;
  let found: string | undefined;
  while (lower < upper) {
    const mid = found ? Math.floor((lower + upper) / 2) : lower;
    const key = await lane.firstAfter(root, hourPrefix(mid * HOUR_MS));
    if (!key || key.startsWith("lane/receipts/event-work/")) {
      upper = mid;
      continue;
    }
    const match = /^lane\/receipts\/(\d{4})\/(\d\d)\/(\d\d)\/(\d\d)\/.+\.json$/.exec(key);
    if (!match) throw new Error("invalid receipt key");
    const hour = Date.parse(`${match[1]}-${match[2]}-${match[3]}T${match[4]}:00:00Z`) / HOUR_MS;
    if (!(hour >= mid)) throw new Error("invalid receipt hour");
    if (hour >= before) {
      upper = mid;
      continue;
    }
    found = hourPrefix(hour * HOUR_MS);
    lower = hour + 1;
  }
  if (!found) return { keys: [], before: 0 };
  const keys = (await lane.list(found))
    .filter((key) => key.endsWith(".json"))
    .sort()
    .reverse();
  if (!keys.length) throw new Error("live-event reader receipt disappeared");
  return { keys, before: lower - 1 };
}

// The fallback is a liveness probe, not a history scan. Bound both dense
// version skew and a sparse sequence of occupied hours. Exhaustion is a gap.
export const REFUSED_LIMIT = 32;
export class ReceiptSearchLimit extends Error {}

// Exhaust a refused hour before seeking farther back. Only read an older
// object if no newer cycle decoded. Never include either recent hour twice.
export async function* olderReceiptKeys(lane: ReceiptReader, now: number) {
  let before = Math.floor(now / HOUR_MS) - 1;
  for (let hours = 0; before > 0; hours++) {
    if (hours >= 2) throw new ReceiptSearchLimit("live-event reader hour limit");
    const page = await olderHour(lane, before);
    yield* page.keys;
    before = page.before;
  }
}
export async function olderReceiptKey(lane: ReceiptReader, now: number) {
  for await (const key of olderReceiptKeys(lane, now)) return key;
  return undefined;
}

export async function newestLaneReceipt(lane: ReceiptReader, now: number) {
  const keys = await Promise.all(
    [hourPrefix(now), hourPrefix(now - HOUR_MS)].map(async (prefix) =>
      (await lane.list(prefix)).filter((k) => k.startsWith(prefix) && k.endsWith(".json")),
    ),
  );
  // Cycle ids start with their start time, so the greatest key is the newest cycle.
  let refused = 0;
  for (const group of [keys.flat().sort().reverse(), olderReceiptKeys(lane, now)]) {
    for await (const key of group) {
      const receipt = parseReceipt(Buffer.from(await lane.get(key)).toString("utf8"));
      if (receipt) return receipt;
      if (++refused >= REFUSED_LIMIT) throw new ReceiptSearchLimit("live-event reader receipt limit");
    }
  }
  if (refused) throw new Error("live-event reader receipt invalid");
  return null;
}

export async function lastReceiptEnd(
  lane: LaneObjectReader,
  now: number,
): Promise<{ ended: number | null; read: boolean }> {
  try {
    const receipt = await newestLaneReceipt(lane, now);
    return { ended: receipt === null ? null : Date.parse(receipt.ended), read: true };
  } catch {
    return { ended: null, read: false };
  }
}

export async function readLaneHealth(
  ports: { cloudwatch: Pick<CloudWatchClient, "getMetricData">; lane: LaneObjectReader },
  now: number,
  firstCycle: number | null = null,
): Promise<LaneHealth> {
  const [queues, receipt] = await Promise.all([
    queueWindow(ports.cloudwatch, now, firstCycle),
    lastReceiptEnd(ports.lane, now),
  ]);
  return {
    oldestAgeS: queues.oldestAgeS,
    lastReceiptEnded: receipt.ended,
    receiptsRead: receipt.read,
    ...(queues.starting && receipt.ended !== null && firstCycle !== null && receipt.ended >= firstCycle
      ? { starting: true }
      : {}),
  };
}
