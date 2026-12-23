import { Writable } from "node:stream";
import type { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { describe, expect, it } from "vitest";
import { EVENTS_POD_CONCURRENCY, EVENTS_REGION_CONCURRENCY, RateLimits } from "../aws/ratelimit.js";
import { lookupRow } from "../collectors/aws/__fixtures__/assume-role-event.js";
import { ACCOUNT, offlineClients, RUN_ID } from "../collectors/aws/__fixtures__/context.js";
import { VirtualClock } from "../collectors/aws/__fixtures__/virtual-clock.js";
import { collectCloudTrailEvents, type EventsResult } from "../collectors/aws/cloudtrail-events.js";
import { RateLimiters } from "../collectors/aws/ratelimit.js";
import { ApiCallBudget, type RawPage, type ScopeContext } from "../collectors/aws/types.js";
import { createObsLogger } from "../log.js";
import { LOOKUP_SECONDS_FLOOR } from "../model/config.js";
import type { Region } from "../model/primitives.js";
import { type CollectorReceipt, PHASE1_COLLECTORS } from "../model/receipt.js";
import { orderStageReceipts, receiptsInPlanOrder, runInSlots } from "./collect.js";
import { eventsOf } from "./pages.js";
import { COLLECTOR_PLACEMENT, type ScopeCell } from "./scope.js";

const START = Date.parse("2026-09-08T06:00:00Z");
const NOW = "2026-09-08T06:00:00.000Z";
const REGIONS: readonly Region[] = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "sa-east-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "eu-central-1",
  "eu-north-1",
  "ap-south-1",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-southeast-1",
  "ap-southeast-2",
];
// The one region whose write sample pages: the slowest read of the seventeen, as the global region already is (it
// alone reads the identity listings).
const SLOW: Region = "us-east-1";
const SLOW_PAGES = 6;
// What one LookupEvents call takes to answer, on top of the reader's own 2 rps pacing.
const LATENCY_MS = 300;

function regionEvents(region: Region, i: number) {
  const id = (n: number) => `${String(i).padStart(8, "0")}-0000-4000-8000-${String(n).padStart(12, "0")}`;
  const at = (minute: number) => `2026-09-08T05:${String(minute).padStart(2, "0")}:00.000Z`;
  const extra = { awsRegion: region };
  const created = [lookupRow(id(1), "CreateUser", at(10), extra), lookupRow(id(2), "CreateUser", at(20), extra)];
  const writes = Array.from({ length: region === SLOW ? SLOW_PAGES * 2 : 2 }, (_, n) =>
    lookupRow(id(10 + n), "PutUserPolicy", at(30 - (n % 20)), extra),
  );
  return { created, writes };
}

// A paced CloudTrail of one region: CreateUser names its two users, the write sample pages two rows at a time.
function regionTrail(clock: VirtualClock, region: Region): CloudTrailClient {
  const rows = regionEvents(region, REGIONS.indexOf(region));
  const send = async (cmd: LookupEventsCommand) => {
    await clock.sleep(LATENCY_MS);
    const a = cmd.input.LookupAttributes?.[0];
    if (a?.AttributeKey === "EventName" && a.AttributeValue === "CreateUser") return { Events: rows.created };
    if (a?.AttributeKey !== "ReadOnly") return { Events: [] };
    const from = Number(cmd.input.NextToken ?? "0");
    const next = from + 2;
    return {
      Events: rows.writes.slice(from, next),
      ...(next < rows.writes.length ? { NextToken: String(next) } : {}),
    };
  };
  return { send } as unknown as CloudTrailClient;
}

const silent = createObsLogger({ level: "silent", destination: new Writable({ write: (_c, _e, cb) => cb() }) });

interface RegionRead {
  region: Region;
  result: EventsResult;
  pages: RawPage[];
}

async function readRegion(clock: VirtualClock, limiters: RateLimiters, region: Region): Promise<RegionRead> {
  const pages: RawPage[] = [];
  const ctx: ScopeContext = {
    run_id: RUN_ID,
    account: ACCOUNT,
    region,
    clock,
    limiters,
    retry: { maxAttempts: 3, baseMs: 100, capMs: 1000, random: () => 1 },
    budget: { api_calls: new ApiCallBudget(25_000), bytes_per_collector: 200 * 1024 * 1024 },
    log: silent,
  };
  const clients = offlineClients({ cloudtrail: (_account, r) => regionTrail(clock, r) });
  const result = await collectCloudTrailEvents(ctx, { clients }, (p) => void pages.push(p), {
    lookup_seconds_per_scope: LOOKUP_SECONDS_FLOOR,
    now: NOW,
  });
  return { region, result, pages };
}

const CELLS = REGIONS.map((region) => ({ account: ACCOUNT, collector: "cloudtrail-events" as const, region }));

async function serialRead(): Promise<{ wall_ms: number; reads: RegionRead[] }> {
  const clock = new VirtualClock(START);
  const limiters = new RateLimiters(clock);
  const reads = await clock.drive(
    (async () => {
      const out: RegionRead[] = [];
      for (const cell of CELLS) out.push(await readRegion(clock, limiters, cell.region));
      return out;
    })(),
  );
  return { wall_ms: clock.now() - START, reads };
}

async function slotRead(): Promise<{ wall_ms: number; reads: RegionRead[] }> {
  const clock = new VirtualClock(START);
  const limiters = new RateLimiters(clock);
  const limits = new RateLimits({ api_calls_per_account: 25_000, region_concurrency: 4 }, clock);
  const out = await clock.drive(
    runInSlots(limits, CELLS, new AbortController().signal, (cell) => readRegion(clock, limiters, cell.region)),
  );
  return { wall_ms: clock.now() - START, reads: out.filter((r): r is RegionRead => r !== null) };
}

// What a read recorded, without the one field that is the clock's: how long the cell took.
function recordOf(reads: readonly RegionRead[]): string {
  return JSON.stringify(
    reads.map((r) => ({
      region: r.region,
      rows: r.pages.flatMap((p) => eventsOf(p)),
      result: r.result,
    })),
    (key, value) => (key === "duration_ms" ? undefined : value),
  );
}

describe("the events cells across seventeen regions, under a paced LookupEvents", () => {
  it("read side by side in their own pool: the wall is the slowest region's, not the sum", async () => {
    expect(EVENTS_REGION_CONCURRENCY).toBeGreaterThanOrEqual(REGIONS.length);
    const serial = await serialRead();
    const pooled = await slotRead();
    const perRegion = serial.reads.map((r) => r.result.receipt.duration_ms);
    const slowest = Math.max(...perRegion);
    expect(serial.reads.find((r) => r.result.receipt.duration_ms === slowest)?.region).toBe(SLOW);
    expect(serial.wall_ms).toBe(perRegion.reduce((a, b) => a + b, 0));
    expect(pooled.wall_ms).toBe(slowest);
    // The bar: seventeen regions in about two minutes, the triggered check never queued behind longer than that.
    expect(pooled.wall_ms).toBeLessThanOrEqual(120_000);
    expect(serial.wall_ms).toBeGreaterThan(4 * pooled.wall_ms);
  }, 60_000);

  it("record what the serial read records, in the plan's order, whatever order the regions finish in", async () => {
    const serial = await serialRead();
    const pooled = await slotRead();
    expect(pooled.reads.map((r) => r.region)).toEqual([...REGIONS]);
    expect(pooled.reads.every((r) => r.result.receipt.status === "OK")).toBe(true);
    expect(pooled.reads.reduce((n, r) => n + r.result.unique_events, 0)).toBe(
      REGIONS.length * 4 + (SLOW_PAGES - 1) * 2,
    );
    expect(recordOf(pooled.reads)).toBe(recordOf(serial.reads));
  }, 60_000);

  it("keep every other collector to the signed region concurrency", async () => {
    const clock = new VirtualClock(START);
    const limits = new RateLimits({ api_calls_per_account: 25_000, region_concurrency: 4 }, clock);
    let live = 0;
    let peak = 0;
    const cells = REGIONS.map((region) => ({ account: ACCOUNT, collector: "ec2" as const, region }));
    await clock.drive(
      runInSlots(limits, cells, new AbortController().signal, async () => {
        live += 1;
        peak = Math.max(peak, live);
        await clock.sleep(1000);
        live -= 1;
      }),
    );
    expect(peak).toBe(4);
    expect(clock.now() - START).toBe(Math.ceil(REGIONS.length / 4) * 1000);
  });

  it("hold the pod's events cells to one bound across accounts, and each account's to its own", async () => {
    const clock = new VirtualClock(START);
    const limits = new RateLimits({ api_calls_per_account: 25_000, region_concurrency: 4 }, clock);
    const accounts = Array.from({ length: 20 }, (_, i) => String(100000000000 + i));
    const cells = accounts.flatMap((account) =>
      REGIONS.map((region) => ({ account, collector: "cloudtrail-events" as const, region })),
    );
    const live = new Map<string, number>();
    let all = 0;
    let peakAll = 0;
    let peakAccount = 0;
    await clock.drive(
      runInSlots(limits, cells, new AbortController().signal, async (cell) => {
        all += 1;
        live.set(cell.account, (live.get(cell.account) ?? 0) + 1);
        peakAll = Math.max(peakAll, all);
        peakAccount = Math.max(peakAccount, live.get(cell.account) ?? 0);
        await clock.sleep(1000);
        all -= 1;
        live.set(cell.account, (live.get(cell.account) ?? 0) - 1);
      }),
    );
    expect(cells.length).toBeGreaterThan(EVENTS_POD_CONCURRENCY);
    expect(peakAll).toBe(EVENTS_POD_CONCURRENCY);
    expect(peakAccount).toBe(REGIONS.length);
  });
});

describe("receiptsInPlanOrder", () => {
  it("orders a full 200-account, 30-region tail in place, preserving ties, skipped and late receipts", () => {
    const cells: ScopeCell[] = [];
    const regions = Array.from({ length: 30 }, (_, i) => `us-test-${i + 1}`);
    for (let i = 0; i < 200; i++) {
      for (const collector of PHASE1_COLLECTORS) {
        const place = COLLECTOR_PLACEMENT[collector];
        if (place === "cluster" || place === "source" || (place === "org" && i !== 0)) continue;
        for (const region of place === "regional" ? regions : [place === "home" ? "us-east-1" : "global"]) {
          cells.push({
            collector,
            account: String(i + 1).padStart(12, "0"),
            region,
            session: i === 0 ? "hub" : "spoke",
          });
        }
      }
    }
    expect(cells).toHaveLength(144601);
    const expected = cells.map((c) => ({ ...c, status: "OK" }) as unknown as CollectorReceipt);
    const full = expected.slice().reverse();
    orderStageReceipts(full, 0, cells);
    expect(expected.every((r, i) => full[i] === r)).toBe(true);
    const skipped = { ...expected[0], status: "SKIPPED" } as CollectorReceipt;
    const late = { ...skipped, collector: "trail-stream" } as CollectorReceipt;
    const prefix = { ...late };
    const receipts = [prefix, late, skipped, ...expected.slice().reverse()];
    orderStageReceipts(receipts, 1, [...cells, ...cells.slice(0, 1)]);
    expect(receipts).toHaveLength(144604);
    expect(receipts[0]).toBe(prefix);
    expect(receipts[1]).toBe(skipped);
    expect(expected.every((r, i) => receipts[i + 2] === r)).toBe(true);
    expect(receipts.at(-1)).toBe(late);
  });

  it("puts the stage's receipts in the plan's cell order, and one no cell planned last", () => {
    const receipt = (collector: "cloudtrail-events" | "ec2", region: Region) =>
      ({ collector, account: ACCOUNT, region }) as unknown as Parameters<typeof receiptsInPlanOrder>[0][number];
    const cells = [
      { collector: "ec2" as const, account: ACCOUNT, region: "us-east-1" as Region, session: "hub" as const },
      {
        collector: "cloudtrail-events" as const,
        account: ACCOUNT,
        region: "us-east-1" as Region,
        session: "hub" as const,
      },
      {
        collector: "cloudtrail-events" as const,
        account: ACCOUNT,
        region: "eu-west-1" as Region,
        session: "hub" as const,
      },
    ];
    const lane = { collector: "cloudtrail-events", account: ACCOUNT } as unknown as ReturnType<typeof receipt>;
    const arrived = [
      receipt("cloudtrail-events", "eu-west-1"),
      lane,
      receipt("ec2", "us-east-1"),
      receipt("cloudtrail-events", "us-east-1"),
    ];
    expect(receiptsInPlanOrder(arrived, cells)).toEqual([arrived[2], arrived[3], arrived[0], lane]);
  });
});
