import {
  CloudWatchLogsClient,
  GetQueryResultsCommand,
  type GetQueryResultsCommandInput,
  StartQueryCommand,
  type StartQueryCommandInput,
  StopQueryCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CONTRACT as INTEL_CONTRACT } from "../../intel/obs.contract.js";
import { baseInput, ACCOUNT as HUB } from "../../rules/__fixtures__/estate.js";
import { streamLagSignals, V025 } from "../../rules/core/V-025.js";
import { buildRuleCtx, RuleCtxInput } from "../../rules/ctx.js";
import { runEngine } from "../../rules/engine.js";
import { INTEL_CODES } from "../../rules/selfcodes/intel.js";
import { makeCtx, offlineClients } from "./__fixtures__/context.js";
import {
  DELIVERY_BOUND_DEFAULT_S,
  DELIVERY_BOUND_FLOOR_S,
  deliveryBound,
  EVENT_WINDOW_LAG_MINUTES,
  eventWindow,
  horizonOf,
} from "./cloudtrail-events.js";
import { collectTrailStream, type TrailStreamOptions } from "./trail-stream.js";
import { LAG_QUERY, LagRow } from "./trail-stream-queries.js";

// (threat S3): every absence check reads no further than the window end minus the delivery bound. The bound starts at
// 60 minutes, is lowered only by measurement, and never falls under 15. The bound in force comes from the stored week
// of measured lag (manifest `stream_lag_s`), never from the read it bounds: that read's own p99 sees only records
// already delivered. The stream measures its own lag each read; a stream whose newest record is older than the bound,
// or that holds none in the window, is STREAM_LAGGING.

const logs = mockClient(CloudWatchLogsClient);
const REGION = "us-east-1";
const NOW = "2026-09-16T12:00:00.000Z";
type Row = { field: string; value: string }[];
const row = (o: Record<string, string>): Row => Object.entries(o).map(([field, value]) => ({ field, value }));
const ago = (s: number) => String(Date.parse(NOW) - s * 1000);

function install(lag: Row[] | "deny"): StartQueryCommandInput[] {
  const started: StartQueryCommandInput[] = [];
  logs.on(StartQueryCommand).callsFake((input: StartQueryCommandInput) => {
    if (lag === "deny") throw Object.assign(new Error("not authorized"), { name: "AccessDeniedException" });
    started.push(input);
    return { queryId: input.queryString === LAG_QUERY ? "lag" : `q-${started.length}` };
  });
  logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => ({
    status: "Complete",
    results: input.queryId === "lag" && lag !== "deny" ? lag : [],
    statistics: { bytesScanned: 1_000_000 },
  }));
  logs.on(StopQueryCommand).resolves({ success: true });
  return started;
}

function opts(over: Partial<TrailStreamOptions> = {}): TrailStreamOptions {
  return {
    ...over,
    log_group: "aws-cloudtrail-logs-org",
    now: NOW,
    window_hours: 2,
    families: ["tamper"],
    scan_budget_bytes: 2 * 2 ** 30,
  };
}

async function read(lag: Row[] | "deny", over: Partial<TrailStreamOptions> = {}) {
  install(lag);
  const { ctx, sink } = makeCtx({ region: REGION });
  return await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts(over));
}

describe("the delivery bound and the horizon", () => {
  it("starts at 60 minutes, is lowered only by measurement, and never falls under 15", () => {
    expect(DELIVERY_BOUND_DEFAULT_S).toBe(3600);
    expect(DELIVERY_BOUND_FLOOR_S).toBe(900);
    expect(deliveryBound()).toBe(3600);
    expect(deliveryBound(null)).toBe(3600);
    expect(deliveryBound(120)).toBe(900);
    expect(deliveryBound(1800.2)).toBe(1801);
    expect(deliveryBound(7200)).toBe(3600);
  });

  it("a LookupEvents read measures nothing: its horizon is its window end less 60 minutes", () => {
    const w = eventWindow(NOW);
    expect(Date.parse(NOW) - Date.parse(w.to)).toBe(EVENT_WINDOW_LAG_MINUTES * 60_000);
    expect(horizonOf(w.to, deliveryBound())).toBe("2026-09-16T10:45:00.000Z");
  });
});

describe("the trail stream's own lag", () => {
  beforeEach(() => logs.reset());
  afterEach(() => logs.reset());

  it("reads a negative p99, a record stamped ahead of its ingestion, as no lag", async () => {
    const r = await read([row({ n: "40", newest_ms: ago(60), p99_ms: "-1500" })]);
    expect(r.lag).toMatchObject({ measured: true, p99_s: 0, lagging: false });
  });

  it("measures finite decimal and scientific notation in Logs Insights lag rows", async () => {
    expect(LagRow.parse({ n: "3", newest_ms: "1.78955994E12", p99_ms: "1.2e+6" })).toEqual({
      n: 3,
      newest_ms: 1789559940000,
      p99_ms: 1200000,
    });
    for (const text of ["1e500", "Infinity", "1.2e", "0xff", " 10"]) {
      expect(LagRow.safeParse({ n: "1", newest_ms: text }).success, text).toBe(false);
    }
    const r = await read([row({ n: "40", newest_ms: Number(ago(60)).toExponential(), p99_ms: "1.2E6" })]);
    expect(r.lag).toMatchObject({ measured: true, newest_age_s: 60, p99_s: 1200, lagging: false });
    expect(r.receipt.status).toBe("OK");
  });

  it("measures the window's p99 and the newest record's age, and sets its horizon from the stored week's bound", async () => {
    const r = await read([row({ n: "40", newest_ms: ago(60), p99_ms: "1200000" })], { stream_lag_week_max_s: 1200 });
    expect(r.lag).toEqual({
      measured: true,
      records: 40,
      p99_s: 1200,
      newest_age_s: 60,
      delivery_bound_s: 1200,
      lagging: false,
    });
    expect(r.horizon).toBe("2026-09-16T11:40:00.000Z");
    expect(r.receipt.status).toBe("OK");
    expect(streamLagSignals(HUB, REGION, r.lag)).toEqual([]);
  });

  it("a read's own fast p99 never lowers the bound: with no stored week the horizon stays 60 minutes back", async () => {
    // A burst of quickly delivered records puts this window's p99 at two minutes; late records are still in flight.
    const r = await read([row({ n: "40000", newest_ms: ago(30), p99_ms: "120000" })]);
    expect(r.lag).toMatchObject({ p99_s: 120, delivery_bound_s: 3600, lagging: false });
    expect(r.horizon).toBe("2026-09-16T11:00:00.000Z");
    const week = await read([row({ n: "40000", newest_ms: ago(30), p99_ms: "120000" })], {
      stream_lag_week_max_s: 2400,
    });
    expect(week.lag.delivery_bound_s).toBe(2400);
    expect(week.horizon).toBe("2026-09-16T11:20:00.000Z");
  });

  it("a newest record older than the bound is STREAM_LAGGING, and the read says DeliveryLag", async () => {
    const r = await read([row({ n: "40", newest_ms: ago(5400), p99_ms: "300000" })], { stream_lag_week_max_s: 300 });
    expect(r.lag).toMatchObject({ delivery_bound_s: 900, newest_age_s: 5400, lagging: true });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "DeliveryLag" });
    expect(streamLagSignals(HUB, REGION, r.lag)).toEqual([
      {
        code: "STREAM_LAGGING",
        account: HUB,
        region: REGION,
        subject: "trail_stream",
        facts: { records: 40, delivery_bound_s: 900, newest_age_s: 5400, p99_s: 300 },
      },
    ]);
  });

  it("a window holding no record at all is lagging too, and nothing is measured", async () => {
    const r = await read([row({ n: "0" })]);
    expect(r.lag).toMatchObject({ records: 0, newest_age_s: null, p99_s: null, delivery_bound_s: 3600, lagging: true });
    expect(streamLagSignals(HUB, REGION, r.lag)[0]?.facts).toMatchObject({ newest_age_s: -1, p99_s: -1 });
  });

  it("a refused read measures nothing and claims no lag: the refusal is its own failure", async () => {
    const r = await read("deny");
    expect(r.lag).toMatchObject({ measured: false, delivery_bound_s: 3600, lagging: false });
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "AccessDenied" });
    expect(r.horizon).toBe("2026-09-16T11:00:00.000Z");
  });

  it("STREAM_LAGGING is declared in the intelligence contract and raised by V-025 at medium", () => {
    expect(INTEL_CODES.STREAM_LAGGING.band).toEqual(["medium", "medium"]);
    expect(INTEL_CONTRACT.self_codes.find((c) => c.code === "STREAM_LAGGING")).toMatchObject({
      band: "medium",
      runbook: "R-14",
      oracleSafe: false,
    });
    const signals = streamLagSignals(HUB, REGION, {
      lagging: true,
      records: 0,
      p99_s: null,
      newest_age_s: null,
      delivery_bound_s: 3600,
    });
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ self: { signals } })));
    const found = runEngine([V025], ctx, "meta").findings.filter((f) => f.facts.code === "STREAM_LAGGING");
    expect(found.map((f) => f.severity.assigned)).toEqual(["medium"]);
  });
});
