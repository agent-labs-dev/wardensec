import { createHash } from "node:crypto";
import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LOOKUP_SECONDS_DEFAULT } from "../../model/config.js";
import { EVENT_FAMILIES } from "../../model/event.js";
import { GLOBAL_REGION, type KeyedHash } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { ACCOUNT, makeCtx, offlineClients } from "./__fixtures__/context.js";
import { collectCloudTrailEvents, DEFAULT_PAGES_PER_EVENT_NAME, LOOKUP_PAGE_SIZE } from "./cloudtrail-events.js";
import type { TrailEvent } from "./trail-event.js";
import { ApiCallBudget } from "./types.js";

// The home region of a healthy account with one cluster writes about a thousand events an hour (the cluster's network
// interfaces, AWS Config's evaluations, the install's own churn): 25 hours of them are some 500 pages of the write
// sample, more than its share of the scope's seconds at LookupEvents' two calls a second. The sample is the scope's
// last read, so it may read on into the collection step's time that no other read is waiting for, and a sample that
// drains vouches for every write name a page cap stopped; any other capped name reads on by its own read. A trail too
// busy for the step still stops and says where.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const START = Date.parse(NOW);
const keyed = (v: string): KeyedHash => createHash("md5").update(`k:${v}`).digest("hex");

type Row = ReturnType<typeof lookupRow>;

const network: Partial<TrailEvent> = {
  eventSource: "ec2.amazonaws.com",
  userIdentity: {
    type: "AssumedRole",
    accountId: ACCOUNT,
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/cluster-vpc-cni/node-1`,
    sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/cluster-vpc-cni` } },
  },
};
const person: Partial<TrailEvent> = {
  userIdentity: { type: "IAMUser", accountId: ACCOUNT, arn: `arn:aws:iam::${ACCOUNT}:user/alice` },
};

let nextId = 0;
// `count` rows of `name` spread over the last day, newest first, by `who`; `readOnly` as LookupEvents labels them.
function stream(name: string, count: number, who: Partial<TrailEvent>, readOnly = false): Row[] {
  const end = START - 20 * 60_000;
  const step = Math.floor((24 * 3_600_000) / Math.max(count, 1));
  return Array.from({ length: count }, (_, i) => {
    nextId += 1;
    const id = `${String(nextId).padStart(8, "0")}-0000-4000-8000-000000000000`;
    const r = lookupRow(id, name, new Date(end - i * step).toISOString(), { ...who, readOnly });
    return { ...r, ReadOnly: readOnly ? "true" : "false" };
  });
}

// `count` rows of `name` in the window's newest minutes, one every two seconds, newest first.
function recent(name: string, count: number, who: Partial<TrailEvent>, readOnly = false): Row[] {
  const end = START - 16 * 60_000;
  return Array.from({ length: count }, (_, i) => {
    nextId += 1;
    const id = `${String(nextId).padStart(8, "0")}-0000-4000-8000-000000000000`;
    const r = lookupRow(id, name, new Date(end - i * 2000).toISOString(), { ...who, readOnly });
    return { ...r, ReadOnly: readOnly ? "true" : "false" };
  });
}

const service: Partial<TrailEvent> = { userIdentity: { type: "AWSService", invokedBy: "config.amazonaws.com" } };

const newestFirst = (rows: Row[]): Row[] => [...rows].sort((a, b) => b.EventTime.getTime() - a.EventTime.getTime());

function answer(table: Map<string, Row[]>) {
  return (input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    const from = input.StartTime?.getTime() ?? 0;
    const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
    const all = (table.get(`${a?.AttributeKey}=${a?.AttributeValue}`) ?? []).filter(
      (r) => r.EventTime.getTime() >= from && r.EventTime.getTime() <= to,
    );
    const page = Number(input.NextToken ?? "0");
    const next = (page + 1) * LOOKUP_PAGE_SIZE < all.length;
    return {
      Events: all.slice(page * LOOKUP_PAGE_SIZE, (page + 1) * LOOKUP_PAGE_SIZE),
      ...(next ? { NextToken: String(page + 1) } : {}),
    };
  };
}

// The write sample holds every write row, the named rows among them; a name's own lookup holds its rows alone.
function table(writes: Row[], named: Row[] = []): Map<string, Row[]> {
  const t = new Map<string, Row[]>();
  for (const r of named) t.set(`EventName=${r.EventName}`, [...(t.get(`EventName=${r.EventName}`) ?? []), r]);
  for (const [k, rows] of t) t.set(k, newestFirst(rows));
  t.set("ReadOnly=false", newestFirst([...writes, ...named.filter((r) => r.ReadOnly === "false")]));
  return t;
}

// The collection step's deadline nine minutes after the scope starts, less a minute for the step's own end.
const STEP_UNTIL = START + 8 * 60_000;

interface Overrun {
  idle: boolean;
  // Calls the account's other unfinished events reads still need.
  reserve?: number;
  // The account's call budget.
  calls?: number;
}

function read(
  rows: Map<string, Row[]>,
  overrun?: Overrun,
  refuse?: (key: string) => Error | undefined,
  answers: (input: LookupEventsCommandInput) => unknown = answer(rows),
) {
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    const refused = refuse?.(`${a?.AttributeKey}=${a?.AttributeValue}`);
    if (refused !== undefined) throw refused;
    return answers(input);
  });
  const clock = new FakeClock(START);
  const { ctx, sink } = makeCtx({
    region: GLOBAL_REGION,
    clock,
    budget: {
      deadline_ms: START + 9 * 60_000,
      ...(overrun?.calls === undefined ? {} : { api_calls: new ApiCallBudget(overrun.calls) }),
    },
  });
  return collectCloudTrailEvents(ctx, { clients: offlineClients(), keyed }, sink, {
    lookup_seconds_per_scope: LOOKUP_SECONDS_DEFAULT,
    now: NOW,
    ...(overrun === undefined
      ? {}
      : {
          sample_overrun: {
            until_ms: STEP_UNTIL,
            idle: () => overrun.idle,
            reserve: () => overrun.reserve ?? 0,
          },
        }),
  }).then((r) => ({ r, clock, calls: ctx.budget.api_calls }));
}

const sampleOf = (r: Awaited<ReturnType<typeof collectCloudTrailEvents>>) =>
  r.families.find((f) => f.family === "write_sample");
const nameOf = (r: Awaited<ReturnType<typeof collectCloudTrailEvents>>, name: string) =>
  r.families.flatMap((f) => f.coverage.names).find((n) => n.name === name);

describe("cloudtrail-events: the write sample reads a healthy day whole", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  const HEALTHY = () => stream("CreateNetworkInterface", 25_000, network);

  it("reads on past its share into the step's idle time and drains a day of a cluster's writes", async () => {
    const { r, clock } = await read(table(HEALTHY()), { idle: true });
    expect(sampleOf(r)).toMatchObject({ exhausted: true });
    expect(r.write_count_25h).toBe(25_000);
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    expect(r.receipt.reached_from).toBeUndefined();
    expect(clock.now()).toBeLessThanOrEqual(STEP_UNTIL);
    expect(CollectorReceipt.safeParse(r.receipt).success).toBe(true);
  }, 60_000);

  it("stops at its share when another read waits for a slot, and names where it reached", async () => {
    const { r } = await read(table(HEALTHY()), { idle: false });
    expect(sampleOf(r)).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
    expect(Date.parse(String(r.receipt.reached_from))).toBeGreaterThan(Date.parse(r.window.from));
  }, 60_000);

  it("a trail too busy for the step stops at the step's time, PARTIAL, with the unread oldest part named", async () => {
    const { r, clock } = await read(table(stream("CreateNetworkInterface", 300_000, network)), { idle: true });
    expect(sampleOf(r)).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
    // Newest first: what was read runs from the oldest row reached to the window's end; before it is unread.
    const reached = Date.parse(String(r.receipt.reached_from));
    expect(reached).toBeGreaterThan(Date.parse(r.window.from));
    expect(reached).toBeLessThan(Date.parse(r.window.to));
    expect(r.write_count_25h).toBeLessThan(300_000);
    expect(clock.now()).toBeLessThanOrEqual(STEP_UNTIL + 1000);
    // Under load this took 66.1 s. The sample advances through the full bounded collection window.
  }, 200_000);
});

describe("cloudtrail-events: a drained write sample vouches for the write names a page cap stopped", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  // A person's 300 alarm writes in the day: past the name's cap of DEFAULT_PAGES_PER_EVENT_NAME pages.
  const ALARMS = () => stream("PutMetricAlarm", 300, person);

  it("the capped write name reads whole from the sample: no stop, no flood, every row counted", async () => {
    const { r } = await read(table(stream("CreateNetworkInterface", 1_000, network), ALARMS()));
    expect(nameOf(r, "PutMetricAlarm")).toMatchObject({
      exhausted: true,
      rows: 300,
      pages: DEFAULT_PAGES_PER_EVENT_NAME,
    });
    expect(nameOf(r, "PutMetricAlarm")?.stop).toBeUndefined();
    expect(r.families.find((f) => f.family === "alarm_path")?.coverage.status).toBe("OK");
    expect(r.receipt).toMatchObject({ status: "OK" });
    expect(r.receipt.reached_from).toBeUndefined();
    expect(r.pressure.flooded).toEqual([]);
  }, 60_000);

  // Not vouched for: read whole by its own read, past its cap.
  const readOn = { exhausted: true, pages: 300 / LOOKUP_PAGE_SIZE };

  it("a read-only name the sample cannot hold reads on past its cap by its own read", async () => {
    const { r } = await read(
      table(stream("CreateNetworkInterface", 1_000, network), stream("GetParameter", 300, person, true)),
    );
    expect(nameOf(r, "GetParameter")).toMatchObject({ ...readOn, rows: 300 });
    expect(r.receipt).toMatchObject({ status: "OK" });
    expect(r.pressure.flooded).toEqual([]);
  }, 60_000);

  it("a capped write name whose rows are not all writes is not vouched for", async () => {
    const mixed = [...ALARMS(), ...stream("PutMetricAlarm", 1, person, true)];
    const { r } = await read(table(stream("CreateNetworkInterface", 1_000, network), mixed));
    // Its own read returned every row: the sample's rows past its cap are not counted twice.
    expect(nameOf(r, "PutMetricAlarm")).toMatchObject({
      exhausted: true,
      rows: 301,
      pages: Math.ceil(301 / LOOKUP_PAGE_SIZE),
    });
  }, 60_000);

  it("a sample that did not drain vouches for nothing: the capped write name keeps its stop", async () => {
    const { r } = await read(table(stream("CreateNetworkInterface", 300_000, network), ALARMS()), { idle: false });
    expect(sampleOf(r)).toMatchObject({ exhausted: false });
    expect(nameOf(r, "PutMetricAlarm")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(r.pressure.flooded.map((f) => f.top_name)).toEqual(["PutMetricAlarm"]);
  }, 120_000);

  it("a sample that did not drain vouches for nothing even when it read every row of the capped name", async () => {
    // The person's alarm writes are the newest of the window, so the sample reads all of them before it stops.
    const alarms = recent("PutMetricAlarm", 300, person);
    const { r } = await read(table(stream("CreateNetworkInterface", 300_000, network), alarms), { idle: false });
    expect(sampleOf(r)).toMatchObject({ exhausted: false });
    expect(nameOf(r, "PutMetricAlarm")).toMatchObject({ exhausted: false, stop: "PageBudget" });
  }, 120_000);

  it("only a name on the list of writes is vouched for, whatever its rows say", async () => {
    // A read-only name whose rows the read labels writes: never vouched, the sample cannot be the stream it is in.
    const labelled = stream("GetParameter", 300, person);
    const { r } = await read(table(stream("CreateNetworkInterface", 1_000, network), labelled));
    expect(nameOf(r, "GetParameter")).toMatchObject(readOn);
    // A name on neither list: its 300 newest rows are writes and 100 older ones read-only, which the cap never reaches.
    const session = [...recent("StartSession", 300, person), ...stream("StartSession", 100, person, true)];
    const { r: r2 } = await read(table(stream("CreateNetworkInterface", 1_000, network), session));
    expect(nameOf(r2, "StartSession")).toMatchObject({ exhausted: true, pages: 400 / LOOKUP_PAGE_SIZE });
  }, 60_000);

  it("a write name its cap stopped on empty pages is not vouched for", async () => {
    // LookupEvents may answer empty pages that still carry a token: the cap stops the read with no row seen.
    const rows = table(stream("CreateNetworkInterface", 1_000, network));
    const empty = answer(rows);
    const { r } = await read(rows, undefined, undefined, (input) => {
      const a = input.LookupAttributes?.[0];
      if (a?.AttributeValue !== "PutMetricAlarm") return empty(input);
      return { Events: [], NextToken: String(Number(input.NextToken ?? "0") + 1) };
    });
    expect(nameOf(r, "PutMetricAlarm")).toMatchObject({ exhausted: false, stop: "PageBudget", rows: 0 });
    expect(r.receipt.status).toBe("PARTIAL");
  }, 60_000);

  it("a name the principal-creation read stopped at its cap reads whole from the drained sample too", async () => {
    const { r } = await read(
      table(stream("CreateNetworkInterface", 1_000, network), stream("CreateRole", 300, person)),
    );
    expect(nameOf(r, "CreateRole")).toMatchObject({ exhausted: true, rows: 300 });
    expect(r.principal_read).toMatchObject({ rows: 300 });
    expect(r.receipt).toMatchObject({ status: "OK" });
    expect(r.pressure.flooded).toEqual([]);
  }, 60_000);

  it("a family keeps the stop of a name still short after another is vouched for", async () => {
    // host_exec: SendCommand fails outright; ModifyInstanceAttribute, later in the family, stops at its cap.
    const refused = Object.assign(new Error("bad request"), {
      name: "ValidationException",
      $fault: "client",
      $metadata: { httpStatusCode: 400 },
    });
    const { r } = await read(
      table(stream("CreateNetworkInterface", 1_000, network), stream("ModifyInstanceAttribute", 300, person)),
      undefined,
      (key) => (key === "EventName=SendCommand" ? refused : undefined),
    );
    expect(nameOf(r, "ModifyInstanceAttribute")).toMatchObject({ exhausted: true, rows: 300 });
    const family = r.families.find((f) => f.family === "host_exec");
    expect(family).toMatchObject({ exhausted: false, stop: "Error" });
    expect(family?.coverage.status).toBe("PARTIAL");
    // Vouched alone, the family reads whole: no stop is left on it.
    const { r: r2 } = await read(
      table(stream("CreateNetworkInterface", 1_000, network), stream("ModifyInstanceAttribute", 300, person)),
    );
    const whole = r2.families.find((f) => f.family === "host_exec");
    expect(whole).toMatchObject({ exhausted: true });
    expect(whole?.stop).toBeUndefined();
  }, 60_000);

  it("a family whose capped name is vouched for still files the time its exempt rows spent", async () => {
    // alert_cut: a person's capped writes on its first name, then AWS's own rows on six names, forty pages each, run
    // the slice out of its seconds before its later names are read.
    const [first, ...rest] = EVENT_FAMILIES.alert_cut;
    const own = rest.slice(0, 6).flatMap((n) => stream(n, 40 * LOOKUP_PAGE_SIZE, service));
    const { r } = await read(
      table(stream("CreateNetworkInterface", 1_000, network), [...stream(String(first), 300, person), ...own]),
      { idle: true },
    );
    expect(nameOf(r, String(first))).toMatchObject({ exhausted: true });
    expect(r.families.find((f) => f.family === "alert_cut")).toMatchObject({ stop: "SecondsBudget" });
    expect(r.pressure.flooded).toEqual([expect.objectContaining({ subject: "alert_cut", names: 6 })]);
  }, 120_000);
});

describe("cloudtrail-events: reading on keeps the calls the account's other events reads need", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  // Sixteen other regions' events reads of a seventeen-region account, each its scope's calls (collect.ts).
  const OTHERS = 16 * 706;

  it("stops at the call budget when only the others' calls are left, PARTIAL and saying so", async () => {
    const { r, calls } = await read(table(stream("CreateNetworkInterface", 25_000, network)), {
      idle: true,
      reserve: OTHERS,
      calls: OTHERS + 700,
    });
    expect(sampleOf(r)).toMatchObject({ exhausted: false, stop: "ApiBudget" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
    expect(calls.remaining).toBeGreaterThanOrEqual(OTHERS);
  }, 60_000);

  it("with no other read left to serve, the same calls read the day whole", async () => {
    const { r } = await read(table(stream("CreateNetworkInterface", 25_000, network)), {
      idle: true,
      reserve: 0,
      calls: OTHERS + 700,
    });
    expect(sampleOf(r)).toMatchObject({ exhausted: true });
    expect(r.receipt.status).toBe("OK");
  }, 60_000);
});
