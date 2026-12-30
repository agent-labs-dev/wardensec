import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { objectLine, parseLaneMessage } from "../../lane/event.js";
import { makeCtx } from "./__fixtures__/context.js";
import { VirtualClock } from "./__fixtures__/virtual-clock.js";
import {
  collectLaneObjects,
  LANE_GET_CONCURRENCY,
  LANE_OBJECT_MAX_BYTES,
  type LaneObjectReader,
  LaneObjectTooLarge,
} from "./trail-stream.js";

// (to): the tick reads the lane's events/ objects as its source. The objects are made here the way the drain makes them
// (parseLaneMessage, then objectLine), so this reads what the lane writes.

const REGION = "eu-west-1";
const A = "111122223333";
const B = "444455556666";
const NOW = "2026-10-20T09:00:00.000Z";
const SCOPE = { accounts: new Set([A, B]), regions: new Set([REGION, "us-east-1"]) };

let n = 0;
function line(name: string, source: string, at: string, over: Record<string, unknown> = {}, account = A): string {
  n += 1;
  const body = JSON.stringify({
    version: "0",
    id: "a1b2c3d4-0000-4000-8000-000000000001",
    "detail-type": "AWS API Call via CloudTrail",
    source: `aws.${source.split(".")[0]}`,
    account,
    time: at,
    region: REGION,
    resources: [],
    detail: {
      eventVersion: "1.09",
      eventID: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
      eventTime: at,
      eventName: name,
      eventSource: source,
      awsRegion: REGION,
      readOnly: false,
      recipientAccountId: account,
      userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${account}:assumed-role/ops/alice` },
      ...over,
    },
  });
  const p = parseLaneMessage(body, SCOPE);
  if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
  return objectLine(p.event, { queue: "lane", messageId: `m-${n}` });
}

const object = (lines: string[]) => gzipSync(Buffer.from(lines.join("\n"), "utf8"));

function reader(
  objects: Record<string, Uint8Array>,
  fail: { list?: boolean; get?: string } = {},
): LaneObjectReader & {
  asked: string[];
} {
  const asked: string[] = [];
  return {
    asked,
    list(prefix) {
      asked.push(prefix);
      if (fail.list) return Promise.reject(new Error("denied"));
      return Promise.resolve(Object.keys(objects).filter((k) => k.startsWith(prefix)));
    },
    get(key) {
      const o = objects[key];
      if (fail.get === key || o === undefined) return Promise.reject(new Error("unreadable"));
      return Promise.resolve(o);
    },
  };
}

const K1 = "events/2026/10/20/08/20261020T080000Z-0a0b0c0d-0000.ndjson.gz";
const K2 = "events/2026/10/20/08/20261020T080500Z-0a0b0c0e-0001.ndjson.gz";

describe("the lane's events/ objects as the tick's source", () => {
  it("reads every object of the window, pages each family once, and returns every id for LANE_GAP", async () => {
    const stop = line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z");
    const write = line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:20:00Z", {}, B);
    const old = line("CreateTags", "ec2.amazonaws.com", "2026-10-20T06:00:00Z");
    const lane = reader({ [K1]: object([stop, write]), [K2]: object([stop, old]) });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, {
      now: NOW,
      window_hours: 2,
      families: ["tamper", "write_sample"],
    });
    // The hour before the window too: an object written a little before `from` by the drain's clock.
    expect(lane.asked).toEqual([
      "events/2026/10/20/06/",
      "events/2026/10/20/07/",
      "events/2026/10/20/08/",
      "events/2026/10/20/09/",
    ]);
    expect(r.complete).toBe(true);
    expect(r.objects).toBe(2);
    // The duplicate (redelivered) line is read once. Objects are selected by when they were drained, so
    // the event from before the window that drained inside it is read too (it was never read by an earlier tick).
    expect(r.lane_ids).toHaveLength(3);
    expect(r.lane_ids.some((id) => id.startsWith(`${B}:`))).toBe(true);
    expect(r.rows).toEqual({ tamper: 1, write_sample: 2 });
    // The families vouch up to the delivery horizon, not to `now`.
    expect(r.window).toEqual({ from: "2026-10-20T07:00:00.000Z", to: "2026-10-20T08:40:00.000Z" });
    expect(r.families.map((f) => [f.family, f.coverage.status])).toEqual([
      ["tamper", "OK"],
      ["write_sample", "OK"],
    ]);
    const tamper = r.families[0]?.coverage;
    expect(tamper?.names.find((x) => x.name === "StopLogging")).toMatchObject({ rows: 1, exhausted: true });
    expect(pages.map((p) => [p.source.api, p.items])).toEqual([
      ["s3:GetObject", 1],
      ["s3:GetObject", 2],
    ]);
    const body = pages[0]?.body as { Events: { EventName: string; CloudTrailEvent: unknown }[] };
    expect(body.Events[0]?.EventName).toBe("StopLogging");
  });

  it("vouches for no absence when an object could not be listed or read", async () => {
    for (const fail of [{ list: true }, { get: K2 }]) {
      const lane = reader(
        { [K1]: object([line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z")]), [K2]: object([]) },
        fail,
      );
      const { ctx, sink } = makeCtx({ region: REGION });
      const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["tamper"] });
      expect(r.complete).toBe(false);
      expect(r.families[0]?.coverage.status).toBe("PARTIAL");
      expect(r.families[0]?.coverage.names.every((x) => !x.exhausted)).toBe(true);
      expect(r.receipt.status).not.toBe("OK");
    }
  });

  it("skips keys that are not the drain's, lines that are not its shape, and a compression bomb", async () => {
    const good = line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z");
    const bomb = gzipSync(Buffer.alloc(80 * 1024 * 1024, 0x20));
    const lane = reader({
      [K1]: object([good, "not json", '{"v":1,"event":{"account":"{{x}}","detail":{}}}', '{"v":1,"event":[]}']),
      "events/2026/10/20/08/../../secret.ndjson.gz": object([good]),
      "events/2026/10/20/08/notes.txt": object([good]),
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["tamper"] });
    expect(r.objects).toBe(1);
    expect(r.lane_ids).toHaveLength(1);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", next_token_exhausted: false });
    expect(r.families[0]?.coverage.status).toBe("PARTIAL");
    expect(r.receipt.errors.map((e) => e.code)).toContain("RecordUnparsed");
    const bombed = reader({ [K1]: bomb });
    const b = await collectLaneObjects(makeCtx({ region: REGION }).ctx, { lane: bombed }, () => undefined, {
      now: NOW,
      window_hours: 2,
      families: ["tamper"],
    });
    // Never read: refused by name and counted, and the read goes on (nothing the drain writes is this large).
    expect(b.objects).toBe(0);
    expect(b.lane_ids).toEqual([]);
    expect(b.receipt.errors).toEqual([expect.objectContaining({ code: "ObjectTooLarge", count: 1 })]);
  });

  it("vouches for no name the forwarders never carry: reads, data events, recon when off (review v1-14b)", async () => {
    const lane = reader({ [K1]: object([line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:10:00Z")]) });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, {
      now: NOW,
      window_hours: 2,
      families: ["ember_probe", "sign", "object_data", "cognito", "tamper"],
    });
    expect(r.complete).toBe(true);
    const by = new Map(r.families.map((f) => [f.family, f.coverage]));
    for (const family of ["ember_probe", "sign", "object_data"] as const) {
      expect(by.get(family)).toMatchObject({ status: "PARTIAL", reason: "NotForwarded" });
    }
    expect(by.get("ember_probe")?.names.find((x) => x.name === "GetSecretValue")).toMatchObject({
      exhausted: false,
      stop: "NotForwarded",
    });
    expect(by.get("sign")?.names.find((x) => x.name === "Decrypt")?.exhausted).toBe(false);
    expect(by.get("object_data")?.names.find((x) => x.name === "GetObject")?.exhausted).toBe(false);
    // cognito's ListUsers is a read: carried only with the recon rule on.
    expect(by.get("cognito")?.status).toBe("PARTIAL");
    expect(by.get("cognito")?.names.find((x) => x.name === "AdminCreateUser")?.exhausted).toBe(true);
    expect(by.get("tamper")?.status).toBe("OK");
  });

  it("reads calls a stalled lane drained late, in a later window (review v1-14b)", async () => {
    // Calls at 06:10, drained at 08:30 after a two-hour stall; the tick of 07:00 to 09:00 reads them.
    const late = "events/2026/10/20/08/20261020T083000Z-0a0b0c0f-0002.ndjson.gz";
    const lane = reader({ [late]: object([line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T06:10:00Z")]) });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["tamper"] });
    expect(r.rows).toEqual({ tamper: 1 });
    expect(pages[0]?.items).toBe(1);
    // An object drained before the window (by more than the key skew) is the earlier tick's, not re-read.
    const early = "events/2026/10/20/06/20261020T064000Z-0a0b0c10-0003.ndjson.gz";
    const lane2 = reader({
      [early]: object([line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T06:39:00Z")]),
    });
    const r2 = await collectLaneObjects(makeCtx({ region: REGION }).ctx, { lane: lane2 }, () => undefined, {
      now: NOW,
      window_hours: 2,
      families: ["tamper"],
    });
    expect(r2.objects).toBe(0);
  });

  it("stops at the window's byte or event budget, every family PARTIAL, and pages a family in bounded pages (review v1-14b)", async () => {
    const many = Array.from({ length: 2_500 }, (_, i) =>
      line("CreateTags", "ec2.amazonaws.com", `2026-10-20T08:${String(10 + (i % 40)).padStart(2, "0")}:00Z`),
    );
    const lane = reader({ [K1]: object(many) });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["write_sample"] });
    expect(r.rows).toEqual({ write_sample: 2_500 });
    expect(pages.map((p) => p.items)).toEqual([1_000, 1_000, 500]);
    for (const budget of [{ max_window_events: 100 }, { max_window_bytes: 10_000 }]) {
      const b = await collectLaneObjects(makeCtx({ region: REGION }).ctx, { lane }, () => undefined, {
        now: NOW,
        window_hours: 2,
        families: ["tamper", "write_sample"],
        ...budget,
      });
      expect(b.complete).toBe(false);
      expect(b.families.every((f) => f.coverage.status === "PARTIAL")).toBe(true);
      expect(b.receipt.status).not.toBe("OK");
    }
  });

  it("reads in the hub's region only", async () => {
    const { ctx, sink } = makeCtx({ region: "global" });
    await expect(
      collectLaneObjects(ctx, { lane: reader({}) }, sink, { now: NOW, window_hours: 1, families: [] }),
    ).rejects.toThrow(RangeError);
  });
});

describe("the lane's objects under a paced store", () => {
  // Six hours of a live lane: a drain cycle a minute, one object each, every GET answering in 200 ms.
  const HOURS = 6;
  const GET_MS = 200;
  function laneOf(clock: VirtualClock, fail?: number) {
    const objects: Record<string, Uint8Array> = {};
    const keys: string[] = [];
    const start = Date.parse(NOW) - HOURS * 3_600_000;
    for (let m = 0; m < HOURS * 60; m += 1) {
      const at = new Date(start + m * 60_000);
      const stamp = at.toISOString().replace(/[-:]/g, "").slice(0, 15);
      const hour = at.toISOString().slice(0, 13).replace(/[-T]/g, "/");
      const key = `events/${hour}/${stamp}Z-0a0b0c0d-${String(m).padStart(4, "0")}.ndjson.gz`;
      keys.push(key);
      objects[key] = object([line("CreateTags", "ec2.amazonaws.com", at.toISOString())]);
    }
    const base = reader(objects, fail === undefined ? {} : { get: keys[fail] });
    return {
      keys,
      lane: {
        ...base,
        get: async (key: string) => {
          await clock.sleep(GET_MS);
          return await base.get(key);
        },
      } as LaneObjectReader,
    };
  }

  it("fetches a batch of objects at once: six hours take seconds, and the rows keep the keys' order", async () => {
    const clock = new VirtualClock(Date.parse(NOW));
    const { keys, lane } = laneOf(clock);
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await clock.drive(
      collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: HOURS, families: ["write_sample"] }),
    );
    expect(r.complete).toBe(true);
    // Batched within each hour's listing: an hour's sixty objects in four rounds, not sixty.
    const wall = clock.now() - Date.parse(NOW);
    expect(wall).toBeLessThanOrEqual((HOURS + 1) * Math.ceil(60 / LANE_GET_CONCURRENCY) * GET_MS);
    expect(wall).toBeLessThan((keys.length * GET_MS) / 10);
    const times = pages.flatMap((p) =>
      ((p.body as { Events?: { EventTime: string }[] }).Events ?? []).map((e) => e.EventTime),
    );
    expect(times.length).toBeGreaterThan(300);
    expect(times).toEqual([...times].sort());
  });

  it("stops at the first object it could not read, in key order, whatever order the fetches finish in", async () => {
    const clock = new VirtualClock(Date.parse(NOW));
    const { lane } = laneOf(clock, 100);
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await clock.drive(
      collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: HOURS, families: ["write_sample"] }),
    );
    expect(r.complete).toBe(false);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed" });
  });
});

describe("a lane object larger than any batch the drain writes", () => {
  const K3 = "events/2026/10/20/08/20261020T081000Z-0a0b0c0f-0002.ndjson.gz";
  it("is refused by name and counted, and the objects around it are still read", async () => {
    const before = line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:01:00Z");
    const after = line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:11:00Z");
    // Unpacks past the bound: a forged object, or anything that is not one of the drain's batches.
    const huge = gzipSync(Buffer.alloc(LANE_OBJECT_MAX_BYTES + 1, 0x20));
    const lane = reader({ [K1]: object([before]), [K2]: huge, [K3]: object([after]) });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["write_sample"] });
    expect(r.complete).toBe(false);
    expect(r.families[0]?.coverage.status).toBe("PARTIAL");
    expect(r.receipt.errors).toEqual([expect.objectContaining({ code: "ObjectTooLarge", count: 1 })]);
    const ids = pages.flatMap((p) =>
      ((p.body as { Events?: { EventId: string }[] }).Events ?? []).map((e) => e.EventId),
    );
    expect(ids).toHaveLength(2);
  });

  it("is refused the same when the store says so before it is unpacked", async () => {
    const one = line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:01:00Z");
    const base = reader({ [K1]: object([one]), [K2]: object([one]) });
    const lane: LaneObjectReader = {
      ...base,
      get: (key) => (key === K2 ? Promise.reject(new LaneObjectTooLarge()) : base.get(key)),
    };
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["write_sample"] });
    expect(r.complete).toBe(false);
    expect(r.families[0]?.coverage.status).toBe("PARTIAL");
    expect(r.receipt.errors).toEqual([expect.objectContaining({ code: "ObjectTooLarge", count: 1 })]);
  });
});

describe("a lane object that does not unpack", () => {
  const K3 = "events/2026/10/20/08/20261020T081000Z-0a0b0c0f-0002.ndjson.gz";
  const before = line("StopLogging", "cloudtrail.amazonaws.com", "2026-10-20T08:01:00Z");
  const after = line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:11:00Z");
  const whole = object([line("CreateTags", "ec2.amazonaws.com", "2026-10-20T08:06:00Z")]);
  const flipped = Buffer.from(whole);
  flipped.writeUInt8((flipped.at(-6) ?? 0) ^ 0xff, flipped.length - 6);

  it.each([
    ["not gzip at all", Buffer.from("not a gzip stream")],
    ["empty", Buffer.alloc(0)],
    ["cut short", Buffer.from(whole.subarray(0, whole.length - 12))],
    ["damaged, so its checksum is wrong", flipped],
  ])("is counted and passed over when it is %s, and the healthy events beside it are kept", async (_, corrupt) => {
    const lane = reader({ [K1]: object([before]), [K2]: corrupt, [K3]: object([after]) });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, {
      now: NOW,
      window_hours: 2,
      families: ["tamper", "write_sample"],
    });
    expect(r.objects).toBe(2);
    expect(r.lane_ids).toHaveLength(2);
    expect(r.rows).toEqual({ tamper: 1, write_sample: 1 });
    const names = pages.flatMap((p) =>
      ((p.body as { Events?: { EventName: string }[] }).Events ?? []).map((e) => e.EventName),
    );
    expect(names).toEqual(["StopLogging", "CreateTags"]);
    expect(r.newest).toBe("2026-10-20T08:11:00Z");
    // The gap is on the receipt, and the window vouches for no absence.
    expect(r.receipt.errors).toEqual([expect.objectContaining({ code: "ObjectUnreadable", count: 1 })]);
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.complete).toBe(false);
    for (const f of r.families) {
      expect(f.coverage.status).toBe("PARTIAL");
      expect(f.coverage.names.every((x) => !x.exhausted)).toBe(true);
    }
  });

  it("counts every one of them", async () => {
    const bad = Buffer.from("x");
    const lane = reader({ [K1]: bad, [K2]: object([before]), [K3]: bad });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["tamper"] });
    expect(r.rows).toEqual({ tamper: 1 });
    expect(r.receipt.errors).toEqual([expect.objectContaining({ code: "ObjectUnreadable", count: 2 })]);
  });

  it("still stops the window on a read that failed, which may answer on the next run", async () => {
    const lane = reader({ [K1]: object([before]), [K2]: object([after]) }, { get: K2 });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectLaneObjects(ctx, { lane }, sink, { now: NOW, window_hours: 2, families: ["tamper"] });
    expect(r.rows).toEqual({});
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed" });
  });
});
