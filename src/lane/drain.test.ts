import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import { SigningError } from "../awslite/sigv4.js";
import type { CloudTrailClient, LookupRead } from "../awslite/svc/cloudtrail.js";
import { type DeleteEntry, type QueueMessage, type ReceiveOptions, sqsClient } from "../awslite/svc/sqs.js";
import { Fake, jsonAnswer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import {
  type CycleInput,
  cloudTrailFetch,
  type FetchRequest,
  LANE_SQS_DEADLINE_MS,
  type LaneHit,
  type LaneObjectStore,
  type LaneQueueClient,
  laneSqsClient,
  runCycle,
  SeenIds,
  s3LaneStore,
} from "./drain.js";
import type { LaneScope, TrailEvent } from "./event.js";
import { EVENT_WORK, EventOutcomeRecord, outcomeKeyOf, trailIdentity } from "./event-outcome.js";
import { parseReceipt } from "./receipt.js";
import { LaneRulesFault } from "./rules/lr-shared.js";
import { HANDED_OFF } from "./seeds.js";

// The lane drain: priority first, step 3 on every event, persist before delete, de-duplicated by event id, rules on
// each event, nothing dropped quietly, a receipt every cycle.

const SCOPE: LaneScope = { accounts: new Set(["111122223333"]), regions: new Set(["us-east-1"]) };
const PRIORITY = "https://sqs.us-east-1.amazonaws.com/111122223333/wardensec-lane-priority";
const LANE = "https://sqs.us-east-1.amazonaws.com/111122223333/wardensec-lane";
const START = Date.UTC(2026, 9, 20, 8, 5, 0);
const CYCLE = "20261020T080500Z-0a1b2c3d";

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function body(n: number, over: Record<string, unknown> = {}, env: Record<string, unknown> = {}): string {
  return JSON.stringify({
    version: "0",
    id: uuid(90_000 + n),
    "detail-type": "AWS API Call via CloudTrail",
    source: "aws.iam",
    account: "111122223333",
    time: "2026-10-20T08:04:00Z",
    region: "us-east-1",
    resources: [],
    detail: {
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/dev", accountId: "111122223333" },
      eventTime: "2026-10-20T08:04:00Z",
      eventSource: "iam.amazonaws.com",
      eventName: "TagRole",
      awsRegion: "us-east-1",
      eventID: uuid(n),
      recipientAccountId: "111122223333",
      ...over,
    },
    ...env,
  });
}

type Log = string[];

class FakeSqs implements LaneQueueClient {
  readonly queues = new Map<string, { id: string; body: string; sent: number }[]>([
    [PRIORITY, []],
    [LANE, []],
  ]);
  readonly deleted: string[] = [];
  inFlight = 0;
  maxInFlight = 0;
  receives: { queue: string; wait: number; at: number }[] = [];
  failDelete = false;
  onReceive: ((queue: string) => void) | null = null;
  private n = 0;

  constructor(
    private readonly clock: { t: number },
    private readonly log: Log,
  ) {}

  push(queue: string, b: string, sent = this.clock.t - 1_000): string {
    const id = `m-${++this.n}`;
    this.queues.get(queue)?.push({ id, body: b, sent });
    return id;
  }

  async receiveMessage(queueUrl: string, o: ReceiveOptions = {}): Promise<readonly QueueMessage[]> {
    const startedAt = this.clock.t;
    this.receives.push({
      queue: queueUrl === PRIORITY ? "priority" : "lane",
      wait: o.waitTimeSeconds ?? 0,
      at: startedAt,
    });
    this.onReceive?.(queueUrl);
    this.inFlight++;
    this.maxInFlight = Math.max(this.maxInFlight, this.inFlight);
    await Promise.resolve();
    const q = this.queues.get(queueUrl) ?? [];
    const take = q.splice(0, o.maxNumberOfMessages ?? 1);
    this.inFlight--;
    if (take.length === 0) this.clock.t = Math.max(this.clock.t, startedAt + (o.waitTimeSeconds ?? 0) * 1000 + 10);
    else this.clock.t += 10;
    this.log.push(`receive ${queueUrl === PRIORITY ? "priority" : "lane"} ${take.length}`);
    return take.map((m) => ({
      messageId: m.id,
      receiptHandle: `h-${m.id}`,
      body: m.body,
      md5OfBody: createHash("md5").update(m.body).digest("hex"),
      attributes: { SentTimestamp: String(m.sent) },
    }));
  }

  async deleteMessageBatch(_queueUrl: string, entries: readonly DeleteEntry[]) {
    await Promise.resolve();
    if (this.failDelete) throw new Error("throttled");
    this.log.push(`delete ${entries.length}`);
    for (const e of entries) this.deleted.push(e.receiptHandle.slice(2));
    return { deleted: entries.map((e) => e.id), failed: [] };
  }
}

class FakeStore implements LaneObjectStore {
  readonly objects = new Map<string, Uint8Array>();
  fail: RegExp | null = null;
  constructor(private readonly log: Log) {}
  get(key: string) {
    return Promise.resolve(this.objects.get(key) ?? null);
  }
  async putIfAbsent(key: string, b: Uint8Array) {
    await Promise.resolve();
    if (this.fail?.test(key)) throw new Error("s3 down");
    if (this.objects.has(key)) return { ok: false as const, reason: "exists" as const };
    this.objects.set(key, b);
    this.log.push(`put ${key.split("/")[0]}`);
    return { ok: true as const };
  }
  lines(prefix: string): Record<string, unknown>[] {
    const out: Record<string, unknown>[] = [];
    for (const [k, v] of [...this.objects].sort(([a], [b]) => (a < b ? -1 : 1))) {
      if (!k.startsWith(prefix) || !k.endsWith(".ndjson.gz")) continue;
      for (const l of gunzipSync(v).toString("utf8").split("\n")) if (l !== "") out.push(JSON.parse(l));
    }
    return out;
  }
}

function setup(over: Partial<CycleInput> = {}) {
  const clock = { t: START };
  const log: Log = [];
  const sqs = new FakeSqs(clock, log);
  const store = new FakeStore(log);
  const fetches: FetchRequest[] = [];
  const handed: LaneHit[][] = [];
  const ruleSaw: string[] = [];
  const input: CycleInput = {
    cycleId: CYCLE,
    clock: () => clock.t,
    budgetMs: 60_000,
    scope: SCOPE,
    queues: { priority: PRIORITY, lane: LANE },
    sqs,
    store,
    seen: new SeenIds(),
    rules: (e: TrailEvent) => {
      ruleSaw.push(e.eventId);
      if (e.eventName === "StopLogging") return [{ rule: "LR-01", severity: "critical", eventId: e.eventId }];
      if (e.eventName === "TagRole") return [{ rule: "LR-11", severity: "medium", eventId: e.eventId }];
      return [];
    },
    fetch: async (r) => {
      await Promise.resolve();
      fetches.push(r);
      return "found";
    },
    handOff: async (hits) => {
      await Promise.resolve();
      handed.push([...hits]);
      return { casesSeeded: hits.length, plansRequested: hits.length, budgetStops: 0 };
    },
    ...over,
  };
  return { clock, log, sqs, store, fetches, handed, ruleSaw, input };
}

it("keeps the verification reason live while writing an answer older readers can replay", async () => {
  const reason = "policy_or_block_change_requiring_verification";
  const s = setup({
    rules: (e) => [{ rule: "LR-06", severity: "high", reason, eventId: e.eventId }],
  });
  const message = body(32, { eventName: "PutBucketPolicy", eventSource: "s3.amazonaws.com" }, { source: "aws.s3" });
  s.sqs.push(PRIORITY, message);
  const first = await runCycle(s.input);
  expect(first.hits[0]?.reason).toBe(reason);
  const saved = [...s.store.objects].find(([key]) => key.startsWith(`${EVENT_WORK}evaluated/`));
  const answer = JSON.parse(Buffer.from(saved?.[1] ?? []).toString());
  expect(answer.hits).toEqual([{ rule: "LR-06", severity: "high", eventId: uuid(32) }]);
  const replay = setup({ rules: s.input.rules });
  if (!saved) throw new Error("missing saved answer");
  replay.store.objects.set(saved[0], saved[1]);
  replay.sqs.push(PRIORITY, message);
  expect((await runCycle(replay.input)).hits).toEqual(first.hits);
});

it("retains the source account of counted and handed-off hits for a reused event id", async () => {
  const accounts = ["111122223333", "444455556666"];
  const s = setup({ scope: { ...SCOPE, accounts: new Set(accounts) } });
  for (const account of accounts) {
    s.sqs.push(PRIORITY, body(1, { recipientAccountId: account }, { account }));
    s.sqs.push(PRIORITY, body(2, { recipientAccountId: account, eventName: "StopLogging" }, { account }));
  }
  await runCycle(s.input);
  await Promise.resolve();
  const saved = [...s.store.objects].find(([key]) => key.startsWith("lane/hits/LR-11/"));
  expect(JSON.parse(Buffer.from(saved?.[1] ?? []).toString()).hits).toMatchObject(
    accounts.map((account) => ({ account, event_id: uuid(1) })),
  );
  expect(s.handed.flat()).toMatchObject(accounts.map((account) => ({ account, eventId: uuid(2) })));
});

it("hands Cases exactly the grades the rule pages name as handed off, and only counts the rest", async () => {
  const grades = ["critical", "high", "medium", "low", "info"] as const;
  const s = setup({
    rules: (e: TrailEvent) => {
      const n = grades.findIndex((_, i) => e.eventId === uuid(i + 1));
      const severity = grades[n];
      return severity === undefined ? [] : [{ rule: "LR-13", severity, eventId: e.eventId }];
    },
  });
  for (let n = 1; n <= grades.length; n++) s.sqs.push(PRIORITY, body(n));
  const out = await runCycle(s.input);
  expect(out.hits.map((h) => h.severity).sort()).toEqual([...grades].sort());
  expect(new Set(s.handed.flat().map((h) => h.severity))).toEqual(HANDED_OFF);
});

it.each([59, 60])("EKS allows early redelivery and preserves the retry hour at %i minutes", async (minutes) => {
  const s = setup({ embeddedEks: true, writeCustom: async () => new Set([`111122223333:${uuid(1)}`]) });
  const receive = s.sqs.receiveMessage.bind(s.sqs);
  s.sqs.receiveMessage = async (queue, options) => {
    expect(options?.visibilityTimeout).toBe(60);
    expect(options?.systemAttributes).toContain("ApproximateFirstReceiveTimestamp");
    return (await receive(queue, options)).map((msg) => ({
      ...msg,
      attributes: {
        ...msg.attributes,
        ApproximateReceiveCount: "61",
        ApproximateFirstReceiveTimestamp: String(START - minutes * 60_000),
      },
    }));
  };
  s.sqs.push(PRIORITY, body(1));
  await runCycle(s.input);
  expect(s.sqs.deleted.length).toBe(minutes === 60 ? 1 : 0);
  expect(s.store.lines("lane/rejects/").length).toBe(minutes === 60 ? 1 : 0);
});

it("keeps original queue bytes only for envelopes that change when re-serialised", async () => {
  const s = setup();
  const spaced = ` ${body(42)}\n`;
  s.sqs.push(LANE, body(41));
  s.sqs.push(LANE, spaced);
  await runCycle(s.input);
  const lines = s.store.lines("events/");
  expect(lines).toHaveLength(2);
  expect(lines[0]).not.toHaveProperty("raw");
  expect(lines[1]).toMatchObject({ event: JSON.parse(spaced), raw: spaced });
});

it("evaluates and persists a selected management read through the regular Watch queue", async () => {
  const s = setup();
  const message = s.sqs.push(LANE, body(42, { eventName: "ListRoles", readOnly: true, eventCategory: "Management" }));
  await runCycle(s.input);
  expect(s.ruleSaw).toEqual([uuid(42)]);
  expect(s.store.lines("events/")).toEqual([
    expect.objectContaining({
      queue: "lane",
      event: expect.objectContaining({
        detail: expect.objectContaining({ eventID: uuid(42), eventName: "ListRoles", readOnly: true }),
      }),
    }),
  ]);
  expect(s.sqs.deleted).toContain(message);
  expect(s.handed.flat()).toEqual([]);
});

it("rejects a different service's ListUsers or a data read at intake", async () => {
  const s = setup();
  s.sqs.push(
    LANE,
    body(
      43,
      { eventName: "ListUsers", eventSource: "cognito-idp.amazonaws.com", readOnly: true, eventCategory: "Management" },
      { source: "aws.cognito-idp" },
    ),
  );
  s.sqs.push(LANE, body(44, { eventName: "ListUsers", readOnly: true, eventCategory: "Data" }));
  const cycle = await runCycle(s.input);
  expect(cycle.receipt.persisted).toBe(0);
  expect(s.ruleSaw).toEqual([]);
});

describe("priority first", () => {
  it("drains the priority queue before the lane queue, and checks it again before every lane round", async () => {
    const s = setup();
    for (let n = 1; n <= 12; n++) s.sqs.push(PRIORITY, body(n, { eventName: "StopLogging" }));
    for (let n = 100; n < 103; n++) s.sqs.push(LANE, body(n));
    let injected = false;
    s.sqs.onReceive = (q) => {
      if (q === LANE && !injected) {
        injected = true;
        s.sqs.push(PRIORITY, body(500, { eventName: "StopLogging" }));
      }
    };
    await runCycle(s.input);
    const firstLane = s.sqs.receives.findIndex((r) => r.queue === "lane");
    expect(s.sqs.receives.slice(0, firstLane).map((r) => r.queue)).toEqual(["priority", "priority", "priority"]);
    expect(s.sqs.receives.slice(0, firstLane).every((r) => r.wait === 0)).toBe(true);
    // The event that reached the priority queue during the first lane round is read before the second lane round.
    const events = s.store.lines("events/").map((l) => (l.event as { detail: { eventID: string } }).detail.eventID);
    expect(events.indexOf(uuid(500))).toBeGreaterThan(-1);
    expect(events.slice(0, 12)).toEqual(Array.from({ length: 12 }, (_v, i) => uuid(i + 1)));
    expect(new Set(events).size).toBe(16);
  });

  it("long-polls the lane queue with up to four receives at once, never waiting past the cycle's end", async () => {
    const s = setup({ concurrency: 4, budgetMs: 45_000 });
    await runCycle(s.input);
    expect(s.sqs.maxInFlight).toBe(4);
    const lane = s.sqs.receives.filter((r) => r.queue === "lane");
    expect(lane.length).toBeGreaterThan(0);
    for (const r of lane) expect(r.at + r.wait * 1000).toBeLessThanOrEqual(START + 45_000);
    expect(s.clock.t).toBeLessThanOrEqual(START + 45_000 + 1_000);
  });
});

describe("what the priority queue delivered", () => {
  it("names each priority event by id: kept new, a copy already kept, or one whose write failed; never a lane copy", async () => {
    const s = setup({ budgetMs: 5_000 });
    s.sqs.push(PRIORITY, body(1, { eventName: "StopLogging" }));
    s.sqs.push(PRIORITY, body(1, { eventName: "StopLogging" }));
    s.sqs.push(LANE, body(1, { eventName: "StopLogging" }));
    s.sqs.push(LANE, body(2));
    const out = await runCycle(s.input);
    expect(out.priority).toEqual([
      { eventId: uuid(1), account: "111122223333", region: "us-east-1", kept: "new" },
      { eventId: uuid(1), account: "111122223333", region: "us-east-1", kept: "duplicate" },
    ]);
    const failed = setup({ budgetMs: 5_000 });
    failed.store.fail = /^events\//;
    failed.sqs.push(PRIORITY, body(3, { eventName: "DeleteTrail" }));
    expect((await runCycle(failed.input)).priority).toEqual([
      { eventId: uuid(3), account: "111122223333", region: "us-east-1", kept: "unpersisted" },
    ]);
  });
});

describe("persist before delete", () => {
  it("writes each batch once, write-once, then deletes exactly those messages", async () => {
    const s = setup();
    for (let n = 1; n <= 3; n++) s.sqs.push(LANE, body(n));
    const out = await runCycle(s.input);
    const firstPut = s.log.findIndex((l) => l.startsWith("put events"));
    const firstDelete = s.log.findIndex((l) => l.startsWith("delete"));
    expect(firstPut).toBeGreaterThan(-1);
    expect(firstDelete).toBeGreaterThan(firstPut);
    expect([...s.store.objects.keys()].filter((k) => k.startsWith("events/"))).toEqual([
      `events/2026/10/20/08/${CYCLE}-0001.ndjson.gz`,
    ]);
    expect(s.sqs.deleted.sort()).toEqual(["m-1", "m-2", "m-3"]);
    expect(out.receipt).toMatchObject({ received: 3, persisted: 3, deleted: 3, rejected: 0 });
  });

  it("when the write fails nothing is deleted and the ids are not marked seen, so the redelivery is kept", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1));
    s.store.fail = /^events\//;
    const out = await runCycle(s.input);
    expect(s.sqs.deleted).toEqual([]);
    expect(out.receipt).toMatchObject({ received: 1, persisted: 0, deleted: 0, per_scope: [] });
    expect(out.faults.persist).toBe(1);
    expect(s.input.seen.has("111122223333", uuid(1))).toBe(false);
    // The hand-off waits for the write: a hit on an event not yet persisted is seeded on its redelivery.
    expect(s.handed).toEqual([]);
  });

  it("a delete that fails leaves the messages for redelivery, and the id set drops them then", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1));
    s.sqs.failDelete = true;
    const first = await runCycle(s.input);
    expect(first.receipt).toMatchObject({ persisted: 1, deleted: 0 });
    expect(first.faults.delete).toBe(1);
    // Redelivered in the next cycle: not persisted again, not evaluated again, deleted.
    s.sqs.failDelete = false;
    s.sqs.push(LANE, body(1));
    const sawBefore = s.ruleSaw.length;
    const second = await runCycle({ ...s.input, cycleId: "20261020T081000Z-0a1b2c3e" });
    expect(second.receipt).toMatchObject({ received: 1, persisted: 0, deleted: 1 });
    expect(s.ruleSaw.length).toBe(sawBefore);
  });
});

describe("de-duplication by event id", () => {
  it("drops a duplicate in one batch and across cycles; each is deleted, persisted once, evaluated once", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1));
    s.sqs.push(LANE, body(1));
    s.sqs.push(LANE, body(2));
    const out = await runCycle(s.input);
    expect(out.receipt).toMatchObject({ received: 3, persisted: 2, deleted: 3 });
    expect(s.store.lines("events/")).toHaveLength(2);
    expect(s.ruleSaw).toEqual([uuid(1), uuid(2)]);
  });

  it("the id set keeps 24 hours and a ceiling, oldest out first, and round-trips through its entries", () => {
    const seen = new SeenIds({ maxEntries: 3 });
    seen.add("111122223333", uuid(1), START);
    seen.add("111122223333", uuid(2), START + 1);
    seen.add("111122223333", uuid(3), START + 2);
    seen.add("111122223333", uuid(4), START + 3);
    expect(seen.has("111122223333", uuid(1))).toBe(false);
    expect(seen.has("111122223333", uuid(4))).toBe(true);
    expect(seen.has("444455556666", uuid(4))).toBe(false);
    seen.prune(START + 24 * 3600_000 + 2);
    expect(seen.size).toBe(1);
    const back = SeenIds.restore(seen.entries(), START + 24 * 3600_000 + 2);
    expect(back.has("111122223333", uuid(4))).toBe(true);
    expect(SeenIds.restore([["bad key", START]], START).size).toBe(0);
  });
});

describe("rejects are kept and counted, never dropped quietly", () => {
  it("an inauthentic or unparseable message goes under lane/rejects/ with its closed reason, then is deleted", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1, {}, { source: "custom.forged" }));
    s.sqs.push(LANE, "not json {{format}}");
    s.sqs.push(LANE, body(3));
    const out = await runCycle(s.input);
    expect(out.receipt).toMatchObject({ received: 3, persisted: 1, rejected: 2, deleted: 3 });
    const rejects = s.store.lines("lane/rejects/");
    expect(rejects.map((r) => r.reason).sort()).toEqual(["source", "strict_json"]);
    // The body is kept as bytes, never as a line of text.
    const kept = rejects.find((r) => r.reason === "strict_json") as { body_b64: string };
    expect(Buffer.from(kept.body_b64, "base64").toString("utf8")).toBe("not json {{format}}");
    // Neither reject was a high-signal name: no finding, no fetch.
    expect(out.findings).toEqual([]);
    expect(s.fetches).toEqual([]);
  });

  it("a reject on a high-signal name is a high finding with a LookupEvents fetch", async () => {
    const s = setup();
    s.sqs.push(PRIORITY, body(7, { eventName: "StopLogging", errorCode: "not a code!" }));
    const out = await runCycle(s.input);
    expect(out.findings).toEqual([
      {
        code: "LANE_REJECT_HIGH_SIGNAL",
        severity: "high",
        account: "111122223333",
        region: "us-east-1",
        eventName: "StopLogging",
        eventId: uuid(7),
        reject: "core",
        omitted: [],
        fetch: "found",
      },
    ]);
    expect(s.fetches).toEqual([
      {
        account: "111122223333",
        region: "us-east-1",
        eventId: uuid(7),
        eventName: "StopLogging",
        eventTime: "2026-10-20T08:04:00Z",
      },
    ]);
  });

  it("a throwing fetch is counted but is not a failed cycle: one bad item does not pace the lane", async () => {
    const s = setup({ fetch: () => Promise.reject(new Error("trust policy")) });
    s.sqs.push(PRIORITY, body(7, { eventName: "StopLogging", errorCode: "not a code!" }));
    const out = await runCycle(s.input);
    expect(out.faults.fetch).toBe(1);
    expect(out.failure).toBeNull();
  });

  it("a high-signal reject from outside the scope is still a finding, but nothing is fetched there", async () => {
    const s = setup();
    s.sqs.push(PRIORITY, body(8, { eventName: "DeleteTrail" }, { account: "999988887777" }));
    const out = await runCycle(s.input);
    expect(out.findings).toMatchObject([
      { code: "LANE_REJECT_HIGH_SIGNAL", reject: "account_scope", fetch: "unreachable" },
    ]);
    expect(s.fetches).toEqual([]);
  });

  it("an omitted field on a high-signal name is a high finding with a fetch, and the rules still run", async () => {
    const s = setup();
    s.sqs.push(PRIORITY, body(9, { eventName: "StopLogging", userAgent: 5, eventTime: "soon" }));
    const out = await runCycle(s.input);
    expect(s.ruleSaw).toEqual([uuid(9)]);
    expect(out.hits.map((h) => h.rule)).toEqual(["LR-01"]);
    expect(out.findings).toMatchObject([
      {
        code: "LANE_PARTIAL_HIGH_SIGNAL",
        severity: "high",
        eventId: uuid(9),
        reject: null,
        omitted: ["eventTime", "userAgent"],
        fetch: "found",
      },
    ]);
    expect(out.receipt.persisted).toBe(1);
  });

  it("a fetch that throws is recorded as failed, never as found", async () => {
    const s = setup({
      fetch: async () => {
        await Promise.resolve();
        throw new Error("down");
      },
    });
    s.sqs.push(PRIORITY, body(10, { eventName: "StopLogging", eventSource: "nope" }));
    const out = await runCycle(s.input);
    expect(out.findings).toMatchObject([{ fetch: "failed" }]);
  });

  it("a rule that throws is a finding; the event is still persisted and deleted", async () => {
    const s = setup({
      rules: () => {
        throw new Error("bug");
      },
    });
    s.sqs.push(LANE, body(11));
    const out = await runCycle(s.input);
    expect(out.findings).toMatchObject([{ code: "LANE_RULE_FAULT", severity: "high", eventId: uuid(11) }]);
    expect(out.receipt).toMatchObject({ persisted: 1, deleted: 1 });
  });

  it("keeps and hands off the hits of the rules that did not throw", async () => {
    const s = setup({
      rules: (e: TrailEvent) => {
        throw new LaneRulesFault([{ rule: "LR-01", severity: "critical", eventId: e.eventId }], ["LR-12"]);
      },
    });
    s.sqs.push(LANE, body(12, { eventName: "StopLogging" }));
    const out = await runCycle(s.input);
    expect(out.findings).toMatchObject([{ code: "LANE_RULE_FAULT", eventId: uuid(12) }]);
    expect(s.handed).toEqual([[{ rule: "LR-01", severity: "critical", account: "111122223333", eventId: uuid(12) }]]);
  });
});

describe("rules, hand-off and the receipt", () => {
  it("runs the rules on each event, hands off high and above, and writes the receipt once", async () => {
    const s = setup();
    s.sqs.push(PRIORITY, body(1, { eventName: "StopLogging" }), START - 30_000);
    s.sqs.push(LANE, body(2));
    const out = await runCycle(s.input);
    expect(out.hits.map((h) => h.rule).sort()).toEqual(["LR-01", "LR-11"]);
    expect(s.handed).toEqual([[{ rule: "LR-01", severity: "critical", account: "111122223333", eventId: uuid(1) }]]);
    expect(out.receipt).toMatchObject({
      cycle_id: CYCLE,
      started: "2026-10-20T08:05:00Z",
      received: 2,
      persisted: 2,
      deleted: 2,
      rejected: 0,
      oldest_age_s: 30,
      newest_event_time: "2026-10-20T08:04:00Z",
      per_scope: [
        {
          account: "111122223333",
          region: "us-east-1",
          count: 2,
          newest: "2026-10-20T08:04:00Z",
          audit_sources: { "iam.amazonaws.com": "2026-10-20T08:04:00Z" },
        },
      ],
      hits_by_rule: { "LR-01": 1, "LR-11": 1 },
      cases_seeded: 1,
      plans_requested: 1,
      budget_stops: 0,
    });
    const key = `lane/receipts/2026/10/20/08/${CYCLE}.json`;
    const stored = s.store.objects.get(key);
    expect(stored).toBeDefined();
    expect(parseReceipt(Buffer.from(stored as Uint8Array).toString("utf8"))).toEqual(out.receipt);
    expect(out.faults.receipt).toBe(0);
  });

  it("a receive that fails ends the cycle early with a receipt and a counted fault", async () => {
    const s = setup();
    s.sqs.receiveMessage = async () => {
      await Promise.resolve();
      throw new Error("throttled");
    };
    const out = await runCycle(s.input);
    // The priority queue's fault ends its round, not the cycle: the lane queue's four polls are still made.
    expect(out.faults.receive).toBe(5);
    expect(out.faults.receives).toEqual({ priority: { calls: 1, failed: 1 }, lane: { calls: 4, failed: 4 } });
    expect(out.receipt.receive_fault).toEqual({ class: "Error", priority: 1, lane: 4 });
    expect(out.receipt.received).toBe(0);
    expect(s.store.objects.has(`lane/receipts/2026/10/20/08/${CYCLE}.json`)).toBe(true);
    expect(out.faults).toMatchObject({ receiveClass: "Error", receiveCode: "none" });
  });

  it("a failed receive names its error class and code, never the message", async () => {
    const cases: Array<[unknown, string, string | RegExp]> = [
      [new AwsError("sqs", "ReceiveMessage", "denied", 403, "AccessDenied", null), "AwsError", "AccessDenied"],
      [new TransportError("network", "secret text"), "TransportError", "network"],
      [
        new SigningError("session token holds a character a header cannot carry, or is too long"),
        "SigningError",
        /^[0-9a-f]{32}$/,
      ],
      [new TypeError("secret text"), "TypeError", "none"],
      ["a string", "non_error", "none"],
    ];
    for (const [thrown, cls, code] of cases) {
      const s = setup();
      s.sqs.receiveMessage = async () => {
        await Promise.resolve();
        throw thrown;
      };
      const out = await runCycle(s.input);
      expect(out.faults.receive).toBe(5);
      expect(out.faults.receiveClass).toBe(cls);
      if (typeof code === "string") expect(out.faults.receiveCode).toBe(code);
      else expect(out.faults.receiveCode).toMatch(code);
      expect(JSON.stringify(out.faults)).not.toContain("secret text");
    }
  });
});

// Every lane-queue poll fails before being sent if the client timeout is shorter than the 20-second wait; awslite's SQS
// client refuses a wait its deadline cannot outlast, and the lane's client was built with the 10-second default. The
// failure's digest matches the recorded lane refusal (receive_code 6d110306dbd75f700942f2065766fe67).
describe("the lane's SQS client and one queue failing", () => {
  const RC60_CODE = "6d110306dbd75f700942f2065766fe67";

  // SQS over awslite's own codec: each queue answers one message, then nothing; an empty long poll waits its time.
  function wire(clock: { t: number }) {
    const left = new Map<string, string[]>([
      [PRIORITY, [body(1, { eventName: "CreateRole" })]],
      [LANE, [body(2)]],
    ]);
    let n = 0;
    return new Fake((req) => {
      const call = JSON.parse(req.body.toString("utf8")) as { QueueUrl: string; WaitTimeSeconds?: number };
      const b = left.get(call.QueueUrl)?.shift();
      if (b === undefined) {
        clock.t += (call.WaitTimeSeconds ?? 0) * 1000 + 10;
        return jsonAnswer({}, 200, "application/x-amz-json-1.0");
      }
      clock.t += 10;
      const id = `m-${++n}`;
      return jsonAnswer(
        {
          Messages: [
            {
              MessageId: id,
              ReceiptHandle: `h-${id}`,
              MD5OfBody: createHash("md5").update(b).digest("hex"),
              Body: b,
              Attributes: { SentTimestamp: String(START - 1_000) },
            },
          ],
        },
        200,
        "application/x-amz-json-1.0",
      );
    });
  }

  const sent = (fake: Fake, url: string) =>
    fake.requests.filter(
      (r) =>
        r.headers["x-amz-target"] === "AmazonSQS.ReceiveMessage" &&
        fake.json(fake.requests.indexOf(r)).QueueUrl === url,
    );

  it("the 10-second default refuses the lane's long poll before sending it, with the recorded refusal code", async () => {
    const s = setup();
    const fake = wire(s.clock);
    const sqs = sqsClient(serviceOptions(fake.transport, { region: "us-east-1" }));
    const out = await runCycle({
      ...s.input,
      sqs: {
        receiveMessage: sqs.receiveMessage,
        deleteMessageBatch: async (_u, e) => ({ deleted: e.map((x) => x.id), failed: [] }),
      },
    });
    expect(out.faults).toMatchObject({ receiveClass: "ProtocolInputError", receiveCode: RC60_CODE });
    expect(out.faults.receives).toEqual({ priority: { calls: 2, failed: 0 }, lane: { calls: 4, failed: 4 } });
    expect(sent(fake, LANE)).toHaveLength(0);
    // What was received is kept: the priority event is in events/.
    expect(s.store.lines("events/")).toHaveLength(1);
  });

  it("laneSqsClient sends the 20-second polls on a deadline that outlasts them, and both queues are kept", async () => {
    const s = setup();
    const fake = wire(s.clock);
    const sqs = laneSqsClient(serviceOptions(fake.transport, { region: "us-east-1" }));
    const out = await runCycle({ ...s.input, sqs });
    expect(out.faults.receive).toBe(0);
    expect(out.faults.receives.lane.failed + out.faults.receives.priority.failed).toBe(0);
    const lane = sent(fake, LANE);
    expect(lane.length).toBeGreaterThan(0);
    expect(fake.json(fake.requests.indexOf(lane[0] as (typeof lane)[number]))).toMatchObject({
      MaxNumberOfMessages: 10,
      WaitTimeSeconds: 20,
      MessageSystemAttributeNames: ["SentTimestamp", "ApproximateReceiveCount"],
    });
    for (const r of fake.requests) expect(r.deadlineMs).toBe(LANE_SQS_DEADLINE_MS);
    expect(LANE_SQS_DEADLINE_MS).toBeGreaterThanOrEqual(20_000 + 2_000);
    const names = s.store.lines("events/").map((l) => (l.event as { detail: { eventName: string } }).detail.eventName);
    expect(names.sort()).toEqual(["CreateRole", "TagRole"]);
    expect(out.receipt.receive_fault).toBeUndefined();
  });

  it("a lane-queue fault keeps every batch its sibling polls returned", async () => {
    const s = setup();
    for (let n = 1; n <= 3; n++) s.sqs.push(LANE, body(n));
    const real = s.sqs.receiveMessage.bind(s.sqs);
    let laneCalls = 0;
    s.sqs.receiveMessage = async (url, o) => {
      if (url === LANE && ++laneCalls === 2) {
        await Promise.resolve();
        throw new TransportError("network", "x");
      }
      return real(url, o);
    };
    const out = await runCycle(s.input);
    expect(out.faults.receives.lane).toEqual({ calls: 4, failed: 1 });
    expect(out.receipt).toMatchObject({ received: 3, persisted: 3, deleted: 3 });
    expect(out.receipt.receive_fault).toEqual({ class: "TransportError", priority: 0, lane: 1 });
  });
});

describe("adapters", () => {
  it("s3LaneStore writes with If-None-Match and reports an existing key as not written", async () => {
    const calls: string[] = [];
    const store = s3LaneStore(
      {
        putObjectIfAbsent: async (bucket: string, key: string) => {
          await Promise.resolve();
          calls.push(`${bucket}/${key}`);
          return key.endsWith("old")
            ? { ok: false, reason: "exists", date: null }
            : { ok: true, versionId: "v1", etag: '"e"', date: null };
        },
      },
      "state-bucket",
    );
    expect(await store.putIfAbsent("events/x", new Uint8Array([1]))).toEqual({ ok: true });
    expect(await store.putIfAbsent("events/old", new Uint8Array([1]))).toEqual({ ok: false, reason: "exists" });
    expect(calls).toEqual(["state-bucket/events/x", "state-bucket/events/old"]);
  });

  it("cloudTrailFetch looks the event up by id in its own account and region, by name when the id is unknown", async () => {
    const asked: unknown[] = [];
    let answer: LookupRead = { outcome: "read", events: [] };
    const client = {
      lookupAll: async (input: unknown) => {
        await Promise.resolve();
        asked.push(input);
        return answer;
      },
    } as unknown as CloudTrailClient;
    const fetch = cloudTrailFetch(
      (account, region) => (account === "111122223333" && region === "us-east-1" ? client : null),
      () => START,
    );
    const req = {
      account: "111122223333",
      region: "us-east-1",
      eventId: uuid(1),
      eventName: "StopLogging",
      eventTime: null,
    };
    expect(await fetch(req)).toBe("not_found");
    answer = { outcome: "read", events: [{ eventId: uuid(1) } as never] };
    expect(await fetch(req)).toBe("found");
    answer = { outcome: "throttled" };
    expect(await fetch(req)).toBe("throttled");
    answer = { outcome: "refused", code: "AccessDenied" };
    expect(await fetch(req)).toBe("refused");
    expect(asked[0]).toMatchObject({ attribute: { key: "EventId", value: uuid(1) } });
    answer = { outcome: "read", events: [{ eventId: uuid(2), eventName: "StopLogging" } as never] };
    expect(await fetch({ ...req, eventId: null, eventTime: "2026-10-20T08:04:00Z" })).toBe("found");
    expect(asked[4]).toMatchObject({
      attribute: { key: "EventName", value: "StopLogging" },
      startTime: new Date(Date.UTC(2026, 9, 20, 7, 49, 0)),
    });
    expect(await fetch({ ...req, account: "999988887777" })).toBe("unreachable");
  });
});

// The pipeline promise runs from the triggering event's SQS SentTimestamp, so the drain persists it per event in its
// events/ objects (not only as the oldest age), and tells the rules where each event arrived from: its SentTimestamp
// and the object it is written to.
describe("the SentTimestamp of every event", () => {
  it("is on every event line, per message, and a message without one says null", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1), START - 40_000);
    s.sqs.push(LANE, body(2), START - 5_000);
    const out = await runCycle(s.input);
    const lines = s.store.lines("events/");
    expect(lines.map((l) => [l.message_id, l.sent_ms])).toEqual([
      ["m-1", START - 40_000],
      ["m-2", START - 5_000],
    ]);
    // The oldest age is still the receipt's; the per-event marks are beside it, not instead of it.
    expect(out.receipt.oldest_age_s).toBeGreaterThanOrEqual(40);
    const t = setup();
    t.sqs.push(LANE, body(3));
    t.sqs.receiveMessage = (async (url: string, o?: ReceiveOptions) => {
      const msgs = await FakeSqs.prototype.receiveMessage.call(t.sqs, url, o);
      return msgs.map((m) => ({ ...m, attributes: {} }));
    }) as FakeSqs["receiveMessage"];
    await runCycle(t.input);
    expect(t.store.lines("events/").map((l) => l.sent_ms)).toEqual([null]);
  });

  it("hands the rules each event's SentTimestamp and the object it is written to", async () => {
    const seen: { id: string; sentMs: number | null; objectKey: string }[] = [];
    const s = setup({
      rules: (e, arrival) => {
        if (arrival !== undefined) seen.push({ id: e.eventId, ...arrival });
        return [];
      },
    });
    s.sqs.push(LANE, body(7), START - 12_000);
    await runCycle(s.input);
    expect(seen).toEqual([
      { id: uuid(7), sentMs: START - 12_000, objectKey: `events/2026/10/20/08/${CYCLE}-0001.ndjson.gz` },
    ]);
    expect(s.store.objects.has(seen[0]?.objectKey ?? "")).toBe(true);
  });

  it("never takes a SentTimestamp off its shape", async () => {
    const s = setup();
    s.sqs.push(LANE, body(8));
    s.sqs.receiveMessage = (async (url: string, o?: ReceiveOptions) => {
      const msgs = await FakeSqs.prototype.receiveMessage.call(s.sqs, url, o);
      return msgs.map((m) => ({ ...m, attributes: { SentTimestamp: "1e12" } }));
    }) as FakeSqs["receiveMessage"];
    await runCycle(s.input);
    expect(s.store.lines("events/").map((l) => l.sent_ms)).toEqual([null]);
  });
});

describe("the lease lost during a long poll", () => {
  it("persists, deletes, fetches and hands off nothing from a receive that returns after the lease was lost", async () => {
    let lost = false;
    const s = setup({ stop: () => lost });
    for (let n = 1; n <= 3; n++) s.sqs.push(LANE, body(n, { eventName: "StopLogging" }));
    // The renewals fail while the poll is in flight: by the time it returns, the lease is gone.
    s.sqs.onReceive = (q) => {
      if (q === LANE) lost = true;
    };
    const out = await runCycle(s.input);
    expect(s.sqs.receives.some((r) => r.queue === "lane")).toBe(true);
    expect(s.store.lines("events/")).toEqual([]);
    expect(s.sqs.deleted).toEqual([]);
    expect(s.fetches).toEqual([]);
    expect(s.handed).toEqual([]);
    expect(out.hits).toEqual([]);
    expect(out.receipt.persisted).toBe(0);
  });

  it("stops between the batches of one round once the lease is lost, leaving the rest undeleted", async () => {
    let lost = false;
    const s = setup({
      stop: () => lost,
      handOff: async (hits) => {
        await Promise.resolve();
        s.handed.push([...hits]);
        lost = true;
        return { casesSeeded: hits.length, plansRequested: hits.length, budgetStops: 0 };
      },
    });
    for (let n = 1; n <= 40; n++) s.sqs.push(LANE, body(n, { eventName: "StopLogging" }));
    await runCycle(s.input);
    expect(s.handed).toHaveLength(1);
    expect(s.sqs.deleted).toHaveLength(0);
  });

  it("caps a long poll so it returns before the lease can no longer be counted on", async () => {
    const s = setup();
    const until = s.clock.t + 5_500;
    const t = setup({ holdUntil: () => until });
    await runCycle(t.input);
    expect(t.sqs.receives.filter((r) => r.queue === "lane").every((r) => r.wait <= 4)).toBe(true);
    await runCycle(s.input);
    expect(s.sqs.receives.find((r) => r.queue === "lane")?.wait).toBe(20);
  });
});

// the member forwarders send ECR pushes and deletes on the same lane. They are kept apart under lane/ecr/, handed to
// the scanner's ECR tick, and never reach the CloudTrail parse or the rules.
describe("ECR Image Action events", () => {
  const DIGEST = `sha256:${"ab".repeat(32)}`;
  const ecr = (over: Record<string, unknown> = {}, detail: Record<string, unknown> = {}) =>
    JSON.stringify({
      version: "0",
      id: "7f6e5d4c-0000-4000-8000-000000000001",
      "detail-type": "ECR Image Action",
      source: "aws.ecr",
      account: "111122223333",
      time: "2026-10-20T08:04:00Z",
      region: "us-east-1",
      resources: [],
      detail: {
        result: "SUCCESS",
        "repository-name": "team/orders",
        "image-digest": DIGEST,
        "action-type": "PUSH",
        "image-tag": "latest",
        ...detail,
      },
      ...over,
    });

  it("persists a push under lane/ecr/ before deleting it, returns it, and runs no rule on it", async () => {
    const s = setup();
    s.sqs.push(LANE, ecr());
    s.sqs.push(LANE, ecr({ id: uuid(215) }, { "action-type": "DELETE" }));
    s.sqs.push(LANE, body(3));
    const out = await runCycle(s.input);
    expect(out.ecr).toEqual([
      { account: "111122223333", region: "us-east-1", repository: "team/orders", digest: DIGEST, action: "PUSH" },
      { account: "111122223333", region: "us-east-1", repository: "team/orders", digest: DIGEST, action: "DELETE" },
    ]);
    const kept = s.store.lines("lane/ecr/");
    expect(kept.map((k) => k.action)).toEqual(["PUSH", "DELETE"]);
    // The tag is the registry's untrusted text: it is not kept.
    expect(JSON.stringify(kept)).not.toContain("latest");
    expect(s.store.lines("events/")).toHaveLength(1);
    expect(s.ruleSaw).toHaveLength(1);
    expect(out.receipt).toMatchObject({ received: 3, rejected: 0, deleted: 3 });
    expect([...s.store.objects.keys()].filter((key) => key.includes("/finished/"))).toHaveLength(3);
  });

  it("an ECR event outside the scope or off its shape is a reject with the lane's closed reason, never kept", async () => {
    const s = setup();
    s.sqs.push(LANE, ecr({ account: "999988887777" }));
    s.sqs.push(LANE, ecr({}, { "image-digest": "latest" }));
    const out = await runCycle(s.input);
    expect(out.ecr).toEqual([]);
    expect(
      s.store
        .lines("lane/rejects/")
        .map((r) => r.reason)
        .sort(),
    ).toEqual(["account_scope", "core"]);
    expect(s.store.lines("lane/ecr/")).toEqual([]);
  });

  it("when the ECR write fails the push is not deleted, so the redelivery is read again", async () => {
    const s = setup();
    s.store.fail = /^lane\/ecr\//;
    s.sqs.push(LANE, ecr());
    const out = await runCycle(s.input);
    expect(out.ecr).toEqual([]);
    expect(s.sqs.deleted).toEqual([]);
  });

  it("a CloudTrail event that merely names the ECR detail type still goes to the CloudTrail parse", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1, { requestParameters: { note: "ECR Image Action" } }));
    const out = await runCycle(s.input);
    expect(out.ecr).toEqual([]);
    expect(s.store.lines("events/")).toHaveLength(1);
  });
});

describe("recorded live event outcomes", () => {
  it("routes every accepted archive and acknowledgement through the outcome write", () => {
    const file = new URL("./drain.ts", import.meta.url);
    const tree = ts.createSourceFile(file.pathname, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
    const archived: [string, string][] = [];
    const acknowledged: string[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const name = node.expression.getText(tree);
        const first = node.arguments[0];
        if (name === "put" && first && ts.isTemplateExpression(first)) {
          archived.push([first.head.text, node.arguments[1]?.getText(tree) ?? ""]);
        }
        if (name === "deletable.push") {
          const firstArg = first?.getText(tree) ?? "";
          if (firstArg === "...messages") {
            const statement = node.parent;
            expect(statement.parent.getText(tree)).toContain("await finishEvent(store, outcome)");
          } else if (firstArg === "d.msg") {
            expect(node.parent.parent.getText(tree)).toContain("seen.has(d.event.account, d.event.eventId)");
          } else if (firstArg === "m") {
            // A data event is the one message deleted with no outcome record: writing one would make the next.
            expect(node.parent.parent.parent.getText(tree)).toMatch(/^if \(isDataEvent\(m\.body\)\)/);
          } else {
            expect(firstArg).toContain("!outputRejects.has(k.msg)");
          }
          acknowledged.push(firstArg);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
    const accepted = archived.filter(([prefix]) => prefix !== "lane/rejects/");
    expect(accepted.length).toBeGreaterThan(0);
    for (const [prefix, lines] of accepted) {
      expect(lines, prefix).toMatch(/Admissions?\.map\(\(item\) => item\.archive_line\)|^admissions\.map/);
    }
    expect(acknowledged).toContain("...messages");
    expect(tree.getText()).toContain("await freezeRuleAnswer(store,");
  });

  const terminalPaths = EventOutcomeRecord.options.flatMap(
    (
      option,
    ): {
      status: string;
      cause: string | null;
    }[] => {
      const status = option.shape.status.value;
      return "cause" in option.shape && "options" in option.shape.cause
        ? option.shape.cause.options.map((cause) => ({ status, cause }))
        : [{ status, cause: null }];
    },
  );

  it.each(terminalPaths)(
    "records exactly one $status outcome ($cause) before acknowledging an accepted event",
    async ({ status, cause }) => {
      const id = uuid(29);
      const account = "111122223333";
      const eventKey = `${account}:${id}`;
      const hit: LaneHit = { rule: "LR-01", severity: "high", eventId: id };
      const s = setup({
        rules: () => {
          if (status === "failed") throw new LaneRulesFault([hit], ["LR-02"]);
          return [hit];
        },
        handOff: () =>
          Promise.resolve({
            casesSeeded: 0,
            plansRequested: 0,
            budgetStops: 0,
            ...(status === "suppressed" ? { suppressed: new Map([[eventKey, ["LR-01"]]]) } : {}),
            ...(cause === "rule_handoff" || cause === "both_outputs" ? { unwritten: new Set([eventKey]) } : {}),
          }),
        writeCustom: () =>
          Promise.resolve(new Set(cause === "customer_output" || cause === "both_outputs" ? [eventKey] : [])),
      });
      const receive = s.sqs.receiveMessage.bind(s.sqs);
      s.sqs.receiveMessage = async (queue, options) =>
        (await receive(queue, options)).map((msg) => ({
          ...msg,
          attributes: { ...msg.attributes, ApproximateReceiveCount: "13" },
        }));
      const key = outcomeKeyOf(trailIdentity(account, id));
      const deleteBatch = s.sqs.deleteMessageBatch.bind(s.sqs);
      s.sqs.deleteMessageBatch = (url, entries) => {
        expect(s.store.objects.has(key)).toBe(true);
        return deleteBatch(url, entries);
      };
      s.sqs.push(LANE, body(29));
      s.sqs.push(LANE, body(29));
      const out = await runCycle(s.input);
      const outcomes = [...s.store.objects].filter(([k]) => k.startsWith(`${EVENT_WORK}finished/`));
      expect(outcomes).toHaveLength(1);
      expect(EventOutcomeRecord.parse(JSON.parse(Buffer.from(outcomes[0]?.[1] ?? []).toString()))).toMatchObject({
        status,
        hit_rules: ["LR-01"],
        failed_rules: status === "failed" ? ["LR-02"] : [],
        suppressed_rules: status === "suppressed" ? ["LR-01"] : [],
        ...(cause === null ? {} : { cause }),
      });
      expect(out.receipt.deleted).toBe(2);
    },
  );

  it("keeps a rule hit recorded before an interrupted outcome when the retry does not hit", async () => {
    const s = setup();
    const id = uuid(30);
    const key = outcomeKeyOf(trailIdentity("111122223333", id));
    s.store.fail = /event-work\/finished\//;
    s.sqs.push(LANE, body(30, { eventName: "StopLogging" }));
    await runCycle(s.input);
    expect(s.store.objects.has(key)).toBe(false);
    expect(s.sqs.deleted).toEqual([]);
    s.store.fail = null;
    s.sqs.push(LANE, body(30, { eventName: "StopLogging" }));
    await runCycle({ ...s.input, cycleId: "20261020T081000Z-0a1b2c3e", rules: () => [] });
    expect(JSON.parse(Buffer.from(s.store.objects.get(key) ?? []).toString())).toMatchObject({
      status: "ruled",
      hit_rules: ["LR-01"],
    });
  });

  it.each(["index", "accepted", "evaluated", "finished"])("keeps a message when the %s write fails", async (stage) => {
    const s = setup();
    s.store.fail = new RegExp(`/event-work/${stage}/`);
    s.sqs.push(LANE, body(20));
    const out = await runCycle(s.input);
    expect(out.faults.persist).toBe(1);
    expect(s.sqs.deleted).toEqual([]);
  });
});

describe("data events never enter the lane", () => {
  // A put into Warden's state bucket, as a trail with S3 data events records it.
  const put = (n: number, category = "Data", bucket = "wardensec-state-111122223333") =>
    body(
      n,
      {
        eventName: "PutObject",
        eventSource: "s3.amazonaws.com",
        readOnly: false,
        managementEvent: category === "Management",
        eventCategory: category,
        requestParameters: { bucketName: bucket, key: `wardensec/abcdefgh/events/${n}.ndjson.gz` },
      },
      { source: "aws.s3" },
    );
  const stored = (s: ReturnType<typeof setup>) =>
    [...s.store.objects.keys()].filter((k) => !/^lane\/receipts\//.test(k));

  it("deletes them, Warden's own state writes included, and stores nothing for them", async () => {
    const s = setup();
    const sent = Array.from({ length: 10 }, (_, i) =>
      s.sqs.push(LANE, put(i + 1, i === 9 ? "NetworkActivity" : "Data", i < 5 ? undefined : "customer-uploads")),
    );
    const out = await runCycle(s.input);
    expect(stored(s)).toEqual([]);
    expect([...s.sqs.deleted].sort()).toEqual([...sent].sort());
    expect(s.ruleSaw).toEqual([]);
    expect(out.dataEvents).toBe(10);
    expect(out.receipt).toMatchObject({ received: 10, persisted: 0, rejected: 0, deleted: 10 });
  });

  it("drops one the parser would refuse, because a stored reject is a state write too", async () => {
    const s = setup();
    s.sqs.push(LANE, put(1).replace('"account":"111122223333"', '"account":"444455556666"'));
    const out = await runCycle(s.input);
    expect(stored(s)).toEqual([]);
    expect(out.receipt.rejected).toBe(0);
    expect(s.sqs.deleted).toHaveLength(1);
  });

  it("keeps the management write beside them, on the state bucket too, and a sign-in with or without a category", async () => {
    const s = setup();
    const signIn = { eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com" };
    const env = { source: "aws.signin", "detail-type": "AWS Console Sign In via CloudTrail" };
    s.sqs.push(LANE, put(1));
    s.sqs.push(
      LANE,
      body(
        2,
        {
          eventName: "PutBucketPolicy",
          eventSource: "s3.amazonaws.com",
          eventCategory: "Management",
          requestParameters: { bucketName: "wardensec-state-111122223333" },
        },
        { source: "aws.s3" },
      ),
    );
    s.sqs.push(LANE, body(3, { ...signIn, eventCategory: "Management" }, env));
    s.sqs.push(LANE, body(4, signIn, env));
    // Text that only mentions a category is no category.
    s.sqs.push(LANE, body(5, { eventCategory: "Management", requestParameters: { eventCategory: "Data" } }));
    const out = await runCycle(s.input);
    expect(out.dataEvents).toBe(1);
    expect(s.ruleSaw.sort()).toEqual([2, 3, 4, 5].map(uuid));
    expect(s.sqs.deleted).toHaveLength(5);
  });

  it("does not feed itself: each state write sent back as a data event leaves the store as it was", async () => {
    const s = setup();
    s.sqs.push(LANE, body(1, { eventName: "CreateBucket", eventSource: "s3.amazonaws.com" }, { source: "aws.s3" }));
    await runCycle(s.input);
    const first = stored(s).length;
    expect(first).toBeGreaterThan(0);
    let n = 100;
    for (let round = 1; round <= 3; round++) {
      for (const _ of s.store.objects.keys()) s.sqs.push(LANE, put(n++));
      await runCycle({ ...s.input, cycleId: `20261020T08050${round}Z-0a1b2c3d` });
      expect(stored(s)).toHaveLength(first);
    }
  });
});
