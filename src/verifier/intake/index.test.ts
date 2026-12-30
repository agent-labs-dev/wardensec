import { describe, expect, it } from "vitest";
import { type S3Client, s3Client } from "../../awslite/s3.js";
import { snsClient } from "../../awslite/svc/sns.js";
import type { SqsClient } from "../../awslite/svc/sqs.js";
import { type ObsLine, obsLine } from "../../obs/line.js";
import { Bucket } from "../../testing/__fixtures__/awslite-bucket.js";
import { CREDS } from "../../testing/__fixtures__/awslite-fake.js";
import { ACCOUNT as FOREIGN_ACCOUNT } from "../testing/plan-world.js";
import {
  CURSOR_KEY,
  INDEX_ROOT,
  indexKey,
  LANE_HORIZON_MS,
  LaneIds,
  parseIndex,
  readBodies,
  writeCursor,
} from "./event-index.js";
import {
  type IntakeMessage,
  type IntakePorts,
  type IntakeS3,
  type IntakeSns,
  type IntakeSqs,
  intakeWake,
  logIntake,
  queueUrlOf,
  runIntake,
  s3LaneReader,
  sqsIntakeQueue,
} from "./index.js";
import { boundedIntakeStore } from "./store.js";
import { envelope, MemoryLane, MemoryStore, settle } from "./testing.js";

// One intake run end to end over in-memory ports: receive, step 3, index, delete, then the lane comparison.

const A = "111122223333";
const T0 = Date.parse("2026-10-22T10:03:20Z");
const id = (n: number): string => `0a1b2c3d-4e5f-4a6b-8c7d-${n.toString(16).padStart(12, "0")}`;
const body = (n: number, over: Record<string, unknown> = {}): string =>
  JSON.stringify(envelope(over, { eventID: id(n), eventTime: new Date(T0 - 5_000).toISOString() }));

class Queue {
  messages: IntakeMessage[] = [];
  deleted: string[] = [];
  failDelete = false;
  receives = 0;
  receive(max: number): Promise<readonly IntakeMessage[]> {
    return settle(() => {
      this.receives++;
      return this.messages.splice(0, max);
    });
  }
  delete(handles: readonly string[]): Promise<number> {
    return settle(() => {
      if (this.failDelete) return handles.length;
      this.deleted.push(...handles);
      return 0;
    });
  }
  push(...bodies: string[]): void {
    for (const b of bodies) this.messages.push({ receiptHandle: `h${this.messages.length}-${b.length}`, body: b });
  }
}

class Pager {
  sent: { subject: string; text: string }[] = [];
  fail = false;
  publish(subject: string, text: string): Promise<void> {
    return settle(() => {
      if (this.fail) throw new Error("publish failed");
      this.sent.push({ subject, text });
    });
  }
}

function setup(scope: ReadonlySet<string> | null = new Set([A])) {
  const queue = new Queue();
  const store = new MemoryStore();
  const lane = new MemoryLane();
  const pager = new Pager();
  const ports: IntakePorts = {
    queue,
    store,
    lane,
    pager,
    scope: async () => (scope === null ? null : { accounts: scope }),
  };
  return { queue, store, lane, pager, ports, memo: { lane: new LaneIds() } };
}

describe("one intake run", () => {
  it("indexes every authentic event in this minute's object, then deletes what it kept and what it refused", async () => {
    const s = setup();
    s.queue.push(body(1), body(2), body(3, { source: "custom.iam" }), body(4, { account: "999988887777" }));
    const r = await runIntake(s.ports, s.memo, () => T0);
    expect(r.received).toBe(4);
    expect(r.indexed).toBe(2);
    expect(r.rejected).toEqual({ source: 1, account_scope: 1 });
    expect(r.deleted).toBe(4);
    const obj = s.store.objects.get(indexKey(T0, 0));
    expect(parseIndex(obj?.text as string)?.events.map((e) => e.event_id)).toEqual([id(1), id(2)]);
  });

  it("limits receiving to 25 seconds and leaves time for writes and deletions", async () => {
    const s = setup();
    let now = T0;
    let lastReceive = 0;
    const queue = {
      receive() {
        lastReceive = now;
        now += 5000;
        return Promise.resolve([{ receiptHandle: `h${now}`, body: body(now - T0) }]);
      },
      delete: s.queue.delete.bind(s.queue),
    };
    const r = await runIntake({ ...s.ports, queue }, s.memo, () => now);
    expect(lastReceive).toBe(T0 + 20_000);
    expect(r).toMatchObject({ received: 5, drained: false, indexed: 5, deleted: 5 });
  });

  it("starts no deletion or lane comparison once 50 seconds have passed, so SQS delivers the messages again", async () => {
    const s = setup();
    let now = T0;
    let batches = 0;
    s.store.failPut = () => {
      now = T0 + 50_001;
      return false;
    };
    s.queue.push(body(1), body(2));
    const sqs = {
      deleteMessageBatch: () => {
        batches++;
        return Promise.resolve({ deleted: [], failed: [] });
      },
    } as unknown as SqsClient;
    const queue = { receive: s.queue.receive.bind(s.queue), delete: sqsIntakeQueue(sqs, "https://q").delete };
    const r = await runIntake({ ...s.ports, queue }, s.memo, () => now);
    expect(r).toMatchObject({ outcome: "delete_failed", indexed: 2, deleted: 0, delete_failed: 2, check: "skipped" });
    expect(batches).toBe(0);
  });

  it("keeps the messages when the index write fails, so they are delivered again (persist before delete)", async () => {
    const s = setup();
    s.store.failPut = (k) => k.startsWith(INDEX_ROOT);
    s.queue.push(body(1));
    const r = await runIntake(s.ports, s.memo, () => T0);
    expect(r.indexed).toBe(0);
    expect(r.unindexed).toBe(1);
    expect(s.queue.deleted).toEqual([]);
    expect(r.outcome).toBe("index_failed");
  });

  it("reads nothing while Defend scope cannot be read: no event is judged against a guessed scope", async () => {
    const s = setup(null);
    s.queue.push(body(1));
    const r = await runIntake(s.ports, s.memo, () => T0);
    expect(r.outcome).toBe("no_scope");
    expect(s.queue.receives).toBe(0);
  });

  it("starts its cursor at the lane horizon on the first run, and waits until a minute is past it", async () => {
    const s = setup();
    const r = await runIntake(s.ports, s.memo, () => T0);
    expect(r.check).toBe("waiting");
    expect(s.store.objects.get(CURSOR_KEY)?.text).toBe(
      `{"checked_through":"${new Date(T0 - LANE_HORIZON_MS).toISOString().slice(0, 16)}Z","v":1}`,
    );
  });

  it("raises LANE_SUPPRESSED once a minute is past the horizon and the lane never kept one of its events", async () => {
    const s = setup();
    await writeCursor(s.store, null, T0 - 60_000);
    s.queue.push(body(1), body(2));
    await runIntake(s.ports, s.memo, () => T0);
    // The lane kept event 1 only.
    s.lane.putEvents(T0 + 40_000, [body(1)]);
    const later = T0 + LANE_HORIZON_MS + 60_000;
    const r = await runIntake(s.ports, s.memo, () => later);
    expect(r.check).toBe("ok");
    expect(r.suppressed).toBe(1);
    expect(s.pager.sent).toHaveLength(1);
    expect(s.pager.sent[0]?.subject).toBe("Warden ALERT LANE_SUPPRESSED");
    expect(s.pager.sent[0]?.text).toContain(id(2));
    expect(s.pager.sent[0]?.text).not.toContain(id(1));
    const rec = [...s.store.objects.keys()].find((k) => k.startsWith("defend/intake/suppressed/"));
    expect(JSON.parse(s.store.objects.get(rec as string)?.text as string).events).toHaveLength(1);
    // The cursor moved past the checked minutes: the next run does not page again.
    const again = await runIntake(s.ports, s.memo, () => later + 60_000);
    expect(again.suppressed).toBe(0);
    expect(s.pager.sent).toHaveLength(1);
  });

  it("pages a lane failing to read its queues as its own fault, once, and holds LANE_SUPPRESSED while it faults", async () => {
    const s = setup();
    await writeCursor(s.store, null, T0 - 60_000);
    s.queue.push(body(1), body(2));
    await runIntake(s.ports, s.memo, () => T0);
    const later = T0 + LANE_HORIZON_MS + 60_000;
    const rc60 = { class: "ProtocolInputError", priority: 0, lane: 4 };
    for (let m = 0; m < 6; m++) s.lane.putReceipt(later - m * 55_000, rc60);
    const r = await runIntake(s.ports, s.memo, () => later);
    expect([r.check, r.suppressed]).toEqual(["lane_faulting", 0]);
    expect(s.pager.sent.map((p) => p.subject)).toEqual(["Warden ALERT LANE_RECEIVE_FAULT"]);
    expect(s.pager.sent[0]?.text).toContain("LANE_RECEIVE_FAULT (high)");
    expect(s.pager.sent[0]?.text).toContain("ProtocolInputError");
    expect(s.pager.sent[0]?.text).toContain("lane queue 24");
    expect(s.pager.sent[0]?.text).not.toContain("may be silencing");
    expect([...s.store.objects.keys()].some((k) => k.startsWith("defend/intake/suppressed/"))).toBe(false);
    // Still faulting a minute later, and the minute after: no second notice, nothing called a suppression.
    for (const t of [later + 60_000, later + 120_000]) {
      s.lane.putReceipt(t - 1_000, rc60, "0a0b0c0e");
      const again = await runIntake(s.ports, s.memo, () => t);
      expect([again.check, again.suppressed]).toEqual(["lane_faulting", 0]);
    }
    expect(s.pager.sent).toHaveLength(1);
    // The reader reads again and keeps the events it had left on the queue: the held minutes check clean, and the
    // notice state clears so a later episode pages again.
    const back = later + 600_000;
    for (let m = 0; m < 6; m++) s.lane.putReceipt(back - m * 55_000, null, "0a0b0c0f");
    s.lane.putEvents(back - 30_000, [body(1), body(2)]);
    const ok = await runIntake(s.ports, s.memo, () => back);
    expect([ok.check, ok.suppressed, s.pager.sent.length]).toEqual(["ok", 0, 1]);
    expect(JSON.parse(s.store.objects.get("defend/intake/lane-fault.json")?.text as string).faulting).toBe(false);
  });

  it("a lane whose receives succeed and still lacks an event is LANE_SUPPRESSED, and one faulting cycle holds nothing", async () => {
    const s = setup();
    await writeCursor(s.store, null, T0 - 60_000);
    s.queue.push(body(1), body(2));
    await runIntake(s.ports, s.memo, () => T0);
    s.lane.putEvents(T0 + 40_000, [body(1)]);
    const later = T0 + LANE_HORIZON_MS + 60_000;
    for (let m = 1; m < 5; m++) s.lane.putReceipt(later - m * 55_000, null);
    // One transient fault (for example two ProxyRefusedError cycles among 146): below the two-cycle floor.
    s.lane.putReceipt(later - 10_000, { class: "ProxyRefusedError", priority: 1, lane: 0 }, "0a0b0c0e");
    const r = await runIntake(s.ports, s.memo, () => later);
    expect([r.check, r.suppressed]).toEqual(["ok", 1]);
    expect(s.pager.sent.map((p) => p.subject)).toEqual(["Warden ALERT LANE_SUPPRESSED"]);
  });

  it("raises nothing when the lane kept every event", async () => {
    const s = setup();
    await writeCursor(s.store, null, T0 - 60_000);
    s.queue.push(body(1), body(2));
    await runIntake(s.ports, s.memo, () => T0);
    s.lane.putEvents(T0 + 40_000, [body(1), body(2)]);
    const r = await runIntake(s.ports, s.memo, () => T0 + LANE_HORIZON_MS + 60_000);
    expect([r.check, r.suppressed, s.pager.sent.length]).toEqual(["ok", 0, 0]);
  });

  it("drops the data events a queue held before the upgrade, and never calls the lane suppressed for them", async () => {
    const s = setup();
    await writeCursor(s.store, null, T0 - 60_000);
    const data = (n: number, eventCategory: string) =>
      JSON.stringify(
        envelope(
          { source: "aws.s3" },
          {
            eventID: id(n),
            eventTime: new Date(T0 - 5_000).toISOString(),
            eventName: "PutObject",
            eventSource: "s3.amazonaws.com",
            eventCategory,
          },
        ),
      );
    s.queue.push(data(1, "Data"), data(2, "NetworkActivity"), body(3));
    const first = await runIntake(s.ports, s.memo, () => T0);
    expect([first.received, first.indexed, first.deleted]).toEqual([3, 1, 3]);
    expect(first.rejected).toEqual({ event_category: 2 });
    // The drain kept the management event and dropped the other two.
    s.lane.putEvents(T0 + 40_000, [body(3)]);
    const r = await runIntake(s.ports, s.memo, () => T0 + LANE_HORIZON_MS + 60_000);
    expect([r.check, r.suppressed]).toEqual(["ok", 0]);
    expect(s.pager.sent).toEqual([]);
    expect([...s.store.objects.keys()].some((k) => k.startsWith("defend/intake/suppressed/"))).toBe(false);
  });

  it("vouches for nothing and keeps its cursor when the lane cannot be read, or the page cannot be sent", async () => {
    const s = setup();
    await writeCursor(s.store, null, T0 - 60_000);
    s.queue.push(body(1));
    await runIntake(s.ports, s.memo, () => T0);
    s.lane.putEvents(T0 + 40_000, [body(9)]);
    s.lane.failGet = true;
    const later = T0 + LANE_HORIZON_MS + 60_000;
    expect((await runIntake(s.ports, s.memo, () => later)).check).toBe("lane_unread");
    s.lane.failGet = false;
    s.pager.fail = true;
    expect((await runIntake(s.ports, s.memo, () => later)).check).toBe("page_failed");
    s.pager.fail = false;
    const r = await runIntake(s.ports, s.memo, () => later);
    expect([r.check, r.suppressed, s.pager.sent.length]).toEqual(["ok", 1, 1]);
  });

  it("bounds a run: at most the message cap, and stops receiving once the budget is spent", async () => {
    const s = setup();
    for (let n = 0; n < 50; n++) s.queue.push(body(n + 1));
    const r = await runIntake(s.ports, s.memo, () => T0, { maxMessages: 20 });
    expect(r).toMatchObject({ received: 20, drained: false });
    let t = T0;
    const slow = await runIntake(s.ports, s.memo, () => (t += 30_000), { maxMessages: 1000 });
    expect(slow.received).toBeLessThan(30);
    expect(slow.drained).toBe(false);
    expect((await runIntake(s.ports, s.memo, () => T0)).drained).toBe(true);
  });

  it("pages with closed fields only: a reject's text never reaches the page or the result", async () => {
    const s = setup();
    s.queue.push(JSON.stringify(envelope({ source: "evil.<script>" })));
    const r = await runIntake(s.ports, s.memo, () => T0);
    expect(JSON.stringify(r)).not.toContain("script");
  });
});

describe("the intake's AWS adapters", () => {
  it("is satisfied by src/awslite's own clients, restated rather than imported (the verifier is layer 0)", () => {
    const s3: IntakeS3 = {} as S3Client;
    const sqs: IntakeSqs = {} as SqsClient;
    const sns: IntakeSns = snsClient({
      region: "us-east-1",
      credentials: () => ({ accessKeyId: "AKIAX", secretAccessKey: "s" }),
    });
    expect([s3, sqs, typeof sns.publish]).toEqual([{}, {}, "function"]);
  });

  it("names the queue by its URL from the template's ARN", () => {
    expect(queueUrlOf(`arn:aws:sqs:us-east-1:${A}:wardensec-defend-intake`)).toBe(
      `https://sqs.us-east-1.amazonaws.com/${A}/wardensec-defend-intake`,
    );
    expect(queueUrlOf(`arn:aws-cn:sqs:cn-north-1:${A}:wardensec-defend-intake`)).toBe(
      `https://sqs.cn-north-1.amazonaws.com.cn/${A}/wardensec-defend-intake`,
    );
    expect(() => queueUrlOf("arn:aws:sns:us-east-1:1:x")).toThrow();
  });

  it("receives and deletes in batches of ten over SQS", async () => {
    const calls: string[] = [];
    const sqs = {
      receiveMessage(url: string, o?: { maxNumberOfMessages?: number; waitTimeSeconds?: number }) {
        return settle(() => {
          calls.push(`receive ${url} ${o?.maxNumberOfMessages} ${o?.waitTimeSeconds}`);
          return [{ messageId: "m", receiptHandle: "r", body: "b", md5OfBody: "", attributes: {} }];
        });
      },
      deleteMessageBatch(_url: string, entries: readonly { id: string; receiptHandle: string }[]) {
        return settle(() => {
          calls.push(`delete ${entries.length}`);
          return { deleted: entries.slice(1).map((e) => e.id), failed: [{ id: entries[0]?.id ?? "", code: "x" }] };
        });
      },
    } as unknown as SqsClient;
    const q = sqsIntakeQueue(sqs, "https://q");
    expect(await q.receive(25)).toEqual([{ receiptHandle: "r", body: "b" }]);
    expect(await q.delete(Array.from({ length: 12 }, (_, i) => `h${i}`))).toBe(2);
    expect(calls).toEqual(["receive https://q 10 0", "delete 10", "delete 2"]);
  });

  it("deletes up to four batches concurrently and leaves late batches for redelivery", async () => {
    const pending: (() => void)[] = [];
    let remaining = 20_000;
    const sqs = {
      deleteMessageBatch(_url: string, entries: readonly { id: string }[]) {
        return new Promise((resolve, reject) => {
          const batch = pending.length;
          pending.push(() => {
            if (batch === 0) reject(new Error("AWS unavailable"));
            else resolve({ deleted: entries.slice(1).map(({ id }) => id), failed: [{ id: entries[0]?.id }] });
          });
        });
      },
    } as unknown as SqsClient;
    const queue = sqsIntakeQueue(sqs, "https://q");
    const result = queue.delete(
      Array.from({ length: 55 }, (_, i) => `h${i}`),
      () => remaining >= 10_000,
    );
    expect(pending).toHaveLength(4);
    remaining = 9_999;
    for (const finish of pending) finish();
    expect(await result).toBe(28);
    expect(pending).toHaveLength(4);
  });

  it("round trips large index and witness objects without raising the default for other reads", async () => {
    const bucket = new Bucket("wardensec-state-111122223333-a2b3c4d5");
    const client = s3Client({ region: bucket.region, credentials: () => CREDS, transport: bucket.transport });
    const root = "wardensec/a2b3c4d5/";
    const store = boundedIntakeStore(client, bucket.name, root);
    const large = JSON.stringify({ data: "x".repeat(1024 * 1024) });
    for (const key of [indexKey(T0, 0), indexKey(T0, 0).replace("/index/", "/bodies/")]) {
      expect(await store.putIfAbsent(key, large)).toBe("ok");
      expect((await store.get(key))?.text).toBe(large);
    }
    bucket.put(root + CURSOR_KEY, large);
    await expect(store.get(CURSOR_KEY)).rejects.toMatchObject({ failure: "too_large" });
  });

  it("puts, swaps, gets and lists the state bucket by the intake's prefix", async () => {
    const seen: string[] = [];
    const s3 = {
      putObjectIfAbsent(b: string, k: string) {
        return settle(() => {
          seen.push(`put ${b} ${k}`);
          return { ok: false, reason: "exists", date: null };
        });
      },
      putObjectIfMatch(b: string, k: string, _body: Uint8Array, etag: string) {
        return settle(() => {
          seen.push(`swap ${b} ${k} ${etag}`);
          return { ok: true, versionId: null, etag: "n", date: null };
        });
      },
      getObject(_b: string, k: string, opts?: { maxBytes?: number }) {
        if (k.startsWith(`${R}defend/intake/`)) limits.push(opts?.maxBytes);
        return settle(() => {
          if (k === `${R}missing`) throw Object.assign(new Error("NoSuchKey"), { code: "NoSuchKey", status: 404 });
          return { body: Buffer.from("t"), etag: '"e"' };
        });
      },
      listObjects(_b: string, o?: { prefix?: string; continuationToken?: string }) {
        return settle(() => {
          return o?.continuationToken === undefined
            ? { entries: [{ key: `${o?.prefix}a` }], truncated: true, nextContinuationToken: "c", date: null }
            : { entries: [{ key: `${o?.prefix}b` }], truncated: false, nextContinuationToken: null, date: null };
        });
      },
    } as unknown as S3Client;
    // Every key is relative to the install's state prefix, which the adapter adds and strips.
    const R = "wardensec/a2b3c4d5/";
    const limits: (number | undefined)[] = [];
    const store = boundedIntakeStore(s3, "bkt", R);
    await store.get("defend/intake/index/2026/10/22/10/03-00.json");
    await store.get("defend/intake/bodies/2026/10/22/10/03-00.json");
    await store.get("defend/intake/cursor.json");
    expect(limits).toEqual([8 * 1024 * 1024, 16 * 1024 * 1024, undefined]);
    const escaped = JSON.stringify({ bodies: ["\u0001".repeat(3 * 1024 * 1024)] });
    await expect(store.putIfAbsent("defend/intake/bodies/large.json", escaped)).rejects.toThrow(
      "intake object too large",
    );
    await expect(store.putIfAbsent("defend/intake/index/large.json", "é".repeat(4 * 1024 * 1024 + 1))).rejects.toThrow(
      "intake object too large",
    );
    expect(await store.putIfAbsent("k", "x")).toBe("exists");
    expect(await store.putIfMatch("k", "x", "e")).toBe("ok");
    expect(await store.get("k")).toEqual({ text: "t", etag: '"e"' });
    expect(await store.get("missing")).toBeNull();
    expect(await store.list("p/")).toEqual(["p/a", "p/b"]);
    const lane = s3LaneReader(s3, "bkt", R);
    expect(Buffer.from(await lane.get("k")).toString()).toBe("t");
    expect(await lane.list("events/")).toEqual(["events/a", "events/b"]);
    expect(seen).toEqual([`put bkt ${R}k`, `swap bkt ${R}k e`]);
  });
});

describe("the intake's wake", () => {
  const ENV = {
    WD_INSTALL_ID: "a2b3c4d5",
    WD_STATE_BUCKET: "wardensec-state-111122223333",
    WD_AUTHORITY_BUCKET: "wardensec-authority-111122223333-abcdefgh-g01",
    WD_HUB_ACCOUNT: A,
    WD_SIGNING_HOST: "sign.wardensec.example.com",
    WD_GENESIS_SHA256: "a".repeat(64),
    WD_RELEASE: "v1.2.3",
    WD_DEFEND_EIP: "203.0.113.7",
    WD_STS_VPCE_DNS: "vpce-0123456789abcdef0-abcdefgh.sts.us-east-1.vpce.amazonaws.com",
    WD_TRAIL_QUEUE: `arn:aws:sqs:us-east-1:${A}:wardensec-defend-trail`,
    WD_INTAKE_QUEUE: `arn:aws:sqs:us-east-1:${A}:wardensec-defend-intake`,
    WD_ORDER_QUEUE: `arn:aws:sqs:us-east-1:${A}:wardensec-defend-orders`,
    WD_ORDER_WIDE_QUEUE: `arn:aws:sqs:us-east-1:${A}:wardensec-defend-orders-wide`,
    WD_PAGER_TOPIC: `arn:aws:sns:us-east-1:${A}:wardensec-pager`,
    WD_CONFIRM_MAC_ARN: `arn:aws:kms:us-east-1:${A}:key/1234abcd-12ab-34cd-56ef-1234567890ab`,
  };
  const lines = (): { log: ObsLine; out: string[] } => {
    const out: string[] = [];
    return { out, log: obsLine({ component: "verifier", write: (l) => out.push(l), now: () => T0 }) };
  };

  it("runs over the ports the environment names, and writes one closed line", async () => {
    const s = setup();
    s.queue.push(body(1));
    const { log, out } = lines();
    let named: string | null = null;
    const r = await intakeWake({
      env: () => ENV,
      ports: (env) => {
        named = env.WD_INTAKE_QUEUE;
        return s.ports;
      },
      memo: s.memo,
      log,
      now: () => T0,
    });
    expect(named).toBe(ENV.WD_INTAKE_QUEUE);
    expect(r?.indexed).toBe(1);
    expect(out).toHaveLength(1);
    expect(JSON.parse(out[0] as string)).toMatchObject({ msg: "defend.intake.finished", indexed: 1, check: "waiting" });
  });

  it("refuses an environment the verifier refuses, and reads nothing without ports", async () => {
    const { log, out } = lines();
    const s = setup();
    s.queue.push(body(1));
    const ports = () => s.ports;
    expect(
      await intakeWake({ env: () => ({ ...ENV, WD_X: "1" }), ports, memo: s.memo, log, now: () => T0 }),
    ).toBeNull();
    expect(await intakeWake({ env: () => ENV, ports: () => null, memo: s.memo, log, now: () => T0 })).toBeNull();
    expect(out.map((l) => JSON.parse(l).msg)).toEqual(["defend.env.refused", "defend.intake.finished"]);
    expect(s.queue.receives).toBe(0);
  });

  it("logs a suppression at error level", () => {
    const { log, out } = lines();
    logIntake(log, {
      drained: true,
      outcome: "ok",
      received: 0,
      indexed: 0,
      unindexed: 0,
      rejected: {},
      deleted: 0,
      delete_failed: 0,
      check: "ok",
      checked_through: null,
      suppressed: 2,
      bodies_capped: 0,
    });
    expect(JSON.parse(out[0] as string)).toMatchObject({
      msg: "defend.intake.suppressed",
      level: "error",
      suppressed: 2,
    });
  });
});

describe("mutation evidence retention", () => {
  const event = (n: number, name: string, service: string, extra: Record<string, unknown> = {}) =>
    JSON.stringify(
      envelope(
        { source: `aws.${service}` },
        {
          eventID: id(n),
          eventTime: new Date(T0 - 5000).toISOString(),
          eventName: name,
          eventSource: `${service}.amazonaws.com`,
          ...extra,
        },
      ),
    );
  it.each([
    ["ec2", "ModifySnapshotAttribute"],
    ["ec2", "ModifyImageAttribute"],
    ["ec2", "CreateTags"],
    ["s3", "PutBucketPublicAccessBlock"],
    ["s3", "DeleteBucketPublicAccessBlock"],
    ["s3", "PutBucketPolicy"],
    ["s3", "PutBucketAcl"],
    ["eks", "CreateAccessEntry"],
    ["eks", "AssociateAccessPolicy"],
    ["eks", "UpdateAccessEntry"],
    ["iam", "AddRoleToInstanceProfile"],
    ["iam", "CreateLoginProfile"],
    ["iam", "UpdateAssumeRolePolicy"],
    ["autoscaling", "AttachInstances"],
  ])("keeps only a successful, in-scope %s %s mutation", async (service, name) => {
    const s = setup();
    const ok = event(1, name, service);
    s.queue.push(
      ok,
      event(2, name, service, { errorCode: "AccessDenied" }),
      event(3, name, "other"),
      event(4, name, service, { awsRegion: "eu-west-1" }),
      event(5, name, service, { readOnly: true }),
      event(6, name, service, { recipientAccountId: FOREIGN_ACCOUNT }),
      event(7, "UnrelatedCall", service),
    );
    const r = await runIntake(s.ports, s.memo, () => T0);
    expect(r.outcome).toBe("ok");
    expect(await readBodies(s.store, T0, T0)).toEqual({ complete: true, bodies: [ok] });
  });
  it("bounds extra mutation bytes without crowding out an existing witness", async () => {
    const s = setup();
    const large = event(1, "ModifySnapshotAttribute", "ec2", { pad: "x".repeat(65536) });
    const witness = event(2, "CreateAccessKey", "iam");
    const tags = Array.from({ length: 24 }, (_, n) => event(n + 10, "CreateTags", "ec2", { pad: "x".repeat(48000) }));
    s.queue.push(large, ...tags, witness);
    expect((await runIntake(s.ports, s.memo, () => T0)).outcome).toBe("ok");
    const r = await readBodies(s.store, T0, T0);
    if (!r.complete) throw Error("incomplete witnesses");
    expect(r.bodies).toContain(witness);
    expect(r.bodies).not.toContain(large);
    expect(r.bodies.length).toBeGreaterThan(1);
    expect(r.bodies.filter((b) => b !== witness).reduce((sum, b) => sum + Buffer.byteLength(b), 0)).toBeLessThanOrEqual(
      1024 * 1024,
    );
  });
});
