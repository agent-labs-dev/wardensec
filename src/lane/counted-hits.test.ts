import { describe, expect, it, vi } from "vitest";
import { consoleHarness, VIEWER } from "../console/__fixtures__/signing.js";
import { renderRulePage } from "../console/pages/rule.js";
import { buildRuleBook } from "../console/pages/rules.js";
import { loadCatalog } from "../rules/catalog.js";
import { RULES } from "../rules/index.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import {
  COUNTED_HITS_RETENTION_DAYS,
  type CountedHitsReader,
  countedHitsKey,
  MAX_COUNTED_HITS_SHOWN,
  parseCountedHits,
  readLaneCountedHits,
  serialiseCountedHits,
} from "./counted-hits.js";
import { type CycleInput, type LaneObjectStore, type LaneQueueClient, runCycle, SeenIds } from "./drain.js";
import type { TrailEvent } from "./event.js";
import { cycleId, parseReceipt, receiptKey } from "./receipt.js";
import { LANE_RULE_WHAT } from "./rules/index.js";
import { HANDED_OFF } from "./seeds.js";

const CYCLE = "20261020T080500Z-0a1b2c3d";
const START = Date.parse("2026-10-20T08:05:00Z");
const EVENT_ID = "00000000-0000-4000-8000-000000000013";
const HIGH_ID = "00000000-0000-4000-8000-000000000014";

function messageBody(eventId: string) {
  return JSON.stringify({
    version: "0",
    id: eventId,
    "detail-type": "AWS API Call via CloudTrail",
    source: "aws.bedrock",
    account: "111122223333",
    time: "2026-10-20T08:04:55Z",
    region: "us-east-1",
    detail: {
      eventVersion: "1.08",
      eventID: eventId,
      eventTime: "2026-10-20T08:04:55Z",
      eventSource: "bedrock.amazonaws.com",
      eventName: "PutUseCaseForModelAccess",
      awsRegion: "us-east-1",
      recipientAccountId: "111122223333",
      userIdentity: {
        type: "AssumedRole",
        accountId: "111122223333",
        arn: "arn:aws:sts::111122223333:assumed-role/app/s1",
        principalId: "AROAEXAMPLE:s1",
      },
      readOnly: false,
    },
  });
}

describe("below-hand-off live-event matches", () => {
  it.each([false, true])("publishes the cycle receipt with stalled hit write %s", async (stall) => {
    let heldAt = 0;
    const objects = new Map<string, Uint8Array>();
    const store: LaneObjectStore = {
      get: async () => null,
      putIfAbsent(key, body) {
        if (stall && key.startsWith("lane/hits/")) {
          heldAt = performance.now();
          return new Promise(() => undefined);
        }
        if (objects.has(key)) return Promise.resolve({ ok: false, reason: "exists" as const });
        objects.set(key, body);
        return Promise.resolve({ ok: true as const });
      },
    };
    let popped = false;
    const sqs: LaneQueueClient = {
      receiveMessage(url) {
        if (url !== "priority" || popped) return Promise.resolve([]);
        popped = true;
        return Promise.resolve([
          {
            messageId: "m1",
            receiptHandle: "r1",
            body: messageBody(EVENT_ID),
            md5OfBody: "0".repeat(32),
            attributes: { SentTimestamp: String(START - 1000), ApproximateReceiveCount: "1" },
          },
          {
            messageId: "m2",
            receiptHandle: "r2",
            body: messageBody(HIGH_ID),
            md5OfBody: "1".repeat(32),
            attributes: { SentTimestamp: String(START - 1000), ApproximateReceiveCount: "1" },
          },
        ]);
      },
      deleteMessageBatch(_url, entries) {
        return Promise.resolve({ deleted: entries.map((e) => e.id), failed: [] });
      },
    };
    const handed: string[] = [];
    let now = START;
    const input: CycleInput = {
      cycleId: CYCLE,
      clock: () => (now += 100),
      budgetMs: 2_000,
      scope: { accounts: new Set(["111122223333"]), regions: new Set(["us-east-1"]) },
      queues: { priority: "priority", lane: "lane" },
      sqs,
      store,
      seen: new SeenIds(),
      rules: (e: TrailEvent) =>
        e.eventId === EVENT_ID
          ? [{ rule: "LR-13", severity: "medium", eventId: e.eventId, reason: "first_bedrock_use" }]
          : [{ rule: "LR-13", severity: "high", eventId: e.eventId }],
      fetch: () => Promise.resolve("found" as const),
      handOff: (hits) => {
        handed.push(...hits.map((h) => `${h.severity}:${h.eventId}`));
        return Promise.resolve({ casesSeeded: hits.length, plansRequested: 0, budgetStops: 0 });
      },
    };

    const out = await runCycle(input);
    expect(out.failure).toBeNull();
    expect(objects.has(receiptKey(CYCLE))).toBe(true);
    expect(out.hits).toHaveLength(2);
    if (stall) {
      expect(heldAt).toBeGreaterThan(0);
      expect(performance.now() - heldAt).toBeLessThan(2000);
      return;
    }
    expect(handed).toEqual([`high:${HIGH_ID}`]);
    expect(HANDED_OFF.has("high")).toBe(true);
    expect(HANDED_OFF.has("medium")).toBe(false);

    const key = countedHitsKey("LR-13", CYCLE);
    const raw = objects.get(key);
    expect(raw).toBeDefined();
    const parsed = parseCountedHits(Buffer.from(raw ?? []).toString("utf8"));
    expect(parsed?.hits).toEqual([
      {
        rule: "LR-13",
        grade: "medium",
        event_id: EVENT_ID,
        account: "111122223333",
        region: "us-east-1",
        at: "2026-10-20T08:04:55Z",
        reason: "first_bedrock_use",
      },
    ]);

    if (parsed === null) throw new Error("expected counted hits record");
    const bucket = fakeBucket();
    const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    await state.putBytes(
      `${state.prefix}/${key}`,
      Buffer.from(serialiseCountedHits(parsed), "utf8"),
      "application/json",
    );
    const loaded = await readLaneCountedHits(state, "LR-13");
    expect(loaded).toEqual(parsed?.hits);

    const book = buildRuleBook({
      now_ms: START,
      catalog: loadCatalog(),
      registry: RULES,
      laneWhat: LANE_RULE_WHAT,
      board: null,
      runs: null,
      lane: null,
      live: { kind: "none" },
      fold: null,
      packs: [],
    });
    const lr13 = book.rows.find((r) => r.id === "LR-13");
    if (lr13 === undefined) throw new Error("LR-13 missing from rule book");
    const shown = renderRulePage(
      book,
      lr13,
      { kind: "none" },
      {
        keeper: false,
        turnOffIntent: null,
        laneHits: loaded,
      },
    ).body;
    expect(shown).toContain(EVENT_ID);
    expect(shown).toContain("111122223333");
    expect(shown).toContain("us-east-1");
    expect(shown).toContain("first_bedrock_use");
    expect(shown).toContain("recorded below for inspection");
    expect(shown).toContain(`the last ${MAX_COUNTED_HITS_SHOWN} shown; kept ${COUNTED_HITS_RETENTION_DAYS} days`);

    const empty = renderRulePage(
      book,
      lr13,
      { kind: "none" },
      {
        keeper: false,
        turnOffIntent: null,
        laneHits: [],
      },
    ).body;
    expect(empty).not.toContain("only counted");
    expect(empty).toContain("No medium match is in the retained history.");
    expect(empty).toContain(`kept ${COUNTED_HITS_RETENTION_DAYS} days`);
    expect(empty).not.toContain("data-lane-counted-hits");

    popped = false;
    now = START;
    const writes = new Map<string, Uint8Array>();
    const refused: string[] = [];
    const next = await runCycle({
      ...input,
      seen: new SeenIds(),
      store: {
        get: async () => null,
        putIfAbsent(k, b) {
          if (k === key) {
            refused.push(k);
            return Promise.reject(new Error("write failed"));
          }
          writes.set(k, b);
          return Promise.resolve({ ok: true as const });
        },
      },
    });
    expect(refused).toEqual([key]);
    expect(next.failure).toBeNull();
    expect(parseReceipt(Buffer.from(writes.get(receiptKey(CYCLE)) ?? []).toString())).toMatchObject({
      hits_by_rule: { "LR-13": 2 },
    });
  });

  it("keeps the rule visible with the reason when its standalone hit record cannot be read", async () => {
    const h = await consoleHarness([], { empty: true });
    const key = `${h.state.prefix}/${countedHitsKey("LR-13", CYCLE)}`;
    h.bucket.objects.set(key, Buffer.from("{"));
    const page = await h.get(VIEWER, "/rules/LR-13");
    expect(page.status).toBe(200);
    expect(page.body).toContain("match is handed to Cases");
    expect(page.body).toContain("their stored records could not be read");
    expect(page.body).toContain("invalid JSON");
    expect(page.body).not.toContain("No medium match is in the retained history");
    const second = cycleId(START + 60_000, "00000001");
    h.bucket.objects.set(
      `${h.state.prefix}/${countedHitsKey("LR-13", second)}`,
      Buffer.from(
        serialiseCountedHits({
          v: 1,
          cycle_id: second,
          at: new Date(START).toISOString(),
          hits: [
            {
              rule: "LR-13",
              grade: "medium",
              event_id: EVENT_ID,
              account: "111122223333",
              region: "us-east-1",
              at: new Date(START).toISOString(),
            },
          ],
        }),
      ),
    );
    const mixed = await h.get(VIEWER, "/rules/LR-13");
    expect(mixed.body).toContain(EVENT_ID);
    expect(mixed.body).toContain("invalid JSON");
  });

  it.each(["LR-09", "LR-10", "LR-12", "LR-13"])(
    "shows a true empty-store message for %s on a fresh install",
    async (rule) => {
      const h = await consoleHarness([], { empty: true });
      const res = await h.get(VIEWER, `/rules/${rule}`);
      expect(res.status).toBe(200);
      expect(res.body).not.toContain("only counted");
      expect(res.body).toContain("No medium match is in the retained history.");
      expect(res.body).toContain(`the last ${MAX_COUNTED_HITS_SHOWN} shown; kept ${COUNTED_HITS_RETENTION_DAYS} days`);
    },
  );

  it("keeps the newest event across listing pages when later cycles carry delayed events", async () => {
    const prefix = `wardensec/${INSTANCE}`;
    const objects = new Map<string, Uint8Array>();
    const pageSize = 20;
    const cursors: (string | undefined)[] = [];
    const store: CountedHitsReader = {
      prefix,
      listKeys(dir, opts) {
        const maxPages = opts?.maxPages ?? 1;
        cursors.push(opts?.startAfter);
        const matching = [...objects.keys()]
          .filter((k) => k.startsWith(dir) && (opts?.startAfter === undefined || k > opts.startAfter))
          .sort();
        const cap = maxPages * pageSize;
        return Promise.resolve({ keys: matching.slice(0, cap), complete: matching.length <= cap });
      },
      getBytes(key) {
        return Promise.resolve(objects.get(key) ?? null);
      },
    };

    const total = pageSize * 6;
    const ruleCycles = pageSize * 4;
    let newestEvent = "";
    for (let i = 0; i < total; i += 1) {
      const ms = Date.parse("2026-10-22T09:00:00Z") + i * 60_000;
      const cid = cycleId(ms, String(i).padStart(8, "0"));
      const at = new Date(ms).toISOString();
      const eventId = `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
      const rule = i < ruleCycles ? "LR-13" : "LR-09";
      if (i === 0) newestEvent = eventId;
      const body = serialiseCountedHits({
        v: 1,
        cycle_id: cid,
        at,
        hits: [
          {
            rule,
            grade: "medium",
            event_id: eventId,
            account: "111122223333",
            region: "us-east-1",
            at: i === 0 ? "2026-10-22T09:00:00Z" : "2026-10-22T08:30:00Z",
          },
        ],
      });
      objects.set(`${prefix}/${countedHitsKey(rule, cid)}`, Buffer.from(body, "utf8"));
    }

    const olderKey = countedHitsKey("LR-13", cycleId(START, "00000000"));
    const newerKey = countedHitsKey("LR-13", cycleId(START + 60_000, "00000001"));
    expect(newerKey < olderKey).toBe(true);

    const hits = await readLaneCountedHits(store, "LR-13", 50);
    expect(hits).toHaveLength(50);
    expect(hits).not.toBeNull();
    expect(hits?.[0]?.event_id).toBe(newestEvent);
    expect(cursors).toHaveLength(4);
  });
});

it.each(["failed", "stuck"] as const)(
  "keeps hits and names the gap when the second listing page is %s",
  async (mode) => {
    const prefix = `wardensec/${INSTANCE}`;
    const cycle = cycleId(START, "00000000");
    const key = `${prefix}/${countedHitsKey("LR-13", cycle)}`;
    const at = new Date(START).toISOString();
    const hit = {
      rule: "LR-13",
      grade: "medium",
      event_id: "event",
      account: "111122223333",
      region: "us-east-1",
      at,
    } as const;
    const warn = vi.fn();
    const listKeys = vi.fn<NonNullable<CountedHitsReader["listKeys"]>>();
    listKeys.mockResolvedValueOnce({ keys: [key], complete: false });
    if (mode === "failed") listKeys.mockRejectedValueOnce(new Error("second page unavailable"));
    else listKeys.mockResolvedValueOnce({ keys: [key], complete: false });
    const store = {
      prefix,
      listKeys,
      getBytes: async () => Buffer.from(serialiseCountedHits({ v: 1, cycle_id: cycle, at, hits: [hit] })),
    };
    await expect(readLaneCountedHits(store, "LR-13", 50, warn)).resolves.toEqual([hit]);
    expect(warn).toHaveBeenCalledWith("read failed", "Hit listing page 2");
  },
);
