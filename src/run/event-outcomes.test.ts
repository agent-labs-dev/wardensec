import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { readRulesEventOutcomes } from "../console/model/read-model.js";
import { renderEventOutcomes } from "../console/pages/rule-event-outcomes.js";
import { LANE, Store, world } from "../lane/__fixtures__/worker.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { acceptEvent, EVENT_WORK, trailIdentity, workIndexKey } from "../lane/event-outcome.js";
import { cycleHourPath, cycleId, ReceiptTally, receiptKey, serialiseReceipt } from "../lane/receipt.js";
import { ACCT, messageBody, SCOPE, T0, uuid } from "../lane/rules/__fixtures__/lane.js";
import { runLane } from "../lane/run.js";

function stateOf(objects: ReadonlyMap<string, Uint8Array>) {
  const prefix = "wardensec/example";
  return {
    prefix,
    listKeys: (dir: string, opts?: { startAfter?: string; maxKeys?: number }) => {
      const keys = [...objects.keys()]
        .map((key) => `${prefix}/${key}`)
        .filter((key) => key.startsWith(dir) && (opts?.startAfter === undefined || key > opts.startAfter))
        .sort();
      const limit = opts?.maxKeys ?? keys.length;
      return Promise.resolve({ keys: keys.slice(0, limit), complete: keys.length <= limit });
    },
    getBytes: (key: string) => Promise.resolve(objects.get(key.slice(prefix.length + 1)) ?? null),
  };
}

describe("live event outcomes through the Rules read model", () => {
  it("shows an accepted event pending across a lost write and records exactly one result after retry", async () => {
    const w = world({ maxCycles: 1 });
    const put = w.store.putIfAbsent.bind(w.store);
    const id = uuid(260);
    w.store.putIfAbsent = (key, bytes) =>
      key.startsWith(`${EVENT_WORK}finished/`) ? Promise.reject(new Error("write refused")) : put(key, bytes);
    w.queues.send(LANE, messageBody({ name: "GetUser", id }));
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(1);
    const state = stateOf(w.store.objects);
    const later = T0 + 65 * 60_000;
    const pending = await readRulesEventOutcomes(state, new Date(later), null);
    expect(pending).toMatchObject({
      kind: "ok",
      value: { counts: { pending: 1, ruled: 0 }, oldestPendingMs: expect.any(Number), rows: [{ id, outcome: null }] },
    });
    if (pending.kind !== "ok") throw new Error("expected live event rows");
    expect(pending.value.oldestPendingMs).toBe(pending.value.rows[0]?.ageMs);
    expect(pending.value.oldestPendingMs).toBeGreaterThan(60 * 60_000);
    const html = renderEventOutcomes(pending, new URLSearchParams());
    expect(html).toContain(id);
    expect(html).toContain("1 pending, 0 ruled");
    expect(html).toContain("Check the live event reader and its state storage.");
    w.store.putIfAbsent = put;
    w.clock.advance(later - w.clock.now);
    w.queues.redeliver();
    const restarted = world({ maxCycles: 1 }, w);
    await runLane(restarted.d);
    const result = await readRulesEventOutcomes(state, new Date(w.clock.now), null);
    expect(restarted.queues.inflight.size).toBe(0);
    expect(result).toMatchObject({
      kind: "ok",
      value: { counts: { pending: 0, ruled: 1 }, rows: [{ id, outcome: { status: "ruled" } }] },
    });
    expect([...w.store.objects.keys()].filter((key) => key.startsWith(`${EVENT_WORK}finished/`))).toHaveLength(1);
    expect(renderEventOutcomes(result, new URLSearchParams())).toContain("0 pending, 1 ruled");
  });

  it("labels an archive written without an obligation as historical outcome unknown", async () => {
    const cycle = cycleId(T0, "12345678");
    const tally = new ReceiptTally(cycle, T0);
    tally.persisted(1);
    const id = uuid(261);
    const archive = {
      v: 1,
      queue: "lane",
      message_id: "m-1",
      sent_ms: T0,
      omitted: [],
      event: JSON.parse(messageBody({ name: "GetUser", id })),
    };
    const objects = new Map([
      [receiptKey(cycle), Buffer.from(serialiseReceipt(tally.finish(T0 + 1)))],
      [`events/${cycleHourPath(cycle)}/${cycle}-0001.ndjson.gz`, gzipSync(Buffer.from(`${JSON.stringify(archive)}\n`))],
    ]);
    const read = await readRulesEventOutcomes(stateOf(objects), new Date(T0 + 60_000), null);
    expect(read).toMatchObject({
      kind: "ok",
      value: { counts: { historical: 1, pending: 0, ruled: 0 }, rows: [{ id, account: ACCT, acceptedMs: null }] },
    });
    const html = renderEventOutcomes(read, new URLSearchParams());
    expect(html).toContain("Historical outcome unknown");
    expect(html).toContain("This event was saved before per-event outcomes were recorded.");
    expect(html).not.toContain("The event is waiting for a recorded result.");
    expect(html).not.toContain("<p></p>");

    const w = world({ maxCycles: 1 });
    const nowId = uuid(263);
    w.queues.send(LANE, messageBody({ name: "GetUser", id: nowId }));
    await runLane(w.d);
    for (const [key, bytes] of w.store.objects) objects.set(key, Buffer.from(bytes));
    const newest = await readRulesEventOutcomes(stateOf(objects), new Date(w.clock.now), null);
    if (newest.kind !== "ok" || newest.value.before === null) throw new Error("expected archive navigation");
    expect(newest.value.rows.map((row) => row.id)).toEqual([nowId]);
    const older = await readRulesEventOutcomes(stateOf(objects), new Date(w.clock.now), newest.value.before);
    expect(older).toMatchObject({
      kind: "ok",
      value: { counts: { historical: 1, ruled: 0 }, rows: [{ id, acceptedMs: null }] },
    });
  });

  it("derives each page's counts from that page and uses the last batch as the cursor", async () => {
    const store = new Store();
    const cycle = cycleId(T0, "89abcdef");
    for (let i = 0; i < 12; i++) {
      const id = uuid(500 + i);
      const identity = trailIdentity(ACCT, id);
      const parsed = parseLaneMessage(messageBody({ name: "GetUser", id }), SCOPE);
      if (!parsed.ok) throw new Error("invalid test message");
      const accepted = T0 + i * 1_000;
      await store.putIfAbsent(
        workIndexKey(accepted, cycle, i),
        Buffer.from(JSON.stringify({ v: 1, events: [identity] })),
      );
      await acceptEvent(store, {
        v: 1,
        identity,
        accepted_ms: accepted,
        first_delivery: true,
        archive_line: objectLine(parsed.event, { queue: "lane", messageId: `m-${i}` }),
      });
    }
    const state = stateOf(store.objects);
    const now = new Date(T0 + 60_000);
    const first = await readRulesEventOutcomes(state, now, null);
    if (first.kind !== "ok") throw new Error("expected newest rows");
    expect(first.value.counts.pending).toBe(10);
    expect(first.value.rows.map((row) => row.id)).toEqual(Array.from({ length: 10 }, (_, i) => uuid(502 + i)));
    const next = await readRulesEventOutcomes(state, now, first.value.before);
    expect(next).toMatchObject({
      kind: "ok",
      value: {
        counts: { pending: 2 },
        rows: [{ id: uuid(500) }, { id: uuid(501) }],
      },
    });
  });

  it.each(["listing", "index", "admission", "outcome"] as const)("discloses a failed %s read", async (operation) => {
    const w = world({ maxCycles: 1 });
    w.queues.send(LANE, messageBody({ name: "GetUser", id: uuid(262) }));
    await runLane(w.d);
    const state = stateOf(w.store.objects);
    const get = state.getBytes;
    const segment = { listing: "", index: "index", admission: "accepted", outcome: "finished" }[operation];
    const denied = Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } });
    if (operation === "listing") state.listKeys = () => Promise.reject(denied);
    else state.getBytes = (key) => (key.includes(`${EVENT_WORK}${segment}/`) ? Promise.reject(denied) : get(key));
    const result = await readRulesEventOutcomes(state, new Date(w.clock.now), null);
    expect(result).toMatchObject({ kind: "failed", cause: "denied" });
    expect(renderEventOutcomes(result, new URLSearchParams())).toContain("Live event outcomes read failed.");
  });
});
