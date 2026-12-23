import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { rule } from "../rules/custom/__fixtures__/estate.js";
import { LANE, PRIORITY, world } from "./__fixtures__/worker.js";
import { messageBody, USER, uuid } from "./rules/__fixtures__/lane.js";
import { type CustomRulesSource, runLane } from "./run.js";

const r = rule({ over: "event", calls: ["iam.amazonaws.com|CreateAccessKey"], where: { eq: ["failed", false] } });
const enabled = (): CustomRulesSource => ({
  version: "v1",
  entries: [{ body: r, provenance: "custom", enabled_by: "b".repeat(64), severity: r.severity }],
  cpu_ms: () => 0,
});
const disabled = (): CustomRulesSource => ({ version: "v2", entries: [], cpu_ms: () => 0 });
const body = (n: number) =>
  messageBody({
    name: "CreateAccessKey",
    who: USER("alice", "AKIAALICE00000000001"),
    rp: { userName: "victim" },
    id: uuid(n),
  });
const hits = (w: ReturnType<typeof world>) => [...w.store.objects].filter(([k]) => k.startsWith("lane/custom/"));
const rejects = (w: ReturnType<typeof world>) =>
  [...w.store.objects]
    .filter(([k]) => k.startsWith("lane/rejects/"))
    .flatMap(([, b]) =>
      gunzipSync(b)
        .toString()
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l)),
    );
async function retry(w: ReturnType<typeof world>, custom: (() => CustomRulesSource) | null = disabled) {
  w.clock.advance(300_000);
  w.queues.redeliver();
  const next = world({ maxCycles: 1, ...(custom === null ? {} : { custom }) }, w);
  await runLane(next.d);
}

describe("original customer output survives worker restart", () => {
  it.each([PRIORITY, LANE])("keeps the original hit after failed write and disable on %s", async (queue) => {
    const w = world({ maxCycles: 1, custom: enabled });
    const put = w.store.putIfAbsent.bind(w.store);
    w.store.putIfAbsent = (k, b) => (k.startsWith("lane/custom/") ? Promise.reject(new Error("denied")) : put(k, b));
    w.queues.send(queue, body(901));
    w.queues.send(queue, body(901));
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(2);
    expect(hits(w)).toHaveLength(0);
    w.store.putIfAbsent = put;
    await retry(w);
    expect(w.queues.inflight.size).toBe(0);
    expect(hits(w)).toHaveLength(1);
    expect(JSON.parse(Buffer.from(hits(w)[0]?.[1] ?? new Uint8Array()).toString()).hits[0].enabled_by).toBe(
      "b".repeat(64),
    );
    w.queues.send(queue, body(902));
    await retry(w);
    expect(hits(w)).toHaveLength(1);
    expect(rejects(w)).toHaveLength(0);
  });

  it.each(["intent", "output", "delete"])("recovers a lost %s reply with rules unavailable", async (lost) => {
    const w = world({ maxCycles: 1, custom: enabled });
    const put = w.store.putIfAbsent.bind(w.store);
    const del = w.queues.deleteMessageBatch.bind(w.queues);
    w.store.putIfAbsent = async (k, b) => {
      const out = await put(k, b);
      if (k.startsWith(lost === "intent" ? "lane/obligations/" : "lane/custom/") && lost !== "delete")
        throw new Error("lost");
      return out;
    };
    if (lost === "delete") w.queues.deleteMessageBatch = () => Promise.reject(new Error("lost"));
    w.queues.send(PRIORITY, body(903));
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(1);
    w.store.putIfAbsent = put;
    w.queues.deleteMessageBatch = del;
    await retry(w, null);
    expect(w.queues.inflight.size).toBe(0);
    expect(hits(w)).toHaveLength(1);
  });

  it("preserves an empty original answer when a rule is enabled before a lost-delete retry", async () => {
    const w = world({ maxCycles: 1, custom: disabled });
    const del = w.queues.deleteMessageBatch.bind(w.queues);
    w.queues.deleteMessageBatch = () => Promise.reject(new Error("delete denied"));
    w.queues.send(PRIORITY, body(905));
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(1);
    w.queues.deleteMessageBatch = del;
    await retry(w, enabled);
    expect(w.queues.inflight.size).toBe(0);
    expect(hits(w)).toHaveLength(0);
  });

  it.each(["denied", "invalid", "oversize"])("does not forget a %s original obligation", async (fault) => {
    const w = world({ maxCycles: 1, custom: enabled });
    const put = w.store.putIfAbsent.bind(w.store);
    w.store.putIfAbsent = (k, b) => (k.startsWith("lane/custom/") ? Promise.reject(new Error("denied")) : put(k, b));
    w.queues.send(PRIORITY, body(906));
    await runLane(w.d);
    const key = [...w.store.objects.keys()].find((k) => k.startsWith("lane/obligations/"));
    if (!key) throw new Error("missing frozen obligation");
    const bytes = w.store.objects.get(key);
    const get = w.store.get.bind(w.store);
    if (fault === "denied") w.store.get = (k) => (k === key ? Promise.reject(new Error("read denied")) : get(k));
    else w.store.objects.set(key, fault === "invalid" ? Buffer.from("{}") : new Uint8Array(4 * 1024 * 1024 + 1025));
    w.store.putIfAbsent = put;
    await retry(w);
    expect(w.queues.inflight.size).toBe(1);
    expect(hits(w)).toHaveLength(0);
    w.store.get = get;
    if (!bytes) throw new Error("missing frozen bytes");
    w.store.objects.set(key, bytes);
    await retry(w);
    expect(w.queues.inflight.size).toBe(0);
    expect(hits(w)).toHaveLength(1);
  });

  it.each(["legacy", "frozen", "intent-denied"])(
    "requires durable terminal write for %s pending work",
    async (kind) => {
      const w = world({ maxCycles: 1, custom: enabled });
      const put = w.store.putIfAbsent.bind(w.store);
      w.store.putIfAbsent = (k, b) =>
        k.startsWith("lane/custom/") || (kind === "intent-denied" && k.startsWith("lane/obligations/"))
          ? Promise.reject(new Error("denied"))
          : put(k, b);
      w.queues.send(PRIORITY, body(904));
      await runLane(w.d);
      if (kind === "legacy")
        for (const k of w.store.objects.keys())
          if (k.startsWith("lane/obligations/") || k.includes("/event-work/accepted/")) w.store.objects.delete(k);
      for (let delivery = 2; delivery <= 12; delivery++) await retry(w);
      expect(w.queues.inflight.size).toBe(1);
      const blocked = (k: string) =>
        k.startsWith("lane/custom/") || (kind === "intent-denied" && k.startsWith("lane/obligations/"));
      w.store.putIfAbsent = (k, b) =>
        k.startsWith("lane/rejects/") || blocked(k) ? Promise.reject(new Error("denied")) : put(k, b);
      await retry(w);
      expect(w.queues.inflight.size).toBe(1);
      expect(rejects(w)).toHaveLength(0);
      w.store.putIfAbsent = (k, b) => (blocked(k) ? Promise.reject(new Error("denied")) : put(k, b));
      await retry(w);
      expect(w.queues.inflight.size).toBe(0);
      expect(rejects(w)[0].reason).toBe("output_write_exhausted");
    },
  );
});
