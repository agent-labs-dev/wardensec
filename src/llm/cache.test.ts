import { describe, expect, it } from "vitest";
import { cacheEntry, cacheEntryLive, cacheKey, MemoryCacheStore } from "./cache.js";

const NOW = new Date("2026-09-08T06:00:00Z");

describe("cache", () => {
  it("keys by sha256(prompt_version|schema_version|canonical payload), order-independent", () => {
    const a = cacheKey("p3", "s2", { b: 1, a: [1, 2] });
    const b = cacheKey("p3", "s2", { a: [1, 2], b: 1 });
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(cacheKey("p4", "s2", { a: 1 })).not.toBe(cacheKey("p3", "s2", { a: 1 }));
    expect(cacheKey("p3", "s3", { a: 1 })).not.toBe(cacheKey("p3", "s2", { a: 1 }));
  });

  it("stores entries with a 30-day expiry and serves them until then", async () => {
    let now = NOW;
    const store = new MemoryCacheStore(() => now);
    const entry = cacheEntry({
      key: cacheKey("p3", "s2", { x: 1 }),
      tier: "T2",
      model: "vendor-a/model",
      provider_name: "p1",
      output: { ok: true },
      now: NOW,
    });
    expect(entry.expires).toBe("2026-10-08T06:00:00.000Z");
    await store.put(entry);
    expect(await store.get(entry.key)).toEqual(entry);
    expect(cacheEntryLive(entry, NOW)).toBe(true);
    now = new Date("2026-10-09T00:00:00Z");
    expect(await store.get(entry.key)).toBeNull();
    expect(await store.get("0".repeat(64))).toBeNull();
  });

  it("rejects a non-canonicalisable payload", () => {
    expect(() => cacheKey("p3", "s2", Number.NaN as never)).toThrow();
  });
});
