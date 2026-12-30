import { describe, expect, it } from "vitest";
import { uuid } from "../rules/clauses/__fixtures__/trail.js";
import type { NoticeStore } from "./notice-claim.js";
import { claimantOf, DISCARD_SLOTS, eventSlotKey, storeSlots } from "./standing/firing.js";
import type { SweepContext } from "./sweep.js";
import { discardBatch, pageDiscards } from "./upgrade-gap.js";

// The count a drain lost is recovered from its index: every discard it won, whether or not the discard also filled the
// event's slot, and never an event a firing claimed or another drain discarded.

const NOW = Date.UTC(2026, 9, 20, 2, 0, 0);

function world() {
  const kept = new Map<string, string>();
  const store = {
    putOnce: async (rel: string, text: string) =>
      kept.has(rel) ? ("exists" as const) : (kept.set(rel, text), "written" as const),
    read: (rel: string) => {
      const text = kept.get(rel);
      return Promise.resolve(
        text === undefined
          ? { state: "absent" as const }
          : { state: "present" as const, text, versionId: "1", etag: "1", lm: NOW },
      );
    },
    scan: async (prefixes: readonly string[]) => ({
      tampered: [],
      keys: [...kept.keys()].filter((k) => prefixes.some((p) => k.startsWith(p))).sort(),
    }),
  } satisfies NoticeStore;
  const pages: string[] = [];
  const pager = { publish: async (_subject: string, message: string) => void pages.push(message) };
  /** A sweep after the drain's timeout, when nothing can join its batch. */
  const sweep = () => pageDiscards({ store, pager, now: () => NOW + 10 * 60_000 })({} as SweepContext);
  return { store, pages, sweep };
}

describe("a discard count its drain lost", () => {
  it.each([0, 1, 10])("counts every event the drain discarded, with room for %i of their slots", async (room) => {
    const { store, pages, sweep } = world();
    const slots = storeSlots(store, discardBatch(NOW), DISCARD_SLOTS - room);
    for (const key of [uuid(), uuid(), uuid()].map(eventSlotKey)) {
      expect(await slots.discard?.(key)).toBe(true);
      expect(await slots.fill?.(key)).toBe(true);
    }
    await sweep();
    await sweep();
    expect(pages).toEqual([expect.stringContaining("it discarded 3 events")]);
  });

  it("leaves out an event a firing claimed and one another drain discarded", async () => {
    const { store, pages, sweep } = world();
    const slots = storeSlots(store, discardBatch(NOW), 0);
    const [mine, claimed, unnamed, theirs] = [uuid(), uuid(), uuid(), uuid()].map(eventSlotKey) as [
      string,
      string,
      string,
      string,
    ];
    await slots.putIfAbsent(claimed, claimantOf("a".repeat(64), uuid()));
    // v0.1.0 names no claimant.
    await slots.putIfAbsent(unnamed);
    const other = storeSlots(store, undefined, 0);
    await other.discard?.(theirs);
    await other.fill?.(theirs);
    for (const key of [mine, claimed, unnamed, theirs]) {
      await slots.discard?.(key);
      await slots.fill?.(key);
    }
    await sweep();
    expect(pages).toEqual([expect.stringContaining("it discarded 1 event")]);
  });
});
