import { describe, expect, it } from "vitest";
import type { SlotStore } from "../../authority/kernel/caps.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { caseSeedOf, Rand } from "../../testing/rng.js";
import { DEFAULT_LIMITS, effectiveLimits, type Limits } from "../judge/limits.js";
import { claimCaps, SLOTS_PREFIX } from "./slots.js";
import { backstopSlots, offspringBackstop, orderLiveItemsHit, templateFiringSlots } from "./template-slots.js";

// A managed-template order's activations: its own hour sized by its signed cap and never past the row for its reach,
// then the all-orders backstop, each a write-once slot, so the sweep and the wake racing never pass a signed cap.

const AT = fromLastModified(Date.UTC(2026, 10, 19, 10, 30, 0));
const ORDER = "e".repeat(64);
const OTHER = "f".repeat(64);

function limits(over: Record<string, number> = {}): Limits {
  const r = effectiveLimits(over);
  if (!r.ok) throw new Error(`limits refused: ${r.key}`);
  return r.limits;
}

describe("template firing slots", () => {
  it("size the order's hour by its signed cap, never past the row for its reach", () => {
    const off = templateFiringSlots(ORDER, "offspring", 12, AT, DEFAULT_LIMITS);
    // Six of the backstop's 60 are held for the caller templates.
    expect(off.map((s) => [s.cap, s.keys.length])).toEqual([
      ["template_offspring_firings_per_hour", 12],
      ["all_firings_per_hour", 54],
    ]);
    expect(off[0]?.keys[0]).toBe(`${SLOTS_PREFIX}template_offspring_firings_per_hour/${ORDER}/2026-11-19T10/00.json`);
    // An order signed for more than the row allows gets the row.
    const caller = templateFiringSlots(ORDER, "caller", 50, AT, DEFAULT_LIMITS);
    expect(caller.map((s) => [s.cap, s.keys.length])).toEqual([
      ["template_caller_firings_per_hour", 6],
      ["all_firings_per_hour", 60],
    ]);
    const lowered = limits({ template_offspring_firings_per_hour: 5 });
    expect(templateFiringSlots(ORDER, "offspring", 30, AT, lowered)[0]?.keys).toHaveLength(5);
    expect(() => templateFiringSlots(ORDER, "offspring", 0, AT, lowered)).toThrow(RangeError);
    expect(() => templateFiringSlots("x", "offspring", 1, AT, lowered)).toThrow(RangeError);
  });

  it("hold the caller templates' hour of the backstop back from every other firing, so junk never spends it", async () => {
    const store = new Set<string>();
    const slots: SlotStore = {
      putIfAbsent: (k) => {
        if (store.has(k)) return Promise.resolve(false);
        store.add(k);
        return Promise.resolve(true);
      },
    };
    // Junk on fresh keys and users spends every slot it may: 54 of the 60.
    let spent = 0;
    for (let i = 0; i < 60; i++) {
      const r = await claimCaps(slots, [backstopSlots("offspring", AT, DEFAULT_LIMITS)]);
      if (r.ok) spent += 1;
    }
    expect(spent).toBe(54);
    expect(offspringBackstop(DEFAULT_LIMITS.all_firings_per_hour, DEFAULT_LIMITS)).toBe(54);
    // A trail stop or an admin grant still finds the six held back.
    for (let i = 0; i < 6; i++)
      expect((await claimCaps(slots, [backstopSlots("caller", AT, DEFAULT_LIMITS)])).ok).toBe(true);
    expect((await claimCaps(slots, [backstopSlots("caller", AT, DEFAULT_LIMITS)])).ok).toBe(false);
    // A small backstop keeps at least half for everyone else.
    expect(offspringBackstop(4, DEFAULT_LIMITS)).toBe(2);
    expect(offspringBackstop(1, DEFAULT_LIMITS)).toBe(1);
  });

  it("let defend.settings raise the backstop to 100, and no further", () => {
    expect(limits({ all_firings_per_hour: 100 }).all_firings_per_hour).toBe(100);
    expect(effectiveLimits({ all_firings_per_hour: 101 })).toEqual({ ok: false, key: "all_firings_per_hour" });
    expect(effectiveLimits({ template_caller_firings_per_hour: 7 })).toEqual({
      ok: false,
      key: "template_caller_firings_per_hour",
    });
    expect(effectiveLimits({ template_offspring_firings_per_hour: 61 })).toEqual({
      ok: false,
      key: "template_offspring_firings_per_hour",
    });
  });

  it("never pass a cap when two claimers race (the sweep and the wake), whatever the interleaving", async () => {
    for (let s = 0; s < 300; s += 1) {
      const rand = new Rand(caseSeedOf(0x7e5107, s));
      const L = limits({
        all_firings_per_hour: rand.int(1, 100),
        template_offspring_firings_per_hour: rand.int(1, 60),
      });
      const perHour = rand.int(1, 60);
      const slots = new Set<string>();
      const pending: (() => void)[] = [];
      const store: SlotStore = {
        putIfAbsent: async (key) => {
          await new Promise<void>((r) => pending.push(r));
          if (slots.has(key)) return false;
          slots.add(key);
          return true;
        },
      };
      const accepted = { [ORDER]: 0, [OTHER]: 0 };
      const claimer = async (order: string, n: number) => {
        for (let i = 0; i < n; i += 1) {
          const sets = templateFiringSlots(order, "offspring", perHour, AT, L);
          const c = await claimCaps(store, sets);
          if (c.ok) accepted[order] = (accepted[order] ?? 0) + 1;
        }
      };
      let done = false;
      const all = Promise.all([
        claimer(ORDER, rand.int(0, 80)),
        claimer(ORDER, rand.int(0, 80)),
        claimer(OTHER, rand.int(0, 40)),
      ]).then(() => {
        done = true;
      });
      while (!done) {
        await new Promise((r) => setImmediate(r));
        if (pending.length > 0) pending.splice(rand.int(0, pending.length - 1), 1)[0]?.();
      }
      await all;
      const own = Math.min(perHour, L.template_offspring_firings_per_hour);
      const at = `case ${s}`;
      expect(accepted[ORDER] ?? 0, at).toBeLessThanOrEqual(own);
      expect(accepted[OTHER] ?? 0, at).toBeLessThanOrEqual(own);
      expect((accepted[ORDER] ?? 0) + (accepted[OTHER] ?? 0), at).toBeLessThanOrEqual(L.all_firings_per_hour);
      const backstop = [...slots].filter((k) => k.includes("/all_firings_per_hour/")).length;
      expect(backstop, at).toBe((accepted[ORDER] ?? 0) + (accepted[OTHER] ?? 0));
    }
  }, 60_000);
});

describe("order live items per account", () => {
  it("counts standing-order acts in the account apart from people's plans", () => {
    const L = limits({ order_live_items_per_account: 2 });
    const live = [{ account: "111122223333" }, { account: "444455556666" }];
    expect(orderLiveItemsHit(live, "111122223333", L)).toBe(false);
    expect(orderLiveItemsHit([...live, { account: "111122223333" }], "111122223333", L)).toBe(true);
    expect(orderLiveItemsHit([], "111122223333", DEFAULT_LIMITS)).toBe(false);
    expect(DEFAULT_LIMITS.order_live_items_per_account).toBe(40);
  });
});
