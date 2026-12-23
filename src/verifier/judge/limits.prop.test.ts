import { describe, expect, it } from "vitest";
import type { SlotStore } from "../../authority/kernel/caps.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { caseSeedOf, Rand } from "../../testing/rng.js";
import type { DefendClass } from "../parse.js";
import {
  capSlotKeys,
  claimCaps,
  type LiveActView,
  liveCapHit,
  renewalWithin,
  type Spend,
  slotsFor,
  slotWindow,
  type WindowedCap,
} from "../store/slots.js";
import { CAP_IDS, DEFEND_HARD_LIMITS, effectiveLimits, type Limits } from "./limits.js";

// (6 `limits.prop.test.ts`). Random sequences of acts, firings, renewals, reverts, ticks and clock jumps, judged by two
// sweeps whose every store call interleaves at random: live ≤ max; one live act per target; no cap ever exceeded; one
// order's firings never consume another's budget, nor firings a keeper's; reverts never limited. The store is a model
// of S3's conditional writes (put-if-absent on slots, a version swap on the head); the real bucket's behaviour is proven
// on a cloud run.

const HOUR = 3_600_000;
const T0 = Date.UTC(2026, 9, 9, 11, 50, 0);
const ORDERS = ["a", "b", "c", "d"].map((c) => c.repeat(64));
const ACCOUNTS = ["111111111111", "222222222222", "333333333333"];
const TARGETS = ["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7"];

/** Releases one pending store call at a time, chosen by the seeded generator. */
class Interleaver {
  readonly #pending: (() => void)[] = [];
  constructor(readonly rand: Rand) {}
  gate(): Promise<void> {
    return new Promise((r) => this.#pending.push(r));
  }
  async run(work: readonly Promise<void>[]): Promise<void> {
    let done = false;
    const all = Promise.all(work).then(() => {
      done = true;
    });
    while (!done) {
      await new Promise((r) => setImmediate(r));
      if (this.#pending.length > 0) this.#pending.splice(this.rand.int(0, this.#pending.length - 1), 1)[0]?.();
    }
    await all;
  }
}

interface Live {
  readonly id: number;
  readonly view: LiveActView;
  readonly started: number;
  readonly end: number;
}
interface Head {
  readonly version: number;
  readonly live: readonly Live[];
}

type Req =
  | {
      readonly kind: "manual";
      readonly at: number;
      readonly cls: DefendClass;
      readonly account: string;
      readonly target: string;
    }
  | {
      readonly kind: "firing";
      readonly at: number;
      readonly order: string;
      readonly account: string;
      readonly target: string;
    }
  | { readonly kind: "plan"; readonly at: number }
  | { readonly kind: "renew"; readonly at: number; readonly act: number; readonly box_ms: number }
  | { readonly kind: "revert"; readonly at: number; readonly act: number };

interface Outcome {
  readonly req: Req;
  readonly result: "accepted" | "held" | "refused" | "absent";
  readonly cap?: string;
  readonly spent?: readonly string[];
}

class World {
  readonly slots = new Map<string, string>();
  head: Head = { version: 0, live: [] };
  readonly outcomes: Outcome[] = [];
  readonly violations: string[] = [];
  next = 1;
  constructor(
    readonly gate: Interleaver,
    readonly limits: Limits,
  ) {}

  store(writer: string): SlotStore {
    return {
      putIfAbsent: async (key) => {
        await this.gate.gate();
        if (this.slots.has(key)) return false;
        this.slots.set(key, writer);
        return true;
      },
    };
  }
  async read(): Promise<Head> {
    await this.gate.gate();
    return this.head;
  }
  async swap(from: number, live: readonly Live[]): Promise<boolean> {
    await this.gate.gate();
    if (this.head.version !== from) return false;
    this.head = { version: from + 1, live };
    this.check(live);
    return true;
  }
  check(live: readonly Live[]): void {
    const L = this.limits;
    const count = (f: (a: Live) => boolean) => live.filter(f).length;
    if (live.length > L.live_acts) this.violations.push("live_acts");
    if (count((a) => a.view.cls === "critical") > L.live_critical_acts) this.violations.push("live_critical_acts");
    for (const acc of ACCOUNTS) {
      if (count((a) => a.view.account === acc) > L.live_acts_per_account) this.violations.push("per_account");
    }
    for (const t of TARGETS) if (count((a) => a.view.targets.includes(t)) > 1) this.violations.push("per_target");
  }
}

/** One sweep's handling of one request; reverts on schedule ride on every head write. */
async function handle(w: World, req: Req): Promise<void> {
  const unexpired = (h: Head) => h.live.filter((a) => a.end > req.at);
  if (req.kind === "plan") {
    const c = await claimCaps(w.store("plan"), slotsFor({ kind: "plan" }, fromLastModified(req.at), w.limits));
    w.outcomes.push({ req, result: c.ok ? "accepted" : "held", ...(c.ok ? {} : { cap: c.cap, spent: c.spent }) });
    return;
  }
  if (req.kind === "manual" || req.kind === "firing") {
    const spend: Spend = req.kind === "manual" ? { kind: "manual_act" } : { kind: "firing", order: req.order };
    const writer = req.kind === "manual" ? "manual" : req.order;
    const c = await claimCaps(w.store(writer), slotsFor(spend, fromLastModified(req.at), w.limits));
    if (!c.ok) {
      w.outcomes.push({ req, result: "held", cap: c.cap, spent: c.spent });
      return;
    }
    const cls: DefendClass = req.kind === "manual" ? req.cls : "standard";
    const view: LiveActView = { cls, account: req.account, targets: [req.target] };
    for (;;) {
      const h = await w.read();
      const live = unexpired(h);
      const hit = liveCapHit(
        live.map((a) => a.view),
        view,
        w.limits,
      );
      if (hit !== null) {
        w.outcomes.push({ req, result: "held", cap: hit });
        return;
      }
      const id = w.next++;
      if (await w.swap(h.version, [...live, { id, view, started: req.at, end: req.at + HOUR }])) {
        w.outcomes.push({ req, result: "accepted" });
        return;
      }
    }
  }
  // Renewals and reverts claim nothing.
  if (slotsFor({ kind: req.kind }, fromLastModified(req.at), w.limits).length !== 0) w.violations.push("slot_for_undo");
  for (;;) {
    const h = await w.read();
    const live = unexpired(h);
    const act = live.find((a) => a.id === req.act);
    if (act === undefined) {
      w.outcomes.push({ req, result: "absent" });
      return;
    }
    let next: readonly Live[];
    if (req.kind === "revert") next = live.filter((a) => a !== act);
    else {
      const end = req.at + req.box_ms;
      if (!renewalWithin(act.started, end, w.limits)) {
        w.outcomes.push({ req, result: "refused", cap: "renewal_lifetime_s" });
        return;
      }
      next = live.map((a) => (a === act ? { ...a, end: Math.max(a.end, end) } : a));
    }
    if (await w.swap(h.version, next)) {
      if (req.kind === "revert" && w.head.live.some((a) => a.id === req.act)) w.violations.push("revert_kept");
      w.outcomes.push({ req, result: "accepted" });
      return;
    }
  }
}

function randomLimits(rand: Rand): Limits {
  const signed: Record<string, Json> = {};
  for (const id of CAP_IDS) {
    if (!rand.chance(0.5)) continue;
    const c = DEFEND_HARD_LIMITS.caps[id];
    signed[id] = rand.int(c.min, Math.min(c.ceiling, c.min + 12));
  }
  const r = effectiveLimits(signed);
  if (!r.ok) throw new Error("generated limits refused");
  return r.limits;
}

function requests(rand: Rand, n: number, clock: { t: number }): Req[] {
  const out: Req[] = [];
  for (let i = 0; i < n; i += 1) {
    const r = rand.int(0, 99);
    if (r < 10) clock.t += rand.pick([60_000, 10 * 60_000, HOUR, 24 * HOUR]);
    const at = clock.t + rand.int(0, 59) * 1000;
    if (r < 40) {
      out.push({
        kind: "manual",
        at,
        cls: rand.chance(0.3) ? "critical" : "standard",
        account: rand.pick(ACCOUNTS),
        target: rand.pick(TARGETS),
      });
    } else if (r < 70) {
      // Order a fires far more than the others: the attacker tripping their own order.
      const order = rand.chance(0.6) ? (ORDERS[0] as string) : rand.pick(ORDERS);
      out.push({ kind: "firing", at, order, account: rand.pick(ACCOUNTS), target: rand.pick(TARGETS) });
    } else if (r < 78) out.push({ kind: "plan", at });
    else if (r < 89) out.push({ kind: "renew", at, act: rand.int(1, 30), box_ms: rand.int(1, 24 * 40) * HOUR });
    else out.push({ kind: "revert", at, act: rand.int(1, 30) });
  }
  return out;
}

function key(cap: WindowedCap, at: number, order: string | null = null): string {
  return capSlotKeys(cap, fromLastModified(at), 1, order)[0]?.replace(/00\.json$/, "") as string;
}

describe("limits under two interleaved sweeps (500 sequences)", () => {
  it("never exceeds a cap, keeps one live act per target, isolates budgets and never limits a revert", async () => {
    // Async sequences cannot run inside `property`; each sequence's seed is derived the same way and printed.
    const seeds = Array.from({ length: 500 }, (_, i) => caseSeedOf(0x51075, i));
    for (const [i, seed] of seeds.entries()) {
      const rand = new Rand(seed);
      const limits = randomLimits(rand);
      const w = new World(new Interleaver(rand), limits);
      const clock = { t: T0 };
      const a = requests(rand, rand.int(10, 30), clock);
      const b = requests(rand, rand.int(10, 30), clock);
      const sweep = async (reqs: readonly Req[]) => {
        for (const r of reqs) await handle(w, r);
      };
      await w.gate.run([sweep(a), sweep(b)]);
      const at = `sequence ${i} (seed ${seed})`;
      expect(w.violations, at).toEqual([]);

      // Each window's slots: never more than its cap, and every key under a budget written by its owner only.
      const perDir = new Map<string, { n: number; writers: Set<string> }>();
      for (const [k, writer] of w.slots) {
        const dir = k.replace(/[0-9]+\.json$/, "");
        const e = perDir.get(dir) ?? { n: 0, writers: new Set() };
        e.n += 1;
        e.writers.add(writer);
        perDir.set(dir, e);
      }
      for (const [dir, e] of perDir) {
        const cap = dir.split("/")[2] as WindowedCap;
        expect(e.n, `${at} ${dir}`).toBeLessThanOrEqual(limits[cap]);
        const order = ORDERS.find((o) => dir.includes(`/${o}/`));
        if (order !== undefined) expect([...e.writers], at).toEqual([order]);
        if (cap.startsWith("manual_")) expect([...e.writers], at).toEqual(["manual"]);
        if (cap.startsWith("plans_")) expect([...e.writers], at).toEqual(["plan"]);
        if (cap === "all_firings_per_hour") for (const x of e.writers) expect(ORDERS, at).toContain(x);
      }

      // Budgets are isolated: in each hour, an order (and the keepers' manual budget) takes exactly as many hour
      // slots as it tried, up to its own cap, whatever the others did.
      const tries = new Map<string, number>();
      for (const o of w.outcomes) {
        const r = o.req;
        if (r.kind === "firing") {
          const d = key("order_firings_per_hour", r.at, r.order);
          tries.set(d, (tries.get(d) ?? 0) + 1);
        } else if (r.kind === "manual") {
          const d = key("manual_acts_per_hour", r.at);
          tries.set(d, (tries.get(d) ?? 0) + 1);
        }
      }
      for (const [d, n] of tries) {
        const cap = d.split("/")[2] as WindowedCap;
        expect(perDir.get(d)?.n ?? 0, `${at} ${d}`).toBe(Math.min(n, limits[cap]));
      }

      for (const o of w.outcomes) {
        // An order out of its own budget never touched the shared backstop.
        if (o.cap?.startsWith("order_firings"))
          expect(
            o.spent?.some((k) => k.includes("all_firings")),
            at,
          ).toBe(false);
        // Reverts are never limited; renewals only by their lifetime.
        if (o.req.kind === "revert") expect(o.result === "accepted" || o.result === "absent", at).toBe(true);
        if (o.req.kind === "renew" && o.result === "refused") expect(o.cap, at).toBe("renewal_lifetime_s");
      }

      // The accepted counts per window agree with the slots: nothing was accepted past a cap.
      const accepted = (kind: "manual" | "firing", cap: WindowedCap, order: string | null) => {
        const by = new Map<string, number>();
        for (const o of w.outcomes) {
          if (o.result !== "accepted" || o.req.kind !== kind) continue;
          if (order !== null && (o.req.kind !== "firing" || o.req.order !== order)) continue;
          const win = slotWindow(cap, fromLastModified(o.req.at));
          by.set(win, (by.get(win) ?? 0) + 1);
        }
        for (const n of by.values()) expect(n, `${at} ${cap}`).toBeLessThanOrEqual(limits[cap]);
      };
      accepted("manual", "manual_acts_per_hour", null);
      accepted("manual", "manual_acts_per_day", null);
      accepted("firing", "all_firings_per_hour", null);
      for (const o of ORDERS) {
        accepted("firing", "order_firings_per_hour", o);
        accepted("firing", "order_firings_per_day", o);
      }
    }
  }, 120_000);

  it("two sweeps racing for the last slot: exactly one wins", async () => {
    const one = effectiveLimits({ manual_acts_per_hour: 1 });
    if (!one.ok) throw new Error("limits refused");
    for (let s = 0; s < 200; s += 1) {
      const w = new World(new Interleaver(new Rand(s)), one.limits);
      const at = fromLastModified(T0);
      const sets = slotsFor({ kind: "manual_act" }, at, w.limits);
      const results: boolean[] = [];
      await w.gate.run([
        claimCaps(w.store("manual"), sets).then((c) => void results.push(c.ok)),
        claimCaps(w.store("manual"), sets).then((c) => void results.push(c.ok)),
      ]);
      expect(results.filter(Boolean).length).toBe(1);
    }
  });
});

describe("slot keys", () => {
  const at = fromLastModified(Date.UTC(2026, 9, 9, 12, 34, 56));

  it("are fixed per cap, window and index, and an order's carry its hash", () => {
    expect(capSlotKeys("manual_acts_per_hour", at, 2)).toEqual([
      "defend/slots/manual_acts_per_hour/2026-10-09T12/00.json",
      "defend/slots/manual_acts_per_hour/2026-10-09T12/01.json",
    ]);
    expect(capSlotKeys("plans_per_day", at, 1)).toEqual(["defend/slots/plans_per_day/2026-10-09/00.json"]);
    const o = "f".repeat(64);
    expect(capSlotKeys("order_firings_per_hour", at, 1, o)).toEqual([
      `defend/slots/order_firings_per_hour/${o}/2026-10-09T12/00.json`,
    ]);
    expect(capSlotKeys("plans_per_day", at, 400)[399]).toBe("defend/slots/plans_per_day/2026-10-09/399.json");
  });

  it("refuses an order where none belongs, a missing or malformed order, and a cap out of range", () => {
    expect(() => capSlotKeys("manual_acts_per_hour", at, 1, "f".repeat(64))).toThrow(RangeError);
    expect(() => capSlotKeys("order_firings_per_hour", at, 1)).toThrow(RangeError);
    expect(() => capSlotKeys("order_firings_per_hour", at, 1, "../../head")).toThrow(RangeError);
    expect(() => capSlotKeys("manual_acts_per_hour", at, 0)).toThrow(RangeError);
    expect(() => capSlotKeys("manual_acts_per_hour", at, 401)).toThrow(RangeError);
    expect(() => capSlotKeys("live_acts" as WindowedCap, at, 1)).toThrow(RangeError);
  });

  it("skips slots the listing showed, hits the cap without a write when all were seen, and stops on a store failure", async () => {
    const written: string[] = [];
    const store: SlotStore = {
      putIfAbsent: (k) => {
        written.push(k);
        return Promise.resolve(true);
      },
    };
    const sets = [{ cap: "manual_acts_per_hour" as const, keys: capSlotKeys("manual_acts_per_hour", at, 3) }];
    const seen = new Set(sets[0]?.keys.slice(0, 2));
    expect(await claimCaps(store, sets, seen)).toEqual({ ok: true, keys: [sets[0]?.keys[2]] });
    written.length = 0;
    expect(await claimCaps(store, sets, new Set(sets[0]?.keys))).toMatchObject({ ok: false, reason: "cap_hit" });
    expect(written).toEqual([]);
    const failing: SlotStore = { putIfAbsent: () => Promise.reject(new Error("503")) };
    expect(await claimCaps(failing, sets)).toMatchObject({ ok: false, reason: "store_failed", spent: [] });
  });

  it("a revert and a renewal claim no slot", () => {
    const L = effectiveLimits(undefined) as { limits: Limits };
    expect(slotsFor({ kind: "revert" }, at, L.limits)).toEqual([]);
    expect(slotsFor({ kind: "renew" }, at, L.limits)).toEqual([]);
  });
});
