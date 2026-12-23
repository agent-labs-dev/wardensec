import { describe, expect, it } from "vitest";
import type { SlotStore } from "../../authority/kernel/caps.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { Rand } from "../../testing/rng.js";
import type { ResponsePlan, Step } from "../plan/records.js";
import { DEFAULT_LIMITS, effectiveLimits, type Limits } from "./limits.js";
import {
  CASE_PARTS,
  claimKeeperPlan,
  countsTowardKeeperDay,
  keeperCaseKey,
  keeperCasePartKeys,
  keeperPastCapSlotKey,
  keeperPlanSlotKeys,
  keeperPlansUsed,
  type LiveItemView,
  liveItemsHit,
  PLAN_CAP_OF,
  planCapHit,
} from "./plan-caps.js";

// One plan's caps, the keeper's daily plan budget as fixed-index slots (attacker- created-only plans and later parts of
// a counted case are free; past the cap a mailed confirmation admits one plan an hour), and the live-item caps that
// replace live acts for plans.

const HOUR = 3_600_000;
const T0 = Date.UTC(2026, 9, 20, 3, 10, 0);
const K1 = "k_01JABCDEFGHJKMNPQRSTVWXYZ0";
const K2 = "k_01JABCDEFGHJKMNPQRSTVWXYZ1";
const CASE = (n: number) => n.toString(16).padStart(64, "0");
const CREATED = "2026-10-20T03:00:00Z";

interface StepSpec {
  readonly act?: string;
  readonly tranche?: "now" | "held";
  readonly cls?: "standard" | "critical";
  readonly created?: boolean;
  readonly account?: string;
}
const step = (o: StepSpec = {}): Step =>
  ({
    act: o.act ?? "aws.iam.user.quarantine",
    tranche: o.tranche ?? "now",
    class: o.cls ?? "standard",
    facts: o.created === true ? { created: { at: "2026-10-20T02:59:00Z", by: "a/actor1" } } : {},
    target: { cloud: "aws", account: o.account ?? "111111111111" },
  }) as unknown as Step;
const many = (n: number, o: StepSpec = {}) => Array.from({ length: n }, () => step(o));

type CapPlan = Pick<ResponsePlan, "steps" | "follow" | "created">;
const plan = (steps: readonly Step[], follow: { max_targets: number; until: string } | null = null): CapPlan =>
  ({
    created: CREATED,
    steps,
    follow:
      follow === null
        ? null
        : { ...follow, sources: { access_key_ids: [], principal_arns: [], issuer_role_arns: [] }, acts: [] },
  }) as unknown as CapPlan;
const keeperPlan = (case_id: string, steps: readonly Step[]) =>
  ({ case_id, steps }) as unknown as Pick<ResponsePlan, "case_id" | "steps">;

function limitsOf(signed: Record<string, number>): Limits {
  const r = effectiveLimits(signed);
  if (!r.ok) throw new Error(`limits refused: ${r.key}`);
  return r.limits;
}

class MemStore implements SlotStore {
  readonly keys = new Set<string>();
  fail = false;
  constructor(private readonly gate?: () => Promise<void>) {}
  async putIfAbsent(key: string): Promise<boolean> {
    if (this.gate) await this.gate();
    if (this.fail) throw new Error("store down");
    if (this.keys.has(key)) return false;
    this.keys.add(key);
    return true;
  }
}

describe("one plan's caps (B1.7)", () => {
  it("maps every count the record carries to its hard-limit row", () => {
    expect(PLAN_CAP_OF).toEqual({
      steps: "plan_steps",
      principals_contained: "plan_principals_contained",
      isolations: "plan_isolations",
      addresses_blocked: "plan_addresses_blocked",
      critical_steps: "plan_critical_steps",
      accounts_touched: "plan_accounts_touched",
      unheld_steps: "plan_unheld_items",
      follow_targets: "plan_follow_targets",
    });
  });

  it("admits a plan at every default and names the first row one more step passes", () => {
    const L = DEFAULT_LIMITS;
    expect(planCapHit(plan(many(10)), L)).toBeNull();
    // Created targets do not count toward the unheld cap, so a 25-principal swarm plan fits.
    const swarm = [...many(10), ...many(15, { created: true })];
    expect(planCapHit(plan(swarm, { max_targets: 25, until: "2026-10-20T05:00:00Z" }), L)).toBeNull();
    expect(planCapHit(plan([...swarm, step({ created: true })]), L)).toBe("plan_principals_contained");
    expect(planCapHit(plan(many(11)), L)).toBe("plan_unheld_items");
    expect(planCapHit(plan(many(41, { act: "aws.wafv2.ipset.block", tranche: "held" })), L)).toBe("plan_steps");
    expect(planCapHit(plan(many(26, { act: "aws.wafv2.ipset.block", tranche: "held" })), L)).toBe(
      "plan_addresses_blocked",
    );
    expect(planCapHit(plan(many(7, { act: "aws.ec2.instance.isolate", tranche: "held" })), L)).toBe("plan_isolations");
    expect(planCapHit(plan(many(7, { cls: "critical", tranche: "held" })), L)).toBe("plan_critical_steps");
    const accounts = Array.from({ length: 7 }, (_, i) => step({ account: String(111111111111 + i), tranche: "held" }));
    expect(planCapHit(plan(accounts), L)).toBe("plan_accounts_touched");
    expect(planCapHit(plan(many(1), { max_targets: 26, until: "2026-10-20T04:00:00Z" }), L)).toBe(
      "plan_follow_targets",
    );
    expect(planCapHit(plan(many(1), { max_targets: 25, until: "2026-10-20T05:00:01Z" }), L)).toBe(
      "plan_follow_window_s",
    );
  });

  it("reads a lowered setting and a raised one up to the ceiling", () => {
    const low = limitsOf({ plan_follow_targets: 5, plan_unheld_items: 3 });
    expect(planCapHit(plan(many(3), { max_targets: 5, until: "2026-10-20T04:00:00Z" }), low)).toBeNull();
    expect(planCapHit(plan(many(4)), low)).toBe("plan_unheld_items");
    expect(planCapHit(plan(many(1), { max_targets: 6, until: "2026-10-20T04:00:00Z" }), low)).toBe(
      "plan_follow_targets",
    );
    const high = limitsOf({ plan_follow_targets: 60, plan_follow_window_s: 6 * 3600 });
    expect(planCapHit(plan(many(1), { max_targets: 60, until: "2026-10-20T09:00:00Z" }), high)).toBeNull();
  });

  it("refuses a follow window it cannot read (fails closed)", () => {
    expect(planCapHit(plan(many(1), { max_targets: 1, until: "not a time" }), DEFAULT_LIMITS)).toBe(
      "plan_follow_window_s",
    );
  });

  it("is monotone: a plan that fits still fits with any step removed (200 random plans)", () => {
    const rand = new Rand(5);
    const acts = ["aws.iam.user.quarantine", "aws.ec2.instance.isolate", "aws.wafv2.ipset.block", "k8s.node.cordon"];
    for (let i = 0; i < 200; i += 1) {
      const steps = Array.from({ length: rand.int(0, 45) }, () =>
        step({
          act: rand.pick(acts),
          tranche: rand.chance(0.5) ? "now" : "held",
          cls: rand.chance(0.15) ? "critical" : "standard",
          created: rand.chance(0.5),
          account: String(111111111111 + rand.int(0, 7)),
        }),
      );
      if (planCapHit(plan(steps), DEFAULT_LIMITS) !== null) continue;
      const drop = rand.int(0, Math.max(0, steps.length - 1));
      expect(planCapHit(plan(steps.filter((_, j) => j !== drop)), DEFAULT_LIMITS)).toBeNull();
    }
  });
});

describe("which plans count toward plans per keeper per day", () => {
  it("does not count a plan whose every now step targets something an actor created", () => {
    expect(countsTowardKeeperDay(keeperPlan(CASE(1), many(3, { created: true })))).toBe(false);
    // Held steps on pre-existing targets do not make it count: they wait their own confirmation.
    expect(countsTowardKeeperDay(keeperPlan(CASE(1), [...many(3, { created: true }), step({ tranche: "held" })]))).toBe(
      false,
    );
    expect(countsTowardKeeperDay(keeperPlan(CASE(1), [...many(3, { created: true }), step()]))).toBe(true);
  });

  it("counts a plan with no now step (nothing to vouch that it touches only decoys)", () => {
    expect(countsTowardKeeperDay(keeperPlan(CASE(1), many(2, { tranche: "held", created: true })))).toBe(true);
    expect(countsTowardKeeperDay(keeperPlan(CASE(1), []))).toBe(true);
  });
});

describe("the keeper's daily plan slots", () => {
  const at = fromLastModified(T0);

  it("are fixed keys per keeper and UTC day; the past-cap slot is one per hour; a case marker names the case hash", () => {
    const keys = keeperPlanSlotKeys(K1, at, 6);
    expect(keys[0]).toBe(`defend/slots/keeper/${K1}/plans_per_keeper_per_day/2026-10-20/00.json`);
    expect(keys).toHaveLength(6);
    expect(keeperPastCapSlotKey(K1, at)).toBe(`defend/slots/keeper/${K1}/plans_past_cap/2026-10-20T03/00.json`);
    expect(keeperCaseKey(K1, at, CASE(7))).toBe(`defend/slots/keeper/${K1}/plan_cases/2026-10-20/${CASE(7)}.json`);
    expect(() => keeperPlanSlotKeys("k_../../x", at, 6)).toThrow(RangeError);
    expect(() => keeperPlanSlotKeys(K1, at, 13)).toThrow(RangeError);
    expect(() => keeperCaseKey(K1, at, "../evil")).toThrow(RangeError);
  });

  it("counts six cases, then needs the mailed confirmation, then admits one more plan an hour", async () => {
    const s = new MemStore();
    const L = DEFAULT_LIMITS;
    const claim = (n: number, t: number, confirmed = false) =>
      claimKeeperPlan(
        s,
        { keeper: K1, at: fromLastModified(t), plan: keeperPlan(CASE(n), many(2)), confirmed },
        L,
        s.keys,
      );
    for (let n = 1; n <= 6; n += 1) expect(await claim(n, T0)).toMatchObject({ ok: true, counted: "slot" });
    const writes = s.keys.size;
    expect(await claim(7, T0)).toEqual({ ok: false, reason: "needs_confirmation", spent: [] });
    expect(s.keys.size).toBe(writes);
    expect(await claim(7, T0, true)).toMatchObject({ ok: true, counted: "past_cap" });
    expect(await claim(8, T0 + 60_000, true)).toEqual({ ok: false, reason: "past_cap_hour", spent: [] });
    expect(await claim(8, T0 + HOUR, true)).toMatchObject({ ok: true, counted: "past_cap" });
    // Another keeper's budget is their own; the next UTC day starts afresh.
    expect(
      await claimKeeperPlan(s, { keeper: K2, at, plan: keeperPlan(CASE(9), many(1)), confirmed: false }, L, s.keys),
    ).toMatchObject({ ok: true, counted: "slot" });
    expect(await claim(9, T0 + 24 * HOUR)).toMatchObject({ ok: true, counted: "slot" });
    expect(keeperPlansUsed(s.keys, K1, at, L)).toEqual({ used: 6, cap: 6, past_cap_this_hour: true });
    expect(keeperPlansUsed(s.keys, K1, fromLastModified(T0 + 2 * HOUR), L).past_cap_this_hour).toBe(false);
  });

  it("does not count a decoy plan, and counts the parts of one case once", async () => {
    const s = new MemStore();
    const L = limitsOf({ plans_per_keeper_per_day: 1 });
    const req = (case_id: string, steps: readonly Step[]) => ({
      keeper: K1,
      at,
      plan: keeperPlan(case_id, steps),
      confirmed: false,
    });
    expect(await claimKeeperPlan(s, req(CASE(1), many(5, { created: true })), L, s.keys)).toEqual({
      ok: true,
      counted: "exempt",
      keys: [],
    });
    expect(s.keys.size).toBe(0);
    expect(await claimKeeperPlan(s, req(CASE(1), many(2)), L, s.keys)).toMatchObject({ ok: true, counted: "slot" });
    // A free part now takes one of the case's fixed part slots, so it writes a key.
    expect(await claimKeeperPlan(s, req(CASE(1), many(3)), L, new Set(s.keys))).toEqual({
      ok: true,
      counted: "case_counted",
      keys: [keeperCasePartKeys(K1, at, CASE(1))[0]],
    });
    expect(await claimKeeperPlan(s, req(CASE(2), many(1)), L, s.keys)).toMatchObject({ reason: "needs_confirmation" });
  });

  it("bounds the free parts of one case: a plan reusing a case id past CASE_PARTS counts", async () => {
    const s = new MemStore();
    const L = limitsOf({ plans_per_keeper_per_day: 2 });
    const req = (n: number) => ({ keeper: K1, at, plan: keeperPlan(CASE(1), many(n)), confirmed: false });
    expect(CASE_PARTS).toBeGreaterThanOrEqual(2);
    expect(CASE_PARTS).toBeLessThanOrEqual(4);
    expect(await claimKeeperPlan(s, req(1), L, new Set(s.keys))).toMatchObject({ ok: true, counted: "slot" });
    for (let i = 1; i < CASE_PARTS; i++) {
      expect(await claimKeeperPlan(s, req(2), L, new Set(s.keys))).toMatchObject({ ok: true, counted: "case_counted" });
    }
    // Every free part is spent: the next plan with the same case id takes the keeper's last daily slot ...
    expect(await claimKeeperPlan(s, req(3), L, new Set(s.keys))).toMatchObject({ ok: true, counted: "slot" });
    // ... and the one after needs the keeper's mailed confirmation, as any plan past the cap does.
    expect(await claimKeeperPlan(s, req(4), L, new Set(s.keys))).toMatchObject({
      ok: false,
      reason: "needs_confirmation",
    });
    expect(keeperPlansUsed(s.keys, K1, at, L).used).toBe(2);
  });

  it("stops on a store failure without counting or skipping a slot", async () => {
    const s = new MemStore();
    s.fail = true;
    const r = await claimKeeperPlan(
      s,
      { keeper: K1, at, plan: keeperPlan(CASE(1), many(1)), confirmed: true },
      DEFAULT_LIMITS,
    );
    expect(r).toEqual({ ok: false, reason: "store_failed", spent: [] });
  });
});

describe("the keeper's plan budget under interleaved sweeps (300 sequences)", () => {
  it("never exceeds the daily cap or one past-cap plan an hour, and every counted plan holds a slot", async () => {
    for (let seed = 0; seed < 300; seed += 1) {
      const rand = new Rand(seed);
      const pending: (() => void)[] = [];
      const s = new MemStore(() => new Promise((r) => pending.push(r)));
      const cap = rand.int(1, 4);
      const L = limitsOf({ plans_per_keeper_per_day: cap });
      const t = T0 + rand.int(0, 3) * HOUR;
      const accepted: { keeper: string; counted: string; keys: readonly string[] }[] = [];
      const work = Array.from({ length: rand.int(2, 10) }, () => {
        const keeper = rand.chance(0.7) ? K1 : K2;
        const steps = rand.chance(0.25) ? many(2, { created: true }) : many(rand.int(1, 3));
        const req = {
          keeper,
          at: fromLastModified(t),
          plan: keeperPlan(CASE(rand.int(1, 5)), steps),
          confirmed: rand.chance(0.5),
        };
        return claimKeeperPlan(s, req, L, new Set(s.keys)).then((r) => {
          if (r.ok) accepted.push({ keeper, counted: r.counted, keys: r.keys });
        });
      });
      let done = false;
      const all = Promise.all(work).then(() => {
        done = true;
      });
      while (!done) {
        await new Promise((r) => setImmediate(r));
        if (pending.length > 0) pending.splice(rand.int(0, pending.length - 1), 1)[0]?.();
      }
      await all;
      for (const k of [K1, K2]) {
        const daily = [...s.keys].filter((x) => x.includes(`/${k}/plans_per_keeper_per_day/`));
        const past = [...s.keys].filter((x) => x.includes(`/${k}/plans_past_cap/`));
        expect(daily.length).toBeLessThanOrEqual(cap);
        expect(past.length).toBeLessThanOrEqual(1);
        const mine = accepted.filter((a) => a.keeper === k);
        for (const a of mine.filter((x) => x.counted === "slot" || x.counted === "past_cap")) {
          expect(a.keys.some((x) => s.keys.has(x) && !x.includes("/plan_cases/"))).toBe(true);
        }
        // Each daily or past-cap key is held by at most one accepted plan.
        const held = mine.flatMap((a) => a.keys.filter((x) => !x.includes("/plan_cases/")));
        expect(new Set(held).size).toBe(held.length);
      }
    }
  });

  // A case's free parts are bounded, so the model counts a case once for its first
  // CASE_PARTS non-decoy plans and once more for each plan past that.
  it("run one after another, counts each case once for its first CASE_PARTS parts (differential)", async () => {
    for (let seed = 0; seed < 200; seed += 1) {
      const rand = new Rand(1000 + seed);
      const s = new MemStore();
      const parts = new Map<string, number>();
      for (let i = 0; i < rand.int(1, 12); i += 1) {
        const c = CASE(rand.int(1, 6));
        const decoy = rand.chance(0.3);
        const steps = decoy ? many(2, { created: true }) : many(1);
        const r = await claimKeeperPlan(
          s,
          { keeper: K1, at: fromLastModified(T0), plan: keeperPlan(c, steps), confirmed: false },
          limitsOf({ plans_per_keeper_per_day: 12 }),
          new Set(s.keys),
        );
        if (!decoy) parts.set(c, (parts.get(c) ?? 0) + 1);
        expect(r.ok).toBe(true);
      }
      const counted = [...parts.values()].reduce((a, n) => a + 1 + Math.max(0, n - CASE_PARTS), 0);
      expect(keeperPlansUsed(s.keys, K1, fromLastModified(T0), DEFAULT_LIMITS).used).toBe(Math.min(counted, 6));
      expect([...s.keys].filter((x) => x.includes("/plans_per_keeper_per_day/")).length).toBe(counted);
    }
  });
});

describe("live Defend items (B1.7)", () => {
  const item = (account: string, ...targets: string[]): LiveItemView => ({ account, targets });

  it("counts each plan item and each single act as one item, estate-wide and per account", () => {
    const L = limitsOf({ live_items: 3, live_items_per_account: 2 });
    const live = [item("111111111111", "t1"), item("222222222222", "t2")];
    expect(liveItemsHit(live, [item("222222222222", "t3")], L)).toBeNull();
    expect(liveItemsHit(live, [item("222222222222", "t3"), item("333333333333", "t4")], L)).toBe("live_items");
    expect(liveItemsHit(live, [item("111111111111", "t3")], L)).toBeNull();
    expect(liveItemsHit([...live, item("111111111111", "t3")], [], L)).toBeNull();
    expect(
      liveItemsHit([item("111111111111", "t1"), item("111111111111", "t2")], [item("111111111111", "t3")], L),
    ).toBe("live_items_per_account");
  });

  it("never holds two live items on one target, nor two in one batch", () => {
    const L = DEFAULT_LIMITS;
    expect(liveItemsHit([item("111111111111", "t1")], [item("222222222222", "t1")], L)).toBe("live_acts_per_target");
    expect(liveItemsHit([], [item("111111111111", "t9"), item("111111111111", "t9")], L)).toBe("live_acts_per_target");
  });

  it("agrees with a brute-force count (500 random batches)", () => {
    const rand = new Rand(77);
    const accounts = ["111111111111", "222222222222", "333333333333"];
    for (let i = 0; i < 500; i += 1) {
      const L = limitsOf({ live_items: rand.int(1, 12), live_items_per_account: rand.int(1, 8) });
      const mk = () => item(rand.pick(accounts), `t${rand.int(0, 40)}`);
      const live = Array.from({ length: rand.int(0, 10) }, mk);
      const next = Array.from({ length: rand.int(0, 5) }, mk);
      const all = [...live, ...next];
      const targets = all.flatMap((x) => x.targets);
      const nextTargets = new Set(next.flatMap((x) => x.targets));
      let want: string | null = null;
      if (next.length > 0) {
        if (all.length > L.live_items) want = "live_items";
        else if (next.some((n) => all.filter((x) => x.account === n.account).length > L.live_items_per_account))
          want = "live_items_per_account";
        else if ([...nextTargets].some((t) => targets.filter((x) => x === t).length > 1)) want = "live_acts_per_target";
      }
      expect(liveItemsHit(live, next, L)).toBe(want);
    }
  });
});
