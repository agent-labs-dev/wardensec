import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseModelPrices } from "../llm/spend.js";
import { callIdOf } from "../model/__fixtures__/call-id.js";
import { AgentCeilings, DEFAULT_AGENT_CEILINGS, type ModelRole, ModelsLock } from "../model/config.js";
import { property, type Rand } from "../testing/rng.js";
import {
  AGENT_BUDGET_REACHED,
  AGENT_STEP_LEASE_MS,
  AGENT_STEP_SKIPPED,
  AgentBudget,
  attackShares,
  type CaseBudgetView,
  ceilingChangeAuthority,
  ceilingsFromPolicy,
  type Hold,
  investigateRole,
  MemoryLeaseStore,
  startAgentsStep,
} from "./ceilings.js";

// The agents' ceilings hold whatever order calls, reads and outcomes arrive in.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const PRICES = parseModelPrices(readFileSync(`${ROOT}data/model-prices.json`, "utf8"));
const T0 = Date.parse("2026-10-20T10:00:00.000Z");
const DAY = "2026-10-20";
const ROLES: readonly ModelRole[] = ["lead", "triage", "hunt", "refuter"];
const EPS = 1e-9;

function randomCases(r: Rand): CaseBudgetView[] {
  const n = r.int(0, 8);
  return Array.from({ length: n }, (_, i) => ({
    id: `case-${i}`,
    status: r.pick(["active_attack", "suspected", "contained", "closed"] as const),
    jewel_reach: r.chance(0.4),
    still_growing: r.chance(0.4),
  }));
}

const BOUND: Partial<Record<keyof AgentCeilings["normal"], number>> = {
  run_wall_ms: 600_000,
  run_concurrency: 16,
  day_gb_scanned: 50,
};

function randomCeilings(r: Rand): AgentCeilings {
  const scale = (v: number, int: boolean): number => {
    const x = v * (0.1 + r.float() * 1.5);
    return int ? Math.max(1, Math.round(x)) : x;
  };
  const normal = { ...DEFAULT_AGENT_CEILINGS.normal };
  for (const k of Object.keys(normal) as (keyof typeof normal)[])
    normal[k] = scale(normal[k], Number.isInteger(normal[k]));
  for (const k of Object.keys(normal) as (keyof typeof normal)[])
    normal[k] = Math.min(BOUND[k] ?? Number.POSITIVE_INFINITY, normal[k]);
  const attack = { ...normal };
  for (const k of Object.keys(attack) as (keyof typeof attack)[]) {
    attack[k] = Math.min(BOUND[k] ?? Number.POSITIVE_INFINITY, attack[k] * r.int(1, 4));
  }
  const roleDay: AgentCeilings["role_day_usd"] = {};
  for (const role of ROLES) if (r.chance(0.3)) roleDay[role] = r.float() * 5;
  return AgentCeilings.parse({
    normal,
    attack,
    day_usd: r.float() * 20,
    attack_reserve_usd: r.float() * 40,
    role_day_usd: roleDay,
  });
}

describe("agent ceilings: never exceeded, reserve split per case", () => {
  it("holds every ceiling through any sequence of calls, reads, outcomes and abandons", { timeout: 120_000 }, () => {
    property({ seed: 4004, runs: 250 }, (r) => {
      const ceilings = randomCeilings(r);
      const cases = randomCases(r);
      const prior = r.chance(0.5) ? 0 : r.float() * 50;
      let now = T0;
      const budget = new AgentBudget({
        ceilings,
        lock: LOCK,
        prices: PRICES,
        daySpend: { ok: true, day: DAY, usd: prior, gb: 0, chats: new Map() },
        cases,
        runId: "run-1",
        runStartMs: T0,
        clock: () => now,
      });
      const mode = cases.some((c) => c.status === "active_attack") ? ceilings.attack : ceilings.normal;
      const open: Hold[] = [];
      const priorPool = Math.min(prior, ceilings.day_usd);
      const priorReserve = Math.max(0, prior - ceilings.day_usd);
      for (let step = 0; step < 120; step += 1) {
        now += r.int(0, 3000);
        const op = r.int(0, 9);
        if (op <= 4) {
          const role = r.pick(ROLES);
          const spec = LOCK.roles[role];
          const caseId = cases.length > 0 && r.chance(0.7) ? r.pick(cases).id : undefined;
          const keeper = r.chance(0.2) ? r.pick(["k1", "k2"]) : undefined;
          const req = {
            role,
            model: r.chance(0.95) ? r.pick(spec.allow) : "anthropic.unknown-v1:0",
            purpose: r.pick(["triage", "investigate", "hunt", "refute", "explain", "chat"] as const),
            tokens_in: r.int(0, Math.round(spec.max_in * 1.1)),
            ...(r.chance(0.5) ? { max_out: r.int(1, spec.max_out) } : {}),
            ...(caseId === undefined ? {} : { case_id: caseId }),
            ...(keeper === undefined ? {} : { chat: { keeper, turn: r.chance(0.5) } }),
          };
          const a = budget.reserveCall(req);
          if (a.ok) {
            open.push(a.hold);
            expect(a.hold.usd).toBeGreaterThanOrEqual(0);
            if (req.purpose === "investigate" && role === "lead") {
              const k = cases.find((c) => c.id === caseId);
              expect(k?.status).toBe("active_attack");
              expect(k?.jewel_reach).toBe(true);
            }
          }
        } else if (op === 5 && cases.length > 0) {
          const a = budget.reserveRead(r.pick(cases).id, r.float() * 3);
          if (a.ok) open.push(a.hold);
        } else if (op === 6 && cases.length > 0) {
          budget.reserveQuery(r.pick(cases).id);
        } else if (open.length > 0) {
          const h = open.splice(r.int(0, open.length - 1), 1)[0] as Hold;
          const end = r.int(0, 2);
          if (end === 2) budget.cancel(h);
          else if (end === 1) budget.abandon(h);
          else if (h.kind === "read") budget.reconcileRead(h, r.float() * h.gb);
          else {
            // An outcome inside the hold: tokens at most what was declared and the stated cost at most the list cost.
            const outcome = { model: h.model as string, tokens_in: 0, tokens_out: 0, usd: 0, cached: r.chance(0.1) };
            // Within the hold: a part of its tokens, priced no higher than the hold (list cost at most the hold's,
            // by scaling both directions of the worst case), and a stated cost no larger than the hold.
            const f = r.float();
            outcome.tokens_in = Math.floor((h.tokens - (h.max_out ?? 0)) * f);
            outcome.tokens_out = Math.floor((h.max_out ?? 0) * f);
            outcome.usd = r.float() * h.usd;
            budget.reconcileCall(h, outcome);
          }
        }
        const s = budget.snapshot();
        expect(s.run.usd).toBeLessThanOrEqual(mode.run_usd + EPS);
        expect(s.run.tokens).toBeLessThanOrEqual(mode.run_tokens);
        expect(s.run.calls).toBeLessThanOrEqual(mode.run_calls);
        expect(s.run.reads).toBeLessThanOrEqual(mode.run_reads);
        expect(s.inflight).toBeLessThanOrEqual(mode.run_concurrency);
        expect(s.pool_usd).toBeLessThanOrEqual(ceilings.day_usd + EPS);
        expect(s.pool_usd).toBeGreaterThanOrEqual(priorPool - EPS);
        expect(s.reserve_usd).toBeLessThanOrEqual(Math.max(ceilings.attack_reserve_usd, priorReserve) + EPS);
        expect(s.day_gb).toBeLessThanOrEqual(mode.day_gb_scanned + EPS);
        const active = cases.filter((c) => c.status === "active_attack");
        const share = ceilings.attack_reserve_usd / Math.max(3, active.length);
        for (const [id, t] of s.cases) {
          const k = cases.find((c) => c.id === id);
          const cc = k?.status === "active_attack" ? ceilings.attack : ceilings.normal;
          expect(t.usd).toBeLessThanOrEqual(cc.case_usd + EPS);
          expect(t.queries).toBeLessThanOrEqual(cc.case_queries);
          expect(t.reads).toBeLessThanOrEqual(cc.case_reads);
          // The reserve is drawn only by active_attack cases, and by each at most reserve / max(3, n).
          if (k?.status !== "active_attack") expect(t.reserve_usd).toBe(0);
          expect(t.reserve_usd).toBeLessThanOrEqual(share + EPS);
        }
        for (const t of s.chats.values()) {
          expect(t.usd).toBeLessThanOrEqual(mode.chat_day_usd + EPS);
          expect(t.turns).toBeLessThanOrEqual(mode.chat_day_turns);
        }
        for (const [role, usd] of s.roles) {
          const cap = ceilings.role_day_usd[role];
          if (cap !== undefined) expect(usd).toBeLessThanOrEqual(cap + EPS);
        }
      }
    });
  });

  it("reserves the worst case and books the actual cost after, the larger of stated and list, nothing when cached", () => {
    const budget = fresh([]);
    const a = budget.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 10_000 });
    if (!a.ok) throw new Error(a.ceiling);
    expect(a.hold.usd).toBeCloseTo((10_000 * 4 + 4000 * 20) / 1e6, 12);
    expect(budget.snapshot().pool_usd).toBeCloseTo(a.hold.usd, 12);
    const paid = budget.reconcileCall(a.hold, {
      model: LEAD,
      tokens_in: 9000,
      tokens_out: 100,
      usd: 0.001,
      cached: false,
    });
    expect(paid).toBeCloseTo((9000 * 4 + 100 * 20) / 1e6, 12);
    expect(budget.snapshot().pool_usd).toBeCloseTo(paid, 12);
    const b = budget.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 10 });
    if (!b.ok) throw new Error(b.ceiling);
    expect(budget.reconcileCall(b.hold, { model: LEAD, tokens_in: 10, tokens_out: 10, usd: 9, cached: true })).toBe(0);
    const c = budget.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 10 });
    if (!c.ok) throw new Error(c.ceiling);
    budget.abandon(c.hold);
    expect(budget.snapshot().pool_usd).toBeCloseTo(paid + c.hold.usd, 12);
    expect(() => budget.abandon(c.hold)).toThrow();
  });

  it("refuses an id the role does not allow and a call over the role's per-call tokens", () => {
    const budget = fresh([]);
    expect(budget.reserveCall({ role: "triage", model: LEAD, purpose: "triage", tokens_in: 1 })).toMatchObject({
      ok: false,
      ceiling: "role_not_allowed",
    });
    expect(
      budget.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: LOCK.roles.lead.max_in + 1 }),
    ).toMatchObject({ ok: false, ceiling: "call_tokens" });
    expect(
      budget.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 1, max_out: 4001 }),
    ).toMatchObject({ ok: false, ceiling: "call_tokens" });
  });

  it("makes no call when the chained ledger could not be read, and counts what it says was spent today", () => {
    const off = new AgentBudget({ ...base([]), daySpend: { ok: false } });
    expect(off.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 1 })).toMatchObject({
      ok: false,
      ceiling: "ledger_unread",
    });
    expect(off.reserveQuery("x")).toBe("ledger_unread");
    const stale = new AgentBudget({
      ...base([]),
      daySpend: { ok: true, day: "2026-10-19", usd: 0, gb: 0, chats: new Map() },
    });
    expect(stale.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 1 }).ok).toBe(false);
    const spent = new AgentBudget({
      ...base([]),
      daySpend: { ok: true, day: DAY, usd: DEFAULT_AGENT_CEILINGS.day_usd - LEAD_OUTPUT_USD, gb: 0, chats: new Map() },
    });
    const r = spent.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 1 });
    expect(r).toMatchObject({ ok: false, ceiling: "day_usd", event: { code: AGENT_BUDGET_REACHED } });
    if (r.ok || r.event === undefined) throw new Error("expected the budget event");
    expect(r.event.sentence).toBe(
      "Agent budget for today reached at 10:00 UTC; rules, cases and response continue without model help until 00:00 UTC",
    );
    // Raised once a day, then plain refusals.
    expect(spent.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 1 })).toEqual({
      ok: false,
      ceiling: "day_usd",
    });
    expect(spent.budgetReached()?.code).toBe(AGENT_BUDGET_REACHED);
  });

  it("counts the checks function's probes of the same UTC day against the day, and no other day's", () => {
    const daySpend = {
      ok: true as const,
      day: DAY,
      usd: DEFAULT_AGENT_CEILINGS.day_usd - LEAD_OUTPUT_USD - 0.01,
      gb: 0,
      chats: new Map(),
    };
    const call = { role: "lead" as const, model: LEAD, purpose: "explain" as const, tokens_in: 1 };
    expect(new AgentBudget({ ...base([]), daySpend }).reserveCall(call).ok).toBe(true);
    const probed = new AgentBudget({ ...base([]), daySpend, check_probes: { day: DAY, usd: 0.01 } });
    expect(probed.reserveCall(call)).toMatchObject({ ok: false, ceiling: "day_usd" });
    const yesterday = new AgentBudget({ ...base([]), daySpend, check_probes: { day: "2026-10-19", usd: 0.01 } });
    expect(yesterday.reserveCall(call).ok).toBe(true);
  });

  it("opens the reserve only to active_attack cases, when the pool is spent", () => {
    const cases: CaseBudgetView[] = [
      { id: "a", status: "active_attack", jewel_reach: true, still_growing: true },
      { id: "s", status: "suspected", jewel_reach: true, still_growing: true },
    ];
    const b = new AgentBudget({ ...base(cases), daySpend: { ok: true, day: DAY, usd: 15, gb: 0, chats: new Map() } });
    expect(b.mode).toBe("attack");
    expect(b.reserveCall({ role: "hunt", model: HUNT, purpose: "hunt", tokens_in: 100, case_id: "s" }).ok).toBe(false);
    expect(b.reserveCall({ role: "hunt", model: HUNT, purpose: "hunt", tokens_in: 100 }).ok).toBe(false);
    const ok = b.reserveCall({ role: "lead", model: LEAD, purpose: "investigate", tokens_in: 100, case_id: "a" });
    expect(ok).toMatchObject({ ok: true, hold: { source: "reserve" } });
  });

  it("splits the reserve at most reserve / max(3, n) per case, jewel reach first when it is short", () => {
    property({ seed: 505, runs: 300 }, (r) => {
      const cases = randomCases(r);
      const reserve = r.float() * 40;
      const used = r.chance(0.5) ? 0 : r.float() * reserve;
      const shares = attackShares(cases, reserve, used);
      const active = cases.filter((c) => c.status === "active_attack");
      expect([...shares.keys()].sort()).toEqual(active.map((c) => c.id).sort());
      let sum = 0;
      for (const v of shares.values()) {
        expect(v).toBeLessThanOrEqual(reserve / Math.max(3, active.length) + EPS);
        sum += v;
      }
      expect(sum).toBeLessThanOrEqual(reserve - used + EPS);
      for (const j of active.filter((c) => c.jewel_reach))
        for (const o of active.filter((c) => !c.jewel_reach))
          expect(shares.get(j.id) ?? 0).toBeGreaterThanOrEqual((shares.get(o.id) ?? 0) - EPS);
    });
  });

  it("never investigates a case with no jewel reach and no growth with the lead model", () => {
    property({ seed: 77, runs: 200 }, (r) => {
      const k = randomCases(r)[0] ?? { id: "c", status: "active_attack", jewel_reach: false, still_growing: false };
      const role = investigateRole(k);
      if (!k.jewel_reach && !k.still_growing) expect(role).toBe("hunt");
      if (role === "lead") expect(k.status === "active_attack" && k.jewel_reach).toBe(true);
      const b = fresh([k]);
      const res = b.reserveCall({ role: "lead", model: LEAD, purpose: "investigate", tokens_in: 1, case_id: k.id });
      if (role === "hunt") expect(res).toMatchObject({ ok: false, ceiling: "role_not_allowed" });
    });
  });

  it("stops at the run's wall", () => {
    let now = T0;
    const b = new AgentBudget({ ...base([]), clock: () => now });
    now = T0 + DEFAULT_AGENT_CEILINGS.normal.run_wall_ms;
    expect(b.remainingWallMs()).toBe(0);
    expect(b.reserveCall({ role: "lead", model: LEAD, purpose: "explain", tokens_in: 1 })).toMatchObject({
      ok: false,
      ceiling: "run_wall",
    });
  });
});

// An AgentBudget lives for one run, and a run comes every tick. The day's GB and each keeper's chat
// dollars and turns are per-UTC-day ceilings, so a later run on the same day starts from what the ledger says the
// earlier ones used (llm/spend.ts deriveDaySpend over each run's intel block, reproduced here from dayBlock).
describe("agent per-day ceilings across runs on one UTC day", () => {
  it("holds the day's GB and each keeper's chat dollars and turns over many runs", { timeout: 120_000 }, () => {
    property({ seed: 4040, runs: 120 }, (r) => {
      const ceilings = randomCeilings(r);
      const mode = ceilings.normal;
      const cases: CaseBudgetView[] = [
        { id: "case-0", status: "suspected", jewel_reach: false, still_growing: false },
        { id: "case-1", status: "contained", jewel_reach: true, still_growing: false },
      ];
      let usd = 0;
      let gb = 0;
      const chats = new Map<string, { usd: number; turns: number }>();
      const runs = r.int(2, 6);
      for (let n = 0; n < runs; n += 1) {
        const start = T0 + n * 900_000;
        let now = start;
        const budget = new AgentBudget({
          ceilings,
          lock: LOCK,
          prices: PRICES,
          daySpend: { ok: true, day: DAY, usd, gb, chats: new Map(chats) },
          cases,
          runId: `run-${n}`,
          runStartMs: start,
          clock: () => now,
        });
        for (let step = 0; step < 60; step += 1) {
          now += r.int(0, 2000);
          if (r.chance(0.5)) {
            const a = budget.reserveRead(r.pick(cases).id, r.float() * mode.day_gb_scanned * 0.6);
            if (a.ok) budget.reconcileRead(a.hold, a.hold.gb * (0.5 + r.float() / 2));
          } else {
            const role = r.pick(ROLES);
            const spec = LOCK.roles[role];
            const a = budget.reserveCall({
              role,
              model: r.pick(spec.allow),
              purpose: "chat",
              tokens_in: r.int(0, spec.max_in),
              chat: { keeper: r.pick(["k1", "k2"]), turn: r.chance(0.6) },
            });
            if (a.ok) {
              const f = r.float();
              budget.reconcileCall(a.hold, {
                model: a.hold.model as string,
                tokens_in: Math.floor((a.hold.tokens - (a.hold.max_out ?? 0)) * f),
                tokens_out: Math.floor((a.hold.max_out ?? 0) * f),
                usd: 0,
                cached: false,
              });
            }
          }
        }
        // What this run leaves in its ledger record, which the next run's deriveDaySpend sums.
        const block = budget.dayBlock();
        usd += budget.snapshot().run.usd;
        gb += block.gb;
        for (const c of block.chats) {
          const t = chats.get(c.keeper) ?? { usd: 0, turns: 0 };
          chats.set(c.keeper, { usd: t.usd + c.usd, turns: t.turns + c.turns });
        }
        expect(gb).toBeLessThanOrEqual(mode.day_gb_scanned + EPS);
        for (const t of chats.values()) {
          expect(t.usd).toBeLessThanOrEqual(mode.chat_day_usd + EPS);
          expect(t.turns).toBeLessThanOrEqual(mode.chat_day_turns);
        }
      }
    });
  });

  it("refuses a read or a chat turn the earlier runs of the day already used up, and both on an unread ledger", () => {
    const full = new AgentBudget({
      ...base([{ id: "c", status: "suspected", jewel_reach: false, still_growing: false }]),
      daySpend: {
        ok: true,
        day: DAY,
        usd: 0,
        gb: DEFAULT_AGENT_CEILINGS.normal.day_gb_scanned,
        chats: new Map([["k1", { usd: 0, turns: DEFAULT_AGENT_CEILINGS.normal.chat_day_turns }]]),
      },
    });
    expect(full.reserveRead("c", 0.001)).toMatchObject({ ok: false, ceiling: "day_gb" });
    const chat = { role: "lead" as const, model: LEAD, purpose: "chat" as const, tokens_in: 1 };
    expect(full.reserveCall({ ...chat, chat: { keeper: "k1", turn: true } })).toMatchObject({
      ok: false,
      ceiling: "chat_turns",
    });
    expect(full.reserveCall({ ...chat, chat: { keeper: "k2", turn: true } }).ok).toBe(true);
    const off = new AgentBudget({
      ...base([{ id: "c", status: "suspected", jewel_reach: false, still_growing: false }]),
      daySpend: { ok: false },
    });
    expect(off.reserveRead("c", 0.001)).toMatchObject({ ok: false, ceiling: "ledger_unread" });
    expect(off.reserveCall({ ...chat, chat: { keeper: "k1", turn: true } })).toMatchObject({
      ok: false,
      ceiling: "ledger_unread",
    });
  });
});

describe("agent single flight", () => {
  it("skips a tick's agents step while the previous one runs, and starts once it ends or its lease lapses", () => {
    const store = new MemoryLeaseStore();
    const first = startAgentsStep(store, "run-1", T0);
    expect(first.started).toBe(true);
    expect(startAgentsStep(store, "run-2", T0 + 1000)).toEqual({
      started: false,
      code: AGENT_STEP_SKIPPED,
      held_by: "run-1",
    });
    if (first.started) first.release();
    expect(startAgentsStep(store, "run-3", T0 + 2000).started).toBe(true);
    expect(startAgentsStep(store, "run-4", T0 + 2000 + AGENT_STEP_LEASE_MS).started).toBe(true);
  });
});

describe("agent ceiling changes", () => {
  it("lowering is any keeper, raising is a signed standard decision, starving the reserve needs a signature", () => {
    property({ seed: 9, runs: 300 }, (r) => {
      const before = randomCeilings(r);
      const after = randomCeilings(r);
      const v = ceilingChangeAuthority(before, after, DEFAULT_AGENT_CEILINGS);
      if (v.raised.length > 0) expect(v.authority).toBe("signed_standard");
      else if (v.lowered.length > 0) expect(["any_keeper", "signed_quiet"]).toContain(v.authority);
      else expect(v.authority).toBe("none");
    });
    const d = DEFAULT_AGENT_CEILINGS;
    expect(ceilingChangeAuthority(d, { ...d, day_usd: 5 }, d).authority).toBe("any_keeper");
    expect(ceilingChangeAuthority(d, { ...d, day_usd: 20 }, d).authority).toBe("signed_standard");
    expect(ceilingChangeAuthority(d, { ...d, attack_reserve_usd: 10 }, d).authority).toBe("signed_quiet");
    expect(ceilingChangeAuthority(d, { ...d, role_day_usd: { lead: 1 } }, d).authority).toBe("any_keeper");
    expect(ceilingChangeAuthority({ ...d, role_day_usd: { lead: 1 } }, d, d).authority).toBe("signed_standard");
  });

  it("refuses attack ceilings below normal, and maps the signed keys onto both modes", () => {
    expect(
      AgentCeilings.safeParse({ ...DEFAULT_AGENT_CEILINGS, attack: { ...DEFAULT_AGENT_CEILINGS.attack, run_usd: 0.5 } })
        .success,
    ).toBe(false);
    const c = ceilingsFromPolicy(DEFAULT_AGENT_CEILINGS, {
      "agents.budget.day_usd": 500,
      "agents.budget.chat_day_usd": 100,
      "agents.max_gb_scanned_day": 50,
    });
    expect(c.day_usd).toBe(5);
    expect(c.normal.chat_day_usd).toBe(1);
    expect(c.attack.chat_day_usd).toBeCloseTo(10 / 3, 12);
    expect(c.normal.day_gb_scanned).toBe(50);
    expect(c.attack.day_gb_scanned).toBe(50);
    expect(ceilingsFromPolicy(DEFAULT_AGENT_CEILINGS, {})).toEqual(DEFAULT_AGENT_CEILINGS);
  });
});

const LEAD = callIdOf(LOCK, "lead");
const LEAD_OUTPUT_USD = (LOCK.roles.lead.max_out * 20) / 1e6;
const HUNT = callIdOf(LOCK, "hunt");

function base(cases: CaseBudgetView[]) {
  return {
    ceilings: DEFAULT_AGENT_CEILINGS,
    lock: LOCK,
    prices: PRICES,
    daySpend: { ok: true as const, day: DAY, usd: 0, gb: 0, chats: new Map<string, { usd: number; turns: number }>() },
    cases,
    runId: "run-1",
    runStartMs: T0,
    clock: () => T0,
  };
}

function fresh(cases: CaseBudgetView[]): AgentBudget {
  return new AgentBudget(base(cases));
}
