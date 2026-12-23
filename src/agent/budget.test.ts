import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { deriveDaySpend, parseModelPrices } from "../llm/spend.js";
import { MAX_PRICE } from "../llm/tiers.js";
import { callIdOf } from "../model/__fixtures__/call-id.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../model/config.js";
import { IntelBlock } from "../model/ledger.js";
import { chainIntel } from "../run/agents/result.js";
import { ACCOUNT } from "../testing/authority-ledger.js";
import { AgentBudget, type AgentBudgetInput, type CaseBudgetView, CUSTOM_SLICE_USD } from "./ceilings.js";

// A case seeded only by customer findings draws on its own agent budget slice, USD 2 a day by default, inside the day
// ceiling and never on the attack reserve. When the slice is spent its work stops; every other case, and the reserve,
// are untouched. (The agents' budget is src/agent/ceilings.ts, where the slice lives.)

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const PRICES = parseModelPrices(readFileSync(`${ROOT}data/model-prices.json`, "utf8"));
const T0 = Date.parse("2026-10-20T10:00:00.000Z");
const DAY = "2026-10-20";
const HUNT = callIdOf(LOCK, "hunt");
const LEAD = callIdOf(LOCK, "lead");

const CUSTOM: CaseBudgetView = {
  id: "case-custom",
  status: "suspected",
  jewel_reach: false,
  still_growing: false,
  custom_only: true,
};
const ATTACK: CaseBudgetView = { id: "case-attack", status: "active_attack", jewel_reach: true, still_growing: true };
const OTHER: CaseBudgetView = { id: "case-other", status: "suspected", jewel_reach: false, still_growing: false };

// Generous per-run and per-case ceilings, so the slice is the ceiling these tests reach.
const CEILINGS = {
  ...DEFAULT_AGENT_CEILINGS,
  normal: { ...DEFAULT_AGENT_CEILINGS.normal, run_usd: 100, case_usd: 100, run_calls: 1000, run_tokens: 10_000_000 },
  attack: { ...DEFAULT_AGENT_CEILINGS.attack, run_usd: 100, case_usd: 100, run_calls: 1000, run_tokens: 10_000_000 },
  day_usd: 50,
  attack_reserve_usd: 30,
};

function budget(cases: CaseBudgetView[], custom_usd?: number, slice?: number): AgentBudget {
  return new AgentBudget({
    ceilings: CEILINGS,
    lock: LOCK,
    prices: PRICES,
    daySpend: {
      ok: true,
      day: DAY,
      usd: custom_usd ?? 0,
      gb: 0,
      chats: new Map(),
      ...(custom_usd === undefined ? {} : { custom_usd }),
    },
    cases,
    runId: "run-1",
    runStartMs: T0,
    clock: () => T0,
    ...(slice === undefined ? {} : { custom_slice_usd: slice }),
  });
}

describe("signed investigation charges", () => {
  const base = LOCK.roles.triage.allow[0] as string;
  const price = PRICES.models[base];
  if (!price) throw new Error("missing measured triage price");
  const prefix = "arn:aws:bedrock:us-east-1:";
  const foundation = `${prefix}:foundation-model/${base}`;
  const unlisted = "customer.structured-v1";
  const request = (model: string) =>
    ({ model, role: "triage", purpose: "triage", tokens_in: 1000, max_out: 200 }) as const;

  function lane(model: string, options: Partial<AgentBudgetInput> = {}) {
    return new AgentBudget({
      ceilings: CEILINGS,
      lock: LOCK,
      prices: PRICES,
      signedModels: { triage: model },
      daySpend: { ok: true, day: DAY, usd: 0, gb: 0, chats: new Map() },
      cases: [OTHER],
      runId: "run-signed",
      runStartMs: T0,
      clock: () => T0,
      ...options,
    });
  }

  it.each(["us", "eu", "global", "apac"])("uses the base catalog price for a legacy %s profile hold", (prefix) => {
    const b = budget([OTHER]);
    expect(b.worstCaseUsd(`${prefix}.${base}`, 1000, 200)).toBeCloseTo(
      (1000 * price.input + 200 * price.output) / 1e6,
      12,
    );
  });

  it.each([base, unlisted])("reserves the highest signed rate and settles the actual cache mix for %s", (model) => {
    const rates = {
      mode: "strict",
      source: "customer-ceiling",
      sourceRef: "customer-rates",
      dayMicrousd: 2_000_000,
      rateMicrousdPerMillion: { input: 15_000_000, output: 75_000_000, cacheRead: 1_000_000, cacheWrite: 20_000_000 },
    } as const;
    const signedModelPrices = { triage: rates };
    const b = lane(model, { signedModelPrices });
    const admit = b.reserveCall({ ...request(model), case_id: OTHER.id });
    if (!admit.ok) throw new Error(admit.ceiling);
    expect(admit.hold.usd).toBe(0.035);
    const usd = b.reconcileReply(admit.hold, {
      inputTokens: 300,
      outputTokens: 40,
      cacheReadInputTokens: 120,
      cacheWriteInputTokens: 80,
      totalTokens: 540,
    });
    expect(usd).toBe(0.00922);
    expect(b.snapshot().run).toMatchObject({ tokens: 540, usd, calls: 1 });
    expect(b.snapshot().cases.get(OTHER.id)?.usd).toBe(usd);
    const limited = lane(model, {
      signedModelPrices,
      prices: null,
      ceilings: { ...CEILINGS, normal: { ...CEILINGS.normal, case_usd: 0.03 } },
    });
    expect(limited.reserveCall({ ...request(model), case_id: OTHER.id })).toEqual({ ok: false, ceiling: "case_usd" });
  });

  it("keeps unlisted token-only calls under token ceilings without artificial dollar charges", () => {
    const lock = { ...LOCK, roles: { ...LOCK.roles, triage: { ...LOCK.roles.triage, max_in: 64_000, max_out: 8000 } } };
    const signedModelPrices = { triage: { mode: "tokens-only" } } as const;
    const options = { signedModelPrices, lock, ceilings: DEFAULT_AGENT_CEILINGS };
    const b = lane(unlisted, options);
    const call = { ...request(unlisted), case_id: OTHER.id, tokens_in: 42_000, max_out: 8000 };
    const admit = b.reserveCall(call);
    if (!admit.ok) throw new Error(admit.ceiling);
    expect(admit.hold).toMatchObject({ usd: 0, tokens: 50_000 });
    expect(
      b.reconcileCall(admit.hold, { model: unlisted, tokens_in: 34_000, tokens_out: 7000, cached: false, usd: 0 }),
    ).toBe(0);
    expect(b.snapshot().run).toMatchObject({ tokens: 41_000, usd: 0 });
    expect(b.reserveCall({ ...call, tokens_in: 64_001 })).toMatchObject({ ceiling: "call_tokens" });
    const limited = lane(unlisted, {
      ...options,
      ceilings: { ...CEILINGS, normal: { ...CEILINGS.normal, run_tokens: 49_999 } },
    });
    expect(limited.reserveCall(call)).toMatchObject({ ceiling: "run_tokens" });
    expect(lane(unlisted, { ...options, ceilings: { ...CEILINGS, day_usd: 0 } }).reserveCall(call)).toMatchObject({
      ceiling: "day_usd",
    });
    expect(lane(base, options).worstCaseUsd(base, 1000, 200, "triage")).toBeGreaterThan(0);
  });

  it.each([
    [base, undefined],
    [foundation, undefined],
    [`${prefix}${ACCOUNT}:inference-profile/us.${base}`, undefined],
    [`${prefix}${ACCOUNT}:inference-profile/global.${base}`, undefined],
    [`${prefix}${ACCOUNT}:application-inference-profile/abcdefgh1234`, foundation],
    [`${prefix}${ACCOUNT}:provisioned-model/abcdefgh1234`, foundation],
  ] as const)("reserves and settles at the backing rate for %s", (model, backing) => {
    const bindings = backing ? { signedModelBackings: { triage: backing } } : {};
    const b = lane(model, bindings);
    const admit = b.reserveCall(request(model));
    if (!admit.ok) throw new Error(admit.ceiling);
    expect(admit.hold.model).toBe(model);
    expect(admit.hold.usd).toBeCloseTo((1000 * price.input + 200 * price.output) / 1e6, 12);
    const paid = b.reconcileCall(admit.hold, { model, tokens_in: 500, tokens_out: 30, cached: false, usd: 0 });
    expect(paid).toBeCloseTo((500 * price.input + 30 * price.output) / 1e6, 12);
    expect(b.snapshot().pool_usd).toBeCloseTo(paid, 12);
    expect(
      lane(model, { ...bindings, ceilings: { ...CEILINGS, day_usd: 0 } }).reserveCall(request(model)),
    ).toMatchObject({
      ok: false,
      ceiling: "day_usd",
    });
  });

  it.each([
    [unlisted, PRICES],
    [`${prefix}${ACCOUNT}:imported-model/abcdefgh1234`, PRICES],
    [foundation, null],
    [unlisted, null],
  ] as const)("holds and settles the maximum estimate for %s without a usable price", (model, prices) => {
    const maximum = (1000 * MAX_PRICE.prompt + 200 * MAX_PRICE.completion) / 1e6;
    const b = lane(model, { prices, ceilings: { ...CEILINGS, day_usd: maximum } });
    const call = request(model);
    const admit = b.reserveCall(call);
    if (!admit.ok) throw new Error(admit.ceiling);
    expect(admit.hold.usd).toBeCloseTo(maximum, 12);
    const paid = b.reconcileCall(admit.hold, { model, tokens_in: 500, tokens_out: 30, cached: false, usd: 0 });
    expect(paid).toBeCloseTo((500 * MAX_PRICE.prompt + 30 * MAX_PRICE.completion) / 1e6, 12);
    expect(b.snapshot().roles.get("triage")).toBe(paid);
    expect(b.reserveCall(call)).toMatchObject({ ok: false, ceiling: "day_usd" });
    const zero = lane(model, { prices, cases: [ATTACK], ceilings: { ...CEILINGS, day_usd: 0 } });
    expect(zero.reserveCall(call)).toMatchObject({ ok: false, ceiling: "day_usd" });
    expect(zero.reserveCall({ ...call, case_id: ATTACK.id })).toMatchObject({ ok: false, ceiling: "day_usd" });
  });

  it("charges an unpriced lane to the run, role, case and chat limits", () => {
    const call = request(unlisted);
    const budget = (over: Partial<typeof CEILINGS>) => lane(unlisted, { ceilings: { ...CEILINGS, ...over } });
    const normal = CEILINGS.normal;
    expect(budget({ normal: { ...normal, run_usd: 0 } }).reserveCall(call)).toMatchObject({
      ok: false,
      ceiling: "run_usd",
    });
    expect(budget({ role_day_usd: { triage: 0 } }).reserveCall(call)).toMatchObject({
      ok: false,
      ceiling: "role_day_usd",
    });
    expect(budget({ normal: { ...normal, case_usd: 0 } }).reserveCall({ ...call, case_id: OTHER.id })).toMatchObject({
      ok: false,
      ceiling: "case_usd",
    });
    expect(
      budget({ normal: { ...normal, chat_day_usd: 0 } }).reserveCall({
        ...call,
        purpose: "chat",
        chat: { keeper: "owner", turn: true },
      }),
    ).toMatchObject({ ok: false, ceiling: "chat_usd" });
  });

  it("holds the signed token limits and role identity even without a price", () => {
    const b = lane(unlisted);
    expect(b.reserveCall({ ...request(unlisted), tokens_in: LOCK.roles.triage.max_in + 1 })).toMatchObject({
      ok: false,
      ceiling: "call_tokens",
    });
    expect(b.reserveCall(request(HUNT))).toMatchObject({ ok: false, ceiling: "role_not_allowed" });
    expect(b.reserveCall(request(unlisted)).ok).toBe(true);
  });
});

// Spends one call for a case at its worst case and books what it cost; false when the budget refused it.
function spend(b: AgentBudget, caseId: string, role: "hunt" | "lead" = "hunt", usd = 0.25): string | true {
  const model = role === "lead" ? LEAD : HUNT;
  const a = b.reserveCall({ role, model, purpose: "investigate", tokens_in: 1000, max_out: 200, case_id: caseId });
  if (!a.ok) return a.ceiling;
  b.reconcileCall(a.hold, { model, tokens_in: 1000, tokens_out: 200, usd, cached: false });
  return true;
}

describe("the customer slice", () => {
  it("is USD 2 a day by default", () => {
    expect(CUSTOM_SLICE_USD).toBe(2);
  });

  it("stops customer-seeded work at its slice while the attack reserve and other cases are untouched", () => {
    const b = budget([CUSTOM, ATTACK, OTHER]);
    let n = 0;
    let last: string | true = true;
    while (n < 100) {
      last = spend(b, CUSTOM.id);
      if (last !== true) break;
      n += 1;
    }
    expect(last).toBe("custom_usd");
    expect(n).toBe(8);
    const s = b.snapshot();
    expect(s.custom_usd).toBeLessThanOrEqual(CUSTOM_SLICE_USD + 1e-9);
    expect(s.reserve_usd).toBe(0);
    expect(s.cases.get(CUSTOM.id)?.reserve_usd ?? 0).toBe(0);
    // The attack case still draws on its reserve share, and an ordinary case on the pool.
    expect(spend(b, ATTACK.id, "lead")).toBe(true);
    expect(b.snapshot().reserve_usd).toBeGreaterThan(0);
    expect(spend(b, OTHER.id)).toBe(true);
    // The slice is inside the day pool: what the customer case spent counts there too.
    expect(b.snapshot().pool_usd).toBeGreaterThanOrEqual(s.custom_usd);
  });

  it("never gives a custom-only case a share of the attack reserve, whatever its status says", () => {
    const loud: CaseBudgetView = { ...CUSTOM, status: "active_attack", jewel_reach: true };
    const b = budget([loud, ATTACK]);
    expect(b.snapshot().shares.has(loud.id)).toBe(false);
    expect(spend(b, loud.id)).toBe(true);
    expect(b.snapshot().reserve_usd).toBe(0);
  });

  it("starts from what earlier runs that day spent on it, and carries this run's share to the next", () => {
    const b = budget([CUSTOM], 1.75);
    expect(spend(b, CUSTOM.id)).toBe(true);
    expect(spend(b, CUSTOM.id)).toBe("custom_usd");
    expect(b.dayBlock().custom_usd).toBeCloseTo(0.25, 9);
    // The record chain carries it: the ledger's intel block, then the day's spend the next run reads.
    const intel = chainIntel(
      { usd: 0, canary: { hits: [] } },
      {
        kind: "ok",
        result: { spend: { usd: 0.25, gb: 0, custom_usd: 0.25 }, canary_hits: [] } as never,
      },
    );
    expect(IntelBlock.safeParse(intel).success).toBe(true);
    expect(intel.custom_usd).toBe(0.25);
    const day = deriveDaySpend({ complete: true, records: [{ ingested_at: T0, record: { intel } }] } as never, T0);
    expect(day.ok && day.custom_usd).toBe(0.25);
  });

  it("assumes an unread previous record spent the whole slice", () => {
    const intel = chainIntel({ usd: 0, canary: { hits: [] } }, { kind: "unread", run_id: "r" as never });
    expect(intel.custom_usd).toBe(CUSTOM_SLICE_USD);
  });

  it("is bounded by the day pool as well: a spent pool stops the custom case too", () => {
    const b = new AgentBudget({
      ceilings: { ...CEILINGS, day_usd: 0.3 },
      lock: LOCK,
      prices: PRICES,
      daySpend: { ok: true, day: DAY, usd: 0, gb: 0, chats: new Map() },
      cases: [CUSTOM],
      runId: "run-1",
      runStartMs: T0,
      clock: () => T0,
    });
    expect(spend(b, CUSTOM.id, "hunt", 0.3)).toBe(true);
    expect(spend(b, CUSTOM.id)).toBe("day_usd");
  });

  it("takes a smaller slice when one is given", () => {
    const b = budget([CUSTOM], undefined, 0.3);
    expect(spend(b, CUSTOM.id, "hunt", 0.3)).toBe(true);
    expect(spend(b, CUSTOM.id)).toBe("custom_usd");
  });
});
