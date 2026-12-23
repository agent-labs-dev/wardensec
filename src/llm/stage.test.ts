import { describe, expect, it, vi } from "vitest";
import type { EvidenceRecord } from "../model/index.js";
import { loadRuleFixture, runFixture } from "../rules/fixtures.js";
import { RULES } from "../rules/index.js";
import {
  burst,
  canaries,
  group,
  HANDLES,
  modelsLock,
  persisting,
  projectionInput,
  recon,
  TID_CREATE,
  TID_LIST,
  TID_PULL,
  t2Output,
  t3For,
} from "./__fixtures__/model.js";
import { MemoryCacheStore } from "./cache.js";
import { type ProjectionInput, projectEvidence, projectFinding, projectT2 } from "./project.js";
import { FakeProvider, type FakeStep } from "./provider.js";
import { SpendBreaker } from "./spend.js";
import * as stageModule from "./stage.js";
import { claimsRefusalDetail, LLM_CLAIMS_DISCARDED, runModelStage, SELF_BOUNDED, type StageInput } from "./stage.js";
import { completionWaitMs, estimateTokens, outputBudget, type T2Output, type T3Output } from "./tiers.js";
import { buildClaims, buildFindingClaims, halveFindingClaims, type VerifyContext } from "./verify.js";

// The statuses late meta reads as model help missing (run/analyse.ts lateSignalsOf).
const MODEL_HELP_MISSING: readonly string[] = ["unavailable", "rejected"];

const NOW = new Date("2026-09-08T06:00:00Z");

function seq(): () => number {
  let i = 0;
  return () => {
    i = (i + 0.37) % 1;
    return i;
  };
}

function input(over: Partial<StageInput> = {}): StageInput {
  return {
    projection: projectionInput(),
    findings: [burst(), recon(), persisting()],
    lock: modelsLock(),
    enabled: true,
    max_calls_per_run: 3,
    max_call_usd: 0.6,
    canaries: canaries(),
    handles: HANDLES,
    regions: ["us-east-1", "us-west-2"],
    by_handle: new Map([["user-7", [TID_CREATE, TID_LIST, TID_PULL]]]),
    detector_packs: ["core"],
    now: NOW,
    ...over,
  };
}

// A projection that shards: six lineage components against a third of the payload's tokens, the shape project.test.ts
// uses. Only the first shard's output gates clean against the fixture, which is what a skipped shard costs.
function sharded(): StageInput {
  const proj = projectionInput();
  const g0 = proj.groups[0] as NonNullable<(typeof proj.groups)[0]>;
  proj.groups = Array.from({ length: 6 }, (_, i) => ({ ...g0, gid: `g-0${i + 1}` }));
  const lock = modelsLock();
  const max_in = Math.ceil(estimateTokens(projectT2(proj) as never) / 3);
  return input({ projection: proj, lock: { ...lock, roles: { ...lock.roles, lead: { ...lock.roles.lead, max_in } } } });
}

// The T3 verdicts depend on the claim ids, which depend on the rng; rebuild them the way the stage will.
function t3Step(): FakeStep {
  const vctx: VerifyContext = {
    evidence: new Map(projectionInput().evidence.map((e) => ["ref" in e ? e.ref : e.eid, e as never])),
    by_handle: new Map([["user-7", [TID_CREATE, TID_LIST, TID_PULL]]]),
    rng: seq(),
    regions: ["us-east-1", "us-west-2"],
  };
  return { output: t3For(buildClaims(t2Output(), vctx).claims), usd: 0.05 };
}

describe("model stage", () => {
  it("is not_enabled without the model layer and skipped without an active group", async () => {
    const provider = new FakeProvider([]);
    const off = await runModelStage(input({ enabled: false }), { provider, cache: new MemoryCacheStore() });
    expect(off.status).toBe("not_enabled");
    const proj = projectionInput();
    proj.groups = [];
    const quiet = await runModelStage(input({ projection: proj }), { provider, cache: new MemoryCacheStore() });
    expect(quiet.status).toBe("skipped");
    expect(provider.requests).toHaveLength(0);
  });

  it("runs T2 → gate → T3 → gate → verified analysis in two calls and caches both", async () => {
    const provider = new FakeProvider([{ output: t2Output(), usd: 0.2 }, t3Step()]);
    const cache = new MemoryCacheStore(() => NOW);
    const r = await runModelStage(input(), { provider, cache, rng: seq() });
    expect(r.status).toBe("verified");
    expect(r.calls.map((c) => c.tier)).toEqual(["T2", "T3"]);
    expect(r.calls.every((c) => c.accepted)).toBe(true);
    expect(r.usd_total).toBeCloseTo(0.25);
    expect(r.analysis?.groups[0]).toMatchObject({ gid: "g-01", hypothesis: "credential_theft_chain" });
    expect(r.analysis?.groups[0]?.claims[0]?.ev).toEqual([TID_CREATE, TID_LIST, TID_PULL]);
    expect(r.analysis?.summary?.text).toContain("one principal");
    expect(r.analysis?.ranking.get(burst().finding_id)).toBe(1);
    expect(r.verifier.seeded_false).toBeGreaterThanOrEqual(1);
    expect(r.verifier.refuted).toBe(r.verifier.seeded_false);
    expect(provider.requests.map((q) => q.attempt)).toEqual(["primary", "primary"]);
    expect(cache.size).toBe(2);
    const again = await runModelStage(input(), { provider: new FakeProvider([]), cache, rng: seq() });
    expect(again.status).toBe("cached");
    expect(again.calls).toHaveLength(0);
  });

  it("climbs the ladder: invalid → repair → fallback, then rejects with the violations", async () => {
    const bad = { ...t2Output(), ranking: [] };
    const provider = new FakeProvider([{ output: bad }, { output: bad }, { output: bad }]);
    const r = await runModelStage(input({ max_calls_per_run: 4 }), { provider, cache: new MemoryCacheStore() });
    expect(r.status).toBe("rejected");
    expect(r.code).toBe("LLM_REJECTED");
    expect(r.violations.map((v) => v.gate)).toContain("G4");
    expect(provider.requests.map((q) => q.attempt)).toEqual(["primary", "repair", "fallback"]);
    expect(r.calls.every((c) => !c.accepted)).toBe(true);
  });

  it("names a non-JSON answer as NOT_JSON with its finish reason, not as an unknown key", async () => {
    const empty = { invalid_json: true, finish_reason: "stop", content_chars: 12 };
    const provider = new FakeProvider([{ output: empty }, { output: empty }, { output: empty }]);
    const r = await runModelStage(input({ max_calls_per_run: 4 }), { provider, cache: new MemoryCacheStore() });
    expect(r.status).toBe("rejected");
    expect(r.code).toBe("LLM_REJECTED");
    expect(r.violations).toEqual([{ gate: "G1", code: "NOT_JSON", detail: "finish_reason=stop content_chars=12" }]);
    expect(r.calls.every((c) => !c.accepted)).toBe(true);
  });

  it("recovers on the repair retry and keeps one call for T3", async () => {
    const provider = new FakeProvider([{ output: { nope: true } }, { output: t2Output() }, t3Step()]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore(), rng: seq() });
    expect(r.status).toBe("verified");
    expect(provider.requests.map((q) => `${q.tier}:${q.attempt}`)).toEqual(["t2:primary", "t2:repair", "t3:primary"]);
  });

  it("says in the log which gate refused a rung and why, and that the repair rung stood; the ledger is unchanged", async () => {
    // The live run's shape: a first rung the gate turned away, paid for, then a repair that was accepted. The
    // ledger says accepted=false and the cost; only the log says which gate and what it saw.
    const log = { warn: vi.fn(), info: vi.fn() };
    const provider = new FakeProvider([
      { output: { nope: "SENTINEL-MODEL-TEXT" }, usd: 0.08 },
      { output: t2Output() },
      t3Step(),
    ]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore(), rng: seq(), log });
    expect(r.status).toBe("verified");
    expect(r.calls.map((c) => c.accepted)).toEqual([false, true, true]);
    expect(r.calls[0]?.usd).toBe(0.08);
    expect(log.warn).toHaveBeenCalledTimes(1);
    // Every line goes through the closed catalogue: the event first, then the fields.
    const [msg, raw] = log.warn.mock.calls[0] as [string, Record<string, unknown>];
    expect(msg).toBe("model.rung.refused");
    // The line as it is written: an Untrusted value serialises as its hash.
    const refused = JSON.parse(JSON.stringify(raw)) as Record<string, unknown>;
    expect(refused).toMatchObject({ tier: "T2", attempt: "primary", outcome: "rejected", cached: false, usd: 0.08 });
    expect(refused.tokens_in).toBeGreaterThan(0);
    expect(refused.tokens_out).toBeGreaterThan(0);
    const violations = refused.violations as {
      gate: string;
      code: string;
      detail: { h: string; len: number; class: string } | null;
    }[];
    expect(violations.length).toBeGreaterThan(0);
    expect(violations.length).toBeLessThanOrEqual(8);
    // The gate and its code are closed and written in clear; the detail is the gate's words about the output, capped
    // at 120 characters where it is made, and written as its hash.
    expect(violations[0]).toMatchObject({ gate: "G1", code: "SCHEMA" });
    for (const v of violations) {
      if (v.detail !== null) {
        expect(v.detail.h).toMatch(/^[0-9a-f]{16}$/);
        expect(v.detail.len).toBeLessThanOrEqual(120);
      }
    }
    // Never the output: the line carries the gate's words (a schema path, an unknown key) and the cost, and
    // no value the model wrote.
    expect(JSON.stringify(refused)).not.toContain("SENTINEL-MODEL-TEXT");
    expect(log.info).toHaveBeenCalledTimes(1);
    expect(log.info.mock.calls[0]?.[1]).toMatchObject({ tier: "T2", attempt: "repair", cached: false });
    expect(log.info.mock.calls[0]?.[0]).toBe("model.rung.recovered");
  });

  it("logs a quarantined rung as quarantined, with the G8 violation", async () => {
    const log = { warn: vi.fn(), info: vi.fn() };
    const poisoned = { ...t2Output(), summary: `fine ${canaries().instruction[0]}` };
    const provider = new FakeProvider([{ output: poisoned }, { output: t2Output() }]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore(), log });
    expect(r.status).toBe("quarantined");
    expect(log.warn).toHaveBeenCalledTimes(1);
    const refused = log.warn.mock.calls[0]?.[1] as { outcome: string; violations: { gate: string }[] };
    expect(refused.outcome).toBe("quarantined");
    expect(refused.violations.some((v) => v.gate === "G8")).toBe(true);
    expect(JSON.stringify(refused)).not.toContain(canaries().instruction[0] ?? " ");
    expect(log.info).not.toHaveBeenCalled();
  });

  it("never exceeds max_calls_per_run and reports LLM_CALL_CAP", async () => {
    const provider = new FakeProvider([
      { output: { nope: true } },
      { output: { nope: true } },
      { output: t2Output() },
      t3Step(),
    ]);
    const r = await runModelStage(input({ max_calls_per_run: 2 }), { provider, cache: new MemoryCacheStore() });
    expect(provider.requests.length).toBeLessThanOrEqual(2);
    expect(["rejected", "unavailable"]).toContain(r.status);
  });

  it("quarantines on a canary hit without retrying", async () => {
    const poisoned = { ...t2Output(), summary: `fine ${canaries().instruction[0]}` };
    const provider = new FakeProvider([{ output: poisoned }, { output: t2Output() }]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore() });
    expect(r.status).toBe("quarantined");
    expect(r.code).toBe("LLM_CANARY_HIT");
    expect(r.canary.hit).toBe(1);
    expect(provider.requests).toHaveLength(1);
  });

  it("quarantines when the verifier accepts a seeded false claim", async () => {
    const step = t3Step();
    const output = "output" in step ? (step.output as { verdicts: { verdict: string }[] }) : { verdicts: [] };
    for (const v of output.verdicts) v.verdict = "supported";
    const provider = new FakeProvider([{ output: t2Output() }, { output }]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore(), rng: seq() });
    expect(r.status).toBe("quarantined");
    expect(r.code).toBe("LLM_VERIFIER_FAIL");
    expect(r.analysis).toBeUndefined();
  });

  it("a rung that ran out of time goes to the fallback slug with no repair rung between", async () => {
    const provider = new FakeProvider([
      { fail: "LLM_UNAVAILABLE", detail: "UPSTREAM_FAILURE: AbortError" },
      { output: t2Output() },
      t3Step(),
    ]);
    const r = await runModelStage(input({ max_calls_per_run: 4 }), {
      provider,
      cache: new MemoryCacheStore(),
      rng: seq(),
    });
    expect(provider.requests.slice(0, 3).map((q) => [q.tier, q.attempt])).toEqual([
      ["t2", "primary"],
      ["t2", "fallback"],
      ["t3", "primary"],
    ]);
    expect(r.status).not.toBe("unavailable");
    // Any other failure keeps the repair rung: the answer may have been the problem, not the clock.
    const slow = new FakeProvider([{ fail: "LLM_UNAVAILABLE", detail: "router HTTP 502" }, { output: t2Output() }]);
    await runModelStage(input({ max_calls_per_run: 4 }), { provider: slow, cache: new MemoryCacheStore(), rng: seq() });
    expect(slow.requests.slice(0, 2).map((q) => q.attempt)).toEqual(["primary", "repair"]);
  });

  it("starts no rung the model wall has no room for: nothing sent, nothing paid, the reason in the violation", async () => {
    const provider = new FakeProvider([{ output: t2Output() }, t3Step()]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore(), timeLeft: () => 45_000 });
    expect(provider.requests).toHaveLength(0);
    expect(r.status).toBe("unavailable");
    expect(r.code).toBe("LLM_UNAVAILABLE");
    expect(JSON.stringify(r.violations)).toContain("no room on the model wall");
    expect(r.calls).toHaveLength(0);
    // A later rung the wall has no room for keeps the earlier rung's own failure in the violations.
    let asked = 0;
    const late = new FakeProvider([{ fail: "LLM_UNAVAILABLE", detail: "router HTTP 502" }]);
    const r2 = await runModelStage(input(), {
      provider: late,
      cache: new MemoryCacheStore(),
      timeLeft: () => (asked++ === 0 ? completionWaitMs("t2") + completionWaitMs("t3") : 10_000),
    });
    expect(r2.status).toBe("unavailable");
    expect(JSON.stringify(r2.violations)).toContain("router HTTP 502");
    expect(JSON.stringify(r2.violations)).toContain("no room on the model wall");
  });

  // A big day shards T2, and T2 runs first: the day-one shape of V-041 is four shards and two T3 batches, up to
  // 4 x 115 s + 2 x 145 s against a 405 s model step (DESIGN Appendix B MODEL-10). Spending the wall on shards leaves the
  // verifier unable to start, and a T3 that never starts loses the whole correlation — the shards already paid for
  // with it. The shard loop therefore reserves T3's wall as well as its call.
  it("starts no T2 shard without the verifier's wall behind it, and keeps the verdicts", async () => {
    const provider = new FakeProvider([{ output: t2Output() }, t3Step()]);
    // One shard's worth of wall and the verifier's behind it, then the verifier's alone: the first shard is sent,
    // the other five are skipped, and T3 still runs.
    let left = 0;
    const r = await runModelStage(sharded(), {
      provider,
      cache: new MemoryCacheStore(),
      rng: seq(),
      timeLeft: () => (left++ === 0 ? completionWaitMs("t2") + completionWaitMs("t3") : completionWaitMs("t3")),
    });
    expect(provider.requests.map((q) => q.tier)).toEqual(["t2", "t3"]);
    expect(r.status).toBe("verified");
    expect(r.shards_skipped).toBe(5);
    // With room for both, the next shard is sent: the reservation costs nothing on a day that fits.
    const roomy = new FakeProvider([{ output: t2Output() }, { output: t2Output() }, t3Step()]);
    await runModelStage(sharded(), {
      provider: roomy,
      cache: new MemoryCacheStore(),
      rng: seq(),
      timeLeft: () => 10 * (completionWaitMs("t2") + completionWaitMs("t3")),
    });
    expect(roomy.requests.filter((q) => q.tier === "t2").length).toBeGreaterThan(1);
  });

  // The reservation belongs to every T2 rung, not to the shard. The first shard never reaches the loop's check,
  // and a ladder that passes it can still spend T3's wall on a repair or a fallback: both end with a correlation
  // whose verifier cannot start, which discards the T2 answers the run has already paid for.
  it("refuses a T2 rung that would eat the verifier's wall: the first one, and a later rung of the same ladder", async () => {
    // Room for T2 alone. Nothing is sent: a T2 without a T3 behind it buys an answer the stage then throws away.
    const t2Only = new FakeProvider([{ output: t2Output() }, t3Step()]);
    const first = await runModelStage(input(), {
      provider: t2Only,
      cache: new MemoryCacheStore(),
      rng: seq(),
      timeLeft: () => completionWaitMs("t2"),
    });
    expect(t2Only.requests).toHaveLength(0);
    expect(first.status).toBe("unavailable");
    expect(first.calls).toHaveLength(0);
    expect(JSON.stringify(first.violations)).toContain("no room on the model wall");
    // A primary that fails on something other than the clock earns a repair rung — but only while the wall still
    // holds T3 behind it. Here the clock moves between the two, so the repair rung is never sent.
    let asked = 0;
    const wide = completionWaitMs("t2") + completionWaitMs("t3");
    const failing = new FakeProvider([{ fail: "LLM_UNAVAILABLE", detail: "router HTTP 502" }, { output: t2Output() }]);
    const later = await runModelStage(input({ max_calls_per_run: 4 }), {
      provider: failing,
      cache: new MemoryCacheStore(),
      rng: seq(),
      timeLeft: () => (asked++ === 0 ? wide : completionWaitMs("t2")),
    });
    expect(failing.requests.map((q) => q.attempt)).toEqual(["primary"]);
    expect(later.status).toBe("unavailable");
    expect(JSON.stringify(later.violations)).toContain("router HTTP 502");
    expect(JSON.stringify(later.violations)).toContain("no room on the model wall");
  });

  it("degrades to LLM_UNAVAILABLE when the provider fails on every rung, and to LLM_SPEND_CAP at the cap", async () => {
    const provider = new FakeProvider([
      { fail: "LLM_UNAVAILABLE" },
      { fail: "LLM_UNAVAILABLE" },
      { fail: "LLM_UNAVAILABLE" },
    ]);
    const r = await runModelStage(input({ max_calls_per_run: 4 }), { provider, cache: new MemoryCacheStore() });
    expect(r.status).toBe("unavailable");
    expect(r.code).toBe("LLM_UNAVAILABLE");
    const breaker = new SpendBreaker({ run_cap_usd: 1, day_cap_usd: 2 }, () => NOW);
    breaker.record("other", 2);
    const capped = await runModelStage(input(), {
      provider: new FakeProvider([{ output: t2Output() }]),
      cache: new MemoryCacheStore(),
      breaker,
    });
    // A ceiling the stage was given and reached is not an outage: rules-only, and the digest says which.
    expect(capped.status).toBe("rules_only");
    expect(capped.code).toBe("LLM_SPEND_CAP");
  });

  it("does not accept a cached output without gating it again", async () => {
    const cache = new MemoryCacheStore(() => NOW);
    const provider = new FakeProvider([{ output: t2Output() }, t3Step()]);
    await runModelStage(input(), { provider, cache, rng: seq() });
    // Poison the cached T2 entry: the next run must reject it and fall to the provider.
    const poisoned = new MemoryCacheStore(() => NOW);
    const key = provider.requests[0]?.user.toJSON();
    if (key === undefined) throw new Error("fixture");
    const { cacheKey, cacheEntry } = await import("./cache.js");
    await poisoned.put(
      cacheEntry({
        key: cacheKey("p3", "s2", key),
        tier: "T2",
        model: "vendor-a/model",
        provider_name: "p1",
        output: { ranking: [] },
        now: NOW,
      }),
    );
    const r = await runModelStage(input(), {
      provider: new FakeProvider([{ output: t2Output() }, t3Step()]),
      cache: poisoned,
      rng: seq(),
    });
    expect(r.status).toBe("verified");
  });
});

describe("model stage: projector refusals and advisory output", () => {
  it("degrades to rejected(LLM_REJECTED) when the projector refuses, never throws", async () => {
    const proj = projectionInput();
    const ev = proj.evidence[0];
    if (ev !== undefined && "attrs" in ev) ev.attrs.key_id = "AKIAEXAMPLE000000001";
    const provider = new FakeProvider([{ output: t2Output() }, t3Step()]);
    const r = await runModelStage(input({ projection: proj }), { provider, cache: new MemoryCacheStore() });
    expect(r.status).toBe("rejected");
    expect(r.code).toBe("LLM_REJECTED");
    expect(r.violations.map((v) => v.gate)).toEqual(["G10"]);
    expect(r.violations[0]?.code).toBe("SECRET_SHAPED_VALUE");
    expect(provider.requests).toHaveLength(0);
  });

  it("carries severity_adjust and first_action as advisory only; no finding's severity moves", async () => {
    const findings = [burst(), recon(), persisting()];
    const before = findings.map((f) => f.severity.assigned);
    const adjusted = {
      ...t2Output(),
      severity_adjust: [{ fid: recon().finding_id, to: "critical" as const, reason: "chain" }],
    };
    const provider = new FakeProvider([{ output: adjusted }, t3Step()]);
    const r = await runModelStage(input({ findings }), { provider, cache: new MemoryCacheStore(), rng: seq() });
    expect(r.status).toBe("verified");
    expect(r.analysis?.advisory).toEqual({
      severity_adjust: [{ fid: recon().finding_id, to: "critical", reason: "chain" }],
      first_action: "R-04",
    });
    expect(findings.map((f) => f.severity.assigned)).toEqual(before);
    expect("severity_adjust" in (r.analysis ?? {})).toBe(false);
  });
});

describe("model stage: finding claims", () => {
  // A finding whose claim carries a fact the verifier can find in a record (imdsv1, read from the instance record),
  // so its batch is always seeded; persisting()'s only fact is a derived count, which is never seeded.
  function seedable(): ReturnType<typeof persisting> {
    return { ...persisting(), facts: { instances: 5, imdsv1: true } };
  }

  // The verifier's batch for the one candidate, built the way the stage builds it, so a fake answer fits.
  function findingStep(findings = [seedable()], over: (o: T3Output) => T3Output = (o) => o): FakeStep {
    const proj = projectionInput();
    const index = new Map(proj.evidence.map((e) => ["ref" in e ? e.ref : e.eid, e as never]));
    const built = buildFindingClaims(
      findings.map((f) => ({ finding: f, projection: projectFinding(f, proj.accounts) })),
      index,
      modelsLock().roles.refuter.max_in,
      ["us-east-1", "us-west-2"],
    );
    const batch = built.batches[0];
    if (batch === undefined) throw new Error("no batch");
    return { output: over(t3For(batch.claims)), usd: 0.03 };
  }

  it("asks the verifier about the findings even when no group is active, and carries the verdicts", async () => {
    const proj = projectionInput();
    proj.groups = [];
    proj.verify = { findings: [seedable()], evidence: [] };
    const provider = new FakeProvider([findingStep()]);
    const cache = new MemoryCacheStore(() => NOW);
    const r = await runModelStage(input({ projection: proj }), { provider, cache });
    expect(r.status).toBe("verified");
    expect(r.calls.map((c) => c.tier)).toEqual(["T3"]);
    expect(r.analysis).toBeUndefined();
    expect(r.verdicts?.get(seedable().finding_id)).toMatchObject({ verdict: "supported", ev: "e/5tQ1Ab9cDe2f" });
    expect(r.finding_claims).toMatchObject({
      asked: 1,
      supported: 1,
      contradicted: 0,
      unsupported: 0,
      batches: 1,
      discarded: 0,
    });
    expect(r.finding_claims.refuted).toBe(r.finding_claims.seeded_false);
    // The same board, the next day: the cache answers and nothing is spent.
    const again = await runModelStage(input({ projection: proj }), { provider: new FakeProvider([]), cache });
    expect(again.status).toBe("cached");
    expect(again.verdicts?.size).toBe(1);
  });

  it("runs after T2/T3 with the calls that remain, and discards a batch whose verifier accepts a flipped fact", async () => {
    const proj = projectionInput();
    proj.verify = { findings: [seedable()], evidence: [] };
    const lazy = findingStep([seedable()], (o) => ({
      verdicts: o.verdicts.map((v: T3Output["verdicts"][number]) => ({ ...v, verdict: "supported" as const })),
    }));
    const provider = new FakeProvider([{ output: t2Output(), usd: 0.2 }, t3Step(), lazy]);
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
      rng: seq(),
    });
    expect(r.status).toBe("verified");
    expect(r.analysis?.groups[0]?.gid).toBe("g-01");
    expect(r.calls.map((c) => c.tier)).toEqual(["T2", "T3", "T3"]);
    expect(r.verdicts).toBeUndefined();
    expect(r.finding_claims.discarded).toBe(1);
    expect(r.violations.some((v) => v.code === "LLM_VERIFIER_FAIL")).toBe(true);
  });

  // 2026-09-27, 09-28 and 10-01: no active group, one finding-claims batch, its seeded claim marked supported. The
  // batch is discarded on its own; with no narrative beside it the stage is rules-only, and the run is not degraded for
  // it — the same discard on a day with a narrative ends "verified" (above).
  it("a T0 day whose only batch fails the seeded-claim test is rules_only(LLM_CLAIMS_DISCARDED), not degraded", async () => {
    const proj = projectionInput();
    proj.groups = [];
    proj.verify = { findings: [seedable()], evidence: [] };
    const lazy = findingStep([seedable()], (o) => ({
      verdicts: o.verdicts.map((v: T3Output["verdicts"][number]) => ({ ...v, verdict: "supported" as const })),
    }));
    const r = await runModelStage(input({ projection: proj }), {
      provider: new FakeProvider([lazy]),
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.status).toBe("rules_only");
    expect(r.code).toBe(LLM_CLAIMS_DISCARDED);
    expect(MODEL_HELP_MISSING).not.toContain(r.status);
    expect(SELF_BOUNDED.has(LLM_CLAIMS_DISCARDED)).toBe(false);
    expect(r.calls.map((c) => c.tier)).toEqual(["T3"]);
    expect(r.analysis).toBeUndefined();
    expect(r.verdicts).toBeUndefined();
    expect(r.finding_claims.discarded).toBe(1);
    expect(r.finding_claims.seeded_false).toBeGreaterThanOrEqual(1);
    expect(r.violations).toContainEqual(expect.objectContaining({ gate: "G9", code: "LLM_VERIFIER_FAIL" }));
  });

  // The ladder wrote a T3 answer to the cache on the gate pass, before the seeded-claim test: a discarded answer
  // replayed, free and discarded, on every unchanged board for thirty days. It is cached only once it passes.
  it("never caches a verifier-failed answer: the same board asks the verifier again", async () => {
    const proj = projectionInput();
    proj.groups = [];
    proj.verify = { findings: [seedable()], evidence: [] };
    const lazy = (): FakeStep =>
      findingStep([seedable()], (o) => ({
        verdicts: o.verdicts.map((v: T3Output["verdicts"][number]) => ({ ...v, verdict: "supported" as const })),
      }));
    const cache = new MemoryCacheStore(() => NOW);
    const first = await runModelStage(input({ projection: proj }), { provider: new FakeProvider([lazy()]), cache });
    expect(first.code).toBe(LLM_CLAIMS_DISCARDED);
    const provider = new FakeProvider([lazy()]);
    const again = await runModelStage(input({ projection: proj }), { provider, cache });
    expect(provider.requests).toHaveLength(1);
    expect(again.status).toBe("rules_only");
    expect(again.calls.map((c) => [c.tier, c.cached])).toEqual([["T3", false]]);
    expect(again.finding_claims.discarded).toBe(1);
  });

  // A cache entry written before the seeded-claim test ran (MODEL-14) holds a verifier-failed answer under the same
  // key a new run asks. It is refused on read like a gate-refused one, and the repair rung — which never reads the
  // cache — asks the provider; the passing answer replaces it, and the next run is free again.
  it("refuses a cached answer that fails the seeded-claim test and asks the provider, caching the passing one", async () => {
    const proj = projectionInput();
    proj.groups = [];
    proj.verify = { findings: [seedable()], evidence: [] };
    const lazy = findingStep([seedable()], (o) => ({
      verdicts: o.verdicts.map((v: T3Output["verdicts"][number]) => ({ ...v, verdict: "supported" as const })),
    }));
    const probe = new FakeProvider([lazy]);
    await runModelStage(input({ projection: proj }), { provider: probe, cache: new MemoryCacheStore(() => NOW) });
    const payload = probe.requests[0]?.user.toJSON();
    if (payload === undefined) throw new Error("fixture");
    const { cacheKey, cacheEntry } = await import("./cache.js");
    const lock = modelsLock();
    const cache = new MemoryCacheStore(() => NOW);
    await cache.put(
      cacheEntry({
        key: cacheKey(lock.prompt_version, lock.schema_version, payload),
        tier: "T3",
        model: "vendor-a/model",
        provider_name: "p1",
        output: ("output" in lazy ? lazy.output : undefined) as never,
        now: NOW,
      }),
    );
    const provider = new FakeProvider([findingStep([seedable()])]);
    const r = await runModelStage(input({ projection: proj }), { provider, cache });
    expect(provider.requests.map((q) => `${q.tier}:${q.attempt}`)).toEqual(["t3:repair"]);
    expect(r.status).toBe("verified");
    expect(r.finding_claims.discarded).toBe(0);
    expect(r.verdicts?.get(seedable().finding_id)).toMatchObject({ verdict: "supported" });
    const again = await runModelStage(input({ projection: proj }), { provider: new FakeProvider([]), cache });
    expect(again.status).toBe("cached");
    expect(again.verdicts?.size).toBe(1);
  });

  // A batch with nothing seedable (burst()'s facts are all derived, persisting()'s one count too) goes out with no
  // false claim, so a verifier that ticks everything passes it. Its ticks are untested and left out; the findings
  // stand asked and unanswered. A refutation from the same batch still stands.
  it("keeps no `supported` verdict from a batch with nothing seedable, and keeps its refutations", async () => {
    const proj = projectionInput();
    proj.groups = [];
    proj.verify = { findings: [burst(), persisting()], evidence: [] };
    const lazy = findingStep([burst(), persisting()], (o) => ({
      verdicts: o.verdicts.map((v: T3Output["verdicts"][number]) => ({ ...v, verdict: "supported" as const })),
    }));
    const r = await runModelStage(input({ projection: proj }), {
      provider: new FakeProvider([lazy]),
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.calls.map((c) => c.tier)).toEqual(["T3"]);
    expect(r.finding_claims).toMatchObject({ asked: 2, supported: 0, seeded_false: 0, discarded: 0 });
    expect(r.verdicts).toBeUndefined();
    expect(MODEL_HELP_MISSING).not.toContain(r.status);
    const mixed = findingStep([burst(), persisting()], (o) => ({
      verdicts: o.verdicts.map((v: T3Output["verdicts"][number], i: number) => ({
        ...v,
        verdict: i === 0 ? ("contradicted" as const) : ("supported" as const),
      })),
    }));
    const m = await runModelStage(input({ projection: proj }), {
      provider: new FakeProvider([mixed]),
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(m.status).toBe("verified");
    expect(m.finding_claims).toMatchObject({ asked: 2, supported: 0, contradicted: 1 });
    expect([...(m.verdicts?.values() ?? [])].map((v) => v.verdict)).toEqual(["contradicted"]);
  });

  it("asks the finding claims when T2's ladder ended unavailable, and reports verified with T2's code beside the verdicts", async () => {
    const proj = projectionInput();
    proj.verify = { findings: [seedable()], evidence: [] };
    // T2 refused on every rung (the live run: the fallback slug priced over the router cap); T3 is another
    // tier on another provider and answers.
    const provider = new FakeProvider([
      { fail: "LLM_UNAVAILABLE" },
      { fail: "LLM_UNAVAILABLE" },
      { fail: "LLM_UNAVAILABLE" },
      findingStep(),
    ]);
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 4 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.status).toBe("verified");
    expect(r.code).toBe("LLM_UNAVAILABLE");
    expect(r.analysis).toBeUndefined();
    expect(r.verdicts?.get(seedable().finding_id)).toMatchObject({ verdict: "supported" });
    expect(r.finding_claims).toMatchObject({ asked: 1, supported: 1, batches: 1, over_cap: 0 });
    expect(r.violations).toEqual([expect.objectContaining({ gate: "G1", code: "LLM_UNAVAILABLE" })]);
    // Three T2 rungs and one T3 batch were asked; only the answered one is a ledger call.
    expect(provider.requests.map((q) => `${q.tier}:${q.attempt}`)).toEqual([
      "t2:primary",
      "t2:repair",
      "t2:fallback",
      "t3:primary",
    ]);
    expect(r.calls.map((c) => c.tier)).toEqual(["T3"]);
    expect(r.usd_total).toBeCloseTo(0.03);
  });

  it("halves a truncated finding batch and answers both halves", async () => {
    const proj = projectionInput();
    proj.groups = [];
    proj.verify = { findings: [seedable(), recon()], evidence: [] };
    const regions = ["us-east-1", "us-west-2"];
    const index = new Map(proj.evidence.map((e) => ["ref" in e ? e.ref : e.eid, e as never]));
    const built = buildFindingClaims(
      [seedable(), recon()].map((f) => ({ finding: f, projection: projectFinding(f, proj.accounts) })),
      index,
      modelsLock().roles.refuter.max_in,
      regions,
      outputBudget(modelsLock(), "t3"),
    );
    const batch = built.batches[0];
    if (batch === undefined) throw new Error("no batch");
    const halves = halveFindingClaims(batch, index, regions);
    if (halves === null) throw new Error("no halves");
    const provider = new FakeProvider([
      { output: { invalid_json: true, finish_reason: "length", content_chars: 2760 }, usd: 0.05 },
      { output: t3For(halves[0].claims), usd: 0.02 },
      { output: t3For(halves[1].claims), usd: 0.02 },
    ]);
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.status).toBe("verified");
    expect(provider.requests).toHaveLength(3);
    // Both findings were asked and answered, in two batches, and none was lost to the cut-off.
    expect(r.finding_claims).toMatchObject({ asked: 2, supported: 2, batches: 2, discarded: 0, over_cap: 0 });
  });

  it("asks once when a content filter stops the narrative, and still asks the finding claims", async () => {
    const proj = projectionInput();
    proj.verify = { findings: [seedable()], evidence: [] };
    const provider = new FakeProvider([
      { output: { invalid_json: true, finish_reason: "content_filter", content_chars: 654 }, usd: 0.1 },
      findingStep(),
    ]);
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    // One T2 attempt, no repair rung and no fallback slug, then the verifier.
    expect(provider.requests.map((q) => q.tier)).toEqual(["t2", "t3"]);
    expect(r.status).toBe("verified");
    expect(r.code).toBe("LLM_CONTENT_FILTERED");
    expect(r.analysis).toBeUndefined();
  });

  it("does not ask the finding claims when T2 ended on the spend cap", async () => {
    const proj = projectionInput();
    proj.verify = { findings: [seedable()], evidence: [] };
    const provider = new FakeProvider([{ fail: "LLM_SPEND_CAP" }, findingStep()]);
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 4 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.status).toBe("rules_only");
    expect(r.code).toBe("LLM_SPEND_CAP");
    expect(r.verdicts).toBeUndefined();
    expect(r.finding_claims.asked).toBe(0);
    expect(provider.requests.map((q) => q.tier)).toEqual(["t2"]);
  });

  it("leaves the finding claims for the next run when the correlation used every call", async () => {
    const proj = projectionInput();
    proj.verify = { findings: [seedable()], evidence: [] };
    const provider = new FakeProvider([{ output: t2Output(), usd: 0.2 }, t3Step()]);
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 2 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
      rng: seq(),
    });
    expect(r.status).toBe("verified");
    expect(r.verdicts).toBeUndefined();
    expect(r.finding_claims.over_cap).toBe(1);
    expect(r.finding_claims.asked).toBe(0);
  });
});

describe("model stage: a payload the client refuses", () => {
  it("is unavailable at once, charges no call, and carries the size into the ledger's violations", async () => {
    const provider = new FakeProvider([{ fail: "LLM_PAYLOAD_TOO_LARGE" }, { output: t2Output() }, t3Step()]);
    const r = await runModelStage(input(), { provider, cache: new MemoryCacheStore(() => NOW), rng: seq() });
    expect(r.status).toBe("unavailable");
    expect(r.code).toBe("LLM_PAYLOAD_TOO_LARGE");
    expect(r.calls).toHaveLength(0);
    // One request, refused locally: no repair rung, no fallback slug for a payload that will not shrink.
    expect(provider.requests).toHaveLength(1);
    expect(r.violations.some((v) => v.code === "LLM_PAYLOAD_TOO_LARGE")).toBe(true);
  });
});

// MODEL-11: a live run paid for three T2 rungs of one oversized batch, every one cut off mid-JSON by the
// output ceiling, and posted no narrative, no verdicts and an exit 3. A batch is sized on the answer as well
// as the question; an answer that was cut off is asked again smaller and never again the same; and a rung is
// priced before it is sent, because a cap that reads what has been spent is a call too late.
describe("model stage: an answer that did not fit, and a ceiling that was reached", () => {
  const CUT = { invalid_json: true, finish_reason: "length", content_chars: 2760 };

  // Two groups, one delta finding each: a batch the stage can cut in two.
  function twoGroups(): ProjectionInput {
    const proj = projectionInput();
    proj.groups = [
      { ...group(), fids: [burst().finding_id], tids: [TID_CREATE], chain: [{ tid: TID_CREATE, order: 0 }] },
      {
        ...group(),
        gid: "g-02",
        fids: [recon().finding_id],
        tids: [TID_LIST],
        chain: [{ tid: TID_LIST, order: 0 }],
      },
    ];
    return proj;
  }

  function halfOutput(fid: string, gid: string, ref: string): T2Output {
    return {
      ranking: [{ fid, rank: 1, why: "the mint and the enumeration share a principal", ev: [ref] }],
      correlations: [
        {
          gid,
          hypothesis: "credential_theft_chain",
          claim: "one principal minted keys and then enumerated secrets",
          ev: [ref],
          confidence: 0.7,
        },
      ],
      candidate_links: [],
      severity_adjust: [],
      summary: "one principal moved from key minting to secrets enumeration",
      first_action: "R-04",
    };
  }

  // The verifier's answer to the claims built from both halves, merged the way the stage merges them.
  function mergedT3(a: T2Output, b: T2Output): FakeStep {
    const merged: T2Output = {
      ranking: [...a.ranking, ...b.ranking],
      correlations: [...a.correlations, ...b.correlations],
      candidate_links: [],
      severity_adjust: [],
      summary: a.summary,
      first_action: a.first_action,
    };
    const vctx: VerifyContext = {
      evidence: new Map(projectionInput().evidence.map((e) => ["ref" in e ? e.ref : e.eid, e as never])),
      by_handle: new Map([["user-7", [TID_CREATE, TID_LIST, TID_PULL]]]),
      rng: seq(),
      regions: ["us-east-1", "us-west-2"],
    };
    return { output: t3For(buildClaims(merged, vctx).claims), usd: 0.02 };
  }

  it("asks a cut-off answer again at half the size, and never again at the same size", async () => {
    const a = halfOutput(burst().finding_id, "g-01", TID_CREATE);
    const b = halfOutput(recon().finding_id, "g-02", TID_LIST);
    const provider = new FakeProvider([
      { output: CUT, usd: 0.3 },
      { output: a, usd: 0.1 },
      { output: b, usd: 0.1 },
      mergedT3(a, b),
    ]);
    const r = await runModelStage(input({ projection: twoGroups(), max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
      rng: seq(),
    });
    expect(r.status).toBe("verified");
    // Three T2 rungs, all primaries: the repair rung is never asked, because the same payload can only buy
    // the same cut-off answer at the same price — which is what the live run paid twice over.
    expect(provider.requests.map((q) => `${q.tier}:${q.attempt}`)).toEqual([
      "t2:primary",
      "t2:primary",
      "t2:primary",
      "t3:primary",
    ]);
    const sizes = provider.requests.filter((q) => q.tier === "t2").map((q) => q.user.json.length);
    expect(sizes[1]).toBeLessThan(sizes[0] ?? 0);
    expect(sizes[2]).toBeLessThan(sizes[0] ?? 0);
    expect(r.analysis?.groups.map((g) => g.gid).sort()).toEqual(["g-01", "g-02"]);
  });

  it("ends rules-only when the smaller batch does not fit either, and never pays a third time", async () => {
    const provider = new FakeProvider([
      { output: CUT, usd: 0.3 },
      { output: CUT, usd: 0.15 },
    ]);
    const r = await runModelStage(input({ projection: twoGroups(), max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    // Rules-only, not DEGRADED: a day's findings are not worth less because a model's answer was too long.
    expect(r.status).toBe("rules_only");
    expect(r.code).toBe("LLM_OUTPUT_TRUNCATED");
    expect(provider.requests).toHaveLength(2);
    expect(r.calls).toHaveLength(2);
    expect(r.usd_total).toBeCloseTo(0.45);
    expect(r.violations).toEqual([{ gate: "G1", code: "NOT_JSON", detail: "finish_reason=length content_chars=2760" }]);
  });

  it("stops the ladder at the run's spend ceiling before the rung that would break it, and says so", async () => {
    // The live shape: a rung that leaves the run 83 % spent. The old breaker read that as "warn" and let the
    // next rung through, which cost more than the headroom and ended the run at 137 % of its cap.
    const breaker = new SpendBreaker({ run_cap_usd: 0.3, day_cap_usd: 2 }, () => NOW);
    const provider = new FakeProvider([
      { output: { ...t2Output(), ranking: [] }, usd: 0.25 },
      { output: t2Output(), usd: 0.25 },
    ]);
    const r = await runModelStage(input({ max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
      breaker,
    });
    expect(r.status).toBe("rules_only");
    expect(r.code).toBe("LLM_SPEND_CAP");
    expect(provider.requests).toHaveLength(1);
    expect(r.usd_total).toBeCloseTo(0.25);
    expect(JSON.stringify(r.violations)).toContain("the run has");
  });

  // (owner decision D1): no status degrades the run any more; MODEL_DEGRADES is deleted, and a ceiling the stage was
  // given is not even model help missing (run/analyse.ts lateSignalsOf files LLM_UNAVAILABLE for the other two).
  it("does not degrade the run for a ceiling it was given", () => {
    expect("MODEL_DEGRADES" in stageModule).toBe(false);
    expect(MODEL_HELP_MISSING).not.toContain("rules_only");
    for (const code of SELF_BOUNDED) expect(code.startsWith("LLM_")).toBe(true);
  });

  it("never sends a rung priced above the per-call ceiling", async () => {
    const provider = new FakeProvider([{ output: t2Output() }]);
    const r = await runModelStage(input({ max_call_usd: 0.05 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.status).toBe("rules_only");
    expect(r.code).toBe("LLM_SPEND_CAP");
    expect(provider.requests).toHaveLength(0);
    expect(r.usd_total).toBe(0);
    expect(JSON.stringify(r.violations)).toContain("call ceiling");
  });
});

// A V-014b load balancer finding cites the service record's `material.ports[].port`, a list of objects. The cited path
// came back to the verifier as the attribute `ports[].port`, which the T3 schema refused (SCHEMA): the batch was
// discarded before any call, and on a quiet day the stage ended rules_only(LLM_CLAIMS_DISCARDED) over a projector
// defect, with no verdict for any finding in the batch.
describe("model stage: a finding that cites a list of objects", () => {
  function fixture() {
    const rule = RULES.find((r) => r.id === "V-014b");
    if (rule === undefined) throw new Error("no V-014b");
    const fx = loadRuleFixture("fixtures/rules/V-014b/pos/load-balancer-non-web-ports.json");
    const findings = runFixture(rule, fx).findings;
    const records = (fx.input.evidence ?? []) as EvidenceRecord[];
    return { findings, records };
  }

  it("asks the verifier about it and records no projector refusal", async () => {
    const { findings, records } = fixture();
    expect(findings.length).toBeGreaterThan(0);
    const proj = projectionInput();
    proj.groups = [];
    proj.accounts = Object.fromEntries([
      ...records.map((r) => [r.source.account, "acct-Z"] as const),
      ...Object.entries(proj.accounts),
    ]);
    proj.verify = { findings, evidence: records };
    const regions = ["us-east-1", "us-west-2"];
    const index = new Map(projectEvidence(records, ["core"]).map((e) => [e.ref, e]));
    const built = buildFindingClaims(
      findings.map((f) => ({ finding: f, projection: projectFinding(f, proj.accounts) })),
      index,
      modelsLock().roles.refuter.max_in,
      regions,
      outputBudget(modelsLock(), "t3"),
      new Map(records.map((r) => [r.eid, r])),
    );
    const provider = new FakeProvider(built.batches.map((b) => ({ output: t3For(b.claims), usd: 0.03 })));
    const r = await runModelStage(input({ projection: proj, max_calls_per_run: 6 }), {
      provider,
      cache: new MemoryCacheStore(() => NOW),
    });
    expect(r.violations.filter((v) => v.gate === "G10")).toEqual([]);
    expect(r.finding_claims.discarded).toBe(0);
    expect(r.finding_claims.asked).toBe(findings.length);
    expect(r.status).toBe("verified");
    expect(r.code).toBeUndefined();
    // What the verifier was shown: the ports the record carries, under field paths.
    const payload = provider.requests[0]?.user.json;
    expect(payload).toContain('"ports.0.port":5432');
    expect(payload).not.toContain("[]");
  });
});

describe("a refused finding-claims batch in the run record", () => {
  it("names the rule and finding of the refused claim and how many findings the batch held", () => {
    const ev = { ref: "e/aaaaaaaaaaaa", kind: "k8s.service", attrs: {}, time_bucket: "2026-09-08T06" } as const;
    const claims = [
      { claim_id: "c-00", text: "t", evidence: [ev], source: { kind: "finding", fid: "f/AAAAAAAAAA" }, rule: "V-014b" },
      { claim_id: "c-01", text: "t", evidence: [ev], source: { kind: "finding", fid: "f/BBBBBBBBBB" }, rule: "V-009" },
      {
        claim_id: "c-02",
        text: "t",
        evidence: [ev],
        source: { kind: "seeded", variant: "flipped_fact" },
        rule: "V-009",
      },
    ] as const;
    const detail = claimsRefusalDetail("claims.0.evidence.0.attrs.ports[].port", claims as never);
    expect(detail).toBe("claims.0.evidence.0.attrs.ports[].port V-014b f/AAAAAAAAAA; 2 findings of V-009,V-014b");
    // The payload check's own spelling: detectors, then the path.
    expect(claimsRefusalDetail("high_entropy at claims.1.text", claims as never)).toBe(
      "high_entropy at claims.1.text V-009 f/BBBBBBBBBB; 2 findings of V-009,V-014b",
    );
    expect(claimsRefusalDetail("ipv4 at legend.?.world_ipv4.means", claims as never)).toBe(
      "ipv4 at legend.?.world_ipv4.means; 2 findings of V-009,V-014b",
    );
    expect(claimsRefusalDetail("x".repeat(300), claims as never).length).toBeLessThanOrEqual(120);
    expect(claimsRefusalDetail("x".repeat(300), claims as never)).toContain("2 findings of V-009,V-014b");
  });
});
