import { describe, expect, it, vi } from "vitest";
import { limitsOf } from "../collectors/budget.js";
import { kernelDefaultPolicy } from "../config/ledger-policy.js";
import { diffEvidence } from "../diff/evidence.js";
import { computeLifecycle } from "../diff/lifecycle.js";
import { CONTRACT as INTEL } from "../intel/obs.contract.js";
import * as llmStage from "../llm/stage.js";
import type { LlmCall } from "../model/ledger.js";
import { NEVER_ORACLE_SAFE_CODES } from "../obs/contract.js";
import { ACCOUNT, baseInput, findingFrom, receipt } from "../rules/__fixtures__/estate.js";
import { V025 } from "../rules/core/V-025.js";
import { RuleCtxInput } from "../rules/ctx.js";
import { isLateMetaFinding, LATE_META_CODES, runLateMeta } from "../rules/index.js";
import { SELF_CODES, selfCodeArea } from "../rules/selfcodes.js";
import { lateSignalsOf } from "./analyse.js";
import { STEP_NAMES, STEP_WALL_MS, stepBudgets } from "./budgets.js";
import { MODEL_TROUBLE_STATE } from "./exit.js";
import { STEP_REGISTRY } from "./steps/registry.js";

// late meta. V-025 runs a second time, after the model step, over the late signals only; what it keeps is a closed set
// of codes, and model trouble is one of those findings, never the run's state.

const call = (endpoint_drift: boolean): LlmCall => ({
  tier: "T2",
  model: "vendor/model-a",
  provider_name: "p1",
  upstream_id: "u1",
  input_sha256: "0".repeat(64),
  output_sha256: "1".repeat(64),
  tokens_in: 1,
  tokens_out: 1,
  usd: 0,
  cached: false,
  accepted: true,
  endpoint_drift,
});

describe("late meta: the closed code set", () => {
  it("holds the late codes this build raises, each an intelligence self code", () => {
    // the investigate step's phase A raises INTEL_CASES_SKIPPED and CHECKER_DEFECT, so both join. the agents step's
    // codes are raised by the next run's late meta (src/run/steps/late_meta.ts).
    expect([...LATE_META_CODES].sort()).toEqual([
      "AGENT_BUDGET_REACHED",
      "AGENT_CANARY_HIT",
      "AGENT_REFUTER_UNAVAILABLE",
      "AGENT_ROUTE_OPEN",
      "AGENT_STEP_SKIPPED",
      "AGENT_TRIAGE_DEFERRED",
      "CHECKER_DEFECT",
      "INTEL_CASES_SKIPPED",
      "LLM_CANARY_HIT",
      "LLM_ENDPOINT_DRIFT",
      "LLM_TRIPPED",
      "LLM_UNAVAILABLE",
    ]);
    for (const code of LATE_META_CODES) expect(selfCodeArea(code), code).toBe("intel");
    expect(SELF_CODES.LLM_UNAVAILABLE.band).toEqual(["low", "medium"]);
    expect(SELF_CODES.LLM_ENDPOINT_DRIFT.band).toEqual(["medium", "medium"]);
  });

  it("declares every late code in the intelligence contract, never oracleSafe", () => {
    for (const code of LATE_META_CODES) {
      const line = INTEL.self_codes.find((s) => s.code === code);
      expect(line, code).toBeDefined();
      expect(line?.oracleSafe, code).toBe(false);
      expect(NEVER_ORACLE_SAFE_CODES, code).toContain(code);
    }
  });
});

describe("late meta: the step", () => {
  // This test's subject changed: the learn step now stands between late meta and render.
  it("runs after the investigate step and before learn, with a 5 s wall it records in its step record", () => {
    const at = STEP_NAMES.indexOf("late_meta");
    // the model step that stood between rules and late meta is gone; investigate step, which raises late codes, stands
    // there now, after the rules step's seal.
    expect(STEP_NAMES[at - 1]).toBe("investigate");
    expect(STEP_NAMES[at - 2]).toBe("rules");
    expect(STEP_NAMES[at + 1]).toBe("learn");
    // the cases step stands between learn and render.
    expect(STEP_NAMES[at + 2]).toBe("cases");
    expect(STEP_NAMES[at + 3]).toBe("render");
    expect(STEP_WALL_MS.late_meta).toBe(5_000);
    const entry = STEP_REGISTRY.find((e) => e.name === "late_meta");
    expect(entry).toMatchObject({ kind: "stage", wall_ms: 5_000 });
    // The step reports its ops against the budgets it declares: the contract line and the registry line agree, and the
    // operation counters it may name are the closed BudgetId list (none yet:).
    const declared = INTEL.steps.find((s) => s.name === "late_meta");
    expect(declared).toEqual({ name: "late_meta", wall_ms: 5_000, budgets: entry?.budgets });
  });

  it("never lets the model degrade the run: no MODEL_DEGRADES, no model step, model trouble is COMPLETE", () => {
    expect("MODEL_DEGRADES" in llmStage).toBe(false);
    const budgets = stepBudgets(limitsOf(kernelDefaultPolicy().policy));
    expect(budgets.find((b) => (b.name as string) === "model")).toBeUndefined();
    expect(budgets.find((b) => b.name === "late_meta")?.on_breach).toBe("continue");
    expect(MODEL_TROUBLE_STATE).toBe("COMPLETE");
  });
});

describe("late meta: the late signals", () => {
  it("raises LLM_UNAVAILABLE when a model stage was unreachable or was refused", () => {
    for (const model of [
      { status: "unavailable" as const, calls: [] },
      { status: "rejected" as const, calls: [] },
    ]) {
      expect(lateSignalsOf({ signals: [], model }, ACCOUNT)).toEqual([
        { code: "LLM_UNAVAILABLE", account: ACCOUNT, subject: "model" },
      ]);
    }
  });

  // the run has no model step, so no model result is not model help that failed: the run is rules-only and its digest
  // says so, rather than a board line every day.
  it("raises nothing when no model stage ran", () => {
    expect(lateSignalsOf({ signals: [], model: null }, ACCOUNT)).toEqual([]);
  });

  it("raises nothing for a model that answered, was not enabled, or stopped at its own ceiling", () => {
    for (const status of ["verified", "not_enabled", "rules_only", "cached", "skipped"] as const) {
      expect(lateSignalsOf({ signals: [], model: { status, calls: [call(false)] } }, ACCOUNT), status).toEqual([]);
    }
  });

  it("raises LLM_ENDPOINT_DRIFT once when any call was served off the pinned provider", () => {
    const out = lateSignalsOf({ signals: [], model: { status: "verified", calls: [call(true), call(true)] } }, ACCOUNT);
    expect(out).toEqual([{ code: "LLM_ENDPOINT_DRIFT", account: ACCOUNT, subject: "model" }]);
  });

  it("carries the run's own late-coded signals and leaves every other signal to the rules step", () => {
    const out = lateSignalsOf(
      {
        signals: [
          { code: "LLM_CANARY_HIT", account: ACCOUNT, subject: "projector" },
          { code: "SELF_DRIFT", account: ACCOUNT, subject: "vap" },
        ],
        model: { status: "quarantined", calls: [] },
      },
      ACCOUNT,
    );
    expect(out).toEqual([{ code: "LLM_CANARY_HIT", account: ACCOUNT, subject: "projector" }]);
  });
});

describe("runLateMeta", () => {
  const data = (over = {}) =>
    RuleCtxInput.parse(
      baseInput({
        // A failed receipt the rules step already reported: late meta never files it a second time.
        receipts: [receipt("kms", { status: "FAILED", reason: "AccessDenied" })],
        ...over,
      }),
    );

  it.each(["throw", "reject"])("holds a late warning when evaluation fails (%s)", (fault) => {
    const baseline = runLateMeta({ ctx: data(), signals: [{ code: "LLM_UNAVAILABLE", account: ACCOUNT }] }).findings;
    expect(baseline.length).toBe(1);
    const ctx = data({ history: { baseline } });
    vi.spyOn(V025, "evaluate").mockImplementationOnce(() => {
      if (fault === "throw") throw new Error("failed");
      return baseline.map((f) => ({ ...f, title: "" }));
    });
    const out = runLateMeta({
      ctx,
      signals: [],
      lifecycle: (current, view, observation) =>
        computeLifecycle({
          current,
          baseline,
          receipts: ctx.receipts,
          now: view.clock.now,
          diff: diffEvidence({ current: [], baseline: [], receipts: ctx.receipts }),
          ...observation,
        }).findings,
    });
    expect(out.findings).toMatchObject([{ state: "UNOBSERVED", last_seen: baseline[0]?.last_seen }]);
  });

  it("keeps only late-meta codes from V-025 over the late signals, and runs the lifecycle hook over them", () => {
    const seen: string[] = [];
    const out = runLateMeta({
      ctx: data(),
      signals: [
        { code: "LLM_UNAVAILABLE", account: ACCOUNT, subject: "model" },
        { code: "SELF_DRIFT", account: ACCOUNT, subject: "vap" },
      ],
      lifecycle: (findings) => {
        seen.push(...findings.map((f) => String(f.facts.code)));
        return findings;
      },
    });
    expect(out.findings.map((f) => f.facts.code)).toEqual(["LLM_UNAVAILABLE"]);
    expect(seen).toEqual(["LLM_UNAVAILABLE"]);
    expect(out.findings.every(isLateMetaFinding)).toBe(true);
    expect(findingFrom(out.findings, "LLM_UNAVAILABLE")).toMatchObject({
      rule_id: "V-025",
      mode: "meta",
      severity: { assigned: "low" },
    });
    expect(out.rejected).toEqual([]);
  });

  it("files nothing over no late signals, whatever the rest of the run's context says", () => {
    expect(runLateMeta({ ctx: data(), signals: [] }).findings).toEqual([]);
  });

  it("holds what it appends to the engine invariants: a lifecycle that forges a finding is refused", () => {
    const out = runLateMeta({
      ctx: data(),
      signals: [{ code: "LLM_ENDPOINT_DRIFT", account: ACCOUNT, subject: "model" }],
      lifecycle: (findings) => findings.map((f) => ({ ...f, rule_id: "V-999" as never })),
    });
    expect(out.findings).toEqual([]);
    expect(out.rejected.map((r) => r.violations[0]?.detail)).toEqual(["unknown rule"]);
  });
});
