import { describe, expect, it } from "vitest";
import { receipt } from "../model/__fixtures__/samples.js";
import {
  coverageSummary,
  exitCodeForRun,
  MODEL_TROUBLE_STATE,
  receiptCounts,
  runOutcome,
  STATE_RANK,
  type SummaryInput,
  stateAfterLateMeta,
  summarise,
  worstState,
} from "./exit.js";
import type { ScopePlan } from "./scope.js";

const T0 = "2026-09-08T06:00:00.000Z";
const T1 = "2026-09-08T06:20:00.000Z";

function plan(): ScopePlan {
  return {
    run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    hub_account: "123456789012",
    home_region: "us-west-2",
    org: {
      configured: "auto",
      mode: "delegated",
      org_id: "o-abc",
      management_account: "999999999999",
      accounts: null,
      api_calls: 2,
      errors: [],
      issues: [],
    },
    accounts: [
      {
        account: "123456789012",
        session: "hub",
        status: "OK",
        in_org: true,
        regions: ["us-east-1", "us-west-2"],
        provisional: false,
      },
      {
        account: "210987654321",
        session: "spoke",
        status: "FAILED",
        reason: "AccessDenied",
        error_code: "AccessDenied",
        in_org: true,
        regions: [],
        provisional: false,
      },
    ],
    regions_by_account: { "123456789012": ["us-east-1", "us-west-2"], "210987654321": [] },
    clusters: [{ account: "123456789012", region: "us-west-2", name: "reference-cluster", resident: true }],
    resident: { account: "123456789012", region: "us-west-2", name: "reference-cluster", resident: true },
    watched: [],
    cells: [],
    receipts: [
      { ...receipt(), status: "FAILED", reason: "AccessDenied", next_token_exhausted: false, account: "210987654321" },
    ],
    controls: [
      { control_id: "C7", scope: { account: "123456789012" }, status: "PASS", observed: 17, expected: ">=17" },
    ],
    issues: [{ code: "COVERAGE_GAP", account: "210987654321" }],
    provisional: false,
    api_calls: 9,
    used_regions: "auto",
    known_places: { regions: [], clusters: [] },
  };
}

describe("state combination", () => {
  it("ranks states by severity and keeps the worst", () => {
    expect(STATE_RANK.FAILED).toBeGreaterThan(STATE_RANK.FAILED_POST);
    expect(STATE_RANK.FAILED_POST).toBeGreaterThan(STATE_RANK.DEGRADED);
    expect(STATE_RANK.DEGRADED).toBeGreaterThan(STATE_RANK.PARTIAL);
    expect(worstState("COMPLETE", "PARTIAL")).toBe("PARTIAL");
    expect(worstState("DEGRADED", "PARTIAL")).toBe("DEGRADED");
    expect(worstState("PARTIAL", "DEGRADED")).toBe("DEGRADED");
    expect(worstState("FAILED_POST", "FAILED")).toBe("FAILED");
    expect(worstState("COMPLETE", "COMPLETE")).toBe("COMPLETE");
  });
});

describe("summaries", () => {
  it("counts receipts by status", () => {
    expect(receiptCounts([])).toEqual({
      ok: 0,
      partial: 0,
      failed: 0,
      skipped: 0,
      suspect_zero: 0,
      total: 0,
      expected: 0,
    });
    // The excluded cluster and the key-policy refusal are counted by status and, apart, as expected: the
    // manifest keeps every receipt (the audit record), and the summary says how many of the non-OK ones the
    // install's shape accounts for — the same shortfall the digest reports.
    const counts = receiptCounts([
      receipt(),
      { ...receipt(), status: "PARTIAL", reason: "Throttled" },
      { ...receipt(), status: "PARTIAL", reason: "ResourcePolicy" },
      { ...receipt(), status: "SUSPECT_ZERO", reason: "ControlFailed" },
      { ...receipt(), status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false },
    ]);
    expect(counts).toEqual({ ok: 1, partial: 2, failed: 0, skipped: 1, suspect_zero: 1, total: 5, expected: 2 });
    // a cluster nobody read is counted as a skip and NOT as expected — the shortfall the digest reports
    // grows by one, which is the whole reversal in a number.
    const unread = receiptCounts([
      receipt(),
      { ...receipt(), status: "SKIPPED", reason: "NoInClusterReader", next_token_exhausted: false },
    ]);
    expect(unread).toMatchObject({ ok: 1, skipped: 1, total: 2, expected: 0 });
  });

  // The receipt fixture carries one PASS control of its own; the summary counts it, because `coverageOf()` does
  // and a summary that disagrees with the coverage it summarises is worse than no summary.
  it("summarizes coverage from the plan plus collector output, and null without a plan", () => {
    expect(coverageSummary(undefined, [], [], [])).toBeNull();
    const c = coverageSummary(
      plan(),
      [receipt()],
      [{ control_id: "C3", scope: { account: "123456789012" }, status: "FAIL", observed: 1, expected: 2 }],
      [{ code: "PROVISIONAL", account: "123456789012" }],
    );
    expect(c).toEqual({
      accounts: 2,
      accounts_failed: 1,
      regions: 2,
      clusters: 1,
      clusters_resident: 1,
      resident: true,
      org_mode: "delegated",
      provisional: false,
      receipts: { ok: 1, partial: 0, failed: 1, skipped: 0, suspect_zero: 0, total: 2, expected: 0 },
      controls: { pass: 2, fail: 1, na: 0 },
      issues: { COVERAGE_GAP: 1, PROVISIONAL: 1 },
    });
  });

  // The subject changed: 70 waits on no post, and the summary carries no posted field.
  it("maps outcomes to exit codes; SELF_DRIFT exits 70 whatever was delivered", () => {
    const base: Omit<SummaryInput, "state" | "self_drift"> = {
      run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      instance_id: "wardensec",
      started: T0,
      finished: T1,
      failed_step: null,
      steps: [],
      coverage: null,
    };
    expect(summarise({ ...base, state: "COMPLETE", self_drift: false })).toMatchObject({
      exit_code: 0,
      duration_ms: 20 * 60 * 1000,
    });
    expect(summarise({ ...base, state: "PARTIAL", self_drift: false }).exit_code).toBe(2);
    expect(summarise({ ...base, state: "DEGRADED", self_drift: false }).exit_code).toBe(3);
    expect(summarise({ ...base, state: "FAILED_POST", self_drift: false }).exit_code).toBe(1);
    expect(summarise({ ...base, state: "COMPLETE", self_drift: true }).exit_code).toBe(70);
    expect(summarise({ ...base, state: "PARTIAL", self_drift: true }).exit_code).toBe(70);
    expect(summarise({ ...base, state: "DEGRADED", self_drift: true }).exit_code).toBe(70);
    expect(summarise({ ...base, state: "FAILED_POST", self_drift: true }).exit_code).toBe(1);
    const summary = summarise({ ...base, state: "COMPLETE", self_drift: true });
    expect("posted" in summary).toBe(false);
    expect("self_drift_posted" in summary).toBe(false);
    expect(summarise({ ...base, state: "FAILED", self_drift: true, failed_step: "scope" }).exit_code).toBe(1);
    expect(runOutcome({ state: "PARTIAL", self_drift: true })).toEqual({ state: "PARTIAL", self_drift: true });
    expect(exitCodeForRun({ state: "PARTIAL", self_drift: true })).toBe(70);
  });

  // Model trouble does not degrade a run. The run is COMPLETE and carries LLM_UNAVAILABLE on its
  // board, so exit 3 stops paging for a model outage. MODEL_TROUBLE_STATE is the one rule to flip.
  it("model unavailable: COMPLETE plus LLM_UNAVAILABLE, exit 0; other trouble keeps its own state", () => {
    const base: Omit<SummaryInput, "state" | "self_drift"> = {
      run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      instance_id: "wardensec",
      started: T0,
      finished: T1,
      failed_step: null,
      steps: [],
      coverage: null,
    };
    expect(MODEL_TROUBLE_STATE).toBe("COMPLETE");
    const unavailable = [{ facts: { code: "LLM_UNAVAILABLE" } }];
    const state = stateAfterLateMeta("COMPLETE", unavailable);
    expect(state).toBe("COMPLETE");
    expect(summarise({ ...base, state, self_drift: false }).exit_code).toBe(0);
    expect(stateAfterLateMeta("COMPLETE", [{ facts: { code: "LLM_ENDPOINT_DRIFT" } }])).toBe("COMPLETE");
    // A run degraded by something else stays degraded: late meta never lifts a state.
    expect(stateAfterLateMeta("PARTIAL", unavailable)).toBe("PARTIAL");
    expect(stateAfterLateMeta("DEGRADED", unavailable)).toBe("DEGRADED");
  });

  // D1's alternative (MODEL_TROUBLE_STATE = DEGRADED): only an open LLM_UNAVAILABLE line grades the run. The line a
  // recovery run resolves must not page as if the model were still down.
  it("counts only open LLM_UNAVAILABLE lines, so a recovery run is never graded as an outage", () => {
    const resolved = [{ facts: { code: "LLM_UNAVAILABLE" }, state: "RESOLVED" }];
    const open = [{ facts: { code: "LLM_UNAVAILABLE" }, state: "NEW" }];
    expect(stateAfterLateMeta("COMPLETE", resolved, "DEGRADED")).toBe("COMPLETE");
    expect(stateAfterLateMeta("COMPLETE", open, "DEGRADED")).toBe("DEGRADED");
    expect(stateAfterLateMeta("COMPLETE", [...resolved, ...open], "DEGRADED")).toBe("DEGRADED");
  });
});
