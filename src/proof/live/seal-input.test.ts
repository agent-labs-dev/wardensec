import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { ProofOrderView } from "../../authority/kernel/kinds/proof.js";
import { measured, request, signedOrder } from "../__fixtures__/run-request.js";
import { RUN } from "../__fixtures__/scope.js";
import { loadPack } from "../catalog.js";
import { buildPlan, type ProofPlan, preflight } from "../run-plan.js";
import { newRun, RunState } from "../runner/tick.js";
import { canonicalJson } from "../statement.js";
import type { ProofRecord } from "../types.js";
import { composeSealRequest, runFactsOf, type SealFacts } from "./seal-input.js";

// The seal input is composed from named sources and refused when one does not agree with the signed order. These
// tests build one finished run's sources and change one thing at a time.

const { pack } = loadPack();
const PACK_SHA = createHash("sha256")
  .update(canonicalJson(pack as never))
  .digest("hex");

function sources(): SealFacts {
  const req = request({ pack_sha256: PACK_SHA });
  const plan: ProofPlan = buildPlan(req, preflight(req, measured()));
  const order: ProofOrderView = {
    seq: 4,
    body_sha256: "b".repeat(64),
    author: "keeper-1",
    effective_at: 1,
    order: signedOrder(plan),
    ended_at: null,
    sealed: null,
  };
  const row = RunState.parse({
    ...newRun({
      run: RUN,
      window: { start: plan.order.not_before, end: plan.order.expires },
      ceiling_usd: 500,
      anchor: "lake",
    }),
    phase: "ended",
    spend_usd: 41.5,
    stop: { by: "window", reason: "the window closed", at: "2026-11-02T15:00:00Z" },
    listers: [
      {
        at: "2026-11-02T15:30:00Z",
        clean: true,
        left: [],
        held: ["arn:aws:cloudtrail:us-east-1:111122223333:eventdatastore/s1"],
      },
    ],
  });
  const record = {
    schema: 1,
    run: RUN,
    release_sha256: "c".repeat(64),
    product_commit: "d".repeat(40),
    baseline: { run_id: "b", at: "2026-11-01T00:00:00Z", findings: [] },
    findings: [],
    cases: [],
    ledger: [
      {
        seq: 1,
        kind: "applied",
        at: "2026-11-02T10:00:00Z",
        act: null,
        act_full: null,
        action_id: "act1",
        case_id: null,
        finding_id: null,
        follow_targets: [],
        t: null,
        refusal: null,
      },
      {
        seq: 2,
        kind: "applied",
        at: "2026-11-02T10:01:00Z",
        act: null,
        act_full: null,
        action_id: "act2",
        case_id: null,
        finding_id: null,
        follow_targets: [],
        t: null,
        refusal: null,
      },
    ],
    runs: [
      {
        run_id: "r",
        profile: "log",
        started: "a",
        finished: "b",
        receipts_not_ok: [{ collector: "guardduty", scope: "x", reason: null }],
      },
    ],
    attacks: {
      s1: [
        { at: "2026-11-02T09:30:00Z", foothold: "F2" },
        { at: "2026-11-02T09:10:00Z", foothold: "F4" },
      ],
    },
    analysis: [],
    inventory: [],
    keeper_signed_at: { act1: "2026-11-02T10:00:30Z" },
    ledger_integrity: "ok",
    window: { from: plan.order.not_before, to: plan.order.expires },
  } as unknown as ProofRecord;
  return {
    order,
    plan,
    pack,
    record,
    stores: plan.order.scope.accounts.map((account, i) => ({
      account,
      eventDataStoreId: `0000000${i}-0000-0000-0000-000000000000`,
      status: i === 0 ? "PENDING_DELETION" : "ENABLED",
    })),
    state: row,
    start_logged_at: "2026-11-02T08:59:00Z",
    licence: { id: "11111111-1111-4111-8111-111111111111", plan: "defend" },
    hub_account: "111122223333",
    org_id: req.org_id,
    domain: null,
    release: { version: "1.0.0-rc.5", release_sig: "e".repeat(64) },
    accounts_in_org: 3,
    clusters_watched: 2,
    defend_on: true,
    keepers: 2,
    warm_days: 9,
    cloudtrail_validation: true,
    partition: "aws",
    fields_redacted: 7,
    previous: [],
  };
}

describe("the seal input", () => {
  it("is the order's scope, the record, the stores and the facts, with each field from its source", () => {
    const f = sources();
    const r = composeSealRequest(f) as unknown as Record<string, unknown> & {
      scope: Record<string, unknown>;
      estate: Record<string, unknown>;
    };
    expect(r.id).toBe(`wdp-${RUN}`);
    expect(r.assurance).toBe("self-run");
    expect(r.scope).toMatchObject({
      accounts: f.order.order.scope.accounts,
      regions: f.order.order.scope.regions,
      accounts_in_org: 3,
      clusters_in_scope: 1,
      clusters_watched: 2,
    });
    expect(r.estate).toEqual({
      defend: true,
      keepers: 2,
      warm_days: 9,
      cloudtrail_validation: true,
      sources: {
        "cloudtrail-events": true,
        "cloudtrail-posture": true,
        guardduty: false,
        ec2: true,
        "eks-audit": true,
      },
    });
    expect(r.lake).toHaveLength(f.order.order.scope.accounts.length);
    expect(r.fields_redacted).toBe(7);
    expect(r.lake_pending_deletion).toBe(1);
    expect(r.cycle).toBeUndefined();
    expect(r.release).toEqual({ version: "1.0.0-rc.5", release_sig: "e".repeat(64) });
  });

  it("states the run's facts from the runner's row and the record, nothing assumed", () => {
    const facts = runFactsOf(sources());
    expect(facts).toMatchObject({
      completed: true,
      start_logged_at: "2026-11-02T08:59:00Z",
      first_attack_call_at: "2026-11-02T09:10:00Z",
      external_access_findings: 0,
      safety_breach: false,
      spend_usd_cents: 4150,
      aws_anchor: "lake",
      containment: { acts: 2, signed_by_keepers: 1 },
    });
    expect(facts.footholds.map((f) => [f.class, f.ran])).toEqual([
      ["F1", false],
      ["F2", true],
      ["F4", true],
    ]);
  });

  it("does not call a run completed that a person, the ceiling or the analyzer stopped, and counts an analyzer stop as a finding", () => {
    for (const by of ["person", "ceiling", "sentinel", "analyzer"] as const) {
      const f = sources();
      const facts = runFactsOf({ ...f, state: { ...f.state, stop: { by, reason: "x", at: "2026-11-02T10:00:00Z" } } });
      expect(facts.completed, by).toBe(false);
      expect(facts.external_access_findings, by).toBe(by === "analyzer" ? 1 : 0);
    }
  });

  it("treats any line the lister left as a teardown that is not clean, and a run with no lister result as unproven", () => {
    const f = sources();
    const left = runFactsOf({
      ...f,
      state: { ...f.state, listers: [{ at: "2026-11-02T15:30:00Z", clean: false, left: ["arn:x"], held: [] }] },
    });
    expect(left.teardown).toMatchObject({ tagged_left: 1, create_rows_left: 1 });
    expect(() => runFactsOf({ ...f, state: { ...f.state, listers: [] } })).toThrow(/no lister result/);
  });

  it("carries earlier sealed runs of the cycle, oldest first, with their start commitments", () => {
    const f = sources();
    const r = composeSealRequest({
      ...f,
      previous: [
        {
          id: "wdp-late",
          statement_sha256: "2".repeat(64),
          start_commitment: "3".repeat(64),
          window_from: "2026-10-20T00:00:00Z",
        },
        {
          id: "wdp-early",
          statement_sha256: "4".repeat(64),
          start_commitment: "5".repeat(64),
          window_from: "2026-10-01T00:00:00Z",
        },
      ],
    }) as unknown as { cycle: { first_run: string; runs_in_cycle: number; previous: { id: string }[] } };
    expect(r.cycle.first_run).toBe("2026-10-01T00:00:00Z");
    expect(r.cycle.runs_in_cycle).toBe(3);
    expect(r.cycle.previous.map((p) => p.id)).toEqual(["wdp-early", "wdp-late"]);
  });

  it("refuses a plan that is not the signed order's, a pack the order did not sign, another run's record and a run that has not ended", () => {
    const f = sources();
    const other = request({ pack_sha256: PACK_SHA, ceiling_usd_cents: 60_000 });
    expect(() => composeSealRequest({ ...f, plan: buildPlan(other, preflight(other, measured())) })).toThrow(
      /not the one run/,
    );
    expect(() => composeSealRequest({ ...f, pack: { ...pack, version: "9.9.9" } })).toThrow(
      /not the pack the order signed/,
    );
    expect(() => composeSealRequest({ ...f, record: { ...f.record, run: "zzzzzz9" } })).toThrow(/not this run's/);
    expect(() => composeSealRequest({ ...f, state: { ...f.state, phase: "running" } })).toThrow(/has not ended/);
  });

  it("refuses a Lake-anchored order with a scope account that has no Lake store of the run's", () => {
    const f = sources();
    expect(() => composeSealRequest({ ...f, stores: f.stores.slice(1) })).toThrow(/no Lake store/);
  });
});
