import { describe, expect, it, vi } from "vitest";
import { ACCOUNT, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { buildCaseSeeds } from "./cases.js";
import { investigateCase, phaseASignals } from "./playbook.js";
import { buildEvidenceStore } from "./store.js";

// (W06): phase A is the first production caller of checkClaim. A checker confirmation the engine's citation check
// refused comes back rejected with `defect` set; phase A counts it, states nothing from it, and raises CHECKER_DEFECT
// (high). Here every event claim comes back that way, as a broken checker's would.
vi.mock("./claims.js", async (orig) => {
  const real = await orig<typeof import("./claims.js")>();
  return {
    ...real,
    checkClaim: () => ({ type: "minted", status: "rejected", reason: "CITATION_INVALID", cites: [], defect: true }),
  };
});

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

function ev(n: number): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: "2026-09-08T06:00:00.000Z",
      request: {},
      response_ref: undefined,
      resources: [],
      principal: { ...base.principal, arn_h: "1".repeat(32), handle: "user-7", access_key_h: "5".repeat(32) },
    }),
  ) as EventRecord;
}

function fnd(n: number): Finding {
  const base = finding();
  const fingerprint = fingerprintFor("V-004", 1, [`seed-${n}`]);
  return {
    ...base,
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-004",
    mode: "log",
    state: "NEW",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [{ ref: tid(n), fields: ["event_name"], ahash_at_eval: "a".repeat(64) }],
    facts: {},
  } as Finding;
}

describe("CHECKER_DEFECT from phase A", () => {
  it("counts a refused confirmation, states nothing from it, and raises the code", () => {
    const store = buildEvidenceStore({
      run_id: RUN_ID,
      profile: "full",
      aws_now: "2026-09-08T09:10:00Z",
      horizon: "2026-09-08T09:00:00Z",
      evidence: [],
      events: [ev(1)],
      findings: [fnd(1)],
      history: { baseline: [], resolved: [] },
      aggregates: null,
      coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    });
    const seed = buildCaseSeeds(store, []).cases[0];
    if (seed === undefined) throw new Error("no case");
    const out = investigateCase(seed, store, { rows: 0, checks: 0 });
    const events = out.investigation.claims.filter((c) => !["seen_active", "quiet_interval"].includes(c.claim.t));
    expect(events.length).toBeGreaterThan(0);
    expect(out.defects).toBe(events.length);
    expect(out.investigation.statements).toEqual([]);
    expect(phaseASignals({ cases_skipped: [], defects: out.defects }, ACCOUNT)).toEqual([
      { code: "CHECKER_DEFECT", account: ACCOUNT, facts: { defects: out.defects } },
    ]);
  });
});
