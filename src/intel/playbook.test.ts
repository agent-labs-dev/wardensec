import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, EID, event, evidence, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { CandidateGroup } from "../model/group.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { Span } from "../obs/telemetry.js";
import { INTEL_CODES, LATE_META_CODES } from "../rules/selfcodes/intel.js";
import { OP_BUDGETS, STEP_NAMES, STEP_WALL_MS } from "../run/budgets.js";
import { type PhaseARun, phaseAOps, phaseASpan, phaseATelemetry, runPhaseA } from "../run/steps/investigate.js";
import { STEP_REGISTRY } from "../run/steps/registry.js";
import { buildCaseSeeds, CASE_TRIGGERS } from "./cases.js";
import { type Claim, CODE_CLAIM_TYPES, type CodeClaim, claimRefs, codeClaimRefs } from "./claims.js";
import { CONTRACT as INTEL } from "./obs.contract.js";
import { PHASE_A_LIMITS, PLAYBOOK_STEPS, PLAYBOOKS, phaseASignals } from "./playbook.js";
import { buildEvidenceStore, type EvidenceStore, type EvidenceStoreInput } from "./store.js";

// phase A of the `investigate` step. Code playbooks, the model off: every case in rank order gets its trigger's fixed
// FQ questions and the standard claims, decided by the checkers from cited records, inside phase A's own budget. What
// the budget leaves is named and raised, never dropped.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

const U7 = h("1");
const U8 = h("2");
const U20 = h("3");
const K_LONG = h("5");
const K_NEW = h("6");
const K_20 = h("7");

function ev(n: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]> = {}): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      request: {},
      response_ref: undefined,
      resources: [],
      ...over,
      principal: { ...base.principal, arn_h: U7, handle: "user-7", access_key_h: K_LONG, ...principal },
    }),
  ) as EventRecord;
}

// user-7 mints a key for user-8, user-8 uses it; an unrelated user-20 lists users.
const MINT = ev(1, {
  time: T(0),
  event_name: "CreateAccessKey",
  read_only: false,
  response_ref: { access_key_h: K_NEW },
  resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
});
const USE = ev(
  2,
  { time: T(30), event_name: "ListUsers", read_only: true },
  { arn_h: U8, handle: "user-8", access_key_h: K_NEW },
);
const OTHER = ev(
  3,
  { time: T(40), event_name: "ListUsers", read_only: true },
  { arn_h: U20, handle: "user-20", access_key_h: K_20 },
);
const EVENTS = [MINT, USE, OTHER];

function fnd(n: number, rule: string, ref: string, user: string): Finding {
  const base = finding();
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`seed-${n}`]);
  return {
    ...base,
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    mode: "log",
    state: "NEW",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    first_seen: T(n),
    last_seen: T(n),
    resources: [{ handle: user, type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [{ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) }],
    facts: {},
  } as Finding;
}

const F1 = fnd(1, "V-004", MINT.tid, "user-7");
const F2 = fnd(2, "V-010", USE.tid, "user-8");
const F3 = fnd(3, "V-004", OTHER.tid, "user-20");
const FINDINGS = [F1, F2, F3];
const GROUP = { gid: "g/one", fids: [F1.finding_id, F2.finding_id] } as unknown as CandidateGroup;

function receipt(region: string): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region,
    status: "OK",
    pages: 1,
    next_token_exhausted: true,
    items: 3,
    bytes: 100,
    api_calls: 1,
    duration_ms: 10,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as CollectorReceipt;
}

function input(over: Partial<EvidenceStoreInput> = {}): EvidenceStoreInput {
  return {
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events: EVENTS,
    findings: FINDINGS,
    history: {
      baseline: [],
      resolved: [
        { fingerprint: "b".repeat(64), resolved_at: "2026-09-07T00:00:00Z" },
        { fingerprint: "c".repeat(64), resolved_at: "2026-09-06T00:00:00Z" },
      ],
    },
    aggregates: aggregates(),
    coverage: {
      receipts: [receipt("us-east-1"), receipt("eu-west-1")],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1", "eu-west-1"] },
      clusters: [],
    },
    ...over,
  };
}

const STORE = buildEvidenceStore(input());
const isCode = (c: Claim | CodeClaim): c is CodeClaim => (CODE_CLAIM_TYPES as readonly string[]).includes(c.t);
const fixed = (): number => 0;

function phaseA(over: Partial<PhaseARun> = {}, store: EvidenceStore = STORE) {
  return runPhaseA({ store, seeds: buildCaseSeeds(store, [GROUP]), now: fixed, ...over });
}

describe("the playbooks", () => {
  it("holds the design's budget: 4,000,000 rows and 180 s a run, 40 queries and 600 rows a case", () => {
    expect(PHASE_A_LIMITS).toEqual({
      row_visits: 4_000_000,
      wall_ms: 180_000,
      queries_per_case: 40,
      rows_per_case: 600,
      checks_per_run: 5_000,
      claims_per_type: 64,
    });
    expect(OP_BUDGETS.phase_a_rows).toBe(PHASE_A_LIMITS.row_visits);
  });

  it("has one playbook per trigger kind, each in the credential playbook's order", () => {
    expect(Object.keys(PLAYBOOKS).sort()).toEqual([...CASE_TRIGGERS].sort());
    expect(PLAYBOOKS.new_finding).toEqual(PLAYBOOK_STEPS);
    for (const steps of Object.values(PLAYBOOKS)) {
      const at = steps.map((s) => PLAYBOOK_STEPS.indexOf(s));
      expect(at).toEqual([...at].sort((a, b) => a - b));
    }
  });

  it("investigates every case in rank order and asks its questions in the playbook's order", () => {
    const r = phaseA();
    expect(r.cases_considered).toBe(2);
    expect(r.cases_investigated).toBe(2);
    expect(r.cases_skipped).toEqual([]);
    expect(r.stopped).toBeNull();
    const steps = r.cases[0]?.queries.map((q) => PLAYBOOK_STEPS.indexOf(q.step)) ?? [];
    expect(steps.length).toBeGreaterThan(5);
    expect(steps).toEqual([...steps].sort((a, b) => a - b));
    const ops = new Set<string>(r.cases[0]?.queries.map((q) => q.ast.op));
    for (const op of ["entity", "lineage", "events", "baseline", "findings", "coverage"])
      expect(ops.has(op)).toBe(true);
    // One coverage question for every enabled region of the account touched.
    expect(r.cases[0]?.queries.filter((q) => q.ast.op === "coverage").length).toBe(2);
  });

  it("asks about an exposure change’s resource when its findings name no actor; a condition alone seeds no case", () => {
    const posture: Finding = { ...fnd(9, "V-004", EID, "res-1"), mode: "state" };
    const path = fnd(10, "V-008", EID, "res-1");
    const store = buildEvidenceStore(input({ evidence: [evidence()], findings: [...FINDINGS, posture, path] }));
    const r = runPhaseA({ store, seeds: buildCaseSeeds(store, [GROUP]), now: fixed });
    expect(r.cases.filter((x) => x.seed_findings.includes(posture.finding_id))).toEqual([]);
    const c = r.cases.find((x) => x.seed_findings.includes(path.finding_id));
    const asked = c?.queries.filter((q) => q.outcome === "ok").map((q) => q.ast.op) ?? [];
    expect(asked).toEqual(expect.arrayContaining(["entity", "findings", "coverage"]));
    expect(c?.row_visits).toBeGreaterThan(0);
  });

  it("asks reach to the jewels, refused FQ_GRAPH_UNAVAILABLE at no row cost until the graph lands", () => {
    const reach = phaseA().cases[0]?.queries.filter((q) => q.ast.op === "reach") ?? [];
    expect(reach.length).toBeGreaterThan(0);
    for (const q of reach) {
      expect(q.outcome).toBe("FQ_GRAPH_UNAVAILABLE");
      expect(q.row_visits).toBe(0);
    }
  });

  it("confirms the mint across seed pairs as a code statement that cites records the store holds", () => {
    const c = phaseA().cases.find((x) => x.seed_findings.includes(F1.finding_id));
    const minted = c?.statements.find((s) => s.claim.t === "minted");
    expect(minted).toMatchObject({
      claim: { t: "minted", parent: MINT.tid, child: USE.tid },
      status: "confirmed",
      proposed_by: "code",
    });
    expect(minted?.cites.map((x) => x.ref)).toEqual([MINT.tid, USE.tid]);
    for (const s of c?.statements ?? []) {
      expect(s.status).toBe("confirmed");
      for (const cite of s.cites) expect(STORE.events.has(cite.ref) || STORE.evidence.has(cite.ref)).toBe(true);
    }
  });

  it("checks no claim outside its case closure, and records every claim it checked", () => {
    for (const c of phaseA().cases) {
      expect(c.claims.length).toBeGreaterThan(0);
      for (const x of c.claims) {
        expect(x.by).toBe("playbook");
        expect(x.reason).not.toBe("UNKNOWN_REF");
        expect(x.reason).not.toBe("CLAIM_SCHEMA");
      }
    }
  });

  it("decides activity on every lineage key: seen_active and quiet_interval, never as statements", () => {
    const c = phaseA().cases[0];
    const kinds = new Set(c?.claims.map((x) => x.claim.t));
    expect(kinds.has("seen_active")).toBe(true);
    expect(kinds.has("quiet_interval")).toBe(true);
    for (const s of c?.statements ?? []) expect(["seen_active", "quiet_interval"]).not.toContain(s.claim.t);
    for (const x of c?.claims ?? []) {
      const refs = isCode(x.claim) ? codeClaimRefs(x.claim) : claimRefs(x.claim);
      expect(refs.length).toBeGreaterThan(0);
    }
  });
});

describe("the store it reads (W05)", () => {
  it("binds the store hash, and that hash does not move with the order of history and coverage arrays", () => {
    const base = input();
    const shuffled = buildEvidenceStore(
      input({
        events: [...EVENTS].reverse(),
        findings: [...FINDINGS].reverse(),
        history: { baseline: [], resolved: [...base.history.resolved].reverse() },
        coverage: {
          ...base.coverage,
          receipts: [...base.coverage.receipts].reverse(),
          regions_by_account: { [ACCOUNT]: ["eu-west-1", "us-east-1"] },
        },
      }),
    );
    expect(shuffled.store_sha256).toBe(STORE.store_sha256);
    expect(phaseA().store_sha256).toBe(STORE.store_sha256);
    // The same store in any input order gives the identical investigation.
    expect(JSON.stringify(phaseA({}, shuffled))).toBe(JSON.stringify(phaseA()));
  });
});

describe("the budget", () => {
  it("bounds each case at its query cap and says so", () => {
    const r = phaseA({ limits: { queries_per_case: 3 } });
    for (const c of r.cases) {
      expect(c.queries.length).toBeLessThanOrEqual(3);
      expect(c.stopped).toBe("case_queries");
    }
    expect(r.cases_investigated).toBe(2);
  });

  it("bounds each case's rows", () => {
    const r = phaseA({ limits: { rows_per_case: 1 } });
    for (const c of r.cases) expect(c.stopped).toBe("case_rows");
  });

  it("ends at the run's row visits: the rest are named not investigated, and INTEL_CASES_SKIPPED is raised", () => {
    const r = phaseA({ limits: { row_visits: 2 } });
    expect(r.stopped).toBe("rows");
    expect(r.row_visits).toBeLessThanOrEqual(2);
    expect(r.cases_investigated).toBe(1);
    expect(r.cases_skipped).toHaveLength(1);
    expect(r.cases[0]?.queries.at(-1)?.outcome).toBe("FQ_BUDGET");
    expect(phaseASignals(r, ACCOUNT)).toEqual([
      { code: "INTEL_CASES_SKIPPED", account: ACCOUNT, facts: { cases_skipped: 1 } },
    ]);
  });

  it("ends at its wall: a clock past 180 s stops phase A and names what is left", () => {
    let t = 0;
    const r = phaseA({
      now: () => {
        t += 100_000;
        return t;
      },
    });
    expect(r.stopped).toBe("wall");
    expect(r.cases_investigated + r.cases_skipped.length).toBe(2);
    expect(r.cases_skipped.length).toBeGreaterThan(0);
  });

  it("never runs past the wall the step has left", () => {
    let t = 0;
    const r = phaseA({ wall_ms: 1, now: () => t++ });
    expect(r.stopped).toBe("wall");
  });

  it("ends at the run's checks", () => {
    const r = phaseA({ limits: { checks_per_run: 2 } });
    expect(r.checks).toBe(2);
    expect(r.stopped).toBe("checks");
    expect(r.cases_skipped).toHaveLength(1);
  });

  it("bounds each claim type per case", () => {
    for (const c of phaseA({ limits: { claims_per_type: 1 } }).cases) {
      const n = new Map<string, number>();
      for (const x of c.claims) n.set(x.claim.t, (n.get(x.claim.t) ?? 0) + 1);
      for (const v of n.values()) expect(v).toBe(1);
    }
  });

  it("cases past the 200 bound stay named first in cases_skipped", () => {
    const seeds = buildCaseSeeds(STORE, [GROUP]);
    const r = runPhaseA({ store: STORE, seeds: { ...seeds, skipped: ["f".repeat(64)] }, now: fixed });
    expect(r.cases_considered).toBe(3);
    expect(r.cases_skipped).toEqual(["f".repeat(64)]);
  });
});

describe("CHECKER_DEFECT", () => {
  it("is high, kept by late meta beside INTEL_CASES_SKIPPED, and declared", () => {
    expect(INTEL_CODES.CHECKER_DEFECT.band).toEqual(["high", "high"]);
    expect(LATE_META_CODES.has("CHECKER_DEFECT")).toBe(true);
    expect(LATE_META_CODES.has("INTEL_CASES_SKIPPED")).toBe(true);
    expect(INTEL.self_codes.find((c) => c.code === "CHECKER_DEFECT")).toMatchObject({
      band: "high",
      oracleSafe: false,
    });
  });

  it("is raised once with the count of defects, beside INTEL_CASES_SKIPPED", () => {
    expect(phaseASignals({ cases_skipped: [], defects: 0 }, ACCOUNT)).toEqual([]);
    expect(phaseASignals({ cases_skipped: ["f".repeat(64)], defects: 2 }, ACCOUNT)).toEqual([
      { code: "INTEL_CASES_SKIPPED", account: ACCOUNT, facts: { cases_skipped: 1 } },
      { code: "CHECKER_DEFECT", account: ACCOUNT, facts: { defects: 2 } },
    ]);
  });
});

describe("the investigate step (phase A)", () => {
  it("runs after the rules step's seal and before late meta, against phase_a_rows", () => {
    const at = STEP_NAMES.indexOf("investigate");
    expect(STEP_NAMES[at - 1]).toBe("rules");
    expect(STEP_NAMES[at + 1]).toBe("late_meta");
    expect(STEP_WALL_MS.investigate).toBe(PHASE_A_LIMITS.wall_ms);
    expect(STEP_REGISTRY.find((e) => e.name === "investigate")?.budgets).toEqual(["phase_a_rows"]);
    expect(INTEL.steps.find((s) => s.name === "investigate")?.budgets).toEqual(["phase_a_rows"]);
  });

  it("records phase A as a child span of the step with its row and wall budgets", () => {
    const r = phaseA();
    const span = Span.parse(
      phaseASpan(r, { span_id: "0123456789abcdef", parent: "fedcba9876543210", start_ms: 10, wall_ms: 180_000 }),
    );
    expect(span).toMatchObject({
      kind: "phase",
      name: "investigate.phase_a",
      parent: "fedcba9876543210",
      status: "ok",
      attrs: { row_visits: r.row_visits, ops_used: r.row_visits, ops_limit: 4_000_000 },
    });
    expect(
      phaseASpan({ ...r, stopped: "rows" }, { span_id: "0123456789abcdef", parent: null, start_ms: 0 }).status,
    ).toBe("breached");
    expect(phaseATelemetry(r)).toEqual({ cases: 2, skipped: 0, row_visits: r.row_visits, wall_ms: r.wall_ms });
    expect(phaseAOps(r)).toEqual([{ budget: "phase_a_rows", used: r.row_visits, limit: 4_000_000 }]);
  });
});
