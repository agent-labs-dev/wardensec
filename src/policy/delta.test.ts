import { describe, expect, it } from "vitest";
import { calibrateAll } from "../calibrate/severity.js";
import { finding, suppression } from "../model/__fixtures__/samples.js";
import { Allowlists, type Finding } from "../model/index.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import {
  accountRoot,
  EXTERNAL_ACCOUNT,
  knownExternalPolicy,
  orgRecords,
  roleRecord,
} from "../rules/__fixtures__/V-009.js";
import { BY_DESIGN_REVIEWED, dormantByDesignEstate, v041Input } from "../rules/__fixtures__/V-041.js";
import { V009 } from "../rules/core/V-009.js";
import { dormantUseState, V041 } from "../rules/core/V-041.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { floorClearances, floorDemotions, type PolicySnapshot, policyDelta, type UseAlertView } from "./delta.js";

const H = (c: string): string => c.repeat(64);

function snap(overrides: Partial<PolicySnapshot> = {}): PolicySnapshot {
  return {
    hashes: { config_hash: H("a"), suppressions_hash: H("b"), allowlists_hash: H("c") },
    suppressions: [],
    allowlists: Allowlists.parse({}),
    ...overrides,
  };
}

const critical: Finding = {
  ...finding(),
  severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
};

const BREAK_GLASS = {
  arn: "arn:aws:iam::123456789012:role/break-glass",
  kind: "break_glass",
  owner: "security",
  reason: "emergency admin, used only under the incident runbook",
  reviewed: "2026-09-12",
  expires: "2026-12-10",
} as const;

const listed = (): PolicySnapshot => snap({ allowlists: Allowlists.parse({ dormant_by_design: [BREAK_GLASS] }) });

// A V-041 finding as the rule leaves it under a live dormant_by_design entry: the entry took one step off the floor, and
// the finding says which floor it would have had.
function kept(floor: "medium" | "high", without: "high" | "critical"): Finding {
  return {
    ...finding(),
    rule_id: "V-041",
    facts: { check: "role_idle", dormant_by_design: true, floor_without_allowlist: without },
    severity: { floor, ceiling: "critical", assigned: floor, reasons: [] },
  };
}

describe("I10 policy delta", () => {
  it("has nothing to say on the first run", () => {
    const r = policyDelta(snap(), null, [critical]);
    expect(r.lines).toEqual([]);
    expect(r.summary.demotes_critical).toBe(false);
  });

  it("renders a policy line for every hash or list change", () => {
    const current = snap({
      hashes: { config_hash: H("9"), suppressions_hash: H("b"), allowlists_hash: H("d") },
      allowlists: Allowlists.parse({
        known_external_accounts: [{ id: "210987654321", reason: "vendor", expires: "2026-12-01" }],
        cdn_provider: "cloudflare",
      }),
    });
    const r = policyDelta(current, snap(), []);
    expect(r.lines).toEqual([
      "config changed",
      "+1 known_external_accounts",
      "~1 cdn_provider",
      "suppressions unchanged",
    ]);
    expect(r.summary).toMatchObject({ config_changed: true, allowlists: { added: 1, removed: 0, changed: 1 } });
  });

  it("counts suppression adds, removals and edits by id", () => {
    const base = { ...suppression(), fingerprint: H("e") };
    const edited = { ...base, note: "changed note" };
    const other = { ...base, id: "S-0013", fingerprint: H("f") };
    const r = policyDelta(
      snap({ suppressions: [edited, other] }),
      snap({ suppressions: [base, { ...base, id: "S-0099" }] }),
      [],
    );
    expect(r.summary.suppressions).toEqual({ added: 1, removed: 1, changed: 1 });
    expect(r.lines).toContain("suppressions +1/-1/~1");
  });

  it("flags a new suppression that binds a current CRITICAL (POLICY_DEMOTES_CRITICAL)", () => {
    const demoting = { ...suppression(), fingerprint: critical.fingerprint, rule_id: critical.rule_id };
    const r = policyDelta(snap({ suppressions: [demoting] }), snap(), [critical]);
    expect(r.summary.demotes_critical).toBe(true);
    expect(r.demoting.suppressions).toEqual([demoting.id]);
    const unchanged = policyDelta(snap({ suppressions: [demoting] }), snap({ suppressions: [demoting] }), [critical]);
    expect(unchanged.summary.demotes_critical).toBe(false);
  });

  it("flags a deployer edit that lowered what would have been CRITICAL", () => {
    const lowered: Finding = {
      ...finding(),
      severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: ["freshness", "deployer:-1"] },
    };
    const current = snap({ allowlists: Allowlists.parse({ deployer_principals: ["arn:aws:iam::*:role/iac-deploy"] }) });
    expect(policyDelta(current, snap(), [lowered]).demoting.allowlist_keys).toEqual(["deployer_principals"]);
    expect(policyDelta(current, current, [lowered]).summary.demotes_critical).toBe(false);
  });
});

describe("I10 and the allowlists that lower a floor inside a rule", () => {
  it("prints dormant_by_design entries by ARN: added, renewed and removed", () => {
    expect(policyDelta(listed(), snap(), []).lines).toEqual(["+1 dormant_by_design", "suppressions unchanged"]);
    const renewed = snap({
      allowlists: Allowlists.parse({
        dormant_by_design: [{ ...BREAK_GLASS, reviewed: "2026-11-01", expires: "2027-01-30" }],
      }),
    });
    expect(policyDelta(renewed, listed(), []).lines).toEqual(["~1 dormant_by_design", "suppressions unchanged"]);
    expect(policyDelta(snap(), listed(), []).lines).toEqual(["-1 dormant_by_design", "suppressions unchanged"]);
  });

  it("flags a dormant_by_design entry that lowered a CRITICAL floor, and nothing it lowered short of one", () => {
    // An admin role nobody used in the management account: the entry holds it at HIGH, CRITICAL without it.
    const r = policyDelta(listed(), snap(), [kept("high", "critical")]);
    expect(r.summary.demotes_critical).toBe(true);
    expect(r.demoting.allowlist_keys).toEqual(["dormant_by_design"]);
    // A standing entry is no edit.
    expect(policyDelta(listed(), listed(), [kept("high", "critical")]).summary.demotes_critical).toBe(false);
    // The same role in a member account: MEDIUM with the entry, HIGH without it. Lowered, never from CRITICAL.
    expect(policyDelta(listed(), snap(), [kept("medium", "high")]).summary.demotes_critical).toBe(false);
    // A modifier would have carried it there: HIGH with the entry and freshness, CRITICAL from the floor it lowered.
    const fresh: Finding = {
      ...kept("medium", "high"),
      severity: { floor: "medium", ceiling: "critical", assigned: "high", reasons: ["freshness"] },
    };
    expect(policyDelta(listed(), snap(), [fresh]).demoting.allowlist_keys).toEqual(["dormant_by_design"]);
  });

  it("reads a git edit from the allowlists hash, because a run's baseline carries no entries", () => {
    // As src/run/analyse.ts builds the baseline: its manifest's hashes, today's entries on both sides.
    const baseline = { ...listed(), hashes: { ...listed().hashes, allowlists_hash: H("0") } };
    const r = policyDelta(listed(), baseline, [kept("high", "critical")]);
    expect(r.lines).toEqual(["suppressions unchanged"]);
    expect(r.summary.demotes_critical).toBe(true);
    expect(r.demoting.allowlist_keys).toEqual(["dormant_by_design"]);
  });

  it("sees V-009's known_external_accounts lowering a CRITICAL floor, which calibration never carried", () => {
    const evidence = [...orgRecords(), roleRecord("vendor", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }])];
    const detect = (policy?: RuleCtxInput["policy"]): Finding[] => {
      const ctx = buildRuleCtx(
        RuleCtxInput.parse(baseInput({ evidence, ...(policy === undefined ? {} : { policy }) })),
      );
      return calibrateAll(runEngine([V009], ctx, "detect").findings, new Map(), ["core"]).findings;
    };
    const known = detect(knownExternalPolicy()).find((f) => f.facts.known_external === true) as Finding;
    // An unconditioned trust: the entry floors it at HIGH, and the external-principal modifier still assigns CRITICAL
    // today. Nothing but the stated floor shows what the entry took away.
    expect(known.facts).toMatchObject({ check: "third_party_no_external_id", floor_without_allowlist: "critical" });
    expect(known.severity).toMatchObject({ floor: "high", assigned: "critical" });
    const edited = snap({ allowlists: Allowlists.parse(knownExternalPolicy()?.allowlists) });
    const r = policyDelta(edited, snap(), [known]);
    expect(r.summary.demotes_critical).toBe(true);
    expect(r.demoting.allowlist_keys).toEqual(["known_external_accounts"]);
    // Unlisted, the same trust states no floor to recover, and the edit demotes nothing.
    const unknown = detect().find((f) => f.facts.check === "third_party_no_external_id") as Finding;
    expect(unknown.facts.floor_without_allowlist).toBeUndefined();
    expect(policyDelta(edited, snap(), [unknown]).summary.demotes_critical).toBe(false);
  });

  it("names the list by the marker the rule sets, and every floor-lowering list when a rule sets none", () => {
    expect(floorDemotions([kept("high", "critical")])).toEqual(["dormant_by_design"]);
    const unmarked: Finding = { ...kept("high", "critical"), facts: { floor_without_allowlist: "critical" } };
    expect(floorDemotions([unmarked])).toEqual([
      "known_external_accounts",
      "dormant_by_design",
      "cluster_admins",
      "intentionally_public_buckets",
    ]);
    // V-012's marker names its own list.
    const admin: Finding = {
      ...kept("medium", "critical"),
      rule_id: "V-012",
      facts: { facet: "access_entry", cluster_admin: true, floor_without_allowlist: "critical" },
    };
    expect(floorDemotions([admin])).toEqual(["cluster_admins"]);
    // V-015's marker names the bucket list.
    const bucket: Finding = {
      ...kept("high", "critical"),
      rule_id: "V-015",
      facts: { check: "public_read", intentionally_public: true, floor_without_allowlist: "critical" },
    };
    expect(floorDemotions([bucket])).toEqual(["intentionally_public_buckets"]);
    const unreadable: Finding = { ...kept("high", "critical"), facts: { floor_without_allowlist: "severe" } };
    expect(floorDemotions([unreadable])).toEqual([]);
  });

  it("counts a use alert an edit ended: a CRITICAL on the baseline board that this run no longer emits", () => {
    const alert: Finding = {
      ...finding(),
      rule_id: "V-041",
      state: "PERSISTING",
      facts: { check: "dormant_by_design_used", dormant_by_design: true, freshness_sensitive: true },
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
    };
    const anchor = alert.evidence[0]?.ref ?? "";
    // The rule decided this run and the identity is still here, with a use still inside the window.
    const saw = (o: Partial<UseAlertView> = {}): UseAlertView => ({
      ran: true,
      alertable: new Set([anchor]),
      withheld: new Set(),
      declared: new Set([anchor]),
      ...o,
    });
    const renewed = snap({
      allowlists: Allowlists.parse({
        dormant_by_design: [{ ...BREAK_GLASS, reviewed: "2026-11-01", expires: "2027-01-30" }],
      }),
    });
    expect(floorClearances([alert], [], saw())).toEqual(["dormant_by_design"]);
    const r = policyDelta(renewed, listed(), [], [alert], saw());
    expect(r.summary.demotes_critical).toBe(true);
    expect(r.demoting.allowlist_keys).toEqual(["dormant_by_design"]);
    // Dropping the entry ends it as surely as renewing it.
    expect(policyDelta(snap(), listed(), [], [alert], saw()).demoting.allowlist_keys).toEqual(["dormant_by_design"]);
    // Still emitted, or no edit at all: policy ended nothing.
    expect(policyDelta(renewed, listed(), [alert], [alert], saw()).summary.demotes_critical).toBe(false);
    expect(policyDelta(listed(), listed(), [], [alert], saw()).summary.demotes_critical).toBe(false);
    // A resolved alert, or one short of CRITICAL, was not the edit's to end.
    expect(floorClearances([{ ...alert, state: "RESOLVED" }], [], saw())).toEqual([]);
    expect(floorClearances([{ ...alert, severity: { ...alert.severity, assigned: "high" } }], [], saw())).toEqual([]);
  });

  it("ends nothing without the identity's own use: an alert stops for reasons no edit caused", () => {
    const alert: Finding = {
      ...finding(),
      rule_id: "V-041",
      state: "PERSISTING",
      facts: { check: "dormant_by_design_used", dormant_by_design: true, freshness_sensitive: true },
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
    };
    const anchor = alert.evidence[0]?.ref ?? "";
    const none = (o: Partial<UseAlertView> = {}): UseAlertView => ({
      ran: true,
      alertable: new Set(),
      withheld: new Set(),
      declared: new Set([anchor]),
      ...o,
    });
    // The use aged past the window, or the identity was deleted: it is not in `alertable`.
    expect(floorClearances([alert], [], none())).toEqual([]);
    // The rule was skipped or threw: it decided nothing, so it ended nothing.
    expect(
      floorClearances([alert], [], {
        ran: false,
        alertable: new Set([anchor]),
        withheld: new Set(),
        declared: new Set([anchor]),
      }),
    ).toEqual([]);
    // A day GAAD did not answer leaves no readable use either.
    expect(policyDelta(snap(), listed(), [], [alert], none()).summary.demotes_critical).toBe(false);
    // An entry dropped between two runs leaves no entry to read: the board's own marker says the identity was declared,
    // and its use is still here.
    const lowered: Finding = {
      ...finding(),
      rule_id: "V-041",
      state: "PERSISTING",
      facts: { check: "role_idle", dormant_by_design: true, floor_without_allowlist: "high" },
      severity: { floor: "medium", ceiling: "critical", assigned: "medium", reasons: [] },
    };
    const stillHere = {
      ran: true,
      alertable: new Set([anchor]),
      withheld: new Set<string>(),
      declared: new Set<string>(),
    };
    expect(floorClearances([lowered], [], stillHere)).toEqual(["dormant_by_design"]);
    // The entry is still on the list, lapsed or live: nothing was dropped.
    expect(floorClearances([lowered], [], { ...stillHere, declared: new Set([anchor]) })).toEqual([]);
    // The identity is gone, or its use aged out: the drop ended no alert that could still stand.
    expect(floorClearances([lowered], [], none())).toEqual([]);
    // A use withheld by a live entry needs the board too. With a finding that entry marked, open at the baseline run
    // and gone now, the entry is what ended it; with nothing of that identity on the board there is no per-run event —
    // a reviewed entry withholds an older use every run it stands.
    const withheld = none({ withheld: new Set([anchor]) });
    expect(floorClearances([lowered], [], withheld)).toEqual(["dormant_by_design"]);
    expect(floorClearances([], [], withheld)).toEqual([]);
    expect(floorClearances([lowered], [lowered], withheld)).toEqual([]);
  });

  // The shape the production delta actually takes: run/analyse.ts builds the baseline from the manifest's three hashes
  // with today's entries on both sides, so every per-key listDelta is 0 and `allowlists_hash` is the only signal — and
  // it moves on any edit to the allowlists, whatever key that edit touched. A steady-state declared identity
  // whose use a live review predates must therefore contribute nothing, or one unrelated edit raises a CRITICAL
  // POLICY_DEMOTES_CRITICAL with no CRITICAL in the run and nothing on the board.
  it("reads a withheld use against an empty board as no demotion, whatever moved the allowlists hash", () => {
    const unrelated = snap({ hashes: { config_hash: H("a"), suppressions_hash: H("b"), allowlists_hash: H("d") } });
    const use: UseAlertView = {
      ran: true,
      alertable: new Set([finding().evidence[0]?.ref ?? ""]),
      withheld: new Set([finding().evidence[0]?.ref ?? ""]),
      declared: new Set([finding().evidence[0]?.ref ?? ""]),
    };
    const r = policyDelta(listed(), { ...unrelated, allowlists: listed().allowlists }, [], [], use);
    expect(r.summary.demotes_critical).toBe(false);
    expect(r.demoting.allowlist_keys).toEqual([]);
  });

  it("sees V-041's break-glass alert cleared by moving the review past the use", () => {
    const run = (reviewed: string): { findings: Finding[]; use: UseAlertView } => {
      const estate = dormantByDesignEstate();
      const entries = (estate.policy?.dormant_by_design_h ?? []).map((e) => ({ ...e, reviewed }));
      const ctx = buildRuleCtx(RuleCtxInput.parse(v041Input({ ...estate, policy: { dormant_by_design_h: entries } })));
      const out = runEngine([V041], ctx, "detect");
      return { findings: calibrateAll(out.findings, new Map(), ["core"]).findings, use: dormantUseState(ctx) };
    };
    const before = run(BY_DESIGN_REVIEWED);
    const alerts = before.findings.filter((f) => f.facts.check === "dormant_by_design_used");
    expect(alerts.map((f) => f.severity.assigned)).toEqual(["critical"]);
    const after = run("2026-09-07");
    expect(after.findings.some((f) => f.facts.check === "dormant_by_design_used")).toBe(false);
    // The identity is still here with the same use: the review moving past it is what ended the alert.
    expect(after.use.ran).toBe(true);
    expect(after.use.withheld.size).toBe(1);
    const board = alerts.map((f) => ({ ...f, state: "PERSISTING" as const }));
    // As src/run/analyse.ts builds the baseline: its manifest's hashes, today's entries on both sides.
    const moved = { ...listed(), hashes: { ...listed().hashes, allowlists_hash: H("0") } };
    const r = policyDelta(listed(), moved, after.findings, board, after.use);
    expect(r.summary.demotes_critical).toBe(true);
    expect(r.demoting.allowlist_keys).toEqual(["dormant_by_design"]);
    expect(policyDelta(listed(), listed(), after.findings, board, after.use).summary.demotes_critical).toBe(false);
    // The day the entry still stands behind the use, nothing is withheld and nothing was ended.
    expect(before.use.withheld.size).toBe(0);
    expect(policyDelta(listed(), moved, before.findings, board, before.use).summary.demotes_critical).toBe(false);
  });

  // The list a demotion counts against is read from the finding.
  it("reads a floor demotion from the finding the standing entry lowered", () => {
    const demoted = kept("medium", "critical");
    expect(floorDemotions([demoted])).toEqual(["dormant_by_design"]);
    expect(floorDemotions([{ ...demoted, facts: { ...demoted.facts, floor_without_allowlist: "high" } }])).toEqual([]);
  });

  it("counts a cleared use alert and a dropped entry as clearances", () => {
    const alert: Finding = {
      ...finding(),
      rule_id: "V-041",
      state: "PERSISTING",
      facts: { check: "dormant_by_design_used", dormant_by_design: true, freshness_sensitive: true },
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
    };
    const anchor = alert.evidence[0]?.ref ?? "";
    const use = (o: Partial<UseAlertView> = {}): UseAlertView => ({
      ran: true,
      alertable: new Set([anchor]),
      withheld: new Set(),
      declared: new Set([anchor]),
      ...o,
    });
    // The alert ended while the identity's use is still in view, so an edit cleared it.
    expect(floorClearances([alert], [], use())).toEqual(["dormant_by_design"]);
    // A dropped entry: the identity is not declared at all.
    const dropped = use({ declared: new Set() });
    const lowered: Finding = {
      ...finding(),
      rule_id: "V-041",
      state: "PERSISTING",
      facts: { check: "role_idle", dormant_by_design: true, floor_without_allowlist: "high" },
      severity: { floor: "medium", ceiling: "critical", assigned: "medium", reasons: [] },
    };
    expect(floorClearances([lowered], [], dropped)).toEqual(["dormant_by_design"]);
  });
});
