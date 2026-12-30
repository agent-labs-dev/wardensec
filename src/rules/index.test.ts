import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { diffEvidence } from "../diff/evidence.js";
import { computeLifecycle } from "../diff/lifecycle.js";
import {
  Allowlists,
  type Finding,
  Finding as FindingSchema,
  findingIdFor,
  fingerprintFor,
  Suppression,
} from "../model/index.js";
import { RulepackVersion } from "../model/manifest.js";
import { materialAhashOf } from "../policy/bind.js";
import { bootstrapBaseline, watchingSinceOf } from "../state/manifest.js";
import {
  ACCOUNT,
  baseInput,
  findingFrom,
  event as laneEvent,
  NOW,
  plannedReceipts,
  v001Estate,
} from "./__fixtures__/estate.js";
import { PHASE1_RULE_IDS } from "./catalog.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { entry as customEntry } from "./custom/__fixtures__/ctx.js";
import { NOW as CUSTOM_NOW, instance, keyed, rule } from "./custom/__fixtures__/estate.js";
import { FIELD_TABLE, fieldsSha256 } from "./custom/fields.js";
import { loadRuleFixture } from "./fixtures.js";
import {
  type DetectionInput,
  FIRST_RULEPACK,
  packAtOrBefore,
  RULEPACK_VERSION,
  RULES,
  RULES_FIRST_PACK,
  registryViolations,
  rulesForPacks,
  rulesShippedBy,
  runDetection,
  V001,
  V025,
} from "./index.js";
import { V013A } from "./posture/V-013a.js";
import type { Rule } from "./types.js";

// The phase-1 set, in id order.
const PHASE1_IDS = [...PHASE1_RULE_IDS].sort();
// The phase-2 core rules built since (group Q), and the core set they make with phase 1.
const PHASE2_BUILT = [
  "V-006",
  "V-011",
  "V-013",
  "V-014",
  "V-015",
  "V-016",
  "V-017",
  "V-018",
  "V-019",
  "V-021",
  "V-023",
  "V-024",
  "V-026",
  "V-027",
  "V-028",
  "V-029",
  "V-030",
  "V-031",
  "V-032",
  "V-033",
  "V-034",
  "V-035",
  "V-040",
  "V-043",
  "V-044",
  "V-045",
  "V-046",
  "V-047",
  "V-048",
  "V-049",
  "V-050",
  "V-051",
  "V-052",
  "V-100",
];
const CORE_IDS = [...PHASE1_IDS, ...PHASE2_BUILT].sort();

// The pipeline tests run the V-001 estate through V-001 and the meta rule only: the shared estate is one
// workload finding plus healthy receipts, not a full organisation (see "the full registry" below).
function detect(
  overrides: Parameters<typeof baseInput>[0] = {},
  extra: Partial<Parameters<typeof runDetection>[0]> = {},
) {
  return runDetection({
    ctx: RuleCtxInput.parse(baseInput({ receipts: plannedReceipts(), ...v001Estate(), ...overrides })),
    rules: [V001, V025],
    ...extra,
  });
}

// The estate's cited records, as the console's draft reads them from the bundle (I8 binds to their cited values).
const records = buildRuleCtx(RuleCtxInput.parse(baseInput(v001Estate()))).snapshot;

// A signed kernel suppression of `f`, as policy/effective.ts `kernelExceptions` hands it to the engine.
function signedSuppression(f: Finding, id = "K-1"): Suppression {
  return Suppression.parse({
    id,
    rule_id: f.rule_id,
    fingerprint: f.fingerprint,
    ahash_at_suppression: materialAhashOf(f, records),
    reason: "accepted_risk",
    note: "Signed in the ledger",
    owner: "k_01HZX3J8K9M2N4P6Q8R0S1T2V1",
    created: NOW,
    expires: new Date(Date.parse(NOW) + 30 * 86_400_000).toISOString(),
    max_severity: f.severity.assigned,
  });
}

function v001(out: ReturnType<typeof runDetection>): Finding {
  return out.findings.find((f) => f.rule_id === "V-001") as Finding;
}

function followUp(rule: Rule, baseline: Finding[], fixture: RuleCtxInput) {
  const ctx = RuleCtxInput.parse({
    ...fixture,
    clock: { now: "2026-09-09T06:00:00Z" },
    history: { baseline, resolved: [] },
  });
  return runDetection({
    ctx,
    rules: [rule],
    lifecycle: (current, view, observation) =>
      computeLifecycle({
        now: view.clock.now,
        current,
        baseline,
        receipts: ctx.receipts,
        diff: diffEvidence({ current: ctx.evidence, baseline: [], receipts: ctx.receipts }),
        needsOf: () => rule.needs,
        ...observation,
      }).findings,
  });
}

describe("previous findings need a successful observation before closure", () => {
  it("can resolve a carried row after a compatible rule revision", () => {
    const input = loadRuleFixture(V013A.fixtures.positive[2] as string).input;
    const prior = runDetection({ ctx: input, rules: [V013A] }).findings;
    const revised = { ...V013A, version: "1.99" };
    const held = followUp(
      {
        ...revised,
        evaluate() {
          throw new Error("not read");
        },
      },
      prior,
      input,
    );
    expect(held.feedback.rejected).toEqual([]);
    expect(held.findings.map((f) => f.state)).toEqual(prior.map(() => "UNOBSERVED"));
    const clean = followUp(revised, held.findings, { ...input, evidence: [] });
    expect(clean.feedback.rejected).toEqual([]);
    expect(clean.findings.map((f) => f.state)).toEqual(prior.map(() => "RESOLVED"));
  });

  it.each(["throw", "reject"])("holds a failed evaluation through recovery (%s)", (fault) => {
    const input = loadRuleFixture(V013A.fixtures.positive[2] as string).input;
    const prior = runDetection({ ctx: input, rules: [V013A] }).findings;
    expect(prior.length).toBeGreaterThan(0);
    const failed = followUp(
      {
        ...V013A,
        evaluate() {
          if (fault === "throw") throw new Error("unavailable");
          return prior.map((f) => ({ ...f, title: "" }));
        },
      },
      prior,
      input,
    );
    expect(failed.engine.errors.length + failed.engine.rejected.length).toBeGreaterThan(0);
    expect(failed.findings.map((f) => [f.state, f.last_seen])).toEqual(prior.map((f) => ["UNOBSERVED", f.last_seen]));
    const recovered = followUp(V013A, failed.findings, input);
    expect(recovered.findings.some((f) => f.state === "RESOLVED" || f.state === "UNOBSERVED")).toBe(false);
    const clean = followUp(V013A, recovered.findings, { ...input, evidence: [] });
    expect(clean.findings.filter((f) => f.state === "RESOLVED")).toHaveLength(prior.length);
  });

  it("resolves only the software check whose own source was complete", () => {
    const rule = RULES.find((r) => r.id === "V-046") as Rule;
    const input = loadRuleFixture(rule.fixtures.positive[0] as string).input;
    const clean = loadRuleFixture(rule.fixtures.negative[0] as string).input;
    if (!clean.vulns) throw new Error("missing inventory");
    const prior = runDetection({ ctx: input, rules: [rule] }).findings;
    const cells = clean.vulns.cells.map((c) => (c.cell === "vuln.ssm" ? { ...c, status: "DENIED" as const } : c));
    const next = followUp(rule, prior, { ...clean, vulns: { ...clean.vulns, cells } });
    expect(next.findings.map((f) => [f.facts.check, f.state])).toEqual([
      ["PACKAGE_VULNERABLE", "UNOBSERVED"],
      ["PLATFORM_VULNERABLE", "RESOLVED"],
    ]);
  });

  it.each(RULES.filter((r) => /^V-0(4[6-9]|50)$/.test(r.id)))("requires complete inventory for $id", (rule) => {
    const input = loadRuleFixture(rule.fixtures.positive[0] as string).input;
    const clean = loadRuleFixture(rule.fixtures.negative[0] as string).input;
    const prior = runDetection({ ctx: input, rules: [rule] }).findings;
    expect(prior.length).toBeGreaterThan(0);
    for (const status of ["PARTIAL", "MISSING", "OK"] as const) {
      if (!clean.vulns) throw new Error("missing inventory");
      const cells = status === "MISSING" ? [] : clean.vulns.cells.map((c) => ({ ...c, status }));
      const next = followUp(rule, prior, { ...clean, vulns: { ...clean.vulns, cells } });
      expect(next.feedback.rejected).toEqual([]);
      expect(
        next.findings.map((f) => f.state),
        status,
      ).toEqual(prior.map(() => (status === "OK" ? "RESOLVED" : "UNOBSERVED")));
    }
  });
});

describe("registry", () => {
  it("holds every phase-1 rule in id order, each satisfying the rule contract, with unique ids", () => {
    // The registry holds the core set in id order plus the pack rules that exist (V-020 and V-020a, the cognito pack; V-036, the crypto-signing pack; V-037, the edge pack).
    expect(RULES.map((r) => r.id)).toEqual(
      [...CORE_IDS, "V-005", "V-007", "V-020", "V-020a", "V-036", "V-037", "V-038"].sort((a, b) =>
        a < b ? -1 : a > b ? 1 : 0,
      ),
    );
    expect(registryViolations()).toEqual([]);
    expect(registryViolations([RULES[0] as Rule, RULES[0] as Rule])).toContain("V-001: duplicate id");
  });

  it("enables core always and pack rules only when listed", () => {
    const packRule = { ...(RULES[0] as Rule), id: "V-098" as const, pack: "crypto-signing" as const };
    expect(rulesForPacks(["core"], [...RULES, packRule]).map((r) => r.id)).toEqual(CORE_IDS);
    expect(rulesForPacks(["core", "crypto-signing"], [...RULES, packRule]).map((r) => r.id)).toContain("V-098");
  });
});

describe("runDetection", () => {
  it("runs rules, calibrates, and leaves a healthy estate with one CRITICAL and no coverage line", () => {
    const out = detect();
    expect(out.findings.map((f) => f.rule_id)).toEqual(["V-001"]);
    expect(v001(out).severity.assigned).toBe("critical");
    expect(out.engine.errors).toEqual([]);
    expect(out.allowlists.considered).toBe(1);
  });

  it("the full registry on the shared estate adds only a RULE_ERROR: an OK orgs receipt with no organization record is a producer defect, never a clean perimeter (V-011a)", () => {
    const out = detect({}, { rules: RULES });
    expect(out.findings.map((f) => f.rule_id)).toEqual(["V-001", "V-025"]);
    expect(out.engine.errors).toEqual([{ rule_id: "V-011a", error: "OrganizationRecordMissing" }]);
    expect(findingFrom(out.findings, "RULE_ERROR")).toMatchObject({
      severity: { assigned: "high" },
      facts: { subject: "V-011a", error: "OrganizationRecordMissing" },
    });
    // The detect phase runs first and the meta rule after it, whatever their ids.
    const core = RULES.filter((r) => r.pack === "core");
    const byPhase = [...core.filter((r) => !r.mode.includes("meta")), ...core.filter((r) => r.mode.includes("meta"))];
    // V-045 (fix): the shared estate builds no ember match set, so every V-045 check is skipped UNOBSERVED,
    // never evaluated clean.
    // V-033, V-028 and V-040 are evaluated since: the shared estate carries the receipts of
    // the CodeBuild, Identity Center, Secrets Manager and SSM parameter collectors the run now plans, with no record in
    // them, so they run and find nothing.
    // V-046 to V-050: the shared estate carries no vulnerability result, so every check
    // of them is skipped UNOBSERVED, never evaluated clean.
    const unobserved = ["V-011a", "V-045", "V-030", "V-046", "V-047", "V-048", "V-049", "V-050"];
    expect(out.engine.evaluated).toEqual(byPhase.map((r) => r.id).filter((id) => !unobserved.includes(id)));
    expect(out.engine.skipped.filter((s) => s.rule_id === "V-046").length).toBeGreaterThan(0);
    for (const id of ["V-047", "V-048", "V-049", "V-050"]) {
      expect(out.engine.skipped.filter((s) => s.rule_id === id).length, id).toBeGreaterThan(0);
    }
    expect(out.engine.skipped.filter((s) => s.rule_id === "V-045").length).toBeGreaterThan(0);
    // V-030: the shared estate configures no GitOps identity (admission.managers), so every check is skipped UNOBSERVED
    // rather than held against nobody.
    expect(out.engine.skipped.filter((s) => s.rule_id === "V-030").length).toBeGreaterThan(0);
  });

  it("applies a bound suppression, refuses it after the material hash moves, and reports orphans through V-025", () => {
    const first = v001(detect());
    const bound = signedSuppression(first);
    const suppressed = detect({ policy: { suppressions: [bound] } });
    expect(v001(suppressed)).toMatchObject({ state: "SUPPRESSED", suppression: { id: "K-1" } });
    expect(suppressed.suppression.orphans).toEqual([]);
    expect(findingFrom(suppressed.findings, "SUPPRESSION_ORPHAN")).toBeUndefined();

    const orphan = Suppression.parse({ ...bound, id: "S-0002", fingerprint: "9".repeat(64), max_severity: "high" });
    const withOrphan = detect({ policy: { suppressions: [orphan] } });
    expect(v001(withOrphan).state).toBe("NEW");
    expect(withOrphan.feedback.orphan_suppressions).toEqual(["S-0002"]);
    expect(findingFrom(withOrphan.findings, "SUPPRESSION_ORPHAN")).toMatchObject({
      facts: { subject: "suppressions", entries: 1 },
      coverage_note: "1 suppression matching no current finding: S-0002",
    });

    // Every stale entry reaches the feedback by id, which is what the run logs; the board gets one line for the lot.
    const second = Suppression.parse({ ...orphan, id: "S-0003", fingerprint: "8".repeat(64) });
    const withTwo = detect({ policy: { suppressions: [orphan, second] } });
    expect(withTwo.feedback.orphan_suppressions).toEqual(["S-0002", "S-0003"]);
    const stale = withTwo.findings.filter((f) => f.facts.code === "SUPPRESSION_ORPHAN");
    expect(stale.map((f) => f.facts.entries)).toEqual([2]);
    expect(stale[0]?.fingerprint).toBe(findingFrom(withOrphan.findings, "SUPPRESSION_ORPHAN")?.fingerprint);
  });

  // no file is parsed any more; an entry the configuration reports invalid still reaches CONFIG_INVALID.
  it("turns an invalid suppression entry into CONFIG_INVALID, never a silent drop (I8)", () => {
    const invalid = [{ index: 0, issues: [{ path: "fingerprint", message: "expected 64 hex" }] }];
    const out = detect({ policy: { invalid_suppressions: invalid } });
    expect(findingFrom(out.findings, "CONFIG_INVALID")).toMatchObject({
      severity: { assigned: "high" },
      facts: { subject: "suppressions.0" },
    });
    expect(v001(out).state).toBe("NEW");
  });

  it("raises POLICY_DEMOTES_CRITICAL when a policy edit silences a current CRITICAL (I10)", () => {
    const first = v001(detect());
    const bound = signedSuppression(first);
    const baselinePolicy = {
      hashes: { config_hash: "0".repeat(64), suppressions_hash: "1".repeat(64), allowlists_hash: "0".repeat(64) },
      suppressions: [],
      allowlists: Allowlists.parse({}),
    };
    const out = detect({ policy: { suppressions: [bound] } }, { baselinePolicy });
    expect(out.delta.summary.demotes_critical).toBe(true);
    expect(out.delta.lines).toContain("suppressions +1/-0/~0");
    expect(findingFrom(out.findings, "POLICY_DEMOTES_CRITICAL")?.severity.assigned).toBe("critical");
    expect(v001(out).state).toBe("SUPPRESSED");
  });

  it("never suppresses a coverage finding", () => {
    const gap = findingFrom(
      detect({
        receipts: plannedReceipts().map((r) =>
          r.collector === "kms"
            ? { ...r, status: "FAILED" as const, reason: "AccessDenied" as const, next_token_exhausted: false }
            : r,
        ),
      }).findings,
      "COVERAGE_GAP",
    ) as Finding;
    const s = signedSuppression(gap);
    const out = detect({
      policy: { suppressions: [s] },
      receipts: plannedReceipts().map((r) =>
        r.collector === "kms"
          ? { ...r, status: "FAILED" as const, reason: "AccessDenied" as const, next_token_exhausted: false }
          : r,
      ),
    });
    expect(findingFrom(out.findings, "COVERAGE_GAP")?.state).toBe("NEW");
  });

  it("applies the lifecycle hook and keeps UNOBSERVED baseline findings apart from RESOLVED", () => {
    const first = v001(detect());
    const out = detect(
      { history: { baseline: [first] } },
      {
        lifecycle: (findings) =>
          findings.map((f) => ({
            ...f,
            state: "PERSISTING" as const,
            first_seen: "2026-09-01T06:00:00Z",
            age_days: 7,
          })),
      },
    );
    // A PERSISTING CRITICAL on a multiple of critical_reminder_days renders as the OPEN reminder.
    expect(v001(out)).toMatchObject({ state: "OPEN", age_days: 7, facts: { reminder_days: 7 } });
    // Yesterday's board held it at 6: nothing crossed between 6 and 7 on a five-day interval, so no reminder. (From
    // 0 to 7 the fifth day would have been crossed, and the reminder a missed day owes would open here.)
    const quiet = detect(
      { history: { baseline: [{ ...first, age_days: 6 }] } },
      {
        lifecycle: (findings) =>
          findings.map((f) => ({
            ...f,
            state: "PERSISTING" as const,
            first_seen: "2026-09-01T06:00:00Z",
            age_days: 7,
          })),
        reminders: { critical_reminder_days: 5, high_reminder_days: 30 },
      },
    );
    expect(v001(quiet)).toMatchObject({ state: "PERSISTING", age_days: 7 });
    const failedK8s = plannedReceipts().map((r) =>
      r.collector === "k8s"
        ? { ...r, status: "FAILED" as const, reason: "AccessDenied" as const, next_token_exhausted: false }
        : r,
    );
    const dark = detect({ history: { baseline: [first] }, receipts: failedK8s });
    expect(dark.findings.find((f) => f.rule_id === "V-001")?.state).toBe("UNOBSERVED");
    expect(dark.engine.skipped.map((s) => s.rule_id)).toEqual(["V-001"]);
    expect(findingFrom(dark.findings, "COVERAGE_GAP")?.facts.collector).toBe("k8s");
  });

  it("groups findings by lineage and writes group ids", () => {
    const out = detect();
    expect(out.groups).toEqual([]);
    expect(out.correlation.degraded).toBeNull();
    expect(out.findings.every((f) => f.account === ACCOUNT)).toBe(true);
  });
});

describe("runDetection with console decisions", () => {
  const DECISION = "D-01J9Q7AAAAAAAAAAAAAAAAAAAA";
  const inThirtyDays = new Date(Date.parse(NOW) + 30 * 86_400_000).toISOString();

  function consoleCritical(): Suppression {
    const first = v001(detect());
    const drafted = signedSuppression(first);
    return Suppression.parse({
      ...drafted,
      id: DECISION,
      approved_by: ["alice@example.com", "bob@example.com"],
    });
  }

  it("keeps a two-operator console CRITICAL suppression SUPPRESSED through the invariants, with no rule error", () => {
    const out = detect({ policy: { suppressions: [consoleCritical()] } });
    expect(v001(out)).toMatchObject({ state: "SUPPRESSED", suppression: { id: DECISION } });
    expect(out.engine.rejected).toEqual([]);
    expect(findingFrom(out.findings, "RULE_ERROR")).toBeUndefined();
  });

  it("keeps a console CRITICAL suppression one operator signed SUPPRESSED under the default quorum of one", () => {
    const solo = Suppression.parse({ ...consoleCritical(), approved_by: ["alice@example.com"] });
    const out = detect({ policy: { suppressions: [solo] } });
    expect(v001(out)).toMatchObject({ state: "SUPPRESSED", suppression: { id: DECISION } });
    expect(out.engine.rejected).toEqual([]);
    expect(findingFrom(out.findings, "RULE_ERROR")).toBeUndefined();
  });

  it("refuses a console CRITICAL suppression with fewer approvers than its quorum, or none, before it reaches the engine", () => {
    const solo = Suppression.parse({ ...consoleCritical(), approved_by: ["alice@example.com"] });
    const pair = { critical_suppress: 2, accept_class: 2, overlay: 2 };
    expect(() => detect({ policy: { suppressions: [solo], approvals: pair } })).toThrow(
      /approvals\.critical_suppress is 2/,
    );
    expect(detect({ policy: { suppressions: [consoleCritical()], approvals: pair } }).engine.rejected).toEqual([]);
    const { approved_by: _dropped, ...none } = consoleCritical();
    expect(() => detect({ policy: { suppressions: [none as Suppression] } })).toThrow(
      /signed kernel record or a console decision's approvers/,
    );
  });

  it("keeps a class-accepted finding SUPPRESSED through the invariants, and refuses one whose facts moved", () => {
    const first = v001(detect());
    const cls = {
      id: DECISION,
      rule_id: "V-001",
      facts: first.facts,
      max_severity: "critical" as const,
      expires: inThirtyDays,
    };
    const out = detect({ policy: { class_acceptances: [cls] } });
    expect(v001(out)).toMatchObject({ state: "SUPPRESSED", suppression: { id: DECISION } });
    expect(out.engine.rejected).toEqual([]);
    const moved = { ...cls, facts: { ...first.facts, not_a_real_fact: true } };
    expect(v001(detect({ policy: { class_acceptances: [moved] } })).state).toBe("NEW");
  });

  // deleted four tests here: POLICY_DEMOTES_CRITICAL for a console decision or overlay applied this run read the rules
  // context's list of newly applied console decisions, which nothing has filled since the ledger froze.
});

describe("run profiles", () => {
  it("a log run keeps its rules' log, behavioral and meta findings and none of their posture", () => {
    const input = baseInput({ receipts: plannedReceipts(), ...v001Estate() });
    const full = runDetection({ ctx: RuleCtxInput.parse(input), rules: [V001, V025] });
    expect(full.findings.some((f) => f.rule_id === "V-001")).toBe(true);
    const log = runDetection({
      ctx: RuleCtxInput.parse({ ...input, run: { ...input.run, profile: "log" } }),
      rules: [V001, V025],
    });
    expect(log.findings.some((f) => f.rule_id === "V-001")).toBe(false);
    expect(log.findings.every((f) => f.mode === "log" || f.mode === "behavioral" || f.mode === "meta")).toBe(true);
  });

  // A change check lays the ticks' records over the held full run and judges the state rules there (tickStateFindings):
  // a finding the invariants refuse is refused alone and named in the run's feedback, as in a full run, and the rule's
  // other findings stand.
  it("a change check's tick pass refuses a finding past the contract alone, and names it", () => {
    const estate = v001Estate().evidence ?? [];
    const pod = estate.find((r) => r.kind === "k8s.pod");
    if (pod === undefined) throw new Error("fixture: no pod");
    const twin = (f: Finding): Finding => {
      const fingerprint = fingerprintFor("V-001", 1, ["fp:ffffffffffffffffffffffffffffffff"]);
      return {
        ...f,
        fingerprint,
        finding_id: findingIdFor(fingerprint),
        facts: { ...f.facts, credential_h: "ffffffffffffffffffffffffffffffff" },
        coverage_note: "x".repeat(201),
      };
    };
    const withTwin: Rule = { ...V001, evaluate: (ctx) => V001.evaluate(ctx).flatMap((f) => [f, twin(f)]) };
    const out = runDetection({
      ctx: RuleCtxInput.parse(
        baseInput({
          run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", hub_account: ACCOUNT, profile: "log" },
          receipts: [],
          held: {
            status: "read",
            run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP",
            age_hours: 1,
            evidence: estate,
            receipts: plannedReceipts(),
            regions_by_account: { [ACCOUNT]: ["us-east-1"] },
            clusters: [],
          },
        }),
      ),
      rules: [withTwin, V025],
      tick: { eids: new Set([pod.eid]) },
    });
    const kept = out.findings.filter((f) => f.rule_id === "V-001");
    expect(kept).toHaveLength(1);
    expect(kept[0]?.facts.credential_h).not.toBe("ffffffffffffffffffffffffffffffff");
    const refused = out.feedback.rejected.filter((r) => r.rule_id === "V-001");
    expect(refused.map((r) => [r.finding_id, r.violations.map((v) => v.detail)])).toEqual([
      [twin(kept[0] as Finding).finding_id, ["finding fails the schema at coverage_note"]],
    ]);
  });

  // A state rule that throws over the tick's records laid on the held full run is a rule error of the change check,
  // as on a full scan: V-025 files it and the engine's errors count it, once per rule.
  describe("a change check's tick pass whose state rule throws", () => {
    const estate = v001Estate().evidence ?? [];
    const pod = estate.find((r) => r.kind === "k8s.pod");
    if (pod === undefined) throw new Error("fixture: no pod");
    // Throws on any snapshot holding the pod: the held one the tick pass reads, and the run's own when it holds it too.
    const throwing = (throws: boolean): Rule => ({
      ...V001,
      evaluate: (ctx) => {
        if (throws && ctx.snapshot.byKind("k8s.pod").length > 0) throw new TypeError("overlaid record");
        return V001.evaluate(ctx);
      },
    });
    const check = (rule: Rule, own: boolean) =>
      runDetection({
        ctx: RuleCtxInput.parse(
          baseInput({
            run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", hub_account: ACCOUNT, profile: "log" },
            receipts: own ? plannedReceipts() : [],
            ...(own ? { evidence: estate } : {}),
            held: {
              status: "read",
              run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP",
              age_hours: 1,
              evidence: estate,
              receipts: plannedReceipts(),
              regions_by_account: { [ACCOUNT]: ["us-east-1"] },
              clusters: [],
            },
          }),
        ),
        rules: [rule, V025],
        tick: { eids: new Set([pod.eid]) },
      });
    const ruleErrors = (out: ReturnType<typeof check>) =>
      out.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "RULE_ERROR").map((f) => f.facts.subject);

    it("records the error, files RULE_ERROR and counts it, never a clean check", () => {
      const out = check(throwing(true), false);
      expect(out.feedback.errors).toEqual([{ rule_id: "V-001", error: "TypeError" }]);
      expect(out.engine.errors.filter((e) => e.rule_id === "V-001")).toEqual([
        { rule_id: "V-001", error: "TypeError" },
      ]);
      expect(ruleErrors(out)).toEqual(["V-001"]);
    });

    it("names a rule that threw in the check's own pass and in the tick pass once", () => {
      const out = check(throwing(true), true);
      expect(out.feedback.errors).toEqual([{ rule_id: "V-001", error: "TypeError" }]);
      expect(ruleErrors(out)).toEqual(["V-001"]);
    });

    it("records no error when the rule does not throw", () => {
      const out = check(throwing(false), false);
      expect(out.feedback.errors).toEqual([]);
      expect(ruleErrors(out)).toEqual([]);
      expect(out.findings.some((f) => f.rule_id === "V-001")).toBe(true);
    });
  });
});

// (wiring audit 2, A3): the rules step runs the effective customer rules after the vendor rules (engine.ts
// runDetectStep), and their findings are board findings: they pass the invariants under a shim of the rule, carry the
// CR- id, the signed severity as their band, and the rule's fix or R-14; the written rules' self signals reach V-025.
describe("customer rules in runDetection", () => {
  const detectionFixture = JSON.parse(
    readFileSync(new URL("../../fixtures/rules/V-004/pos/burst-across-users.json", import.meta.url), "utf8"),
  ) as { input: Record<string, unknown> };
  const data = () =>
    RuleCtxInput.parse({
      ...structuredClone(detectionFixture.input),
      clock: { now: CUSTOM_NOW },
      evidence: [instance(1, { tokens: "optional" }), instance(2, { tokens: "required" })],
      events: [],
    });
  const IMDS1 = rule({
    over: "asset",
    kind: "ec2.instance",
    where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
  });

  it.each(["budget", "invalid", "stale"])("holds previous customer and pack rows when evaluation is %s", (cause) => {
    const entry = customEntry(IMDS1);
    const pack = { ...entry, provenance: "pack" as const, body: { ...IMDS1, id: "P-001" } };
    const custom = { keyed, pack: [pack], custom: [entry] };
    const baseline = runDetection({ ctx: data(), rules: [], custom }).findings;
    expect(baseline.map((f) => f.rule_id).sort()).toEqual(["CR-001", "P-001"]);
    const table = { ...FIELD_TABLE, kinds: { ...FIELD_TABLE.kinds, "ec2.instance": [] } };
    const skipped =
      cause === "budget"
        ? { ...custom, budgets: { rule_visits: 0 } }
        : cause === "stale"
          ? { ...custom, table, fields_sha256: fieldsSha256(table) }
          : {
              keyed,
              pack: [{ ...pack, severity: "high" as const }],
              custom: [customEntry(IMDS1, { severity: "high" })],
            };
    const ctx = data();
    const out = runDetection({
      ctx: { ...ctx, history: { ...ctx.history, baseline } },
      rules: [],
      custom: skipped,
      lifecycle: (current, view, observation) =>
        computeLifecycle({
          current,
          baseline,
          now: view.clock.now,
          receipts: ctx.receipts,
          diff: diffEvidence({ current: ctx.evidence, baseline: ctx.evidence, receipts: ctx.receipts }),
          needsOf: () => ["ec2.instance"],
          ...observation,
        }).findings,
    });
    expect(out.custom?.unobserved.map((u) => u.status)).toEqual([cause.toUpperCase(), cause.toUpperCase()]);
    expect(out.feedback.rejected).toEqual([]);
    expect(out.findings).toHaveLength(2);
    for (const f of baseline) {
      const held = out.findings.find((row) => row.fingerprint === f.fingerprint);
      expect(held).toMatchObject({ state: "UNOBSERVED", last_seen: f.last_seen });
      expect(held?.resolved_at).toBeUndefined();
    }
  });

  describe("the open rows of a written rule turned off or edited since", () => {
    const pack = (body = { ...IMDS1, id: "P-001" }) => ({ ...customEntry(body), provenance: "pack" as const });
    const firstRun = () =>
      runDetection({ ctx: data(), rules: [], custom: { keyed, pack: [pack()], custom: [customEntry(IMDS1)] } })
        .findings;
    const later = (
      enabled: DetectionInput["enabled"],
      custom?: DetectionInput["custom"],
      rules: Rule[] = [V025],
      baseline = firstRun(),
    ) => {
      const ctx = data();
      let closed: string[] = [];
      const out = runDetection({
        ctx: { ...ctx, history: { ...ctx.history, baseline } },
        rules,
        ...(custom === undefined ? {} : { custom }),
        ...(enabled === undefined ? {} : { enabled }),
        lifecycle: (current, view, observation) => {
          const life = computeLifecycle({
            current,
            baseline,
            now: view.clock.now,
            receipts: ctx.receipts,
            diff: diffEvidence({ current: ctx.evidence, baseline: ctx.evidence, receipts: ctx.receipts }),
            needsOf: () => undefined,
            ...observation,
          });
          closed = life.closed_by_window.map((f) => f.rule_id).sort();
          return life.findings;
        },
      });
      return {
        closed,
        rows: out.findings.filter((f) => /^(CR|P)-/.test(f.rule_id)).map((f) => `${f.rule_id} ${f.state}`),
        failed: out.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "RULE_ERROR"),
      };
    };
    const one = (id: string, version: number | null) => new Map([[id, version]]);

    it("leave the board as closed, neither fixed nor unread, with no failed rule filed", () => {
      const off = later({ custom: new Map(), pack: new Map() });
      expect(off).toEqual({ closed: ["CR-001", "P-001"], rows: [], failed: [] });
      const edited = later({ custom: one("CR-001", 2), pack: one("P-001", 2) });
      expect(edited).toEqual({ closed: ["CR-001", "P-001"], rows: [], failed: [] });
    });

    it("make room for the edited rule's own rows", () => {
      const next = { ...IMDS1, version: 2 };
      const out = later(
        { custom: one("CR-001", 2), pack: one("P-001", 1) },
        { keyed, pack: [pack()], custom: [customEntry(next)] },
      );
      expect(out.closed).toEqual(["CR-001"]);
      expect(out.rows.sort()).toEqual(["CR-001 NEW", expect.stringMatching(/^P-001 /)]);
      expect(out.rows).not.toContain("P-001 NEW");
      expect(out.failed).toEqual([]);
    });

    it("are held while it is not known which rules are enabled", () => {
      for (const unknown of [undefined, { custom: null, pack: null }]) {
        const out = later(unknown);
        expect(out.closed).toEqual([]);
        expect(out.rows.sort()).toEqual(["CR-001 UNOBSERVED", "P-001 UNOBSERVED"]);
      }
      // One group unread says nothing of the other.
      const out = later({ custom: new Map(), pack: null });
      expect(out.closed).toEqual(["CR-001"]);
      expect(out.rows).toEqual(["P-001 UNOBSERVED"]);
    });

    it("are held past their window too, when an event made them and the rules are not known", () => {
      const asEvents = firstRun().map((f): Finding => ({ ...f, mode: "log" }));
      for (const unknown of [
        undefined,
        { custom: null, pack: null },
        { custom: one("CR-001", null), pack: one("P-001", null) },
      ]) {
        const out = later(unknown, undefined, [V025], asEvents);
        expect(out.closed).toEqual([]);
        expect(out.rows.sort()).toEqual(["CR-001 UNOBSERVED", "P-001 UNOBSERVED"]);
        expect(out.failed).toEqual([]);
      }
      // Read and still on, the window closes them as it closes any other event row.
      const read = later({ custom: one("CR-001", 1), pack: one("P-001", 1) }, undefined, [V025], asEvents);
      expect(read.closed).toEqual(["CR-001", "P-001"]);
    });

    it("leave the board when the rule took another match under the same version", () => {
      const since = Date.parse(CUSTOM_NOW) + 1;
      const edits = new Map([["CR-001", { since, replaced: new Set<string>() }]]);
      const out = later({ custom: one("CR-001", 1), pack: null, edits });
      expect(out.closed).toEqual(["CR-001"]);
      expect(out.rows).toEqual(["P-001 UNOBSERVED"]);
    });
  });

  it("raises the signed rule's CR- finding beside the vendor rules', and it survives the invariants", () => {
    const out = runDetection({
      ctx: data(),
      rules: [V025],
      custom: { keyed, pack: [], custom: [customEntry(IMDS1, { severity: "medium" })] },
    });
    expect(out.custom?.custom.evaluated).toEqual(["CR-001"]);
    const hits = out.findings.filter((f) => f.rule_id === "CR-001");
    expect(hits).toHaveLength(1);
    const f = hits[0] as Finding;
    expect(() => FindingSchema.parse(f)).not.toThrow();
    expect(f).toMatchObject({ rule_version: "1.0", mode: "state", remediation_template: "R-14", pack: "core" });
    expect(f.severity).toMatchObject({ floor: "medium", ceiling: "medium" });
    expect(out.engine.evaluated).toContain("CR-001");
    expect(out.feedback.rejected.filter((r) => r.rule_id === "CR-001")).toEqual([]);
  });

  it("runs nothing written without effective rules, and the vendor result is the same", () => {
    const without = runDetection({ ctx: data(), rules: [V025] });
    expect(without.custom).toBeNull();
    expect(without.findings.some((f) => f.rule_id.startsWith("CR-"))).toBe(false);
  });

  it("carries a written rule's self signal to V-025: a severity the entry does not sign is CUSTOM_RULE_INVALID", () => {
    const out = runDetection({
      ctx: data(),
      rules: [V025],
      custom: { keyed, pack: [], custom: [customEntry(IMDS1, { severity: "high" })] },
    });
    expect(out.findings.some((f) => f.rule_id === "CR-001")).toBe(false);
    const meta = out.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "CUSTOM_RULE_INVALID");
    expect(meta.length).toBeGreaterThan(0);
  });

  it("shows a lane hit on a call made before the install's watch start as history, and one after it in its band", () => {
    const MINT = rule(
      { over: "event", calls: ["iam.amazonaws.com|CreateAccessKey"], where: { eq: ["failed", false] } } as never,
      {
        id: "CR-007",
        severity: "medium",
      },
    );
    const eventId = "00000001-0000-4000-8000-000000000001";
    const call = laneEvent({ tid: `t/${eventId}`, time: "2026-10-22T20:00:00Z" });
    const hit = { rule_id: "CR-007", rule_version: 1, severity: "medium" as const, enabled_by: "a".repeat(64) };
    const laneHit = (watching: string) => {
      const ctx = data();
      const out = runDetection({
        ctx: { ...ctx, events: [call], run: { ...ctx.run, watching_since: watching } },
        rules: [V025],
        custom: { keyed, pack: [], custom: [customEntry(MINT, { severity: "medium" })] },
        customLane: {
          hits: [{ ...hit, event_id: eventId, account: call.account, region: call.region }],
          noisy: {},
          unread: false,
        },
      });
      return out.findings
        .filter((f) => f.rule_id === "CR-007")
        .map((f) => [f.severity.assigned, f.facts.before_install]);
    };
    expect(laneHit("2026-10-22T21:00:00Z")).toEqual([["info", true]]);
    expect(laneHit("2026-10-22T19:00:00Z")).toEqual([["medium", undefined]]);
  });

  it("shows a lane hit as history while the ledger holds no genesis, though its call is after the trail read's end", () => {
    const MINT = rule(
      { over: "event", calls: ["iam.amazonaws.com|CreateAccessKey"], where: { eq: ["failed", false] } } as never,
      { id: "CR-007", severity: "medium" },
    );
    const eventId = "00000001-0000-4000-8000-000000000002";
    // The trail read ends a quarter hour before the run; the lane's call is five minutes before it.
    const readEnd = "2026-10-22T19:45:00.000Z";
    const call = laneEvent({ tid: `t/${eventId}`, time: "2026-10-22T19:55:00Z" });
    const hit = { rule_id: "CR-007", rule_version: 1, severity: "medium" as const, enabled_by: "a".repeat(64) };
    const { since } = watchingSinceOf(bootstrapBaseline(), { first: true, leads: true }, "none", readEnd);
    const ctx = data();
    const out = runDetection({
      ctx: { ...ctx, events: [call], run: { ...ctx.run, ...(since === null ? {} : { watching_since: since }) } },
      rules: [V025],
      custom: { keyed, pack: [], custom: [customEntry(MINT, { severity: "medium" })] },
      customLane: {
        hits: [{ ...hit, event_id: eventId, account: call.account, region: call.region }],
        noisy: {},
        unread: false,
      },
    });
    const hits = out.findings.filter((f) => f.rule_id === "CR-007");
    expect(hits.map((f) => [f.severity.assigned, f.facts.before_install])).toEqual([["info", true]]);
  });
});

// The first release's catalogue, as it shipped. A rule added since names its first pack in RULES_FIRST_PACK.
const FIRST_PACK_IDS =
  "V-001 V-002 V-003 V-004 V-005 V-006 V-007 V-008 V-009 V-010 V-011 V-011a V-012 V-013 V-013a V-014 V-014a V-014b V-015 " +
  "V-015a V-016 V-017 V-017a V-018 V-019 V-019a V-020 V-020a V-021 V-022 V-023 V-024 V-025 V-026 V-027 V-028 V-029 " +
  "V-030 V-031 V-032 V-033 V-034 V-035 V-036 V-037 V-038 V-040 V-041 V-043 V-044 V-045 V-046 V-047 V-048 V-049 V-050 " +
  "V-051 V-100";

// Every released pack, frozen: a rule added to the catalogue needs a new pack here, never an edit of a released one.
const RELEASED_PACKS: Readonly<Record<string, string>> = {
  [FIRST_RULEPACK]: FIRST_PACK_IDS,
  "v0.2.0": FIRST_PACK_IDS.replace("V-051 V-100", "V-051 V-052 V-100"),
};

describe("the rule pack a manifest names", () => {
  it("each released pack ships exactly what it shipped: a rule added since carries the pack that first shipped it", () => {
    for (const [pack, ids] of Object.entries(RELEASED_PACKS)) {
      expect([...rulesShippedBy(pack)].sort().join(" ")).toBe(ids);
    }
  });

  it("this build's pack is a released one, ships every rule, and moves exactly when the catalogue gains one", () => {
    expect(RELEASED_PACKS[RULEPACK_VERSION]).toBeDefined();
    expect(RulepackVersion.safeParse(RULEPACK_VERSION).success).toBe(true);
    expect([...rulesShippedBy(RULEPACK_VERSION)].sort()).toEqual(RULES.map((r) => r.id).sort());
    const marks = Object.values(RULES_FIRST_PACK);
    for (const [id, pack] of Object.entries(RULES_FIRST_PACK)) {
      expect(RULES.some((r) => r.id === id)).toBe(true);
      expect(packAtOrBefore(pack ?? "", FIRST_RULEPACK)).toBe(false);
    }
    const latest = marks.reduce<string>((a, b) => (b !== undefined && packAtOrBefore(a, b) ? b : a), FIRST_RULEPACK);
    expect(RULEPACK_VERSION).toBe(latest);
  });

  it("an earlier pack lacks what a later one added, by number and not by text", () => {
    const registry = RULES.filter((r) => r.id === "V-001" || r.id === "V-051");
    const added = { "V-051": "v0.1.10" };
    expect([...rulesShippedBy("v0.1.9", registry, added)]).toEqual(["V-001"]);
    expect([...rulesShippedBy("v0.1.10", registry, added)].sort()).toEqual(["V-001", "V-051"]);
    expect([...rulesShippedBy("v0.2", registry, added)].sort()).toEqual(["V-001", "V-051"]);
  });
});
