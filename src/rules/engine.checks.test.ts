import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, type EventFamilyCoverage, type Finding, fingerprintFor } from "../model/index.js";
import { ACCOUNT, accessKeyRecord, baseInput, KEY_H, NOW, REGION, receipt } from "./__fixtures__/estate.js";
import { cite, makeFinding } from "./build.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { checkCoverage, runEngine, unobservedFromBaseline } from "./engine.js";
import { ruleContractViolations } from "./invariants.js";
import type { CheckDecl, Rule, RuleCtx } from "./types.js";

// per-check needs and I11: a rule may declare its checks, each with the needs that make that check skip. A missing need
// skips its own check, never the rule's others; a finding from a check without coverage is rejected (CONTRACT
// check_without_coverage); the engine reports every check's needs as met or not, with what is missing and how many
// scopes went unmet (the manifest's coverage `needs[]`).

const REC = accessKeyRecord("AKIA0001", KEY_H, "Active");

const KEYS: CheckDecl = { id: "KEY_ACTIVE", mode: "state", needs: ["iam.access_key"] };
const CMK: CheckDecl = { id: "CMK_OPEN", mode: "state", needs: ["kms.key"] };
const TRAIL: CheckDecl = { id: "TRAIL_STOPPED", mode: "log", needs: ["ev:tamper/StopLogging"] };

function rule(evaluate: Rule["evaluate"], overrides: Partial<Rule> = {}): Rule {
  return {
    id: "V-004",
    version: "1.0",
    title: "Test rule",
    pack: "core",
    mode: ["state", "log"],
    band: ["medium", "critical"],
    sources: ["aws ID-01"],
    needs: ["iam.access_key", "kms.key", "ev:tamper/StopLogging"],
    checkFact: "check",
    checks: [KEYS, CMK, TRAIL],
    remediation: "R-04",
    fixtures: { positive: ["p"], negative: ["n"], empty: ["e"] },
    evaluate,
    fingerprint: (f) => fingerprintFor("V-004", 1, [String(f.facts.check), String(f.facts.key)]),
    ...overrides,
  };
}

function emit(r: Rule, check: string, key = "k1", region: string = "global"): Finding {
  return makeFinding(
    r,
    { now: NOW },
    {
      conditionKeys: [check, key],
      mode: "state",
      account: ACCOUNT,
      region,
      resources: [],
      evidence: [cite(REC, ["material.status"])],
      facts: { check, key },
      attack: { attck: [], sources: ["aws ID-01"] },
      exposure: { internet: false, external_principal: false },
    },
  );
}

const ctxOf = (receipts: ReturnType<typeof receipt>[]): RuleCtx =>
  buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [REC], receipts })));

function tamper(drained: (name: string) => boolean): EventFamilyCoverage {
  const names = EVENT_FAMILIES.tamper.map((name) =>
    drained(name)
      ? { name, pages: 1, rows: 0, exhausted: true }
      : { name, pages: 4, rows: 200, exhausted: false, stop: "PageBudget" as const },
  );
  return names.every((n) => n.exhausted)
    ? { family: "tamper", status: "OK", names }
    : { family: "tamper", status: "PARTIAL", reason: "PaginationIncomplete", names };
}

// The per-name receipts of each account-region, as the event-source collectors report them.
function withFamilies(ctx: RuleCtx, families: Record<string, EventFamilyCoverage[]>): RuleCtx {
  return {
    ...ctx,
    coverage: { ...ctx.coverage, eventFamilies: (scope) => families[`${scope.account}/${scope.region}`] },
  };
}

describe("per-check needs", () => {
  it("a missing need skips its own check; the rule still runs its others", () => {
    const r = rule(() => [emit(r, "KEY_ACTIVE"), emit(r, "CMK_OPEN")]);
    const ctx = ctxOf([receipt("iam"), receipt("cloudtrail-events", { region: REGION })]);
    const out = runEngine([r], ctx, "detect");
    expect(out.evaluated).toEqual(["V-004"]);
    expect(out.skipped).toEqual([{ rule_id: "V-004", check: "CMK_OPEN", missing: ["kms.key"] }]);
    expect(out.findings.map((f) => f.facts.check)).toEqual(["KEY_ACTIVE"]);
    // The skipped check's finding is a contract breach, not a silent drop.
    expect(out.rejected).toHaveLength(1);
    expect(out.rejected[0]?.violations).toEqual([
      expect.objectContaining({ invariant: "CONTRACT", detail: "check_without_coverage" }),
    ]);
  });

  it("skips the rule only when no check is evaluable", () => {
    const r = rule(() => [emit(r, "KEY_ACTIVE")]);
    const out = runEngine([r], ctxOf([receipt("ec2", { region: REGION })]), "detect");
    expect(out.evaluated).toEqual([]);
    expect(out.skipped.map((s) => s.check)).toEqual(["KEY_ACTIVE", "CMK_OPEN", "TRAIL_STOPPED"]);
    expect(out.findings).toEqual([]);
  });

  it("reports every check's needs: met, missing and the scopes left unmet", () => {
    const r = rule(() => []);
    const ctx = ctxOf([receipt("iam"), receipt("kms", { region: REGION, status: "PARTIAL", reason: "Throttled" })]);
    const out = runEngine([r], ctx, "detect");
    expect(out.needs).toEqual([
      { rule_id: "V-004", check: "KEY_ACTIVE", met: true, missing: [], scopes_unmet: 0 },
      { rule_id: "V-004", check: "CMK_OPEN", met: false, missing: [], scopes_unmet: 1 },
      { rule_id: "V-004", check: "TRAIL_STOPPED", met: false, missing: ["ev:tamper/StopLogging"], scopes_unmet: 0 },
    ]);
  });

  it("reports a rule without checks as one entry", () => {
    const r = rule(() => [], { checks: undefined, checkFact: undefined, needs: ["iam.access_key"] });
    expect(runEngine([r], ctxOf([receipt("iam")]), "detect").needs).toEqual([
      { rule_id: "V-004", met: true, missing: [], scopes_unmet: 0 },
    ]);
  });

  it("vouches an event-name need by its own name: a flood on UpdateTrail leaves StopLogging met", () => {
    const r = rule(() => [], { checks: [TRAIL], needs: ["ev:tamper/StopLogging"], mode: ["log"] });
    const partial = receipt("cloudtrail-events", {
      region: REGION,
      status: "PARTIAL",
      reason: "PaginationIncomplete",
    });
    const base = ctxOf([partial]);
    // Without per-name receipts the read is judged by the whole receipt: PARTIAL, so the scope is unmet.
    expect(checkCoverage(r, base.coverage)[0]).toMatchObject({ check: "TRAIL_STOPPED", evaluable: true });
    expect(checkCoverage(r, base.coverage)[0]?.unobserved).toHaveLength(1);
    const scope = `${ACCOUNT}/${REGION}`;
    const flooded = withFamilies(base, { [scope]: [tamper((n) => n !== "UpdateTrail")] });
    expect(checkCoverage(r, flooded.coverage)[0]?.unobserved).toEqual([]);
    const starved = withFamilies(base, { [scope]: [tamper((n) => n !== "StopLogging")] });
    expect(checkCoverage(r, starved.coverage)[0]?.unobserved).toEqual([
      {
        rule_id: "V-004",
        check: "TRAIL_STOPPED",
        check_fact: "check",
        need: "ev:tamper/StopLogging",
        scope: { account: ACCOUNT, region: REGION },
        status: "PARTIAL",
        reason: "PaginationIncomplete",
      },
    ]);
  });

  it("holds only the unobserved check's findings UNOBSERVED; the other checks resolve", () => {
    const r = rule(() => []);
    const keyF = { ...emit(r, "KEY_ACTIVE"), state: "PERSISTING" as const };
    const cmkF = { ...emit(r, "CMK_OPEN", "k2", REGION), state: "PERSISTING" as const };
    const ctx = ctxOf([
      receipt("iam"),
      receipt("kms", { region: REGION, status: "FAILED", reason: "AccessDenied" }),
      receipt("cloudtrail-events", { region: REGION }),
    ]);
    const out = runEngine([r], ctx, "detect");
    const held = unobservedFromBaseline([keyF, cmkF], out.findings, out.unobserved);
    expect(held.map((f) => f.facts.check)).toEqual(["CMK_OPEN"]);
  });
});

describe("the check contract", () => {
  it("accepts a well-formed rule", () => {
    expect(ruleContractViolations(rule(() => []))).toEqual([]);
  });

  it("requires the rule's needs to be the union of its checks' needs", () => {
    expect(ruleContractViolations(rule(() => [], { needs: ["iam.access_key", "kms.key"] }))).toContain("checks:needs");
    expect(
      ruleContractViolations(
        rule(() => [], { needs: ["iam.access_key", "kms.key", "ev:tamper/StopLogging", "s3.bucket"] }),
      ),
    ).toContain("checks:needs");
  });

  it("refuses a check mode outside the rule's, duplicate or malformed ids, a bad control and no check fact", () => {
    const bad = (checks: CheckDecl[], over: Partial<Rule> = {}) =>
      ruleContractViolations(rule(() => [], { checks, needs: [...new Set(checks.flatMap((c) => c.needs))], ...over }));
    expect(bad([{ ...KEYS, mode: "behavioral" }])).toContain("checks:mode");
    expect(bad([KEYS, { ...CMK, id: KEYS.id }])).toContain("checks:id");
    expect(bad([{ ...KEYS, id: "has space" }])).toContain("checks:id");
    expect(bad([{ ...KEYS, controls: ["C99" as never] }])).toContain("checks:controls");
    expect(bad([KEYS], { checkFact: undefined })).toContain("checkFact");
    expect(bad([{ ...KEYS, optional: ["not.a.kind" as never] }])).toContain("checks:optional");
    // A check names at least one need, or the fact naming the one record each finding rests on (I1/I9).
    expect(bad([{ ...KEYS, needs: [] }, CMK])).toContain("checks:needs");
    expect(bad([{ ...KEYS, needs: [], record_kind_fact: "kind" }, CMK])).not.toContain("checks:needs");
    expect(bad([{ ...KEYS, needs: [], record_kind_fact: "Not A Fact" }, CMK])).toContain("checks:record_kind_fact");
  });

  it("gives every title to at most one check, and only titles the rule declares", () => {
    const titled = (a: string[], b: string[]) =>
      ruleContractViolations(
        rule(() => [], {
          titles: ["Key active", "CMK open"],
          checks: [{ ...KEYS, titles: a }, { ...CMK, titles: b }, TRAIL],
        }),
      );
    expect(titled(["Key active"], ["CMK open"])).toEqual([]);
    expect(titled(["Key active"], ["Key active"])).toContain("checks:titles");
    expect(titled(["Unknown title"], [])).toContain("checks:titles");
  });
});
