import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { caseSeverity } from "../../intel/severity.js";
import type { StatusResult } from "../../intel/status.js";
import type { Eid, Sev } from "../../model/index.js";
import { NOW } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { isMetaRule, type Rule } from "../types.js";
import { caseJewelReach } from "./index.js";
import { createFactRecorder } from "./types.js";

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const HIGH_OR_CRITICAL: readonly Rule[] = RULES.filter((r) => r.band[1] === "high" || r.band[1] === "critical");

function ruleById(id: string): Rule {
  const rule = RULES.find((r) => r.id === id);
  if (rule === undefined) throw new Error(`Unknown rule ${id}`);
  return rule;
}

type ParsedCtxInput = ReturnType<typeof RuleCtxInput.parse>;

function runWithFacts(rule: Rule, input: ParsedCtxInput) {
  const ctx = buildRuleCtx(input, undefined, createFactRecorder());
  const engine = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
  const calibrated = calibrateAll(engine.findings, new Map(), ctx.run.packs).findings;
  return { ctx, engine, findings: calibrated };
}

function runFixtureWithFacts(ruleId: string, relPath: string, mutate?: (input: ParsedCtxInput) => ParsedCtxInput) {
  const rule = ruleById(ruleId);
  const fixture = loadRuleFixture(relPath);
  const input = mutate === undefined ? fixture.input : RuleCtxInput.parse(mutate(structuredClone(fixture.input)));
  return runWithFacts(rule, input);
}

function listTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const abs = join(dir, name);
    if (statSync(abs).isDirectory()) out.push(...listTsFiles(abs));
    else if (name.endsWith(".ts") && !name.endsWith(".test.ts")) out.push(abs);
  }
  return out.sort();
}

describe("every High and Critical rule grades through the shared facts layer", () => {
  it("covers all 55 High and Critical rules in the registry", () => {
    expect(HIGH_OR_CRITICAL.length).toBe(55);
  });

  describe.each(HIGH_OR_CRITICAL.map((r) => [r.id, r] as const))("%s", (_id, rule) => {
    for (const relPath of rule.fixtures.positive) {
      it(`records facts-layer grade and provenance on ${relPath}`, () => {
        const fixture = loadRuleFixture(relPath);
        const { ctx, engine, findings } = runWithFacts(rule, fixture.input);
        expect(engine.errors).toEqual([]);
        expect(findings.length).toBeGreaterThan(0);

        const grades = ctx.facts.grades().filter((g) => g.rule_id === rule.id);
        expect(grades.length, `${rule.id} must grade each finding once on ${relPath}`).toBe(engine.findings.length);

        const reads = ctx.facts.reads();
        expect(reads.length, `${rule.id} recorded no fact reads on ${relPath}`).toBeGreaterThan(0);
        const events = new Map<string, (typeof ctx.events)[number]>(ctx.events.map((e) => [e.tid, e]));
        for (const read of reads) {
          expect(read.source.length).toBeGreaterThan(0);
          expect(["verified", "unknown"]).toContain(read.status);
          expect(["environment", "use", "reach", "ownership"]).toContain(read.dimension);
          expect(
            !(read.source.startsWith("rule:") && (read.kind === "evidence" || read.kind === "event")),
            `${rule.id} fabricated ${read.kind} provenance from ${read.source} on ${relPath}`,
          ).toBe(true);
          if (read.kind === "evidence") {
            const allowedKinds = new Set(read.source.split("+"));
            const records = (read.refs ?? []).map((ref) => {
              expect(ref.startsWith("e/"), `${rule.id} evidence provenance cited non-evidence ref ${ref}`).toBe(true);
              const rec = ctx.snapshot.byEid(ref as Eid) ?? ctx.held?.snapshot.byEid(ref as Eid);
              expect(
                rec && allowedKinds.has(rec.kind),
                `${rule.id} evidence source ${read.source} did not match ${ref}`,
              ).toBe(true);
              return rec;
            });
            expect(
              records.some((rec) => rec?.observed_at === read.observed_at),
              `${rule.id} evidence provenance for ${read.fact} did not use a cited observation time`,
            ).toBe(true);
          }
          if (read.kind === "event") {
            expect(read.source).toBe("cloudtrail.event");
            const refs = read.refs ?? [];
            for (const ref of refs) {
              expect(events.has(ref), `${rule.id} event provenance cited non-event ref ${ref}`).toBe(true);
            }
            expect(
              refs.some((ref) => events.get(ref)?.time === read.observed_at),
              `${rule.id} event provenance for ${read.fact} did not use a cited event time`,
            ).toBe(true);
          }
        }
      });
    }
  });
});

describe("cross-family grading corpus: High, Critical, and lower grades with the facts that decide them", () => {
  it("identity & trust (V-009, V-010): verified ownership separates Critical external trust from known-external and unknown", () => {
    const surface = runFixtureWithFacts("V-009", "fixtures/rules/V-009/pos/trust-surface-estate.json");
    const sevs = new Set(surface.findings.map((f) => f.severity.assigned));
    expect(sevs.has("critical")).toBe(true);
    expect(surface.ctx.facts.reads().some((r) => r.dimension === "ownership" && r.fact === "account_membership")).toBe(
      true,
    );

    const known = runFixtureWithFacts("V-009", "fixtures/rules/V-009/pos/known-external-account.json");
    expect(known.findings.every((f) => f.severity.assigned !== "critical")).toBe(true);
    expect(known.ctx.facts.reads().some((r) => r.dimension === "ownership" && r.status === "verified")).toBe(true);

    const noOrg = runFixtureWithFacts("V-009", "fixtures/rules/V-009/pos/no-organization-run-accounts.json");
    expect(noOrg.findings.length).toBeGreaterThan(0);
    expect(noOrg.ctx.facts.grades().some((g) => g.rule_id === "V-009")).toBe(true);

    const rootTrust = runFixtureWithFacts("V-010", ruleById("V-010").fixtures.positive[0] as string);
    expect(rootTrust.findings.length).toBeGreaterThan(0);
    expect(rootTrust.ctx.facts.grades().some((g) => g.rule_id === "V-010")).toBe(true);
  });

  it("behavior & control plane (V-002, V-004, V-024): verified workload presence and caller ownership decide High vs Critical vs lower", () => {
    const tamper = runFixtureWithFacts("V-002", "fixtures/rules/V-002/pos/tamper-events.json");
    expect(tamper.findings.some((f) => f.severity.assigned === "critical" || f.severity.assigned === "high")).toBe(
      true,
    );
    expect(tamper.ctx.facts.grades().some((g) => g.rule_id === "V-002")).toBe(true);

    const gaps = runFixtureWithFacts("V-002", "fixtures/rules/V-002/pos/detection-gaps.json");
    expect(gaps.findings.length).toBeGreaterThan(0);
    expect(gaps.ctx.facts.reads().some((r) => r.dimension === "environment")).toBe(true);

    const rotation = runFixtureWithFacts("V-004", "fixtures/rules/V-004/pos/rotation-shaped-and-overdue.json");
    expect(rotation.findings.length).toBeGreaterThan(0);
    expect(rotation.ctx.facts.grades().some((g) => g.rule_id === "V-004")).toBe(true);

    const mint = runFixtureWithFacts("V-004", "fixtures/rules/V-004/pos/cross-user-and-dormant-mints.json");
    const mintUnknownCaller = runFixtureWithFacts(
      "V-004",
      "fixtures/rules/V-004/pos/cross-user-and-dormant-mints.json",
      (input) => ({
        ...input,
        events: input.events.map((e) => ({
          ...e,
          principal: { ...e.principal, in_org: false, org_membership_unknown: true },
        })),
      }),
    );
    const mintExternalCaller = runFixtureWithFacts(
      "V-004",
      "fixtures/rules/V-004/pos/cross-user-and-dormant-mints.json",
      (input) => ({
        ...input,
        events: input.events.map((e) => ({
          ...e,
          principal: { ...e.principal, in_org: false },
        })),
      }),
    );
    expect(mint.findings.length).toBeGreaterThan(0);
    expect(
      mintUnknownCaller.ctx.facts.reads().some((r) => r.fact === "caller_outside_org" && r.status === "unknown"),
    ).toBe(true);
    expect(mintUnknownCaller.findings.every((f) => !f.exposure.external_principal)).toBe(true);
    expect(mintExternalCaller.findings.some((f) => f.exposure.external_principal)).toBe(true);

    const v024 = runFixtureWithFacts("V-024", ruleById("V-024").fixtures.positive[0] as string);
    expect(v024.findings.some((f) => f.severity.assigned === "critical" || f.severity.assigned === "high")).toBe(true);
    expect(v024.ctx.facts.grades().some((g) => g.rule_id === "V-024")).toBe(true);
  });

  it("crypto & signing (V-006, V-007, V-037, V-038): key usage and reach facts drive Critical vs High vs lower", () => {
    for (const id of ["V-006", "V-007", "V-037", "V-038"] as const) {
      const rule = ruleById(id);
      const allSevs = new Set<Sev>();
      for (const rel of rule.fixtures.positive) {
        const res = runFixtureWithFacts(id, rel);
        for (const f of res.findings) allSevs.add(f.severity.assigned);
        expect(res.ctx.facts.grades().some((g) => g.rule_id === id)).toBe(true);
      }
      expect(allSevs.has("high") || allSevs.has("critical"), `${id} expected High or Critical`).toBe(true);
    }
  });

  it("posture, network & storage (V-014, V-015, V-051): internet reach, ownership allowlists, and live use separate Critical, High, Medium, and Low", () => {
    const openDb = runFixtureWithFacts("V-014", "fixtures/rules/V-014/pos/public-database-open-on-its-port.json");
    expect(openDb.findings.some((f) => f.severity.assigned === "critical")).toBe(true);
    expect(
      openDb.ctx.facts.reads().some((r) => r.dimension === "reach" && r.fact === "internet" && r.status === "verified"),
    ).toBe(true);

    const missingSg = runFixtureWithFacts("V-014", "fixtures/rules/V-014/pos/database-groups-unobserved.json");
    expect(missingSg.findings.every((f) => f.state === "UNOBSERVED" && !f.exposure.internet)).toBe(true);
    expect(
      missingSg.ctx.facts
        .reads()
        .some((r) => r.dimension === "reach" && r.fact === "internet" && r.status === "unknown"),
    ).toBe(true);

    const cdnOpen = runFixtureWithFacts("V-014", "fixtures/rules/V-014/pos/origins-past-the-cdn.json");
    expect(cdnOpen.findings.some((f) => f.severity.assigned === "high")).toBe(true);
    const noCdn = runFixtureWithFacts("V-014", "fixtures/rules/V-014/pos/origins-past-the-cdn.json", (input) => ({
      ...input,
      policy: {
        ...input.policy,
        allowlists: { ...input.policy?.allowlists, cdn_provider: "none" },
      },
    }));
    expect(noCdn.findings).toEqual([]);
    expect(noCdn.ctx.facts.reads().some((r) => r.dimension === "environment" && r.fact === "cdn_declared")).toBe(true);

    const s3Sensitive = runFixtureWithFacts("V-015", "fixtures/rules/V-015/pos/bucket-pab-weak-sensitive.json");
    expect(s3Sensitive.findings.some((f) => f.facts.sensitive === true && f.severity.assigned === "critical")).toBe(
      true,
    );
    expect(s3Sensitive.findings.some((f) => f.facts.sensitive === false && f.severity.assigned === "high")).toBe(true);

    const s3Intentional = runFixtureWithFacts("V-015", "fixtures/rules/V-015/pos/intentionally-public-lowered.json");
    expect(s3Intentional.findings.every((f) => f.severity.assigned === "high")).toBe(true);
    expect(
      s3Intentional.ctx.facts
        .reads()
        .some((r) => r.dimension === "ownership" && r.fact === "intentionally_public_bucket"),
    ).toBe(true);

    const v051 = runFixtureWithFacts("V-051", "fixtures/rules/V-051/pos/groups-open-to-the-world.json");
    const v051Sevs = new Set(v051.findings.map((f) => f.severity.assigned));
    expect(v051Sevs.has("high") || v051Sevs.has("medium")).toBe(true);
    expect(v051Sevs.has("low")).toBe(true);
    expect(v051.ctx.facts.reads().some((r) => r.dimension === "use" && r.fact === "security_group_users")).toBe(true);
  });

  it("cognito (V-020, V-020a): internet reach and caller context grade High, Medium, and Low", () => {
    const v020Open = runFixtureWithFacts("V-020", "fixtures/rules/V-020/pos/open-signup-no-second-factor.json");
    expect(v020Open.findings.some((f) => f.facts.check === "signup_open" && f.severity.assigned === "high")).toBe(true);
    expect(v020Open.findings.some((f) => f.facts.check === "mfa_off" && f.severity.assigned === "medium")).toBe(true);

    const v020Weak = runFixtureWithFacts("V-020", "fixtures/rules/V-020/pos/weak-password-and-leaky-clients.json");
    expect(v020Weak.findings.every((f) => f.severity.assigned === "low")).toBe(true);

    const v020a = runFixtureWithFacts("V-020a", "fixtures/rules/V-020a/pos/accounts-minted-by-hand.json");
    expect(v020a.findings.some((f) => f.severity.assigned === "high")).toBe(true);
    const v020aBurst = runFixtureWithFacts("V-020a", "fixtures/rules/V-020a/pos/pool-walked-and-signup-burst.json");
    expect(v020aBurst.findings.some((f) => f.severity.assigned === "medium" || f.severity.assigned === "low")).toBe(
      true,
    );
  });

  it("vulnerabilities & updates (V-046, V-047, V-048, V-049): running, exploitation, exposure, and age facts grade Critical, High, Medium, and Low", () => {
    const v047 = runFixtureWithFacts("V-047", "fixtures/rules/V-047/pos/exploited-exposed-and-powerful.json");
    expect(v047.findings.every((f) => f.severity.assigned === "critical")).toBe(true);
    const v047Facts = new Set(v047.ctx.facts.reads().map((r) => `${r.dimension}.${r.fact}`));
    expect(v047Facts.has("use.vuln_running")).toBe(true);
    expect(v047Facts.has("use.vuln_exploited")).toBe(true);
    expect(v047Facts.has("reach.vuln_exposure")).toBe(true);
    expect(v047Facts.has("reach.vuln_power")).toBe(true);

    const v046 = runFixtureWithFacts("V-046", "fixtures/rules/V-046/pos/package-and-platform.json");
    expect(v046.findings.every((f) => f.severity.assigned !== "critical")).toBe(true);
    expect(v046.ctx.facts.grades().some((g) => g.rule_id === "V-046")).toBe(true);

    const v048 = runFixtureWithFacts("V-048", "fixtures/rules/V-048/pos/eks-extended-and-engine-past-end.json");
    expect(v048.findings.some((f) => f.severity.assigned === "high")).toBe(true);
    expect(v048.findings.some((f) => f.severity.assigned === "medium")).toBe(true);

    const v049 = runFixtureWithFacts("V-049", "fixtures/rules/V-049/pos/cache-db-search-and-patches.json");
    expect(v049.findings.some((f) => f.severity.assigned === "high")).toBe(true);
    expect(v049.findings.some((f) => f.severity.assigned === "medium")).toBe(true);
    expect(v049.findings.some((f) => f.severity.assigned === "low")).toBe(true);
  });

  it("case severity (src/intel): verified allowed jewel reach raises Critical/High while unknown possible/null reach does not", () => {
    const active: StatusResult = {
      status: "active_attack",
      open_status: "active_attack",
      basis: "anchor",
      quiet_since: null,
    };
    const suspected: StatusResult = {
      status: "suspected",
      open_status: "suspected",
      basis: "suspected",
      quiet_since: null,
    };
    const common = { phase: "quiet" as const, signals: [], findings: [] };

    expect(
      caseSeverity({ ...common, status: active, reach: caseJewelReach({ jewels: [{ certainty: "allowed" }] }, NOW) })
        .severity,
    ).toBe("critical");
    expect(
      caseSeverity({ ...common, status: active, reach: caseJewelReach({ jewels: [{ certainty: "possible" }] }, NOW) })
        .severity,
    ).toBe("high");
    expect(
      caseSeverity({ ...common, status: suspected, reach: caseJewelReach({ jewels: [{ certainty: "allowed" }] }, NOW) })
        .severity,
    ).toBe("high");
    expect(caseSeverity({ ...common, status: suspected, reach: caseJewelReach(null, NOW) }).severity).toBe("medium");
  });
});

describe("defend boundary invariant", () => {
  it("never imports the rules facts layer from src/defend", () => {
    const defendFiles = listTsFiles(join(ROOT, "src/defend"));
    expect(defendFiles.length).toBeGreaterThan(0);
    const violations = defendFiles.filter((file) => readFileSync(file, "utf8").includes("rules/facts"));
    expect(violations).toEqual([]);
  });
});
