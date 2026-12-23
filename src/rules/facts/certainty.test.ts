import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { type Finding, sevRank } from "../../model/index.js";
import { gradeCases } from "../__fixtures__/grade-cases.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { isMetaRule, type Rule, type RuleCtx } from "../types.js";
import { type AnyVerifiedFact, unknown } from "./index.js";

// Less certainty never grades higher: every rule's outcome branches (the grade cases take every declared escalation
// and lowering step) run once as observed and once with every reach and ownership fact the run proved left unknown.
// Each uncertain finding is graded no higher than its own proven counterpart. The ownership facts that only ever lower
// a grade stay proven: a principal Warden installed (V-003), a known outside vendor (V-017a), a role dormant by design
// (V-041), an intentionally public bucket (V-015) and a reviewed cluster administrator (V-012). Left unknown, such a
// mitigation rightly keeps the grade. A rule that evaluates a policy itself has its own generated case
// (edge/V-037.policy.test.ts).
const MITIGATIONS: ReadonlySet<string> = new Set([
  "isOwnPrincipalHash",
  "callerKnownExternal",
  "dormantByDesign",
  "intentionallyPublicBucket",
  "clusterAdmin",
]);

const isFact = (v: unknown): v is AnyVerifiedFact =>
  typeof v === "object" && v !== null && "status" in v && "dimension" in v && "fact" in v && "provenance" in v;

function uncertain<T extends object>(facts: T, keep: ReadonlySet<string> = new Set()): T {
  return new Proxy(facts, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver);
      if (typeof value !== "function" || keep.has(String(key))) return value;
      return (...args: unknown[]) => {
        const out = value.apply(target, args);
        return isFact(out) && out.status === "verified"
          ? unknown(out.dimension, out.fact, "left_unknown", out.provenance)
          : out;
      };
    },
  });
}

function graded(rule: Rule, input: RuleCtxInput, degrade: boolean): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  if (degrade) {
    const facts = ctx.facts as { -readonly [K in keyof RuleCtx["facts"]]: RuleCtx["facts"][K] };
    facts.reach = uncertain(facts.reach);
    facts.ownership = uncertain(facts.ownership, MITIGATIONS);
  }
  const result = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
  expect(result.errors).toEqual([]);
  return calibrateAll(result.findings, new Map(), ctx.run.packs).findings;
}

const check = (rule: Rule, f: Finding): string => String(f.facts.code ?? f.facts[rule.checkFact ?? "check"] ?? f.title);

describe("less certainty never grades higher", () => {
  it.each(gradeCases.map(({ rule, name, input }) => ({ id: rule.id, name, rule, input })))(
    "$id $name",
    ({ rule, input }) => {
      const proven = graded(rule, input(), false);
      const worst = (rows: Finding[], key: "floor" | "assigned") =>
        Math.max(-1, ...rows.map((f) => sevRank(f.severity[key])));
      for (const f of graded(rule, input(), true)) {
        // Its own proven counterpart: the same finding (fingerprint), else the same check on the same resources. One
        // raised only when uncertain has none, and is held to the proven findings of its check.
        const resources = (x: Finding) => x.resources.map((r) => r.handle).join(",");
        const own = proven.filter((p) => p.fingerprint === f.fingerprint);
        const same = proven.filter((p) => check(rule, p) === check(rule, f));
        const sameResources = same.filter((p) => resources(p) === resources(f));
        const against =
          own.length > 0 ? own : sameResources.length > 0 ? sameResources : same.length > 0 ? same : proven;
        expect(sevRank(f.severity.floor), `${check(rule, f)} floor`).toBeLessThanOrEqual(worst(against, "floor"));
        expect(sevRank(f.severity.assigned), `${check(rule, f)} assigned`).toBeLessThanOrEqual(
          worst(against, "assigned"),
        );
        expect(f.exposure.internet && !against.some((p) => p.exposure.internet)).toBe(false);
        expect(f.exposure.external_principal && !against.some((p) => p.exposure.external_principal)).toBe(false);
      }
    },
  );
});
