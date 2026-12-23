import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { keyed, NOW, randomEstate, rule, snapshotOf } from "./__fixtures__/estate.js";
import { assetRuleFor } from "./__fixtures__/gen.js";
import { estimateRuleCost, inventoryCounts, nodesOf, RULE_NODE_BUDGET, ruleBudgetRefusal } from "./cost.js";
import { type CompiledAssetRule, type Counter, compileRule, evalAssetRecord } from "./eval.js";
import { FIELD_TABLE } from "./fields.js";
import { buildRelationIndex, relationOf } from "./relations.js";
import type { P } from "./types.js";
import { isWdcRefusal, validateRule } from "./validate.js";

// the cost estimate is FQ's model (an upper bound on visits from index sizes alone) and it bounds the interpreter's
// count on generated rules over generated estates.

describe("WDC1 cost", () => {
  // review: every value an atom reads is a visit, so the estimate adds, per atom, the field's values over the kind
  // (and, per join edge or event, the most on one record).
  it("is records times nodes plus values read, plus one lookup per source and the join's nodes per edge", () => {
    const counts = {
      records: { "ec2.instance": 10 },
      edges: { instance_role: 7 },
      events: { "iam.amazonaws.com|CreateUser": 5 },
      values: {
        "ec2.instance|EnaSupport": { sum: 0, max: 0 },
        "ec2.instance|PublicIpAddress": { sum: 0, max: 0 },
        "iam.role|id": { sum: 0, max: 0 },
        "iam.user|id": { sum: 0, max: 0 },
        "event|EnaSupport": { sum: 0, max: 0 },
        "event|PublicIpAddress": { sum: 0, max: 0 },
      },
    };
    const where: P = { all: [{ eq: ["EnaSupport", true] }, { exists: "PublicIpAddress" }] };
    expect(nodesOf(where)).toBe(3);
    expect(estimateRuleCost(rule({ over: "asset", kind: "ec2.instance", where }), counts)).toBe(30);
    const listed = {
      ...counts,
      values: { ...counts.values, "ec2.instance|EnaSupport": { sum: 40, max: 9 }, "iam.role|id": { sum: 7, max: 1 } },
    };
    expect(estimateRuleCost(rule({ over: "asset", kind: "ec2.instance", where }), listed)).toBe(30 + 40);
    // A field nobody measured admits nothing.
    const { "ec2.instance|PublicIpAddress": _, ...unmeasured } = counts.values;
    expect(
      estimateRuleCost(rule({ over: "asset", kind: "ec2.instance", where }), { ...counts, values: unmeasured }),
    ).toBe(Number.POSITIVE_INFINITY);
    expect(
      estimateRuleCost(
        rule({
          over: "asset",
          kind: "ec2.instance",
          where,
          join: { via: "instance_role", where: { exists: "id" }, mode: "any" },
        }),
        counts,
      ),
    ).toBe(30 + 10 + 7);
    expect(
      estimateRuleCost(
        rule({
          over: "asset",
          kind: "ec2.instance",
          where,
          join: { via: "instance_role", where: { exists: "id" }, mode: "any" },
        }),
        listed,
      ),
    ).toBe(30 + 40 + 10 + 7 * (1 + 1));
    expect(
      estimateRuleCost(
        rule({ over: "event", calls: ["iam.amazonaws.com|CreateUser"], where, principal: { where: { exists: "id" } } }),
        counts,
      ),
    ).toBe(5 * (3 + 1 + 1));
  });

  it("refuses exactly over the per-rule budget, by FQ's test", () => {
    expect(ruleBudgetRefusal(RULE_NODE_BUDGET, RULE_NODE_BUDGET)).toBe(false);
    expect(ruleBudgetRefusal(RULE_NODE_BUDGET + 1, RULE_NODE_BUDGET)).toBe(true);
  });

  it("bounds the interpreter's visits on generated rules over generated estates", () => {
    let judged = 0;
    let visited = 0;
    property({ seed: 3303, runs: 150 }, (rand) => {
      const snap = snapshotOf(randomEstate(rand));
      const r = assetRuleFor(rand);
      const v = validateRule(r, { table: FIELD_TABLE, fields_sha256: r.fields_sha256 });
      if (isWdcRefusal(v)) return; // a generated tree over a limit says nothing about cost
      const counts = inventoryCounts(FIELD_TABLE, snap.byKind, NOW);
      const estimate = estimateRuleCost(r, counts);
      const compiled = compileRule(r, FIELD_TABLE, { keyed }) as CompiledAssetRule;
      const rel = r.match.over === "asset" && r.match.join !== undefined ? relationOf(r.match.join.via) : undefined;
      const index = rel === undefined ? undefined : buildRelationIndex(rel, FIELD_TABLE, snap.byKind, NOW);
      const counter: Counter = { visits: 0 };
      for (const rec of snap.byKind(compiled.kind)) evalAssetRecord(compiled, rec, NOW, index, counter);
      expect(counter.visits).toBeLessThanOrEqual(estimate);
      judged += 1;
      visited += counter.visits;
    });
    expect(judged).toBeGreaterThan(100);
    expect(visited).toBeGreaterThan(0);
  });
});
