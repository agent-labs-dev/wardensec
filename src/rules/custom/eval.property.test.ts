import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { ctxWith, entry } from "./__fixtures__/ctx.js";
import { keyed, NOW, randomEstate, snapshotOf } from "./__fixtures__/estate.js";
import { assetRuleFor, predicateFor } from "./__fixtures__/gen.js";
import { estimateRuleCost, inventoryCounts } from "./cost.js";
import { runCustomRules } from "./engine.js";
import { FIELD_TABLE } from "./fields.js";
import type { Wdc1Rule } from "./types.js";
import { isWdcRefusal, validateRule } from "./validate.js";

// the interpreter is deterministic, adding an `any` branch never removes a match, and the engine never spends more than
// the estimates it judged the rules by.

const valid = (r: Wdc1Rule) => !isWdcRefusal(validateRule(r, { table: FIELD_TABLE, fields_sha256: r.fields_sha256 }));

function run(records: ReturnType<typeof randomEstate>, rules: readonly Wdc1Rule[]) {
  const ctx = ctxWith(records);
  return runCustomRules({
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: ctx.clock.now,
    hub_account: ctx.run.hub_account,
    keyed,
    pack: [],
    custom: rules.map((r, i) => entry({ ...r, id: `CR-${String(i + 1).padStart(3, "0")}` })),
  });
}

describe("WDC1 interpreter properties", () => {
  it("is deterministic: the same rules over the same records, in any order, give the same findings", () => {
    property({ seed: 4401, runs: 60 }, (rand) => {
      const records = randomEstate(rand);
      const rules = Array.from({ length: 3 }, () => assetRuleFor(rand)).filter(valid);
      const a = run(records, rules);
      const b = run(rand.shuffle(records), rules);
      const key = (r: typeof a) => r.findings.map((f) => f.fingerprint).sort();
      expect(key(b)).toEqual(key(a));
      expect(b.signals).toEqual(a.signals);
    });
  });

  it("is monotone in any: adding a branch never removes a match", () => {
    property({ seed: 4402, runs: 120 }, (rand) => {
      const records = randomEstate(rand);
      const base = assetRuleFor(rand);
      if (base.match.over !== "asset") return;
      const fields = FIELD_TABLE.kinds[base.match.kind] ?? [];
      const wider: Wdc1Rule = {
        ...base,
        match: { ...base.match, where: { any: [base.match.where, predicateFor(fields, rand, 2)] } },
      };
      if (!valid(base) || !valid(wider)) return;
      const before = new Set(run(records, [base]).findings.map((f) => f.eid));
      const after = new Set(run(records, [wider]).findings.map((f) => f.eid));
      for (const eid of before) expect(after.has(eid)).toBe(true);
    });
  });

  it("never spends more visits than the estimates it judged its rules by", () => {
    property({ seed: 4403, runs: 60 }, (rand) => {
      const records = randomEstate(rand);
      const rules = Array.from({ length: 4 }, () => assetRuleFor(rand)).filter(valid);
      const r = run(records, rules);
      const snap = snapshotOf(records);
      const counts = inventoryCounts(FIELD_TABLE, snap.byKind, NOW);
      const bound = rules.reduce((n, x) => n + estimateRuleCost(x, counts), 0);
      expect(r.custom.visits).toBeLessThanOrEqual(bound);
    });
  });
});
