import { describe, expect, it } from "vitest";
import { NOW, snapshotOf } from "../../src/rules/custom/__fixtures__/estate.js";
import {
  estimateRuleCost,
  GROUP_CPU_MS,
  GROUP_NODE_BUDGET,
  inventoryCounts,
  RULE_NODE_BUDGET,
} from "../../src/rules/custom/cost.js";
import { FIELD_TABLE } from "../../src/rules/custom/fields.js";
import { benchCustomRules, benchLongLists, longListEstate, longListRule } from "./custom-rules.bench.js";

// the budgets held by a benchmark (offline). A full group of 100 twelve-node rules with a join over 3,500 instances
// fits each group's 5 million visits and runs whole; the same groups over 12,000 instances do not, and the rules past
// the budget are skipped with CUSTOM_RULE_BUDGET while the pack's group keeps its own budget. (12,000, not 14,000,
// since values read count as visits: at 14,000 one rule's estimate is over the per-rule 200,000 and none runs.)

describe("the written-rule budget bench", () => {
  it("runs a full pack and a full customer group inside their visit and CPU budgets", { timeout: 120_000 }, () => {
    // The engine's CPU cap is held off here so a loaded machine cannot turn a visit test into a timing test.
    const b = benchCustomRules(3_500, 100, false);
    const { pack, custom, signals } = b.result;
    expect(signals).toEqual([]);
    expect(pack.evaluated).toHaveLength(100);
    expect(custom.evaluated).toHaveLength(100);
    expect(pack.visits).toBeLessThanOrEqual(GROUP_NODE_BUDGET);
    expect(custom.visits).toBeLessThanOrEqual(GROUP_NODE_BUDGET);
    expect(pack.visits / 100).toBeLessThanOrEqual(RULE_NODE_BUDGET);
    // The CPU is reported; the engine enforces each group's 2 s itself (engine.test.ts).
    process.stdout.write(
      `custom-rules bench: ${b.records} records, pack ${pack.visits} visits, customer ${custom.visits} visits, ${b.cpu_ms.toFixed(0)} ms cpu for both (budget ${GROUP_CPU_MS} ms each)\n`,
    );
  });

  it("skips what does not fit the group budget, group by group", { timeout: 120_000 }, () => {
    const b = benchCustomRules(12_000);
    const { pack, custom, signals } = b.result;
    expect(pack.evaluated.length).toBeGreaterThan(0);
    expect(custom.evaluated.length).toBeGreaterThan(0);
    // Visits or CPU, whichever the group runs out of first: either way the rest are skipped, said, never silent.
    expect(pack.evaluated.length).toBeLessThan(100);
    expect(custom.evaluated.length).toBeLessThan(100);
    expect(pack.visits).toBeLessThanOrEqual(GROUP_NODE_BUDGET);
    expect(custom.visits).toBeLessThanOrEqual(GROUP_NODE_BUDGET);
    expect(signals.every((s) => s.code === "CUSTOM_RULE_BUDGET")).toBe(true);
    expect(signals).toHaveLength(200 - pack.evaluated.length - custom.evaluated.length);
  });

  // An allow-list rule the old estimate admitted (3 any-groups of 16 atoms over 3,800 groups: 197,600)
  // made 68,400 visits that each compared whole lists, and ran for seconds. Values read now count, so the estimate
  // grows with the lists and the rule is refused before it starts; one that is admitted stays inside its estimate.
  it("refuses a rule over long lists before it runs, and keeps an admitted one inside its estimate", {
    timeout: 120_000,
  }, () => {
    const refused = benchLongLists(3_800, 60, 3, 16);
    expect(refused.result.signals).toEqual([
      expect.objectContaining({
        code: "CUSTOM_RULE_BUDGET",
        facts: expect.objectContaining({ reason: "rule_visits" }),
      }),
    ]);
    expect(refused.result.custom).toMatchObject({ evaluated: [], visits: 0 });
    const admitted = benchLongLists(3_800, 20, 1, 1);
    const counts = inventoryCounts(FIELD_TABLE, snapshotOf(longListEstate(3_800, 20)).byKind, NOW);
    const estimate = estimateRuleCost(longListRule(1, 1), counts);
    expect(estimate).toBeLessThanOrEqual(RULE_NODE_BUDGET);
    expect(admitted.result.custom.evaluated).toEqual(["CR-001"]);
    expect(admitted.result.custom.visits).toBeLessThanOrEqual(estimate);
    process.stdout.write(
      `custom-rules long lists: refused in ${refused.cpu_ms.toFixed(0)} ms cpu; admitted ${admitted.result.custom.visits}/${estimate} visits in ${admitted.cpu_ms.toFixed(0)} ms cpu\n`,
    );
  });
});
