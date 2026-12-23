import type { Finding } from "../../model/finding.js";
import { checkOfFinding } from "../../rules/engine.js";
import { loadRuleFixture, runFixture } from "../../rules/fixtures.js";
import { RULES } from "../../rules/index.js";
import { triggerOfForTest } from "../cases.js";

// Read as a fresh finding at medium or above: the bar any seed must pass.
function fresh(f: Finding): Finding {
  const low = f.severity.assigned === "info" || f.severity.assigned === "low";
  const severity = low ? { floor: "medium", ceiling: "medium", assigned: "medium", reasons: [] } : f.severity;
  return { ...f, state: "NEW", severity } as Finding;
}

/** Whether each rule's findings seed a case, by `rule code mode`, over every rule's positive fixtures. */
export function seedingTable(): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  for (const rule of RULES) {
    for (const path of rule.fixtures.positive) {
      for (const f of runFixture(rule, loadRuleFixture(path)).findings) {
        const key = `${rule.id} ${checkOfFinding(rule, f) ?? "-"} ${f.mode}`;
        out[key] = (out[key] ?? false) || triggerOfForTest(fresh(f)) !== undefined;
      }
    }
  }
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)));
}
