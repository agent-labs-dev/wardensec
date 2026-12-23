import type { EventFamilyCoverage } from "../model/event.js";
import type { Rule } from "../rules/types.js";

// what each rule's event checks were handed, on its rules.totals row. A rule that fired nothing is then read as "no event"
// or as "its names were not read" without guessing. Counts are name x account-region pairs over the run's event reads.
export interface RuleInputRow {
  events: number;
  names_whole: number;
  names_capped: number;
  names_unread: number;
}

export function ruleInputs(
  rules: readonly Pick<Rule, "id" | "eventWatch">[],
  events: readonly { event_name: string }[],
  scopes: readonly { families: readonly EventFamilyCoverage[] }[],
): Map<string, RuleInputRow> {
  const byName = new Map<string, number>();
  for (const e of events) byName.set(e.event_name, (byName.get(e.event_name) ?? 0) + 1);
  const out = new Map<string, RuleInputRow>();
  for (const rule of rules) {
    const watched = new Set<string>(rule.eventWatch ?? []);
    if (watched.size === 0) continue;
    const row: RuleInputRow = { events: 0, names_whole: 0, names_capped: 0, names_unread: 0 };
    for (const name of watched) row.events += byName.get(name) ?? 0;
    for (const scope of scopes) {
      for (const f of scope.families) {
        for (const n of f.names) {
          if (!watched.has(n.name)) continue;
          if (n.exhausted) row.names_whole += 1;
          else if (n.stop === "PageBudget") row.names_capped += 1;
          else row.names_unread += 1;
        }
      }
    }
    out.set(rule.id, row);
  }
  return out;
}
