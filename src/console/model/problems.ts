import type { DashboardInput } from "../../render/dashboard-types.js";
import { projectScope } from "../../rules/evidence-view.js";
import { isOpen } from "../pages/findings.js";

type Finding = DashboardInput["findings"][number];
const SEVERITY = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;

/** Fold repeat reports only when a rule names the same condition and resources once per region. */
export function openProblems(rows: readonly Finding[]): Finding[][] {
  const problems = new Map<string, Finding[]>();
  const separate: Finding[][] = [];
  for (const finding of rows) {
    if (!isOpen(finding) || finding.parked !== undefined || finding.severity === "info") continue;
    const { account, region, cluster } = projectScope(finding);
    if (
      region === null ||
      region === "global" ||
      cluster !== null ||
      (finding.resources_total ?? finding.resources.length) > finding.resources.length
    ) {
      separate.push([finding]);
      continue;
    }
    const handles = finding.resources.map((r) => r.handle).sort();
    const key = JSON.stringify([account, finding.rule_id, finding.severity, finding.title, handles]);
    const group = problems.get(key) ?? [];
    group.push(finding);
    problems.set(key, group);
  }
  for (const group of problems.values()) {
    if (new Set(group.map((f) => projectScope(f).region)).size === group.length) separate.push(group);
    else for (const finding of group) separate.push([finding]);
  }
  return separate.sort((a, b) => {
    const x = a[0];
    const y = b[0];
    if (x === undefined || y === undefined) return 0;
    return SEVERITY[x.severity] - SEVERITY[y.severity];
  });
}
