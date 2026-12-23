import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { type Finding, Sev } from "../model/index.js";
import { baseInput } from "./__fixtures__/estate.js";
import { SCENARIOS } from "./__fixtures__/severity-calibration.js";
import { RuleCtxInput } from "./ctx.js";
import { checkOfFinding } from "./engine.js";
import { detectorAbsentRegions } from "./finding-checks.js";
import { RULES, runDetection } from "./index.js";
import type { Rule } from "./types.js";

function checkOf(rule: Rule, finding: Finding): string | undefined {
  return checkOfFinding(rule, finding) ?? (typeof finding.facts.clause === "string" ? finding.facts.clause : undefined);
}

type Verdict = Sev | "clear" | "not read";

function readLabels(): Map<string, { verdict: Verdict; reason: string }> {
  const labels = new Map<string, { verdict: Verdict; reason: string }>();
  const source = readFileSync(new URL("./__fixtures__/severity-calibration.tsv", import.meta.url), "utf8");
  for (const line of source.split(/\r?\n/)) {
    if (line === "" || line.startsWith("#")) continue;
    const [id, raw, reason, extra] = line.split("\t");
    if (!id || !reason?.trim() || extra !== undefined || labels.has(id)) throw new Error(`Invalid label row: ${id}`);
    const verdict = raw === "clear" || raw === "not read" ? raw : Sev.parse(raw);
    labels.set(id, { verdict, reason });
  }
  return labels;
}

it("measures posture severity agreement and requires unread evidence to have no grade", () => {
  const lines: string[] = [];
  const failures: string[] = [];
  const labels = readLabels();
  for (const [ruleId, cases] of SCENARIOS) {
    const rule = RULES.find((entry) => entry.id === ruleId);
    if (rule === undefined) throw new Error(`Unknown calibration rule: ${ruleId}`);
    let graded = 0;
    let severityAgreements = 0;
    let agreements = 0;
    const differences: string[] = [];
    for (const [id, input, target] of cases) {
      const name = `${ruleId}/${id}`;
      const entry = labels.get(id);
      if (entry === undefined) throw new Error(`Missing or duplicate case label: ${name}`);
      const { verdict: label, reason } = entry;
      labels.delete(id);
      const out = runDetection({ ctx: RuleCtxInput.parse(baseInput(input)), rules: [rule] });
      expect(out.feedback.errors, name).toEqual([]);
      expect(out.feedback.rejected, name).toEqual([]);

      const selector = target?.check;
      const matchesCheck = (check: string | undefined) =>
        selector === undefined ||
        (typeof selector === "string" ? check === selector : selector.some((key) => key === check));
      const matchesRegion = (region: string | undefined) => target?.region === undefined || region === target.region;
      const findings = out.findings.filter(
        (f) =>
          f.rule_id === ruleId &&
          f.mode === "state" &&
          matchesCheck(checkOf(rule, f)) &&
          (matchesRegion(f.region) ||
            (target?.region !== undefined && detectorAbsentRegions(f).includes(target.region))),
      );
      // Unobserved records carry a severity field in the finding schema without making a current claim.
      const assessed = findings.filter((f) => f.state !== "UNOBSERVED");
      const actual: Verdict[] = assessed.map((f) => f.severity.assigned);
      const unread =
        findings.some((f) => f.state === "UNOBSERVED") ||
        out.feedback.unobserved.some(
          (gap) =>
            gap.rule_id === ruleId &&
            (target?.need === undefined || gap.need === target.need) &&
            (gap.check === undefined || matchesCheck(gap.check)) &&
            (gap.scope?.region === undefined || matchesRegion(gap.scope.region)),
        );
      if (unread) actual.push("not read");
      if (actual.length === 0) actual.push("clear");

      const agreed = actual.length === 1 && actual[0] === label;
      const severityCase = label !== "clear" && label !== "not read";
      graded += Number(severityCase);
      severityAgreements += Number(severityCase && agreed);
      agreements += Number(agreed);
      if (agreed) continue;
      const grades = assessed.map(({ severity }) => [severity.floor, ...severity.reasons].join(", "));
      const grading = grades.length === 0 ? "" : ` Engine floor and modifiers: ${grades.join(" / ")}.`;
      const difference = `${name} expected ${label}, got ${actual.join(", ")}. ${reason}${grading}`;
      differences.push(difference);
      failures.push(difference);
    }
    const coverage = graded < 5 ? " (fewer than 5 severity cases, too few for a rule-wide conclusion)" : "";
    lines.push(
      `${ruleId} ${agreements}/${cases.length} outcomes, ${severityAgreements}/${graded} severity grades${coverage}`,
      ...differences,
    );
  }
  const covered = new Set(SCENARIOS.map(([id]) => id));
  const unlabelled = RULES.filter((r) => r.mode.includes("state") && !covered.has(r.id)).map((r) => r.id);
  lines.push(`State-capable rules outside this corpus (0 cases) ${unlabelled.join(", ")}`);
  process.stdout.write(`${lines.join("\n")}\n`);
  expect([...labels.keys()], "labels without scenarios").toEqual([]);
  expect(failures).toEqual([]);
});
