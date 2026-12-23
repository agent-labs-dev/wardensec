import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { isMetaRule, type Rule } from "../types.js";

export function gradeObservations(rule: Rule, input: RuleCtxInput) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const grade = ctx.facts.grade;
  const paths: string[] = [];
  const declared: string[] = [],
    taken: string[] = [];
  ctx.facts.grade = (spec) => {
    const result = grade(spec);
    const moves: string[] = [];
    for (const [direction, steps] of [
      ["raise", spec.escalate],
      ["lower", spec.lower],
    ] as const) {
      for (const step of steps ?? []) {
        const branch = `${rule.id} ${direction} ${step.when.fact}`;
        declared.push(branch);
        if (step.when.status === "verified" && step.when.value) {
          taken.push(branch);
          moves.push(`${direction} ${step.when.fact}`);
        }
      }
    }
    paths.push(
      [`base ${spec.base}..${spec.ceiling}`, ...moves, `grade ${result.floor}..${result.ceiling}`].join(" / "),
    );
    return result;
  };
  const result = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
  if (result.errors.length || result.rejected.length) throw Error(`Invalid grading run for ${rule.id}`);
  const floors = result.findings.map((f) => {
    const check = f.facts.code ?? f.facts[rule.checkFact ?? "check"] ?? f.title;
    const details = Object.entries(f.facts)
      .filter(
        ([key]) =>
          key.startsWith("floor_without_") ||
          key === "native_priority" ||
          (rule.id === "V-026" && key === "baseline_days"),
      )
      .map(([key, value]) => ` ${key}=${value}`)
      .join("");
    const refs = f.evidence.map((citation) => citation.ref).join(",");
    const reach =
      f.facts.check === "origin_writable"
        ? ` external=${f.exposure.external_principal} internet=${f.exposure.internet} title=${f.title} note=${f.coverage_note?.replace(/\b\d{12}\b/g, "[account]") ?? ""}`
        : "";
    return `${check} ${f.severity.floor}..${f.severity.ceiling}${details} cites=[${refs}]${reach}`;
  });
  const counts = new Map<string, number>();
  for (const line of [...floors, ...paths]) counts.set(line, (counts.get(line) ?? 0) + 1);
  const summary = [...counts]
    .map(([line, n]) => (n === 1 ? line : `${line} (×${n})`))
    .sort()
    .join("\n");
  return { declared, taken, floors, paths: summary };
}
