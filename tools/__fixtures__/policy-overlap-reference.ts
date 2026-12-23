import { asList, bindsPrincipal, glob, globsOverlap, type Policy, type Statement } from "../policy-eval.js";

const actionsOf = (s: Statement): string[] => (s.NotAction !== undefined ? ["*"] : asList(s.Action));
const resourcesOf = (s: Statement): string[] => (s.NotResource !== undefined ? ["*"] : asList(s.Resource));
const sampleOf = (pattern: string): string => pattern.replace(/[*?]/g, "x");

function actionsOverlap(a: readonly string[], b: readonly string[]): boolean {
  return a.some((p) => b.some((q) => globsOverlap(p, q, true)));
}

function resourcesOverlap(a: readonly string[], b: readonly string[], keys: readonly string[]): boolean {
  const candidates = [...a.map(sampleOf), ...b.map(sampleOf), ...keys];
  const hits = (patterns: readonly string[], key: string) => patterns.some((p) => glob(p, key, false));
  return candidates.some((key) => hits(a, key) && hits(b, key));
}

function requestKeys(s: Statement): string[] {
  const keys = new Set<string>();
  for (const block of Object.values(s.Condition ?? {}))
    for (const key of Object.keys(block)) if (key !== "aws:PrincipalArn") keys.add(key);
  return [...keys].sort();
}

// The original per-principal pair walk, retained as the comparison for the optimized implementation.
export function referenceParallelStatements(
  policy: Policy,
  principals: readonly string[],
  keys: readonly string[] = [],
): string[] {
  const issues = new Set<string>();
  for (const principal of principals) {
    const bound = policy.Statement.filter((s) => bindsPrincipal(s, principal));
    for (let i = 0; i < bound.length; i++) {
      for (let j = i + 1; j < bound.length; j++) {
        const a = bound[i] as Statement;
        const b = bound[j] as Statement;
        if (a.Effect !== b.Effect) continue;
        if (!actionsOverlap(actionsOf(a), actionsOf(b))) continue;
        if (!resourcesOverlap(resourcesOf(a), resourcesOf(b), keys)) continue;
        if (a.Effect === "Deny") {
          const ka = requestKeys(a);
          if (ka.length === 0 || ka.join(" ") !== requestKeys(b).join(" ")) continue;
        }
        issues.add(`${principal}: ${a.Sid ?? "statement"} and ${b.Sid ?? "statement"} are one rule written twice`);
      }
    }
  }
  return [...issues];
}
