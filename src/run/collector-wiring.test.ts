import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { LANDED_AWS_COLLECTORS } from "../collectors/aws/index.js";
import { KIND_COLLECTOR } from "../model/evidence.js";
import type { CollectorId } from "../model/receipt.js";
import { PHASE1_COLLECTORS } from "../model/receipt.js";
import { RULES } from "../rules/index.js";
import type { Rule } from "../rules/types.js";

// a rule whose evidence kind is vouched for by a collector the run never dispatches lands UNOBSERVED on every install
// (wiring audit 2, A5/A6). This guard fails when any rule's kind names a collector with no `case` in run/collect.ts and
// no entry in the explicit pending list below. The list shrinks as collectors are wired; adding a rule that reads an
// unwired collector's kind without a list entry fails the build, so it cannot land unnoticed.

// Collectors the run reads somewhere other than the per-cell switch in collect.ts.
const READ_ELSEWHERE: Readonly<Partial<Record<CollectorId, string>>> = {
  k8s: "collect_k8s step (run/collect.ts collectK8s), one in-cluster cell per cluster",
  selfcheck: "the selfcheck step reads Warden's own rules and alarms",
};

const COLLECT_SOURCE = readFileSync(new URL("./collect.ts", import.meta.url), "utf8");

function collectCases(): Set<string> {
  // The per-cell dispatch: `if (cell.collector === "iam")` for the global ones, then the switch's `case "<collector>":`.
  const switchCases = [...COLLECT_SOURCE.matchAll(/^\s{6}case "([a-z0-9-]+)":/gm)].map((m) => m[1] as string);
  const ifCases = [...COLLECT_SOURCE.matchAll(/cell\.collector === "([a-z0-9-]+)"/g)].map((m) => m[1] as string);
  return new Set([...switchCases, ...ifCases]);
}

function kindsOf(rule: Rule): string[] {
  const needs = [
    ...rule.needs,
    ...(rule.checks ?? []).flatMap((c) => [...c.needs, ...(c.optional ?? []), ...(c.snapshot_needs?.kinds ?? [])]),
  ];
  return needs.map((n) => String(n)).filter((n) => n in KIND_COLLECTOR);
}

function readerCollectors(): Map<CollectorId, string[]> {
  const out = new Map<CollectorId, string[]>();
  for (const rule of RULES) {
    for (const kind of kindsOf(rule)) {
      const collector = KIND_COLLECTOR[kind as keyof typeof KIND_COLLECTOR];
      if (collector === null || collector === undefined) continue;
      out.set(collector, [...new Set([...(out.get(collector) ?? []), rule.id])]);
    }
  }
  return out;
}

describe("rule-to-collector wiring guard", () => {
  const cases = collectCases();

  it("every collector a rule reads has a run case or is read elsewhere: none waits to be wired", () => {
    const unwired = [...readerCollectors()]
      .filter(([c]) => !cases.has(c) && !(c in READ_ELSEWHERE))
      .map(([c, rules]) => `${c} (read by ${rules.join(", ")})`);
    expect(unwired).toEqual([]);
  });

  it("every landed collector has a case and every phase-1 cell collector is landed", () => {
    for (const c of LANDED_AWS_COLLECTORS) expect(cases.has(c), c).toBe(true);
    for (const c of PHASE1_COLLECTORS) {
      if (c === "k8s") continue;
      expect(LANDED_AWS_COLLECTORS.includes(c), `${c} planned but not landed`).toBe(true);
    }
  });
});
