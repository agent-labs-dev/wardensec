import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { LANE_RULE_WHAT } from "../src/lane/rules/index.js";
import { RULES } from "../src/rules/index.js";
import { LOWERED_BY } from "../src/rules/lowering.js";
import { PASS_THROUGH } from "../src/rules/pass-through.js";
import { COVERAGE_DOC, coverageMarkdown, coverageRows } from "./coverage-list.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

describe("the written coverage list", () => {
  const rows = coverageRows();

  it("lists every rule that runs, scheduled and live, once", () => {
    const ids = rows.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.sort()).toEqual([...RULES.map((r) => r.id), ...Object.keys(LANE_RULE_WHAT)].sort());
  });

  it("marks each provider pass-through and each context input that may lower a grade", () => {
    for (const p of PASS_THROUGH) {
      const row = rows.find((r) => r.id === p.rule);
      expect(row?.basis).toMatch(/pass-through/);
      expect(row?.grade).toContain(`${p.check} copies the ${p.provider} score`);
    }
    for (const [rule, tokens] of Object.entries(LOWERED_BY)) {
      expect(rows.find((r) => r.id === rule)?.lowers).toBe(tokens.join(", "));
    }
  });

  it("names every input a check reads, its optional inputs among them, not only the rule's own list", () => {
    for (const rule of RULES) {
      const inputs = rows.find((r) => r.id === rule.id)?.inputs ?? "";
      const [required = "", optional = ""] = (inputs.split("; Known good: ")[0] ?? "").split("; when present: ");
      for (const c of rule.checks ?? []) {
        for (const need of c.needs) expect(required.split(", "), `${rule.id} ${c.id}`).toContain(need);
        for (const need of c.optional ?? [])
          expect(inputs.split(/, |; when present: /), `${rule.id} ${c.id}`).toContain(need);
      }
      const shared = optional.split(", ").filter((x) => x !== "" && required.split(", ").includes(x));
      expect(shared, rule.id).toEqual([]);
    }
    expect(rows.some((r) => r.inputs.includes("; when present: "))).toBe(true);
  });

  it("names V-021's actual grading inputs: its edge records and the declared egress in Known good", () => {
    expect(rows.find((r) => r.id === "V-021")?.inputs).toBe(
      "ec2.address, ec2.nat_gateway, ec2.security_group; when present: k8s.ingress, k8s.service; Known good: network.org_egress_cidrs",
    );
    expect(rows.find((r) => r.id === "V-041")?.inputs).toContain("; Known good: allowlists.dormant_by_design");
  });

  it("is the file under docs/reference, as generated", () => {
    expect(readFileSync(resolve(ROOT, COVERAGE_DOC), "utf8")).toBe(coverageMarkdown(rows));
  });
});
