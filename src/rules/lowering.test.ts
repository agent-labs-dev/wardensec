import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PROVENANCE_WORDS } from "../console/words/provenance.js";
import { RULES } from "./index.js";
import { LOWERED_BY, LOWERING_READS } from "./lowering.js";

const ROOT = fileURLToPath(new URL(".", import.meta.url));

// Every rule source file, walked from the tree: a new rule that writes `lowered_by` is found without a list.
function ruleSources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return e.name === "__fixtures__" ? [] : ruleSources(path);
    return /^V-\d{3}[a-z]?(?:\.[a-z-]+)?\.ts$/.test(e.name) && !e.name.endsWith(".test.ts") ? [path] : [];
  });
}

describe("the context inputs that lower a grade", () => {
  const written = ruleSources(ROOT).flatMap((path) => {
    const rule = /(V-\d{3}[a-z]?)/.exec(path)?.[1] ?? "";
    const text = readFileSync(path, "utf8");
    return [...text.matchAll(/lowered_by(?::| =) "([a-z_]+)"/g)].map((m) => ({ rule, token: m[1] as string, path }));
  });

  it("finds them in the rule sources", () => {
    expect(new Set(written.map((w) => w.rule))).toEqual(new Set(Object.keys(LOWERED_BY)));
  });

  it("lists every token a rule writes, and words for each", () => {
    for (const w of written) {
      expect(LOWERED_BY[w.rule], w.path).toContain(w.token);
    }
    for (const token of Object.values(LOWERED_BY).flat()) {
      expect(PROVENANCE_WORDS.lowered_by[token], token).toMatch(/\.$/);
      expect(
        written.some((w) => w.token === token),
        token,
      ).toBe(true);
    }
  });

  it("names every record a lowering rule reads that its declared needs do not", () => {
    expect(Object.keys(LOWERING_READS).sort()).toEqual(Object.keys(LOWERED_BY).sort());
    for (const id of Object.keys(LOWERED_BY)) {
      const rule = RULES.find((r) => r.id === id);
      if (rule === undefined) throw new Error(id);
      const declared = new Set<string>([
        ...rule.needs,
        ...(rule.checks ?? []).flatMap((c) => [...c.needs, ...(c.optional ?? []), ...(c.snapshot_needs?.kinds ?? [])]),
      ]);
      const text = ruleSources(ROOT)
        .filter((path) => path.includes(`${id}.ts`))
        .map((path) => readFileSync(path, "utf8"))
        .join("\n");
      const read = new Set([...text.matchAll(/byKind\("([a-z0-9_.]+)"/g)].map((m) => m[1] as string));
      const undeclared = [...read].filter((k) => !declared.has(k)).sort();
      expect(undeclared, id).toEqual([...(LOWERING_READS[id]?.records ?? [])].sort());
    }
  });

  it("names the Known good lists a lowering consults, as the rule source reads them", () => {
    const v021 = readFileSync(join(ROOT, "core/V-021.ts"), "utf8");
    expect(v021).toContain("policy.policy.network");
    expect(v021).toContain("org_egress_cidrs");
    expect(LOWERING_READS["V-021"]?.knownGood).toEqual(["network.org_egress_cidrs"]);
    expect(readFileSync(join(ROOT, "core/V-041.ts"), "utf8")).toContain("dormant_by_design_h");
  });
});
