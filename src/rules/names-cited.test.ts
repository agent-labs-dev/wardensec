import { describe, expect, it } from "vitest";
import { buildRuleCtx } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import { isMetaRule } from "./types.js";

// A finding names a record it read by citing it: a change check's surfaces name a held record (another run's handle)
// only through the records the finding cites (run/held-handles.ts). A rule that names a record without citing it would
// have its resource looked up in the wrong side table, so every rule's positive fixtures are held to it here. V-004
// names the users and keys of its mints and revocations without citing their records; the held handles resolve those by
// the held state alone (run/held-handles.ts, a held record a finding names without citing it).
const NAMES_UNCITED: ReadonlySet<string> = new Set(["V-004"]);

describe("a record a finding names", () => {
  it("is a record the finding cites, for every rule's positive fixtures", () => {
    const uncited: string[] = [];
    let named = 0;
    for (const rule of RULES) {
      for (const path of rule.fixtures.positive) {
        const fixture = loadRuleFixture(path);
        const ctx = buildRuleCtx(fixture.input);
        const out = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
        for (const f of out.findings) {
          const cited = new Set(f.evidence.map((e) => e.ref));
          for (const r of f.resources) {
            const records = fixture.input.evidence.filter(
              (x) => x.resource.handle === r.handle && x.resource.type === r.type,
            );
            if (records.length === 0) continue;
            named += 1;
            if (!records.some((x) => cited.has(x.eid)) && !NAMES_UNCITED.has(rule.id))
              uncited.push(`${rule.id} ${path} ${r.type}`);
          }
        }
      }
    }
    expect(named).toBeGreaterThan(50);
    expect(uncited).toEqual([]);
  });
});
