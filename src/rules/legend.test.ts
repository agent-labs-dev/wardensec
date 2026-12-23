import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { DetectorPack } from "../model/config.js";
import { denylistHits } from "../redact/denylist.js";
import { sweep } from "../redact/redact.js";
import { buildRuleCtx } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import { FACT_LEGEND, FACT_SOURCE, isDerivedFact, LEGEND_TEXTS, legendFor } from "./legend.js";
import { RULE_TITLES } from "./titles.js";
import { isMetaRule } from "./types.js";

// A rule's legend names every fact key its fixtures emit and no key they do not: a key added to a rule without a
// sentence, or a sentence for a key the rule stopped emitting, fails here. Only rules that carry a legend are held.
function emittedKeys(): Map<string, Set<string>> {
  const keys = new Map<string, Set<string>>();
  for (const rule of RULES) {
    const set = new Set<string>();
    for (const path of [...rule.fixtures.positive, ...rule.fixtures.negative, ...rule.fixtures.empty]) {
      const out = runEngine([rule], buildRuleCtx(loadRuleFixture(path).input), isMetaRule(rule) ? "meta" : "detect");
      for (const f of out.findings) for (const k of Object.keys(f.facts)) set.add(k);
    }
    keys.set(rule.id, set);
  }
  return keys;
}

// Every production rule and policy module (src/rules and src/policy minus tests, fixtures and the legend), joined: where a fact key not
// reached by a fixture must still be written. A key counts as written where the sources set it as a fact — an
// object-literal key (`key:`), an assignment (`facts.key =`) or a quoted key — never as a bare word in a comment.
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const NOT_A_RULE_SOURCE = new Set([
  "__fixtures__",
  "legend.ts",
  "legend-extra.ts",
  "legend-observed.ts",
  "legend.test.ts",
]);
function sources(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(join(ROOT, dir))) {
    if (NOT_A_RULE_SOURCE.has(entry)) continue;
    const rel = `${dir}/${entry}`;
    if (statSync(join(ROOT, rel)).isDirectory()) sources(rel, out);
    else if (entry.endsWith(".ts") && !entry.endsWith(".test.ts")) out.push(readFileSync(join(ROOT, rel), "utf8"));
  }
  return out;
}
// V-003's prior-run facts are set by the role history the diff step carries between runs, not by the rule itself.
const ROLE_HISTORY = readFileSync(join(ROOT, "src/diff/role-history.ts"), "utf8");
const RULE_SOURCES = [...sources("src/rules"), ...sources("src/policy"), ROLE_HISTORY].join("\n");
function writtenAsFact(key: string): boolean {
  return new RegExp(`(?:^|[\\s{,(])${key}\\s*:|facts\\.${key}\\b|["'\`]${key}["'\`]`, "m").test(RULE_SOURCES);
}

describe("the fact legend (T3 finding claims)", () => {
  it("names every fact key the rule's fixtures emit, and nothing they do not", () => {
    for (const [rule, emitted] of emittedKeys()) {
      const legend = FACT_LEGEND[rule as keyof typeof FACT_LEGEND] ?? {};
      expect(
        [...emitted].filter((k) => legendFor(rule, [k])?.[k] === undefined),
        `${rule}: no sentence for`,
      ).toEqual([]);
      // A legend may name keys the fixtures do not reach (a fact set on a path no fixture takes), but every key it
      // names is written somewhere in the rule sources: a sentence for a key no rule sets is a sentence about nothing.
      const unknown = Object.keys(legend).filter((k) => !emitted.has(k) && !writtenAsFact(k));
      expect(unknown, `${rule}: keys no rule source names`).toEqual([]);
    }
  });

  it("writes sentences the payload allowlist admits as static titles: short, plain, no markup, no digit runs", () => {
    for (const [rule, table] of Object.entries(FACT_LEGEND)) {
      for (const [key, m] of Object.entries(table ?? {})) {
        expect(m.means.length, `${rule}.${key}`).toBeLessThanOrEqual(120);
        expect(m.means, `${rule}.${key}`).toMatch(/^[^<>@`\r\n]+$/);
        expect(denylistHits(m.means), `${rule}.${key}`).toEqual([]);
        expect(RULE_TITLES.has(m.means), `${rule}.${key} is not in RULE_TITLES`).toBe(true);
      }
    }
    expect(LEGEND_TEXTS.size).toBeGreaterThan(100);
  });

  // The legend rides in every finding-claims batch, and the projector sweeps the whole payload before it leaves
  // (llm/project.ts assertProjectable). A sentence the sweep reads as a secret refuses every batch that carries the
  // rule: "admits 0.0.0.0/0" is an address to the core pack, and a dozen short lowercase words in a row are a
  // mnemonic to the crypto pack. Held under every pack an install may turn on.
  it("writes sentences no detector pack reads as a secret", () => {
    const packs = DetectorPack.options;
    for (const [rule, table] of Object.entries(FACT_LEGEND)) {
      for (const [key, m] of Object.entries(table ?? {})) {
        expect(sweep(m.means, { packs }).counts, `${rule}.${key}: ${m.means}`).toEqual({});
      }
    }
  });

  it("joins a claim's fact keys to the rule's entries, and knows which pairs are derived", () => {
    expect(legendFor("V-022", ["console_users", "mfa_active", "nothing_such"])).toEqual({
      console_users: FACT_LEGEND["V-022"]?.console_users,
      // the verifier's frozen view of a fact I12 made derived (T3_READ_FROM_RECORD).
      mfa_active: { ...FACT_LEGEND["V-022"]?.mfa_active, derived: false },
    });
    expect(legendFor("V-022", ["nothing_such"])).toBeUndefined();
    expect(legendFor("V-025", ["code"])?.code?.means).toBe("Condition that produced the finding");
    expect(isDerivedFact("V-022", "console_users")).toBe(true);
    expect(isDerivedFact("V-022", "mfa_active")).toBe(false);
    expect(isDerivedFact("V-013a", "http_tokens")).toBe(false);
    expect(isDerivedFact(undefined, "console_users")).toBe(false);
  });
});

// I12 re-reads every non-derived fact from the record it names, so the legend's word that a fact is read from a cited
// record is a claim with an address, never a sentence alone.
describe("the fact sources (I12)", () => {
  it("gives every non-derived fact a source, and no derived or unknown fact one", () => {
    for (const [rule, legend] of Object.entries(FACT_LEGEND)) {
      const sources: Readonly<Record<string, unknown>> = FACT_SOURCE[rule as keyof typeof FACT_SOURCE] ?? {};
      for (const [key, meaning] of Object.entries(legend ?? {})) {
        if (meaning.derived) expect(sources[key], `${rule}.${key} is derived and has a source`).toBeUndefined();
        else expect(sources[key], `${rule}.${key} is read from a record and names none`).toBeDefined();
      }
      for (const key of Object.keys(sources)) expect(legend?.[key], `${rule}.${key} has no legend entry`).toBeDefined();
    }
    for (const rule of Object.keys(FACT_SOURCE)) expect(FACT_LEGEND[rule as keyof typeof FACT_LEGEND]).toBeDefined();
  });

  it("addresses each source as a citation index and a dotted field path into that record", () => {
    for (const table of Object.values(FACT_SOURCE)) {
      for (const src of Object.values(table ?? {})) {
        expect(Number.isSafeInteger(src.ref_index) && src.ref_index >= 0).toBe(true);
        expect(src.field_path).toMatch(/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$/);
      }
    }
  });

  it("keeps the retiring verifier's view: a fact I12 calls derived is still read-from-record for T3", () => {
    // made mfa_active derived (the rule writes false on two clauses where the row says nothing) …
    expect(FACT_LEGEND["V-022"]?.mfa_active?.derived).toBe(true);
    expect(FACT_SOURCE["V-022"]?.mfa_active).toBeUndefined();
    // … and the verifier, until removes it, is shown and seeded exactly as before.
    expect(legendFor("V-022", ["mfa_active"])?.mfa_active?.derived).toBe(false);
    expect(isDerivedFact("V-022", "mfa_active")).toBe(false);
    expect(isDerivedFact("V-022", "console_users")).toBe(true);
  });
});
