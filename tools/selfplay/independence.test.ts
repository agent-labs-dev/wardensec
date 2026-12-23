import { readdirSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// a technique is written from the adversary's side, against the cloud's own shapes. One that imported a rule's fixtures
// would replay the rule's assumptions back at it and prove nothing, so no file of self-play may import
// src/rules/__fixtures__ (or any fixture tree), and no technique may import the rules at all.

// the corpus lives in src/selfplay (the image replays it); a specifier is judged by where it resolves from the
// importing file, so `../../rules/<m>.js` from src/selfplay/techniques is the rules as surely as `src/rules/<m>.js` is.
const REPO = fileURLToPath(new URL("../../", import.meta.url));
const ROOT = new URL("../../src/selfplay/", import.meta.url);
const TECHNIQUES = new URL("./techniques/", ROOT);
const BENIGN = new URL("./benign/", ROOT);
const TECHNIQUE_DIR = fileURLToPath(TECHNIQUES);

// Every module specifier a source names: static imports and re-exports, dynamic import(), require().
function specifiers(source: string): string[] {
  const out: string[] = [];
  for (const re of [
    /\bfrom\s*["']([^"']+)["']/g,
    /\bimport\s*\(\s*["'`]([^"'`]+)["'`]/g,
    /\brequire\s*\(\s*["']([^"']+)["']/g,
  ]) {
    for (const m of source.matchAll(re)) out.push(m[1] as string);
  }
  for (const m of source.matchAll(/^\s*import\s*["']([^"']+)["']/gm)) out.push(m[1] as string);
  return out;
}

// The repository path a specifier names from a file in `from`, or the specifier itself for a package.
const target = (s: string, from: string): string =>
  s.startsWith(".") ? relative(REPO, resolve(from, s)).split("\\").join("/") : s;

function fixtureImports(source: string, from = TECHNIQUE_DIR): string[] {
  return specifiers(source).filter((s) => /(^|\/)__fixtures__(\/|$)/.test(target(s, from)));
}

function ruleImports(source: string, from = TECHNIQUE_DIR): string[] {
  return specifiers(source).filter((s) => /^src\/rules(\/|$)/.test(target(s, from)));
}

const files = (dir: URL): { name: string; source: string }[] =>
  readdirSync(dir)
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
    .map((f) => ({ name: f, source: readFileSync(new URL(f, dir), "utf8") }));

describe("self-play independence", () => {
  it("the checker sees every way a fixture can be pulled in", () => {
    const src = [
      `import { burstEstate } from "../../rules/__fixtures__/V-004.js";`,
      `export { x } from '../../rules/__fixtures__/estate.js';`,
      `const m = await import("../../rules/__fixtures__/V-008.js");`,
      `const r = require("../../collectors/k8s/__fixtures__/cluster.js");`,
      `import "../../rules/__fixtures__/side-effect.js";`,
      `import { RULES } from "../../rules/index.js";`,
    ].join("\n");
    expect(fixtureImports(src)).toHaveLength(5);
    expect(ruleImports(src)).toHaveLength(5);
    // The same file one directory up names other paths: the resolution, not the spelling, decides.
    expect(ruleImports(`import { RULES } from "../rules/index.js";`, dirname(TECHNIQUE_DIR))).toHaveLength(1);
    expect(ruleImports(`import { RULES } from "../rules/index.js";`)).toEqual([]);
    expect(fixtureImports(`import { x } from "../fixtures-free/thing.js"; // __fixtures__ in a comment`)).toEqual([]);
  });

  it("no technique imports a fixture or a rule", () => {
    const techniques = files(TECHNIQUES);
    expect(techniques.length).toBeGreaterThan(0);
    for (const t of techniques) {
      expect(fixtureImports(t.source), t.name).toEqual([]);
      expect(ruleImports(t.source), t.name).toEqual([]);
    }
  });

  // a benign generator names its catalogue mechanics by id; importing the rules would let it shape its activity around
  // a rule's own clauses.
  it("no benign generator imports a fixture or a rule", () => {
    const benign = files(BENIGN);
    expect(benign.length).toBeGreaterThan(0);
    for (const b of benign) {
      expect(fixtureImports(b.source, fileURLToPath(BENIGN)), b.name).toEqual([]);
      expect(ruleImports(b.source, fileURLToPath(BENIGN)), b.name).toEqual([]);
    }
  });

  it("the estate and the runner import no fixture either", () => {
    for (const f of files(ROOT)) expect(fixtureImports(f.source, fileURLToPath(ROOT)), f.name).toEqual([]);
  });
});
