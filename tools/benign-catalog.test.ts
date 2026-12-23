import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BENIGN_MECHANICS } from "../src/rules/benign/catalog.js";
import { ROOT } from "./copy-assets.js";

// Every benign mechanic the product handles in code names the module that handles it and the test that pins it,
// and the test really does name the mechanic: a catalogue row that points at nothing is a mechanic that can come back.
// Every it()/describe() title in a test file, whichever quote it uses.
function testTitles(source: string): string[] {
  const out: string[] = [];
  const re = /\b(?:it|describe)\(\s*(["'`])/g;
  for (const m of source.matchAll(re)) {
    const quote = m[1] ?? '"';
    const from = (m.index ?? 0) + m[0].length;
    const to = source.indexOf(quote, from);
    if (to > from) out.push(source.slice(from, to));
  }
  return out;
}

describe("the benign-mechanics catalog", () => {
  it("has unique ids and a handling, a home and a pin for every mechanic", () => {
    const ids = BENIGN_MECHANICS.map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const m of BENIGN_MECHANICS) {
      expect(m.mechanic.length, m.id).toBeGreaterThan(20);
      expect(m.handled.length, m.id).toBeGreaterThan(20);
      expect(/^\d{4}-\d{2}-\d{2}$/.test(m.since), m.id).toBe(true);
    }
  });

  it.each(BENIGN_MECHANICS.map((m) => [m.id, m] as const))(
    "%s: its module exists and a runnable test's title names the mechanic",
    (_id, m) => {
      expect(existsSync(join(ROOT, m.where)), m.where).toBe(true);
      // A file vitest runs (vitest.config.ts includes *.test.ts), never a fixture or a comment.
      expect(m.test, m.id).toMatch(/\.test\.ts$/);
      const test = join(ROOT, m.test);
      expect(existsSync(test), m.test).toBe(true);
      const titles = testTitles(readFileSync(test, "utf8"));
      expect(
        titles.some((title) => title.includes(m.test_names)),
        `${m.test}: no it()/describe() title contains ${JSON.stringify(m.test_names)}`,
      ).toBe(true);
    },
  );
});
