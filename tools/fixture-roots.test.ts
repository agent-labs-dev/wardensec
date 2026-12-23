import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { rootText } from "../src/release/__fixtures__/roots.js";
import { signer } from "../src/release/__fixtures__/sshsig/sign.js";
import { parseRoot } from "../src/release/root.js";
import { ED25519 } from "../src/release/sshsig.js";

// finding: a root kept as a fixture is signed by keys anyone can re-make from the suite's labels, so it must never pass
// as a product root. Every root record under a `tests/` or `__fixtures__/` directory carries the `test` line, which a
// product build refuses anywhere in the chain (ROOT_TEST). This walks the tree and fails the build on any such root
// without it; the fixture generator makes a root holding software keys a test root by default.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SKIPPED = new Set(["node_modules", ".git", "dist", "coverage", ".tmp"]);
const HEADER = "wardensec-root 1";

/** The 1-based line numbers of every root record in `text` whose next line is not `test`. */
function rootsWithoutTest(text: string): number[] {
  const lines = text.split(/\r?\n/);
  const out: number[] = [];
  lines.forEach((line, n) => {
    if (line.trim() === HEADER && lines[n + 1]?.trim() !== "test") out.push(n + 1);
  });
  return out;
}

function fixtureFiles(dir: string, inFixture: boolean, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIPPED.has(entry.name) || existsSync(join(path, ".git"))) continue;
      fixtureFiles(path, inFixture || entry.name === "tests" || entry.name === "__fixtures__", out);
    } else if (entry.isFile() && inFixture) {
      out.push(path);
    }
  }
}

describe("fixture roots", () => {
  it("every root record under tests/ or __fixtures__/ carries the `test` line", () => {
    const files: string[] = [];
    fixtureFiles(ROOT, false, files);
    expect(files.length).toBeGreaterThan(0);
    const offenders = files.flatMap((path) =>
      rootsWithoutTest(readFileSync(path).toString("latin1")).map((n) => `${relative(ROOT, path)}:${n}`),
    );
    expect(offenders).toEqual([]);
  });

  it("the check sees a root record without the line, and passes one with it", () => {
    expect(rootsWithoutTest(`${HEADER}\nserial 1\nend\n`)).toEqual([1]);
    expect(rootsWithoutTest(`${HEADER}\r\nserial 1\r\n`)).toEqual([1]);
    expect(rootsWithoutTest(`x\n${HEADER}\ntest\nserial 1\nend\n`)).toEqual([]);
  });

  it("the fixture generator makes a root holding a software root or release key a test root by default", () => {
    const sw = Array.from({ length: 3 }, (_, i) => signer(`b22 ${i}`, ED25519));
    const text = rootText({ serial: 2, root: sw, release: sw.map((_, i) => signer(`b22 rel ${i}`, ED25519)) });
    expect(rootsWithoutTest(text.toString())).toEqual([]);
    const p = parseRoot(text);
    expect(p.ok && p.root.test).toBe(true);
  });
});
