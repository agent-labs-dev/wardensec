import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "./capabilities.js";

// Every `npm run <script>` a reader is told to type, in the README, docs or runbooks, is a script package.json holds.

function markdown(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...markdown(p));
    else if (name.endsWith(".md")) out.push(p);
  }
  return out;
}

describe("npm scripts named in the docs", () => {
  it("are all in package.json", () => {
    const scripts = Object.keys(
      (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts,
    );
    const files = [join(ROOT, "README.md"), ...markdown(join(ROOT, "docs")), ...markdown(join(ROOT, "runbooks"))];
    const missing: string[] = [];
    let named = 0;
    for (const f of files) {
      for (const m of readFileSync(f, "utf8").matchAll(/\bnpm run(?: -s)? ([a-z][a-z0-9:-]*)/g)) {
        named += 1;
        if (!scripts.includes(m[1] as string)) missing.push(`${relative(ROOT, f)}: npm run ${m[1]}`);
      }
    }
    expect(named).toBeGreaterThan(0);
    expect(missing).toEqual([]);
  });
});
