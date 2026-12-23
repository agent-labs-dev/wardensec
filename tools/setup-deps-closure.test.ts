import { existsSync, readFileSync } from "node:fs";
import { dirname, join, normalize, resolve } from "node:path";
import { describe, expect, it } from "vitest";

// The setup image ships the setup tree with its OWN dependency set, setup/package.json (Dockerfile, setup-deps), and
// Node resolves a bare specifier upward from /opt/wardensec. So every package any file reachable from the setup entry
// imports must be a direct dependency there, or the image fails at import time, on the first command, in the field.
const ROOT = resolve(import.meta.dirname, "..");
const ENTRY = "src/setup/main.ts";
const IMPORT_RE = /^(?:import|export)\b[^"'\n]*\bfrom\s+"([^"]+)"/gm;

function packageOf(specifier: string): string {
  const parts = specifier.split("/");
  return specifier.startsWith("@") ? `${parts[0]}/${parts[1]}` : (parts[0] as string);
}

function closure(entry: string): { files: Set<string>; bare: Map<string, string> } {
  const files = new Set<string>();
  const bare = new Map<string, string>();
  const stack = [entry];
  while (stack.length > 0) {
    const file = stack.pop() as string;
    if (files.has(file) || !existsSync(join(ROOT, file))) continue;
    files.add(file);
    const text = readFileSync(join(ROOT, file), "utf8");
    for (const m of text.matchAll(IMPORT_RE)) {
      const spec = m[1] as string;
      if (spec.startsWith(".")) {
        stack.push(normalize(join(dirname(file), spec)).replace(/\.js$/, ".ts"));
      } else if (!spec.startsWith("node:")) {
        const pkg = packageOf(spec);
        if (!bare.has(pkg)) bare.set(pkg, file);
      }
    }
  }
  return { files, bare };
}

describe("the setup tree's dependency set", () => {
  it("holds every package any file reachable from the setup entry imports", () => {
    const manifest = JSON.parse(readFileSync(join(ROOT, "setup/package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    const declared = new Set(Object.keys(manifest.dependencies ?? {}));
    const { files, bare } = closure(ENTRY);
    expect(files.size).toBeGreaterThan(50);
    const missing = [...bare]
      .filter(([pkg]) => !declared.has(pkg))
      .map(([pkg, by]) => `${pkg} (first imported by ${by})`);
    expect(missing).toEqual([]);
  });

  // The image holds the compiled setup tree at /opt/wardensec and nothing of the repository above src/: a file that
  // loads ../package.json (src/version.ts does) starts in the repository and fails at import in the image, on
  // `warden setup --help`, after the whole build.
  it("loads no file from above src/ by a relative require", () => {
    const outside: string[] = [];
    for (const file of closure(ENTRY).files) {
      const text = readFileSync(join(ROOT, file), "utf8");
      for (const m of text.matchAll(/\b(?:req|require)\(\s*"(\.[^"]+)"\s*\)/g)) {
        const target = normalize(join(dirname(file), m[1] as string));
        if (!target.startsWith("src/")) outside.push(`${file} loads ${target}`);
      }
    }
    expect(outside).toEqual([]);
  });
});
