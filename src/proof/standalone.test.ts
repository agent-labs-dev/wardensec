import { readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildVectors, FIXTURE_AT, FIXTURE_AT_MS, fixtureEnvelope } from "./__fixtures__/vectors.js";
import { runStandalone, USAGE } from "./standalone.js";
import { verifyWdproof } from "./verify.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../..");
const bytes = (env: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(env));
const IMPORT_RE = /^\s*(?:import|export)\s[^;]*?from\s+"([^"]+)"|^\s*import\s+"([^"]+)"/gm;

// Every file the entry reaches, by its import and export-from specifiers, and every bare module it names.
function closure(entry: string): { files: string[]; modules: string[] } {
  const files = new Set<string>();
  const modules = new Set<string>();
  const visit = (abs: string): void => {
    if (files.has(abs)) return;
    files.add(abs);
    for (const m of readFileSync(abs, "utf8").matchAll(IMPORT_RE)) {
      const spec = (m[1] ?? m[2]) as string;
      if (spec.startsWith(".")) visit(resolve(dirname(abs), spec.replace(/\.js$/, ".ts")));
      else modules.add(spec);
    }
  };
  visit(entry);
  return { files: [...files].map((f) => relative(ROOT, f)).sort(), modules: [...modules].sort() };
}

describe("the stand-alone verifier", () => {
  it("reaches only verify, the Standard, statement and the kernel's strict JSON, and node built-ins", () => {
    const c = closure(join(HERE, "standalone.ts"));
    expect(c.files).toEqual([
      "src/authority/kernel/strictjson.ts",
      "src/proof/standalone.ts",
      "src/proof/standard.ts",
      "src/proof/statement.ts",
      "src/proof/verify.ts",
    ]);
    expect(c.modules).toEqual(["node:crypto", "node:fs", "node:path", "node:url"]);
  });

  it("gives every exported vector the same verdict as the product verifier", () => {
    for (const v of buildVectors().vectors) {
      const r = runStandalone(["x.wdproof", "--at", v.at], () => new TextEncoder().encode(v.input), 0);
      const product = verifyWdproof(v.input, Date.parse(v.at));
      expect(r.code).toBe(product.ok ? 0 : 1);
      const printed = r.out.match(/"(?:reason|statement_sha256)":"([^"]+)"/)?.[1];
      expect(printed).toBe(product.ok ? product.statement_sha256 : product.reason);
    }
  });

  it("states the Standard version a verified statement meets, and a reference run's reason", () => {
    const self = JSON.parse(runStandalone(["p.wdproof", "--at", FIXTURE_AT], () => bytes(fixtureEnvelope()), 0).out);
    expect(self.standard).toEqual({ ok: true, version: "v1", attested: [2, 3, 4, 5] });
    const sample = runStandalone(
      ["p.wdproof", "--at", FIXTURE_AT],
      () => bytes(fixtureEnvelope({ assurance: "sample", warmDays: 0 })),
      0,
    );
    expect(sample.code).toBe(0);
    expect(JSON.parse(sample.out).standard).toEqual({ ok: false, version: "v1", reason: "reference run", clause: 8 });
  });

  it("judges at the clock it is given when --at is absent, and refuses bad usage with 2", () => {
    const text = new TextEncoder().encode(JSON.stringify(fixtureEnvelope()));
    expect(runStandalone(["p.wdproof"], () => text, FIXTURE_AT_MS).code).toBe(0);
    expect(runStandalone(["p.wdproof"], () => text, Date.parse("2027-02-01T00:00:00Z")).out).toBe(
      '{"ok":false,"reason":"expired"}',
    );
    for (const args of [[], ["--at", FIXTURE_AT], ["p", "--at"], ["p", "--at", "tomorrow"], ["p", "q"]]) {
      expect(runStandalone(args, () => text, 0)).toEqual({ code: 2, out: USAGE });
    }
    expect(
      runStandalone(
        ["missing"],
        () => {
          throw new Error("ENOENT");
        },
        0,
      ).code,
    ).toBe(2);
  });
});
