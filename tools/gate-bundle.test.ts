import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  BUNDLE_ENTRIES,
  BUNDLE_KEYS,
  BuildError,
  buildLambda,
  bundleWithInputs,
  ROOT,
  trustPathBuild,
} from "./build-lambda.js";
import { emitClosure, forbiddenInput, importsOf, readStoredZip, TRUST_PATH_FORBIDDEN } from "./release/zip.js";

// Every trust-path zip, the gate's among them (added its line to BUNDLE_ENTRIES), is built without a bundler: the
// compiler's emitted closure of its entry, which reaches no package, no model or intel code and nothing that exists for
// tests, and whose every file equals what `tsc` writes on the host. The Witness, verifier, signer and notary tests
// (tools/verifier-imports.test.ts, tools/build-lambda.test.ts) read the same builds.

const temp = makeTempDir("warden-gate-bundle-");
afterAll(() => rmSync(temp, { recursive: true, force: true }));

function fixtureRoot(name: string, files: Record<string, string>): string {
  const root = join(temp, name);
  mkdirSync(root, { recursive: true });
  copyFileSync(join(ROOT, "tsconfig.json"), join(root, "tsconfig.json"));
  copyFileSync(join(ROOT, "tsconfig.build.json"), join(root, "tsconfig.build.json"));
  writeFileSync(join(root, "package.json"), '{"type":"module"}\n');
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

describe("the trust-path rule", () => {
  it("refuses a package, the model and intel trees, tests, fixtures and test support", () => {
    const why = (p: string) => forbiddenInput(p);
    expect(why("node_modules/pino/index.js")).toBe("a package");
    expect(why("src/x/node_modules/y/index.js")).toBe("a package");
    expect(why("src/llm/client.ts")).toBe("the model client");
    expect(why("src/intel/store.ts")).toBe("intel code");
    expect(why("src/gate/apply.test.ts")).toBe("a test");
    expect(why("src/gate/x.prop.test.ts")).toBe("a test");
    expect(why("src/verifier/__vectors__/a.json")).toBe("a fixture");
    expect(why("src/notary/__fixtures__/a.ts")).toBe("a fixture");
    expect(why("src/verifier/testing/fake-aws.ts")).toBe("test support");
    expect(why("src/testing/rng.ts")).toBe("test support");
    for (const ok of ["src/gate/main.ts", "src/awslite/sigv4.ts", "src/authority/kernel/fold.ts", "src/llmish.ts"]) {
      expect(why(ok), ok).toBeNull();
    }
    expect(TRUST_PATH_FORBIDDEN.length).toBe(6);
  });

  const cases: [string, Record<string, string>, RegExp][] = [
    ["package", { "src/gate/main.ts": 'import pino from "pino";\nexport const p = pino;\n' }, /"pino"/],
    [
      "bare builtin",
      { "src/gate/main.ts": 'import { readFileSync } from "fs";\nexport const r = readFileSync;\n' },
      /"fs"/,
    ],
    [
      "model",
      {
        "src/gate/main.ts": 'export { ask } from "../llm/client.js";\n',
        "src/llm/client.ts": "export const ask = 1;\n",
      },
      /src\/llm\/client\.ts is the model client/,
    ],
    [
      "intel",
      { "src/gate/main.ts": 'import "../intel/store.js";\n', "src/intel/store.ts": "export const s = 1;\n" },
      /intel code/,
    ],
    [
      "test support",
      { "src/gate/main.ts": 'import "./testing/fake.js";\n', "src/gate/testing/fake.ts": "export const f = 1;\n" },
      /test support/,
    ],
    [
      "computed import",
      { "src/gate/main.ts": "export async function h(n: string): Promise<unknown> {\n  return import(n);\n}\n" },
      /computed specifier/,
    ],
    [
      "require",
      { "src/gate/main.ts": 'declare const require: (s: string) => unknown;\nexport const r = require("x");\n' },
      /require/,
    ],
    [
      "directory import",
      { "src/gate/main.ts": 'import "./lib";\n', "src/gate/lib/index.ts": "export const l = 1;\n" },
      /names no source file/,
    ],
    [
      "outside rootDir",
      { "src/gate/main.ts": 'import "../../tools/x.js";\n', "tools/x.ts": "export const x = 1;\n" },
      /outside src/,
    ],
  ];
  for (const [name, files, message] of cases) {
    it(`refuses a closure that reaches ${name}`, () => {
      const root = fixtureRoot(name.replace(/ /g, "-"), files);
      expect(() => emitClosure(["src/gate/main.ts"], root)).toThrow(message);
    });
  }

  it("reads imports from the emitted code: static, re-exported, side-effect and literal dynamic", () => {
    const js = [
      'import "./a.js";',
      'import { b } from "./b.js";',
      'export { c } from "./c.js";',
      'export * from "./d.js";',
      'const e = await import("./e.js");',
      'const s = "import(\\"./not.js\\")";',
    ].join("\n");
    expect(importsOf("m.js", js)).toEqual(["./a.js", "./b.js", "./c.js", "./d.js", "./e.js"]);
  });
});

describe("no bundler touches a trust-path byte", () => {
  it("refuses to bundle any trust-path entry", async () => {
    for (const key of BUNDLE_KEYS) {
      await expect(bundleWithInputs(key, ROOT), key).rejects.toThrow(/built without a bundler/);
    }
  });

  it("builds trust-path zips from modules that import no bundler", () => {
    const require = createRequire(import.meta.url);
    for (const file of ["tools/release/zip.ts", "tools/release/link.ts"]) {
      const specs = [...readFileSync(join(ROOT, file), "utf8").matchAll(/^import .* from "([^"]+)";$/gm)].map(
        (m) => m[1],
      );
      expect(specs.length, file).toBeGreaterThan(0);
      for (const s of specs) expect(s, `${file} imports ${s}`).toMatch(/^(node:[a-z/]+|typescript|\.\/[a-z-]+\.js)$/);
    }
    expect(require.resolve("typescript")).toContain("node_modules");
  });

  it("refuses a trust-path build whose closure is refused, as a BuildError naming the zip", () => {
    const root = fixtureRoot("buildlambda-refusal", {
      "src/verifier/main.ts": 'import pino from "pino";\nexport const handler = pino;\n',
    });
    expect(() => trustPathBuild("verifier", root)).toThrow(BuildError);
    expect(() => trustPathBuild("verifier", root)).toThrow(/wardensec-verifier\.zip: .*"pino"/);
  });
});

describe("every trust-path zip", () => {
  const host = join(temp, "host-dist");
  beforeAll(() => {
    // Compile the trust entry points and their imports with the production options used by step 4c.
    const project = join(temp, "host-tsconfig.json");
    writeFileSync(
      project,
      JSON.stringify({
        extends: join(ROOT, "tsconfig.build.json"),
        compilerOptions: { outDir: host, typeRoots: [join(ROOT, "node_modules/@types")] },
        files: BUNDLE_KEYS.map((key) => join(ROOT, BUNDLE_ENTRIES[key].entry)),
        include: [],
      }),
    );
    const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
    const r = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8" });
    if (r.status !== 0 || !existsSync(host)) {
      throw new Error(`tsc failed: ${r.stdout.slice(0, 400)}${(r.stderr ?? "").slice(-400)}`);
    }
  }, 180_000);

  for (const key of BUNDLE_KEYS) {
    it(`${BUNDLE_ENTRIES[key].zip}: equals a host tsc build file for file, and reaches only node: builtins`, {
      timeout: 180_000,
    }, async () => {
      const built = await buildLambda(key, { root: ROOT });
      const t = trustPathBuild(key, ROOT);
      expect(t.archive.equals(built.archive)).toBe(true);
      const entries = readStoredZip(built.archive);
      expect(entries.map((e) => e.name)).toEqual(built.files);
      for (const e of entries) {
        if (e.name === "index.js" || e.name === "package.json") continue;
        expect(readFileSync(join(host, e.name)).equals(e.data), e.name).toBe(true);
      }
      expect(t.inputs).toContain(BUNDLE_ENTRIES[key].entry);
      expect(t.inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
      expect(t.inputs.filter((p) => /pino|^src\/obs\/log\.ts$|^src\/(llm|intel)\//.test(p))).toEqual([]);
      for (const b of t.builtins) expect(b).toMatch(/^node:[a-z_/]+$/);
      for (const e of entries.filter((x) => x.name.endsWith(".js"))) {
        for (const spec of importsOf(e.name, e.data.toString("utf8"))) {
          expect(spec, `${e.name} imports ${spec}`).toMatch(/^(node:[a-z_/]+|\.\.?\/[A-Za-z0-9_./-]+\.(js|json))$/);
        }
      }
    });
  }
});

// the bell lives in src/gate/** and enters the gate zip when its ports are wired, so its closure is held to the zip's
// rule now: no package, no SDK, no model or intelligence code, node: builtins only.
describe("the bell's closure", () => {
  it("reaches only node: builtins and nothing the trust path refuses", () => {
    const entries = ["src/gate/reconcile.ts", "src/gate/lease.ts", "src/gate/effective.ts", "src/gate/journal.ts"];
    const t = emitClosure(entries, ROOT);
    for (const e of entries) expect(t.inputs).toContain(e);
    expect(t.inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    expect(t.inputs.filter((p) => /^src\/(console|install|setup)\//.test(p))).toEqual([
      "src/install/subscription-slots.ts",
    ]);
    for (const b of t.builtins) expect(b).toMatch(/^node:[a-z_/]+$/);
    // Under load this took 17.2 s. The test emits the complete bell import closure.
  }, 55_000);
});

// groundwork: what the head's plan, apply and sweep, the door, the release loader, the hands and the retire functions
// run on enters the gate zip when they are wired (found it reached zod), so their closure is held to the zip's rule
// now, as the bell's is.
describe("the closure of the head's plan path, the hands and the retire functions", () => {
  it("reaches only node: builtins and nothing the trust path refuses", () => {
    const entries = [
      "src/gate/apply/apply.ts",
      "src/gate/apply/params.ts",
      "src/gate/apply/consent.ts",
      "src/gate/apply/cfn-plan.ts",
      "src/gate/apply/copies.ts",
      "src/gate/apply/sweep.ts",
      "src/gate/release-load.ts",
      "src/gate/door.ts",
      "src/gate/kube/hands.ts",
      "src/gate/retire/index.ts",
      "src/install/param-sources.ts",
      "src/release/manifest.ts",
    ];
    const t = emitClosure(entries, ROOT);
    for (const e of entries) expect(t.inputs).toContain(e);
    expect(t.inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    for (const b of t.builtins) expect(b).toMatch(/^node:[a-z_/]+$/);
    // Under load this took 10.2 s. It emits the full closure of the plan, hands and retire entry points.
  }, 35_000);
});

// The gate's release adoption: the render with its own values (adopt.ts over values.ts and the package-free chart
// renderer, render-lite.ts), the hands' plan and apply, and the watch with its rollback (health-rollback.ts) enter
// the gate zip when adoption is wired, so their closure is held to the zip's rule now.
describe("the closure of release adoption", () => {
  it("reaches only node: builtins and nothing the trust path refuses", () => {
    const entries = [
      "src/gate/adopt.ts",
      "src/gate/health-rollback.ts",
      "src/chart/render-lite.ts",
      "src/install/values.ts",
      "src/install/edge-values.ts",
      "src/install/params-snapshot.ts",
      "src/release/blob.ts",
    ];
    const t = emitClosure(entries, ROOT);
    for (const e of entries) expect(t.inputs).toContain(e);
    expect(t.inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    expect(t.inputs).not.toContain("src/chart/render.ts");
    expect(t.inputs).not.toContain("src/install/values-for-render.ts");
    for (const b of t.builtins) expect(b).toMatch(/^node:[a-z_/]+$/);
    // Under load this took 21.1 s. It emits the complete adoption, rendering and rollback import closure.
  }, 65_000);
});
