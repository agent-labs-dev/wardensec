// biome-ignore lint/style/noRestrictedImports: test only. A compiled dist/ and a trust-path zip are run under Node from a directory holding nothing else; nothing under src/ spawns at run time
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { installerText, pinText, rootModuleText } from "../../tools/release/root-module.js";
import { readStoredZip, trustPathZip } from "../../tools/release/zip.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { FIXTURE_ROOT_1 } from "./__fixtures__/root-1.js";
import { rootText } from "./__fixtures__/roots.js";
import { signer } from "./__fixtures__/sshsig/sign.js";
import { builtInRootBytes } from "./builtin-root.js";
import { ROOT_1_TEXT } from "./data/root-1.js";
import { loadBuiltInRoot, parseRoot } from "./root.js";
import { BUILT_IN_ROOT_SHA256 } from "./root-pin.js";
import { ED25519 } from "./sshsig.js";

// Wiring audit 2, E2: the built-in root reaches every artifact. It is a generated module beside root-1.txt, so a
// compiled dist/ and a trust-path zip hold it as code; before, builtin-root.ts read root-1.txt beside the compiled
// module, which no build copied, and every launcher, the console and the gate hands verified nothing.

const REPO = join(import.meta.dirname, "..", "..");
const TXT = readFileSync(join(import.meta.dirname, "data", "root-1.txt"));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const temp = makeTempDir("wd-builtin-root-");
afterAll(() => rmSync(temp, { recursive: true, force: true }));

/** Runs `script` under Node from `cwd`, a directory holding nothing but what a build emitted. */
function nodeIn(cwd: string, script: string): string {
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd,
    env: { PATH: process.env.PATH ?? "" },
    encoding: "utf8",
  });
  expect(r.stderr).toBe("");
  return r.stdout;
}

const PRINT = (path: string) =>
  `const m = await import("${path}"); const b = m.builtInRootBytes(); ` +
  `process.stdout.write(b === null ? "null" : (await import("node:crypto")).createHash("sha256").update(b).digest("hex"));`;

describe("the built-in root module", () => {
  it("holds exactly the bytes of root-1.txt, as the generator writes it", () => {
    expect(Buffer.from(ROOT_1_TEXT, "latin1").equals(TXT)).toBe(true);
    expect(readFileSync(join(import.meta.dirname, "data", "root-1.ts"), "utf8")).toBe(rootModuleText(TXT));
    expect(Buffer.from(builtInRootBytes() ?? new Uint8Array()).equals(TXT)).toBe(true);
    expect(BUILT_IN_ROOT_SHA256).toBe(sha(TXT));
  });

  it("is non-null from a dist/ compiled by the build's own tsconfig, with no root-1.txt beside it", () => {
    const cfg = ts.getParsedCommandLineOfConfigFile(
      join(REPO, "tsconfig.json"),
      {},
      {
        ...ts.sys,
        onUnRecoverableConfigFileDiagnostic: () => undefined,
      },
    );
    if (cfg === undefined) throw new Error("tsconfig.json did not parse");
    const out = join(temp, "dist");
    const program = ts.createProgram([join(REPO, "src/release/builtin-root.ts")], {
      ...cfg.options,
      outDir: out,
      sourceMap: false,
      noEmit: false,
    });
    expect(program.emit().emitSkipped).toBe(false);
    writeFileSync(join(out, "package.json"), '{"type":"module"}\n');
    expect(existsSync(join(out, "release", "data", "root-1.js"))).toBe(true);
    expect(readdirSync(join(out, "release", "data"))).toEqual(["root-1.js"]);
    expect(nodeIn(out, PRINT("./release/builtin-root.js"))).toBe(sha(TXT));
  });

  // The gate's zip is made by this same closure (tools/build-lambda.ts trustPathBuild); its handler does not reach the
  // hands yet (src/gate/kube/hands.ts), so the zip of the module itself is the proof that any closure that does carries it.
  it("is non-null from a trust-path zip, the closure every trust-path zip (the install service's among them) is made by", () => {
    const built = trustPathZip("src/release/builtin-root.ts", "builtInRootBytes", REPO);
    expect(built.files).toContain("release/data/root-1.js");
    expect(built.inputs).toContain("src/release/data/root-1.ts");
    const dir = join(temp, "gate");
    for (const e of readStoredZip(built.archive)) {
      mkdirSync(dirname(join(dir, e.name)), { recursive: true });
      writeFileSync(join(dir, e.name), e.data);
    }
    expect(built.files.some((f) => f.endsWith(".txt"))).toBe(false);
    expect(nodeIn(dir, PRINT("./release/builtin-root.js"))).toBe(sha(TXT));
  }, 120_000);

  it("refuses a test root in product mode, the built-in one included while it is the test root", () => {
    const k = (l: string) => signer(`builtin-root ${l}`, ED25519);
    const test = rootText({
      serial: 1,
      root: [k("r1"), k("r2")],
      release: [k("l1"), k("l2")],
      test: true,
      thresholds: [2, 2, 0],
    });
    expect(loadBuiltInRoot(test)).toEqual({ ok: false, code: "ROOT_TEST" });
    const builtIn = parseRoot(builtInRootBytes() ?? new Uint8Array());
    expect(builtIn.ok).toBe(true);
    const isTest = builtIn.ok && builtIn.root.test;
    expect(loadBuiltInRoot(builtInRootBytes() ?? new Uint8Array()).ok).toBe(!isTest);
  });
});

describe("tools/release/root-module.ts", () => {
  it("refuses bytes the product's parser refuses, and rewrites the pin and the installer heredoc in place", () => {
    expect(() => rootModuleText(Buffer.from("wardensec-root 1\nend\n"))).toThrow(/parser/);
    // A root other than the one this build ships, whichever that is.
    const other = Buffer.from(FIXTURE_ROOT_1.toString("latin1").replace("2026-10-05", "2026-10-06"));
    expect(sha(other)).not.toBe(BUILT_IN_ROOT_SHA256);
    const pin = pinText(readFileSync(join(import.meta.dirname, "root-pin.ts"), "utf8"), other);
    expect(pin).toContain(`export const BUILT_IN_ROOT_SHA256 = "${sha(other)}";`);
    const sh = "a\nin_root1() {\n  cat <<'WD_ROOT_1'\nold\nWD_ROOT_1\n}\nb\n";
    expect(installerText(sh, other)).toBe(
      `a\nin_root1() {\n  cat <<'WD_ROOT_1'\n${other.toString("latin1")}WD_ROOT_1\n}\nb\n`,
    );
    expect(() => installerText("no heredoc\n", other)).toThrow(/in_root1/);
  });
});

// The suites sign roots, releases and indexes under the fixture root 1 (__fixtures__/root-1.ts), whose keys they hold;
// the root this build ships is the ceremony's, whose keys no suite holds. Only these files may read the shipped root's
// file: this suite (the module against the file) and tools/acts.test.ts (the pin against the file).
describe("the suites", () => {
  it("never verify fixtures under src/release/data/root-1.txt: they read the fixture root", () => {
    // A path to the file in code: join(..., "data", "root-1.txt") or a string literal naming release/data/root-1.txt.
    const READS = /["']data["'],\s*["']root-1\.txt["']|["'`][^"'`\n]*release\/data\/root-1\.txt["'`]/;
    const allowed = new Set(["src/release/builtin-root.test.ts", "tools/acts.test.ts"]);
    const readers: string[] = [];
    for (const top of ["src", "tools", "launcher", "infra", "test"]) {
      if (!existsSync(join(REPO, top))) continue;
      for (const f of readdirSync(join(REPO, top), { recursive: true, encoding: "utf8" })) {
        const path = `${top}/${f.split("\\").join("/")}`;
        if (path.includes("node_modules/") || !path.endsWith(".ts")) continue;
        if (!path.endsWith(".test.ts") && !path.includes("__fixtures__/")) continue;
        if (READS.test(readFileSync(join(REPO, path), "utf8")) && !allowed.has(path)) readers.push(path);
      }
    }
    expect(readers).toEqual([]);
  });
});
