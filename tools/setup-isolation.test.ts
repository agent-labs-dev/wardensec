import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, readFileSync, realpathSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { AGENT_MODEL_ALLOW } from "../src/authority/kernel/policykeys/intel.js";
import { LANES } from "../src/authority/kernel/policykeys/model-target.js";
import { SETUP_FS_READ, SETUP_JOURNAL_DIR, SETUP_TREE } from "../src/cli/mode.js";
import { targetFields } from "../src/console/authority/model-target-form.js";
import { parseModelPrices } from "../src/llm/spend.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { copyRootAssets, ROOT } from "./copy-assets.js";
import { emitOptions } from "./release/zip.js";
import { LAUNCHER_FS_READ, LAUNCHER_FS_WRITE } from "./setup-cmd.js";

// L1 of the mode boundary (setup): the deployed process cannot READ the setup tree. That is a claim about Node's
// permission model, not about our code, so it is proven by running Node rather than asserted in a comment — and it is
// the one test in this repository that is meant to break on a Node upgrade, because that is exactly when we want to
// know. If it ever fails, the boundary degrades to L0 (the deployed role holds no mutating action) plus L2 (the door
// refuses the pair before loading a client) and this file must say so rather than be deleted.
//
// It spawns a child process, which the linter forbids everywhere else in this repository (no child processes in the
// scanner, and that stays true). biome.json carries one narrow `noRestrictedImports: off` override for this file and no
// other, because a test that proves a sandbox by describing it proves nothing.

const NODE = process.execPath;

// Node's permission model compares canonical paths, and on some hosts the temp directory is reached through a
// symlink (macOS: /var -> /private/var). The deployed roots (/app, /opt/wardensec) are real paths, so the scratch
// roots are canonicalised to match that shape; the grants and the denials below are otherwise unchanged.
function scratchRoot(prefix: string): string {
  return realpathSync(makeTempDir(prefix));
}

function runDenied(allowRead: string, target: string): { status: number | null; stderr: string } {
  const script =
    "const { pathToFileURL } = require('node:url');" +
    "import(pathToFileURL(process.env.WARDEN_TARGET).href)" +
    ".then(() => { process.stdout.write('LOADED'); process.exit(0); })" +
    ".catch((e) => { process.stdout.write(String(e && e.code)); process.exit(3); });";
  try {
    const stdout = execFileSync(NODE, ["--permission", `--allow-fs-read=${allowRead}`, "-e", script], {
      env: { ...process.env, WARDEN_TARGET: target },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 30_000,
    });
    return { status: 0, stderr: stdout };
  } catch (e) {
    const err = e as { status?: number | null; stdout?: string; stderr?: string };
    return { status: err.status ?? null, stderr: `${err.stdout ?? ""}${err.stderr ?? ""}` };
  }
}

describe("the permission model is what keeps the setup tree unreadable", () => {
  it("renders the same priced model choices from dist/data without a repository data directory", () => {
    const app = scratchRoot("wardensec-runtime-");
    const dist = join(app, "dist");
    const form = "console/authority/model-target-form";
    const program = ts.createProgram([join(ROOT, "src", `${form}.ts`)], {
      ...emitOptions(ROOT),
      outDir: dist,
      noCheck: true,
    });
    expect(program.emit().emitSkipped).toBe(false);
    copyRootAssets(ROOT, dist);
    for (const file of ["package.json", "models.lock"]) copyFileSync(join(ROOT, file), join(app, file));
    const modules = realpathSync(join(ROOT, "node_modules"));
    symlinkSync(modules, join(app, "node_modules"), "dir");
    expect(existsSync(join(app, "data"))).toBe(false);

    const script = `import { targetFields } from "./dist/${form}.js";
      for (const lane of process.argv.slice(1)) process.stdout.write(targetFields(lane, lane, {}, "us-east-1"));`;
    const html = execFileSync(
      NODE,
      [
        "--permission",
        `--allow-fs-read=${app}`,
        `--allow-fs-read=${modules}`,
        "--disallow-code-generation-from-strings",
        "--input-type=module",
        "-e",
        script,
        ...LANES,
      ],
      { cwd: app, env: {}, encoding: "utf8", timeout: 30_000 },
    );
    expect(html).toBe(LANES.map((lane) => targetFields(lane, lane, {}, "us-east-1")).join(""));
    const { models } = parseModelPrices(readFileSync(join(dist, "data/model-prices.json"), "utf8"));
    for (const lane of LANES) {
      for (const id of AGENT_MODEL_ALLOW[lane]) {
        const price = models[id];
        expect(html).toContain(`$${price?.input} in / $${price?.output} out per million (estimate)`);
      }
    }
  });

  it("loads a module inside the allowed root and refuses one outside it with ERR_ACCESS_DENIED", async () => {
    const root = scratchRoot("wardensec-isolation-");
    const app = join(root, "app");
    const opt = join(root, "opt");
    await mkdir(app, { recursive: true });
    await mkdir(opt, { recursive: true });
    writeFileSync(join(app, "x.js"), "export const inside = true;\n", "utf8");
    writeFileSync(join(opt, "y.js"), "export const outside = true;\n", "utf8");

    // The shape of the deployed CMD: one allowed read root, and the other tree outside it.
    const allowed = runDenied(app, join(app, "x.js"));
    expect(allowed.status, `stderr: ${allowed.stderr}`).toBe(0);
    expect(allowed.stderr).toContain("LOADED");

    const denied = runDenied(app, join(opt, "y.js"));
    expect(denied.status).toBe(3);
    expect(denied.stderr).toContain("ERR_ACCESS_DENIED");
    expect(denied.stderr).not.toContain("LOADED");

    // And it is the path, not the file: the same bytes load from inside the allowed root.
    expect(pathToFileURL(join(opt, "y.js")).href).toContain("/opt/");
  }, 60_000);

  // U2: the two trees have two dependency sets, and the claim that neither reads the other's is about Node's module
  // resolution as much as its permission model. A bare specifier resolves upward from the IMPORTING file, so a
  // package installed beside the setup entry is invisible to /app even before the permission flags are consulted —
  // and the flags then make the attempt an error rather than a miss. Both halves are run here, not described.
  it("resolves a bare specifier from the importing tree's own node_modules, and from no other", async () => {
    const root = scratchRoot("wardensec-deps-");
    const app = join(root, "app");
    const opt = join(root, "opt");
    const pkg = join(opt, "node_modules", "only-in-setup");
    await mkdir(app, { recursive: true });
    await mkdir(join(opt, "setup"), { recursive: true });
    await mkdir(pkg, { recursive: true });
    writeFileSync(join(pkg, "package.json"), '{"name":"only-in-setup","version":"1.0.0","main":"index.js"}\n', "utf8");
    writeFileSync(join(pkg, "index.js"), "module.exports = { here: true };\n", "utf8");
    writeFileSync(join(opt, "package.json"), '{"name":"wardensec-setup","type":"module"}\n', "utf8");
    writeFileSync(join(opt, "setup", "main.js"), 'import "only-in-setup";\nexport const ok = true;\n', "utf8");
    writeFileSync(join(app, "package.json"), '{"name":"wardensec","type":"module"}\n', "utf8");
    writeFileSync(join(app, "main.js"), 'import "only-in-setup";\nexport const ok = true;\n', "utf8");

    // The setup entry, with the setup tree's read grant: the package is beside it and it loads.
    const setup = runDenied(opt, join(opt, "setup", "main.js"));
    expect(setup.status, `stderr: ${setup.stderr}`).toBe(0);
    expect(setup.stderr).toContain("LOADED");

    // The deployed entry, with the deployed read grant: the same specifier resolves to nothing it may read.
    const deployed = runDenied(app, join(app, "main.js"));
    expect(deployed.status).toBe(3);
    expect(deployed.stderr).not.toContain("LOADED");
  }, 60_000);

  it("grants the deployed CMD no read under /opt, and the setup tree lives there", () => {
    const dockerfile = readFileSync(new URL("../Dockerfile", import.meta.url), "utf8");
    const cmd = dockerfile.slice(dockerfile.lastIndexOf("CMD ["));
    const reads = [...cmd.matchAll(/--allow-fs-read=([^"]+)/g)].map((m) => m[1] ?? "");
    expect(reads.length).toBeGreaterThan(0);
    expect(reads).toContain("/app");
    expect(reads.filter((r) => r.startsWith("/opt"))).toEqual([]);
    expect(reads.some((r) => r === "/")).toBe(false);
    // The setup tree is copied there, and the setup entry's own flags do grant it.
    expect(dockerfile).toContain(`/opt/wardensec/`);
    expect(SETUP_FS_READ).toContain(SETUP_TREE);
    expect(SETUP_TREE.startsWith("/opt/")).toBe(true);
  });

  it("does not grant the deployed CMD a write outside /tmp", () => {
    const dockerfile = readFileSync(new URL("../Dockerfile", import.meta.url), "utf8");
    const cmd = dockerfile.slice(dockerfile.lastIndexOf("CMD ["));
    expect([...cmd.matchAll(/--allow-fs-write=([^"]+)/g)].map((m) => m[1])).toEqual(["/tmp"]);
  });
});

it("creates an exclusive receipt with the launcher's permission flags", async () => {
  const root = scratchRoot("wardensec-receipt-");
  const app = join(root, "setup");
  const journal = join(root, "journal");
  await mkdir(app);
  await mkdir(journal);
  writeFileSync(join(app, "package.json"), '{"type":"module"}');
  for (const module of ["names-io", "write-new-receipt"]) {
    const source = readFileSync(new URL(`../src/setup/${module}.ts`, import.meta.url), "utf8");
    const emitted = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    });
    writeFileSync(join(app, `${module}.js`), emitted.outputText);
  }

  const pathForGrant = (path: string) => {
    if (path === SETUP_TREE) return app;
    if (path === SETUP_JOURNAL_DIR) return journal;
    return join(root, path);
  };
  const entry = join(app, "write.js");
  writeFileSync(
    entry,
    `
    import { nodeNamesIo } from "./names-io.js";
    const { writeNew } = nodeNamesIo();
    writeNew(process.argv[2], "approvéd\\n");
    try {
      writeNew(process.argv[2], "replacement");
      throw new Error("receipt was overwritten");
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
  `,
  );
  const receipt = join(journal, "receipt");
  execFileSync(
    NODE,
    [
      "--permission",
      ...LAUNCHER_FS_READ.map((path) => `--allow-fs-read=${pathForGrant(path)}`),
      ...LAUNCHER_FS_WRITE.map((path) => `--allow-fs-write=${pathForGrant(path)}`),
      "--disallow-code-generation-from-strings",
      "--use-env-proxy",
      entry,
      receipt,
    ],
    { env: {}, timeout: 30_000 },
  );

  expect(readFileSync(receipt, "utf8")).toBe("approvéd\n");
  expect(statSync(receipt).mode & 0o777).toBe(0o600);
}, 60_000);

it("durably appends the intent and confirmation with the launcher's Node permissions", () => {
  const directory = scratchRoot("window-journal-");
  const module = new URL("../src/install/local-window-writes.ts", import.meta.url);
  execFileSync(NODE, [
    "--permission",
    `--allow-fs-read=${process.cwd()}`,
    `--allow-fs-read=${directory}`,
    `--allow-fs-write=${directory}`,
    "--input-type=module",
    "-e",
    `import { localWindowWrites } from ${JSON.stringify(module.href)};
     const record = localWindowWrites(process.argv[1], "111122223333", "aws");
     for (const state of ["intent", "confirmed"])
       record("wardensec:window:admin:0000000000000001", {action:"tag", at:1, target:"lease", state});`,
    directory,
  ]);
  const file = join(directory, "deploy-window-writes-aws-111122223333", "0000000000000001");
  expect(
    readFileSync(file, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line).state),
  ).toEqual(["intent", "confirmed"]);
});
