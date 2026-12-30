import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { makeTempDir, TEMP_ROOT_ENV } from "../src/testing/__fixtures__/temp.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

// Each exception names the allocation and its owner. A second allocation in the same file still fails.
const ownedAllocations = new Map([
  [
    'src/console/pages/runbook.test.ts:join(tmpdir(), "no-such-runbooks.json")',
    "The reader is given a deliberately missing file. No scratch is created.",
  ],
  [
    'src/setup/rows.test.ts:join("/tmp", "release-capabilities.json")',
    "This is a sample path for a pure path-resolution test. No scratch is created.",
  ],
  [
    'src/testing/__fixtures__/temp.ts:mkdtempSync(join(tmpdir(), "wd-test-"))',
    "The runner or standalone process removes this root.",
  ],
  [
    "src/testing/__fixtures__/temp.ts:mkdtempSync(join(root, prefix))",
    "The run root or explicit parent owns these children.",
  ],
  [
    'src/setup/deployment.ts:mkdtempSync(join(io.dataDir, ".deployment-"))',
    "The transaction needs same-filesystem renames and removes staging in finally.",
  ],
  [
    'src/setup/dispatch.ts:mkdtempSync(join(dir, ".installer-release-"))',
    "The installed-release record needs a same-filesystem link or rename and removes its staging directory in finally.",
  ],
  [
    'src/setup/session-handoff.ts:mkdtempSync(join(c.dir, "lease-"))',
    "The MFA session holder removes its shared lease directory in finally. Restore also removes an expired matching lease after a holder crash.",
  ],
  [
    'src/trial/capture-docker.ts:mkdtemp(join(directory, "docker-"))',
    "Each trial Docker invocation gets a private empty config directory inside the owned trial directory and removes it in finally.",
  ],
  [
    'launcher/npm/wardensec.cjs:fs.mkdtempSync(path.join(e.tmp, "wardensec-"))',
    "The published npm entry point removes it on validation failure and in main's finally.",
  ],
  [
    "tools/release/build.ts:mkdtempSync(join(tmpdir(), prefix))",
    "The release tool tracks each scratch directory (the builder's empty configuration, each OCI build directory) and removes it in finally.",
  ],
  [
    'tools/look-check.mjs:mkdtempSync(join(tmpdir(), "warden-look-"))',
    "The browser's profile. The script removes it when the browser closes, or at its own exit if the browser never started.",
  ],
  [
    'launcher/warden:wd_w=$(mktemp -d) && [ -d "$wd_w" ] || wd_die TMP "Could not create a private temporary directory." "" "Check that TMPDIR is writable and has free space, then repeat this command."',
    "The standalone launcher removes it in its exit trap.",
  ],
  [
    "launcher/sshsig-ok.sh:_wd_d=$(mktemp -d 2>/dev/null) || exit 1",
    "The verifier self-test runs in a subshell with its own exit trap.",
  ],
  ["tools/gen-attest-fixtures.sh:WORK=$(mktemp -d)", "The standalone fixture generator removes it in its exit trap."],
  [
    "tools/gen-awslite-tls-fixtures.sh:WORK=$(mktemp -d)",
    "The standalone fixture generator removes it in its exit trap.",
  ],
  [
    `tools/release/ceremony.sh:WORK=$(mktemp -d "\${TMPDIR:-/tmp}/wd-ceremony.XXXXXX")`,
    "The standalone release ceremony removes it in its exit trap.",
  ],
]);

const nodeAllocator = /^(?:mkdtemp(?:Sync|Disposable(?:Sync)?)?)$/;
const tempPathBuilder = /^(?:join|resolve|mkdir|mkdirSync)$/;
const systemTempRoot = /\b(?:tmpdir|TMPDIR)\b|["'`]\/tmp(?:\/|["'`])/;
const shellAllocator = /(?:^|[\s(;|&])(?:\/?[^\s/]+\/)*mktemp(?=[\s;)|&]|$)/;

function* sources(dir: string): Generator<string> {
  for (const entry of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    if (entry.name === "node_modules") continue;
    const path = `${dir}/${entry.name}`;
    if (entry.isDirectory()) yield* sources(path);
    else if (/\.[cm]?[jt]sx?$|\.sh$/.test(path) || path === "launcher/warden") yield path;
  }
}

it("puts test directories and files under one runner-owned root", () => {
  const first = makeTempDir("wd-temp-check-");
  const second = makeTempDir("wd-temp-check-");
  expect(dirname(first)).toBe(process.env[TEMP_ROOT_ENV]);
  expect(dirname(second)).toBe(dirname(first));
  expect(second).not.toBe(first);
  const file = join(second, "file");
  writeFileSync(file, "scratch");
  expect(existsSync(file)).toBe(true);
});

it("rejects prefixes that could allocate outside the run root", () => {
  // Leave room for a broken allocator to climb up while still staying inside owned scratch.
  const parent = makeTempDir("nested-", makeTempDir("wd-prefix-check-"));
  for (const prefix of ["", ".", "..", "../outside-", "sibling/nested-"]) {
    expect(() => makeTempDir(prefix, parent)).toThrow("A temporary directory prefix must be a single path component.");
  }
});

it("routes temporary directory creation through the helper or a documented lifecycle owner", () => {
  const remaining = new Map(ownedAllocations);
  const unowned: string[] = [];
  const record = (path: string, line: number, allocation: string) => {
    if (!remaining.delete(`${path}:${allocation}`)) unowned.push(`${path}:${line}: ${allocation}`);
  };
  const files = ["src", "test", "launcher", "tools", "infra", "fixtures"]
    .filter((dir) => existsSync(join(ROOT, dir)))
    .flatMap((dir) => [...sources(dir)])
    .concat("vitest.config.ts", "vitest.wall-time.config.ts");
  for (const path of files) {
    const text = readFileSync(join(ROOT, path), "utf8");
    if (path.endsWith(".sh") || path === "launcher/warden") {
      for (const [index, line] of text.split("\n").entries()) {
        if (!line.trimStart().startsWith("#") && shellAllocator.test(line)) record(path, index + 1, line.trim());
      }
      continue;
    }
    if (!text.includes("mkdtemp") && !systemTempRoot.test(text)) continue;
    const ast = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && node.arguments[0] !== undefined) {
        const name = node.expression.getText(ast).split(".").at(-1) ?? "";
        const parentAllocates =
          ts.isCallExpression(node.parent) &&
          nodeAllocator.test(node.parent.expression.getText(ast).split(".").at(-1) ?? "");
        if (tempPathBuilder.test(name) && systemTempRoot.test(node.arguments[0].getText(ast)) && !parentAllocates) {
          record(path, ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1, node.getText(ast));
        }
      }
      const namedReference =
        ts.isIdentifier(node) ||
        (ts.isStringLiteral(node) &&
          (ts.isElementAccessExpression(node.parent) ||
            ts.isBindingElement(node.parent) ||
            ts.isImportSpecifier(node.parent)));
      if (namedReference && nodeAllocator.test(node.text)) {
        const member = ts.isPropertyAccessExpression(node.parent) || ts.isElementAccessExpression(node.parent);
        const reference = member ? node.parent : node;
        const use = reference.parent;
        if (!(ts.isImportSpecifier(use) && use.propertyName === undefined && use.name === node)) {
          const allocation = ts.isCallExpression(use) && use.expression === reference ? use : reference;
          record(path, ast.getLineAndCharacterOfPosition(allocation.getStart(ast)).line + 1, allocation.getText(ast));
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(ast);
  }
  expect(unowned, "Use makeTempDir for scratch directories.").toEqual([]);
  expect([...remaining], "Remove exceptions when the corresponding allocation goes away.").toEqual([]);
}, 60_000);
