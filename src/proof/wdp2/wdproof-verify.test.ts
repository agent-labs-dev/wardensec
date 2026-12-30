// biome-ignore lint/style/noRestrictedImports: test only. Starts the shipped verifier the way a person does.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { transformSync } from "esbuild";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { type Vector, vectorBytes } from "./__fixtures__/vectors.js";

// The one file a reader downloads, alone in a directory with no package.json, started under every name Node accepts.
// Exit 0 would say nothing was wrong with a file nobody checked, so each start must give the verdict's own code.

const HERE = dirname(fileURLToPath(import.meta.url));
const FILE = "wdproof-verify.mjs";
const SHIPPED = readFileSync(join(HERE, FILE), "utf8");
const { vectors } = JSON.parse(readFileSync(join(HERE, "__fixtures__", "wdproof-vectors.v2.json"), "utf8")) as {
  vectors: Vector[];
};
const pick = (pred: (v: Vector) => boolean): Vector => {
  const v = vectors.find(pred);
  if (v === undefined) throw new Error("no such vector");
  return v;
};
const valid = pick((v) => v.expect.ok);
const forged = pick((v) => !v.expect.ok && v.expect.code === "statement_not_sealed");

describe.each([
  ["on this Node", SHIPPED],
  [
    "on a Node without import.meta.main",
    transformSync(SHIPPED, { format: "esm", define: { "import.meta.main": "undefined" } }).code,
  ],
])("the downloaded verifier %s", (_, source) => {
  const dir = makeTempDir("wdproof-download-");
  const real = join(dir, "real");
  mkdirSync(real);
  writeFileSync(join(real, FILE), source);
  writeFileSync(join(dir, "valid.wdproof"), vectorBytes(valid));
  writeFileSync(join(dir, "forged.wdproof"), vectorBytes(forged));
  const run = (entry: string, ...args: string[]) =>
    spawnSync(process.execPath, [entry, ...args], { cwd: dir, encoding: "utf8" });
  // A directory of its own holding these files; a value of null links to the verifier.
  const folder = (name: string, files: Record<string, string | null>): string => {
    mkdirSync(join(dir, name));
    for (const [f, text] of Object.entries(files)) {
      if (text === null) symlinkSync(join(real, FILE), join(dir, name, f));
      else writeFileSync(join(dir, name, f), text);
    }
    return name;
  };
  const main = (path: string) => `\uFEFF${JSON.stringify({ main: path })}`;

  // Typed relative to the working directory, as a person types them.
  it.each([
    ["its own name", join("real", FILE)],
    ["a manifest with a byte order mark", folder("marked", { "package.json": main(`./${FILE}`), [FILE]: null })],
    ["one with an absolute main", folder("marked-absolute", { "package.json": main(join(real, FILE)) })],
    ["one with a main above it", folder("marked-above", { "package.json": main(`../real/${FILE}`) })],
    ["a link with no extension", join(folder("bare", { check: null }), "check")],
    ["a .js link's name without it", join(folder("js", { "check.js": null }), "check")],
    ["a .json link's name without it", join(folder("json", { "check.json": null }), "check")],
    ["a .node link's name without it", join(folder("node", { "check.node": null }), "check")],
    ["a .mjs link", join(folder("mjs", { "check.mjs": null }), "check.mjs")],
    ["a directory's index.json", folder("index-json", { "index.json": null })],
    ["a directory's index.node", folder("index-node", { "index.node": null })],
  ])("gives a verdict when started by %s", (_, entry) => {
    const bad = run(entry, "forged.wdproof", "--at", forged.at, "--json");
    expect(bad.status, `${bad.stdout}${bad.stderr}`).toBe(1);
    expect(JSON.parse(bad.stdout)).toMatchObject({ ok: false, code: "statement_not_sealed" });
    const good = run(entry, "valid.wdproof", "--at", valid.at, "--json");
    expect(good.status, `${good.stdout}${good.stderr}`).toBe(3);
    expect(JSON.parse(good.stdout)).toMatchObject({ ok: false, outcome: "partial" });
  });

  it("stays quiet when a program with its name imports it, and when it is imported from a data: URL", () => {
    const name = "wdproof-verify";
    const at = folder("importer", {
      "package.json": '{"type":"module"}',
      [name]: `import "./${name}.js";\nconsole.log("the program ran");\n`,
      [`${name}.js`]: null,
      [`${name}.json`]: null,
      "data.mjs": `import { readFileSync } from "node:fs";
await import("data:text/javascript;base64," + readFileSync(process.argv[2]).toString("base64"));
console.log("the program ran");
`,
    });
    const ran = { status: 0, stdout: "the program ran\n", stderr: "" };
    expect(run(join(at, name), "forged.wdproof")).toMatchObject(ran);
    expect(run(join(at, "data.mjs"), join(real, FILE))).toMatchObject(ran);
  });
});
