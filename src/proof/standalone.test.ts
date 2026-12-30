// biome-ignore lint/style/noRestrictedImports: test only. Starts each built verifier the way a person does.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { buildSync } from "esbuild";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { buildVectors, FIXTURE_AT, FIXTURE_AT_MS, fixtureEnvelope } from "./__fixtures__/vectors.js";
import { runStandalone, USAGE } from "./standalone.js";
import { verifyWdproof } from "./verify.js";
import { type Vector, vectorBytes } from "./wdp2/__fixtures__/vectors.js";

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
    expect(c.modules).toEqual(["node:crypto", "node:fs", "node:module", "node:path", "node:url"]);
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

// Exit 0 means verified, so a verifier that is started and never runs says a forged file is good. Each is started both
// ways it can learn that it is the command: from import.meta.main, and, where Node lacks it, from the typed name.
describe.each([
  ["on this Node", {}],
  ["on a Node without import.meta.main", { "import.meta.main": "undefined" }],
])("the built verifiers, started as commands %s", (_, define) => {
  const dir = makeTempDir("wdproof-command-");
  const real = join(dir, "real");
  mkdirSync(real);
  writeFileSync(join(real, "package.json"), '{"type":"module"}');
  const common = { define, platform: "node", format: "esm", logLevel: "silent" } as const;
  buildSync({
    ...common,
    entryPoints: [join(HERE, "standalone.ts")],
    outfile: join(real, "standalone.js"),
    bundle: true,
  });
  // The build ships this one as it is written (tools/copy-assets.ts).
  const shipped = join(HERE, "wdp2", "wdproof-verify.mjs");
  if ("import.meta.main" in define)
    buildSync({ ...common, entryPoints: [shipped], outfile: join(real, "wdproof-verify.mjs") });
  else writeFileSync(join(real, "wdproof-verify.mjs"), readFileSync(shipped));
  symlinkSync(real, join(dir, "linked-directory"));
  const signed = fixtureEnvelope();
  writeFileSync(join(dir, "good.wdproof"), JSON.stringify(signed));
  writeFileSync(join(dir, "malformed.wdproof"), "not a proof");
  // Signed, then one field of the statement changed.
  writeFileSync(
    join(dir, "forged.wdproof"),
    JSON.stringify({
      ...signed,
      statement: { ...signed.statement, release: { ...signed.statement.release, version: "9.9.9" } },
    }),
  );
  const { vectors } = JSON.parse(
    readFileSync(join(HERE, "wdp2", "__fixtures__", "wdproof-vectors.v2.json"), "utf8"),
  ) as { vectors: Vector[] };
  const drill = vectors.find((v) => !v.expect.ok && v.expect.code === "statement_not_sealed");
  if (drill === undefined) throw new Error("no vector changed after its seal");
  writeFileSync(join(dir, "forged-drill.wdproof"), vectorBytes(drill));

  // A directory of its own beside the real one, holding these files; a value of null links to the verifier.
  const folder = (name: string, file: string, files: Record<string, string | null>): string => {
    const at = join(dir, `${name}-${file}`);
    mkdirSync(at);
    for (const [f, text] of Object.entries(files)) {
      if (text === null) symlinkSync(join(real, file), join(at, f));
      else writeFileSync(join(at, f), text);
    }
    return at;
  };
  const started = (file: string): [string, string][] => {
    symlinkSync(join(real, file), join(dir, `linked-${file}`));
    const main = (name: string) => JSON.stringify({ type: "module", main: name });
    // Node takes ".." from the typed name, so here it means the link's parent and not the parent of what it links to.
    const nested = join(folder("nested", file, {}), "package");
    mkdirSync(nested);
    writeFileSync(join(nested, "package.json"), main(`../real/${file}`));
    symlinkSync(nested, join(dir, `linked-package-${file}`));
    // Node reads a manifest that starts with a byte order mark.
    const marked = (name: string) => `\uFEFF${main(name)}`;
    const markedNested = join(folder("marked-nested", file, {}), "package");
    mkdirSync(markedNested);
    writeFileSync(join(markedNested, "package.json"), marked(`../real/${file}`));
    symlinkSync(markedNested, join(dir, `linked-marked-package-${file}`));
    // Node tries .js, .json and .node, and starts what the link names, whatever the link's own extension is.
    const byExtension = [".json", ".node"].flatMap((ext): [string, string][] => [
      [
        `by a ${ext} link's name without the extension`,
        join(folder(`short${ext}`, file, { [`check${ext}`]: null }), "check"),
      ],
      [`as a directory's index${ext}`, folder(`index${ext}`, file, { [`index${ext}`]: null })],
      [
        `as a package main that names a ${ext} link without its extension`,
        folder(`short-main${ext}`, file, { "package.json": main("./check"), [`check${ext}`]: null }),
      ],
    ]);
    const byLinkName = ["check", "check.js", "check.mjs", "check.cjs", "check.json", "check.node"].map(
      (link): [string, string] => [
        `through a link named ${link}`,
        join(folder(`named-${link}`, file, { [link]: null }), link),
      ],
    );
    return [
      ["directly", join(real, file)],
      ["through a linked directory", join(dir, "linked-directory", file)],
      ["through a linked file", join(dir, `linked-${file}`)],
      ["by a .js link's name without the extension", join(folder("short", file, { "check.js": null }), "check")],
      ["as a directory's index.js", folder("index", file, { "index.js": null })],
      ["as a directory's package main", folder("main", file, { "package.json": main(file), [file]: null })],
      [
        "as a package main without its extension",
        folder("short-main", file, { "package.json": main("./check"), "check.js": null }),
      ],
      ["as an absolute package main", folder("absolute-main", file, { "package.json": main(join(real, file)) })],
      [
        "as an absolute package main without its extension",
        folder("absolute-short-main", file, {
          "package.json": main(join(dir, `absolute-short-main-${file}`, "check")),
          "check.js": null,
        }),
      ],
      ["as a package main above a linked directory", join(dir, `linked-package-${file}`)],
      [
        "as a package main after a byte order mark",
        folder("marked-main", file, { "package.json": marked(file), [file]: null }),
      ],
      [
        "as an absolute package main after a byte order mark",
        folder("marked-absolute-main", file, { "package.json": marked(join(real, file)) }),
      ],
      [
        "as a package main after a byte order mark, above a linked directory",
        join(dir, `linked-marked-package-${file}`),
      ],
      ...byExtension,
      ...byLinkName,
      [
        "as an index.js when the package main is missing",
        folder("lost", file, { "package.json": main("gone"), "index.js": null }),
      ],
    ];
  };
  const run = (entry: string, ...args: string[]) =>
    spawnSync(process.execPath, [entry, ...args], { cwd: dir, encoding: "utf8" });

  const standalone: [string, string][] = [
    ...started("standalone.js"),
    // Node finds the .js itself.
    ["by its name without the extension", join(real, "standalone")],
    ["by that name through a linked directory", join(dir, "linked-directory", "standalone")],
  ];

  it.each(standalone)("standalone.js refuses forged and malformed files when started %s", (_, entry) => {
    for (const [file, reason] of [
      ["forged.wdproof", "bad_signature"],
      ["malformed.wdproof", "malformed"],
    ] as const) {
      const r = run(entry, file, "--at", FIXTURE_AT);
      expect(r.status, `${file}: ${r.stdout}${r.stderr}`).toBe(1);
      expect(JSON.parse(r.stdout)).toEqual({ ok: false, reason });
    }
    const good = run(entry, "good.wdproof", "--at", FIXTURE_AT);
    expect(good.status, good.stderr).toBe(0);
    expect(JSON.parse(good.stdout)).toMatchObject({ ok: true });
  });

  it.each(started("wdproof-verify.mjs"))("wdproof-verify.mjs refuses a forged file when started %s", (_, entry) => {
    for (const [file, code] of [
      ["forged-drill.wdproof", "statement_not_sealed"],
      ["malformed.wdproof", "not_strict_json"],
    ] as const) {
      const r = run(entry, file, "--at", drill.at, "--json");
      expect(r.status, `${file}: ${r.stdout}${r.stderr}`).toBe(1);
      expect(JSON.parse(r.stdout)).toMatchObject({ ok: false, code });
    }
  });

  // Each verifier with a forged file, the instant to judge it at, and the verdict it must give.
  const refusals = [
    ["standalone.js", ["forged.wdproof", "--at", FIXTURE_AT], { ok: false, reason: "bad_signature" }],
    [
      "wdproof-verify.mjs",
      ["forged-drill.wdproof", "--at", drill.at, "--json"],
      { ok: false, code: "statement_not_sealed" },
    ],
  ] as const;
  const node = (args: readonly string[], more: { env?: NodeJS.ProcessEnv; input?: string } = {}) =>
    spawnSync(process.execPath, args, { cwd: dir, encoding: "utf8", ...more });
  const expectRefusal = (r: ReturnType<typeof node>, how: string, verdict: object) => {
    expect(r.status, `${how}: ${r.stdout}${r.stderr}`).toBe(1);
    expect(JSON.parse(r.stdout), how).toMatchObject(verdict);
  };

  it.each(refusals)("%s refuses a forged file when started by --entry-url", (file, args, verdict) => {
    const at = folder("a b%c", file, { [file]: null });
    const url = pathToFileURL(join(real, file)).href;
    const encoded = pathToFileURL(join(at, file)).href;
    const data = `data:text/javascript;base64,${readFileSync(join(real, file)).toString("base64")}`;
    for (const typed of [
      url,
      `${url}?a=1#b`,
      url.replace("file:", "FILE:"),
      encoded,
      pathToFileURL(join(dir, "linked-directory", file)).href,
      `real/${file}`,
      `./real/${file}?a=1`,
      `file:real/${file}`,
      new URL(encoded).pathname,
      `${join(real, file)}?a=1`,
      data,
    ])
      expectRefusal(node(["--entry-url", typed, ...args]), typed.slice(0, 200), verdict);
    expectRefusal(node(["--entry_url", url, ...args]), "--entry_url", verdict);
    for (const typed of [url, `${join(real, file)}?a=1`])
      expectRefusal(
        node([typed, ...args], { env: { ...process.env, NODE_OPTIONS: "--entry-url" } }),
        `NODE_OPTIONS ${typed}`,
        verdict,
      );
  });

  it.each(refusals)("%s refuses a forged file on standard input and in a worker", (file, args, verdict) => {
    const input = readFileSync(join(real, file), "utf8");
    expectRefusal(node(["--input-type=module", "-", ...args], { input }), "standard input", verdict);
    // The worker inherits -e and is still started on the verifier.
    const worker = `new (require("node:worker_threads").Worker)(${JSON.stringify(join(real, file))}, { argv: ${JSON.stringify(args)} }).on("exit", (code) => { process.exitCode = code; });`;
    expectRefusal(node(["-e", worker, "x"]), "worker", verdict);
    // Flags that only look like -e and --print.
    expectRefusal(node(["--title=-e", "--stack-trace-limit=5", join(real, file), ...args]), "--title=-e", verdict);
  });

  it.each(refusals)("%s stays quiet when a typed expression or standard input imports it", (file) => {
    const typed = `./real/${file}`;
    const load = `import(${JSON.stringify(typed)}).then(() => console.log("the program ran"));`;
    const quiet = (r: ReturnType<typeof node>, how: string, lines = ["the program ran"]) => {
      expect(r.status, `${how}: ${r.stdout}${r.stderr}`).toBe(0);
      expect(r.stdout.split("\n").sort(), how).toEqual(["", ...lines]);
      expect(r.stderr, how).toBe("");
    };
    for (const name of [typed, join(real, file)]) {
      for (const flags of [["-e", load], ["--eval", load], [`--eval=${load}`], ["--input-type=module", "-e", load]])
        quiet(node([...flags, name]), flags.join(" "));
      // These also print the expression's value.
      const print = `${load} 0`;
      for (const flags of [
        ["-p", print],
        ["--print", print],
        ["-pe", print],
        ["-p", "-e", print],
        ["--print", "--eval", print],
      ])
        quiet(node([...flags, name]), flags.join(" "), ["0", "the program ran"]);
      quiet(node(["--import", typed, "-e", "", name]), "an empty expression", []);
    }
    quiet(node(["-", typed], { input: load }), "standard input");
  });

  it.each([
    ["standalone.js", "standalone"],
    ["wdproof-verify.mjs", "wdproof-verify"],
  ])("%s stays quiet when another program imports it, whatever that program is called", (file, name) => {
    const program = `import "./${name}.js";\nconsole.log("the program ran");\n`;
    const at = folder("importer", file, {
      "package.json": '{"type":"module"}',
      [`${name}.js`]: null,
      [`${name}.json`]: null,
      [`${name}.node`]: null,
      "index.json": null,
      // Its own name is the verifier's without the extension.
      [name]: program,
      "importer.js": program,
      "index.js": program,
    });
    for (const entry of [join(at, name), join(at, "importer.js"), join(at, "importer"), at])
      expect(run(entry, "malformed.wdproof"), entry).toMatchObject({
        status: 0,
        stdout: "the program ran\n",
        stderr: "",
      });
  });

  it.each([
    ["standalone.js", "runStandalone"],
    ["wdproof-verify.mjs", "runCommand"],
  ])("%s can be imported from a data: URL, which has no file path", (file, exported) => {
    const at = folder("data", file, {
      "importer.mjs": `import { readFileSync } from "node:fs";
const source = readFileSync(process.argv[2]).toString("base64");
const verifier = await import("data:text/javascript;base64," + source);
console.log(typeof verifier.${exported});
`,
    });
    expect(run(join(at, "importer.mjs"), join(real, file))).toMatchObject({
      status: 0,
      stdout: "function\n",
      stderr: "",
    });
  });
});
