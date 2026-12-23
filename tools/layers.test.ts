import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
  CONFIG,
  type Exception,
  type Finding,
  fenceFindings,
  type LayersFile,
  layerOf,
  resolveSpecifier,
  specifiers,
  under,
} from "./layers.js";

// Layers, the network ban and the globals ban (OBSERVABILITY-FIT 1.4).
//
// tools/layers.json places src/** in four layers: L0 model-free core, L1 deterministic intelligence, L2 model-touching,
// L3 presentation and orchestration. A module imports only from the layers its own layer may import. An import of a
// module no placement covers is refused from L0 to L2: a layer is only as closed as the least placed module it reads.
// Every edge is counted, type-only ones included, through every way TypeScript names a module (import, export from,
// import = require, import() types and calls).
//
// No L0 or L1 module imports node:net, node:http, node:https, node:child_process, node:worker_threads, @aws-sdk/*,
// @kubernetes/* or src/net/*, except collectors, state and signer; intel, graph, baseline and embers are never
// excepted. In L0 (but those three) and all of L1 no code references fetch, WebSocket, XMLHttpRequest, EventSource,
// process, globalThis, require, createRequire, setTimeout or setInterval, or calls a dynamic import(). A reference is
// found by the type checker, so a local of the same name is not one and an aliased global is.
//
// Edges the tree has today that break a rule are listed in layers.json "exceptions", each with its reason. The list
// only shrinks: an exception nothing needs any more fails the test.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const posix = (p: string): string => p.split(sep).join("/");
const rel = (abs: string): string => posix(relative(ROOT, abs));

function excepted(file: string, cfg: LayersFile): boolean {
  if (cfg.never_excepted.some((p) => under(file, p))) return false;
  return cfg.excepted.some((p) => under(file, p));
}

// Every module specifier a file names, with the node that names it.
const resolve = resolveSpecifier;

function importFindings(files: ReadonlyMap<string, string>, cfg: LayersFile = CONFIG): Finding[] {
  const out: Finding[] = [];
  for (const [file, text] of files) {
    const layer = layerOf(file, cfg);
    if (layer === null) continue;
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
    for (const spec of new Set(specifiers(sf))) {
      const to = resolve(file, spec);
      if ((layer === "L0" || layer === "L1") && !excepted(file, cfg)) {
        const network =
          cfg.network_modules.includes(to) ||
          cfg.network_packages.some((p) => to.startsWith(p)) ||
          to.startsWith(cfg.network_tree) ||
          to === "<dynamic>";
        if (network) out.push({ rule: "network", from: file, to });
      }
      if (!to.startsWith("src/")) continue;
      const target = layerOf(to, cfg);
      if (layer === "L3") continue;
      if (target === null || !cfg.may_import[layer].includes(target)) out.push({ rule: "layer", from: file, to });
    }
  }
  return out;
}

// References to a banned global, resolved by the checker: the symbol is declared only outside src/.
function globalFindings(program: ts.Program, files: ReadonlySet<string>, cfg: LayersFile = CONFIG): Finding[] {
  const checker = program.getTypeChecker();
  const banned = new Set(cfg.banned_globals);
  const out: Finding[] = [];
  for (const sf of program.getSourceFiles()) {
    const file = rel(sf.fileName);
    if (!files.has(file)) continue;
    const layer = layerOf(file, cfg);
    if (layer === "L1" ? false : layer !== "L0" || excepted(file, cfg)) continue;
    const seen = new Set<string>();
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) seen.add("import()");
      if (ts.isIdentifier(n) && banned.has(n.text)) {
        const parent = n.parent;
        const isName =
          (ts.isPropertyAccessExpression(parent) && parent.name === n) ||
          (ts.isPropertyAssignment(parent) && parent.name === n) ||
          (ts.isPropertySignature(parent) && parent.name === n) ||
          (ts.isPropertyDeclaration(parent) && parent.name === n) ||
          (ts.isMethodDeclaration(parent) && parent.name === n) ||
          ts.isQualifiedName(parent);
        const sym = isName ? undefined : checker.getSymbolAtLocation(n);
        const decls = sym?.getDeclarations() ?? [];
        if (decls.length > 0 && decls.every((d) => !rel(d.getSourceFile().fileName).startsWith("src/")))
          seen.add(n.text);
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
    for (const g of seen) out.push({ rule: "global", from: file, to: g });
  }
  return out;
}

function productFiles(dir = join(ROOT, "src")): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "__fixtures__") out.push(...productFiles(p));
    } else if (name.endsWith(".ts") && !/\.(test|typecheck)\.ts$/.test(name)) out.push(rel(p));
  }
  return out;
}

function reconcile(found: Finding[], cfg: LayersFile = CONFIG): { unexcused: Finding[]; stale: Exception[] } {
  const key = (f: { rule: string; from: string; to: string }): string => `${f.rule} ${f.from} -> ${f.to}`;
  const allowed = new Set(cfg.exceptions.map(key));
  const present = new Set(found.map(key));
  return {
    unexcused: found.filter((f) => !allowed.has(key(f))),
    stale: cfg.exceptions.filter((e) => !present.has(key(e))),
  };
}

const TEST_CFG: LayersFile = {
  ...CONFIG,
  layers: {
    L0: ["src/model/", "src/collectors/", "src/graph/", "src/obs/events.ts"],
    L1: ["src/intel/fq/"],
    L2: ["src/llm/"],
    L3: ["src/run/", "src/obs/server.ts"],
  },
  exceptions: [],
};

describe("the layer checker", () => {
  const check = (file: string, text: string): string[] =>
    importFindings(new Map([[file, text]]), TEST_CFG).map((f) => `${f.rule}:${f.to}`);

  it("places by the longest prefix", () => {
    expect(layerOf("src/obs/events.ts", TEST_CFG)).toBe("L0");
    expect(layerOf("src/obs/server.ts", TEST_CFG)).toBe("L3");
    expect(layerOf("src/obs/fields.ts", TEST_CFG)).toBeNull();
  });

  it("refuses an upward edge, type-only and import() types included", () => {
    expect(check("src/model/a.ts", 'import { x } from "../llm/stage.js";')).toEqual(["layer:src/llm/stage.ts"]);
    expect(check("src/model/a.ts", 'import type { X } from "../run/types.js";')).toEqual(["layer:src/run/types.ts"]);
    expect(check("src/model/a.ts", 'export type Y = import("../llm/x.js").X;')).toEqual(["layer:src/llm/x.ts"]);
    expect(check("src/intel/fq/a.ts", 'export * from "../../llm/x.js";')).toEqual(["layer:src/llm/x.ts"]);
    expect(check("src/llm/a.ts", 'import "../run/x.js";')).toEqual(["layer:src/run/x.ts"]);
  });

  it("refuses an unplaced module below L3 and allows everything from L3", () => {
    expect(check("src/model/a.ts", 'import { x } from "../time/clock.js";')).toEqual(["layer:src/time/clock.ts"]);
    expect(check("src/run/a.ts", 'import { x } from "../time/clock.js"; import "../llm/x.js";')).toEqual([]);
    expect(check("src/llm/a.ts", 'import { x } from "../model/x.js"; import "../intel/fq/x.js";')).toEqual([]);
  });

  it("refuses the network from L0 and L1 except the named three, never in graph", () => {
    expect(check("src/model/a.ts", 'import { request } from "node:https";')).toEqual(["network:node:https"]);
    expect(check("src/intel/fq/a.ts", 'import { S3 } from "@aws-sdk/client-s3";')).toEqual([
      "network:@aws-sdk/client-s3",
    ]);
    expect(check("src/model/a.ts", "const m = await import(name);")).toEqual(["network:<dynamic>"]);
    expect(check("src/collectors/a.ts", 'import { request } from "node:https";')).toEqual([]);
    const graphCfg = { ...TEST_CFG, excepted: ["src/graph/"] };
    expect(importFindings(new Map([["src/graph/a.ts", 'import "node:net";']]), graphCfg)).toHaveLength(1);
  });
});

describe("the product tree", () => {
  const files = productFiles();
  const texts = new Map(files.map((f) => [f, readFileSync(join(ROOT, f), "utf8")]));

  it("keeps every layer, network and globals rule, but for the listed exceptions", () => {
    const options = ts.getParsedCommandLineOfConfigFile(
      join(ROOT, "tsconfig.json"),
      {},
      { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined },
    )?.options;
    const program = ts.createProgram({
      rootNames: files.map((f) => join(ROOT, f)),
      options: { ...options, noEmit: true },
    });
    const found = [...importFindings(texts), ...globalFindings(program, new Set(files))];
    const { unexcused, stale } = reconcile(found);
    expect(unexcused).toEqual([]);
    expect(stale).toEqual([]);
  }, 180_000);

  it("gives every exception a reason", () => {
    for (const e of CONFIG.exceptions) expect(e.why.length, `${e.from} -> ${e.to}`).toBeGreaterThan(20);
  });

  it("keeps observability below the model (OF 1.4)", () => {
    const obs = files.filter((f) => f.startsWith("src/obs/") && layerOf(f) === "L0");
    expect(obs.length).toBeGreaterThan(0);
    for (const f of obs)
      for (const { to } of importFindings(new Map([[f, texts.get(f) ?? ""]])))
        expect(/^src\/(llm|broker|intel\/plan)\//.test(to), `${f} -> ${to}`).toBe(false);
  });
});

describe("layer fences", () => {
  const FENCE: LayersFile = {
    ...TEST_CFG,
    layers: { ...TEST_CFG.layers, L2: ["src/llm/", "src/agent/"] },
    fences: [
      {
        module: "src/agent/",
        why: "test",
        may_import: ["L0", "L1", "src/llm/", "src/awslite/svc/bedrock-runtime.ts"],
        never: ["src/collectors/"],
        packages: ["zod"],
      },
    ],
  };
  const check = (text: string): string[] => fenceFindings(new Map([["src/agent/x.ts", text]]), FENCE).map((f) => f.to);

  it("admits L0, L1, the named module and the one client, and refuses the rest of a layer the module sits in", () => {
    expect(
      check(
        'import "../model/a.js"; import "../intel/fq/b.js"; import "../llm/c.js"; import "../awslite/svc/bedrock-runtime.js"; import "zod";',
      ),
    ).toEqual([]);
    expect(check('import "../collectors/a.js"; import type { X } from "../awslite/svc/sts.js";')).toEqual([
      "src/collectors/a.ts",
      "src/awslite/svc/sts.ts",
    ]);
    expect(check('import "@aws-sdk/client-sts"; import "node:https"; const m = import(name);')).toEqual([
      "@aws-sdk/client-sts",
      "node:https",
      "<dynamic>",
    ]);
  });

  it("holds every fenced module in the product tree to its fence", () => {
    const files = productFiles();
    const texts = new Map(files.map((f) => [f, readFileSync(join(ROOT, f), "utf8")]));
    expect(CONFIG.fences.length).toBeGreaterThan(0);
    for (const f of CONFIG.fences) expect(f.why.length, f.module).toBeGreaterThan(20);
    expect(fenceFindings(texts)).toEqual([]);
  });
});

describe("L1 purity", () => {
  it("asserts every L1 module in tools/purity.typecheck.ts", () => {
    const proof = readFileSync(join(ROOT, "tools/purity.typecheck.ts"), "utf8");
    for (const f of productFiles().filter((x) => layerOf(x) === "L1")) {
      const spec = `"../${f.replace(/\.ts$/, ".js")}"`;
      expect(proof, f).toContain(spec);
      const alias = new RegExp(`import type \\* as (\\w+) from ${spec.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}`).exec(
        proof,
      )?.[1];
      expect(alias, f).toBeDefined();
      expect(proof, f).toContain(`PureModule<typeof ${alias}>`);
    }
    expect(proof).toContain("@ts-expect-error");
  });
});
