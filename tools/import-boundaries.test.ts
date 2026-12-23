import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// Import boundaries the trust path depends on (isolation rules section 3 rule 3).
//
// Each boundary names a tree and what its source files may import. The source is read with the TypeScript parser, so
// every way a module can be named is seen: static imports and re-exports, type-only imports, `import x = require()`,
// `import()` types, dynamic `import()` and `require()`. Test files are outside every boundary: a test may use vitest
// or the AWS SDK as an oracle, and none of them is built into a bundle.
//
// The awslite boundary is the strictest. src/awslite is the one AWS client of the notary, the gate, the Defend verifier
// and the Witness, and none of those bundles may reach node_modules. So awslite imports only named node builtins,
// always through the "node:" prefix (a bare "crypto" can be shadowed by a package of that name), and relative files
// inside src/awslite. It loads nothing at run time by name. Because every relative import stays inside the tree, the
// whole reachable set of any awslite module is held, not just its first hop.
//
// Two path fences hold whole import paths, not only the first hop (Principle 1):
//   - src/authority and src/license reach nothing in src/llm, src/sink or src/net. No file in either tree names one
//     of those trees in any import, type-only included, and no run-time path from them reaches one through any
//     other file. A path is followed through run-time edges only: under verbatimModuleSyntax an `import type` or
//     `export type` is erased, so it is no path at run time.
//   - src/notary and src/witness reach no package. Every run-time path from them ends in their own files, other
//     source files that themselves reach no package, JSON, or a "node:" builtin. The notary and Witness zips are
//     built from these paths, and tools/build-lambda.test.ts checks the zips themselves. A subsystem's
//     obs.contract.ts is not a root: it is a declaration read only by tools/obs-contract.test.ts, and a record line
//     there needs a run-time zod schema. It is still walked, and refused, the moment any root imports it.
// A module loaded by a name the source does not spell out cannot be followed, so it fails both fences.
//
// The checker is proved against small in-memory sources below: each rule refuses the shape it names.

const ROOT = fileURLToPath(new URL("..", import.meta.url));

interface Boundary {
  readonly name: string;
  // Repository-relative directory, with a trailing slash.
  readonly root: string;
  // The node builtins its source may import, each with the "node:" prefix.
  readonly builtins: ReadonlySet<string>;
  readonly why: string;
}

const BOUNDARIES: readonly Boundary[] = [
  {
    name: "awslite",
    root: "src/awslite/",
    builtins: new Set(["node:crypto", "node:https", "node:http", "node:net", "node:tls"]),
    why: "the one AWS client of the notary, gate, verifier and Witness reaches no third-party code (C15)",
  },
];

// The files the awslite boundary must at least walk, so the rule can never pass by finding nothing: the minimal client,
// the protocols every service call is built on and the first service calls.
const AWSLITE_CORE = [
  "src/awslite/sigv4.ts",
  "src/awslite/s3.ts",
  "src/awslite/lambda.ts",
  "src/awslite/http.ts",
  "src/awslite/query.ts",
  "src/awslite/json.ts",
  "src/awslite/restjson.ts",
  "src/awslite/xml.ts",
  "src/awslite/shape.ts",
  "src/awslite/protocol.ts",
  "src/awslite/svc/service.ts",
  "src/awslite/svc/sts.ts",
  "src/awslite/svc/logs.ts",
  "src/awslite/svc/cloudtrail.ts",
  "src/awslite/svc/sns.ts",
  "src/awslite/svc/events.ts",
  "src/awslite/svc/sqs.ts",
  "src/awslite/svc/iam.ts",
  "src/awslite/svc/kms.ts",
  "src/awslite/svc/lambda.ts",
  "src/awslite/svc/scheduler.ts",
  "src/awslite/svc/organizations.ts",
  "src/awslite/svc/cloudformation.ts",
  "src/awslite/svc/cloudwatch.ts",
  "src/awslite/svc/eks.ts",
  "src/awslite/svc/ecr.ts",
  "src/awslite/svc/account.ts",
  "src/awslite/svc/ssm.ts",
  "src/awslite/svc/secretsmanager.ts",
  "src/awslite/svc/ec2.ts",
  "src/awslite/svc/autoscaling.ts",
];

interface ModuleReference {
  readonly specifier: string | null;
  readonly how: "import" | "export" | "import-equals" | "import-type" | "dynamic-import" | "require";
  readonly line: number;
  // False when compilation erases the reference: `import type`, `export type` and import() types.
  readonly runtime: boolean;
}

// Every module reference in one source file. A dynamic import or require whose argument is not a string literal is
// reported with a null specifier, which no rule allows.
function moduleReferences(fileName: string, source: string): ModuleReference[] {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const out: ModuleReference[] = [];
  const lineOf = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const literal = (node: ts.Node | undefined): string | null =>
    node !== undefined && ts.isStringLiteralLike(node) ? node.text : null;
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      const runtime = node.importClause?.isTypeOnly !== true;
      out.push({ specifier: literal(node.moduleSpecifier), how: "import", line: lineOf(node), runtime });
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier !== undefined) {
      out.push({
        specifier: literal(node.moduleSpecifier),
        how: "export",
        line: lineOf(node),
        runtime: !node.isTypeOnly,
      });
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      const spec = literal(node.moduleReference.expression);
      out.push({ specifier: spec, how: "import-equals", line: lineOf(node), runtime: !node.isTypeOnly });
    } else if (ts.isImportTypeNode(node)) {
      const arg = node.argument;
      const spec = ts.isLiteralTypeNode(arg) ? literal(arg.literal) : null;
      out.push({ specifier: spec, how: "import-type", line: lineOf(node), runtime: false });
    } else if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        out.push({ specifier: literal(node.arguments[0]), how: "dynamic-import", line: lineOf(node), runtime: true });
      } else if (ts.isIdentifier(node.expression) && node.expression.text === "require") {
        out.push({ specifier: literal(node.arguments[0]), how: "require", line: lineOf(node), runtime: true });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

// Why a reference breaks the boundary, or null when it is allowed.
function violation(boundary: Boundary, file: string, ref: ModuleReference): string | null {
  if (ref.how === "dynamic-import" || ref.how === "require") {
    return `${ref.how} loads a module by name at run time`;
  }
  const spec = ref.specifier;
  if (spec === null) return "a module named by something other than a string literal";
  if (spec.startsWith("./") || spec.startsWith("../")) {
    const target = normalize(join(dirname(file), spec))
      .split("\\")
      .join("/");
    if (!target.startsWith(boundary.root)) return `${spec} resolves outside ${boundary.root}`;
    return null;
  }
  if (spec.startsWith("node:")) {
    return boundary.builtins.has(spec) ? null : `${spec} is not one of the builtins this boundary allows`;
  }
  return `${spec} is a package or a bare builtin name, which node_modules can shadow`;
}

function sourceFiles(dir: string): string[] {
  const abs = join(ROOT, dir);
  if (!existsSync(abs)) return [];
  const out: string[] = [];
  for (const name of readdirSync(abs)) {
    const rel = `${dir}${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) out.push(...sourceFiles(`${rel}/`));
    else if (/\.(ts|mts|cts|js|mjs|cjs)$/.test(name) && !/\.test\.[cm]?[jt]s$/.test(name)) out.push(rel);
  }
  return out.sort();
}

function check(boundary: Boundary, file: string, source: string): string[] {
  return moduleReferences(file, source).flatMap((ref) => {
    const why = violation(boundary, file, ref);
    return why === null ? [] : [`${file}:${ref.line}: ${why}`];
  });
}

// --- Path fences -------------------------------------------------------------------------------------------------

// Reads a repository-relative file, or null when there is none. The tree test reads the disk; the proofs below read a
// map, so the walk itself is tested rather than trusted.
type Reader = (file: string) => string | null;

const diskReader: Reader = (file) => {
  const abs = join(ROOT, file);
  return existsSync(abs) && statSync(abs).isFile() ? readFileSync(abs, "utf8") : null;
};

// The repository's own spelling: a relative ".js" specifier names the ".ts" source beside it; a directory names its
// index. Returns null when nothing matches, which the walk reports, so an edge is never dropped quietly.
function resolveRelative(from: string, spec: string, read: Reader): string | null {
  const target = normalize(join(dirname(from), spec))
    .split("\\")
    .join("/");
  const candidates = target.endsWith(".js")
    ? [`${target.slice(0, -3)}.ts`, target]
    : [target, `${target}.ts`, `${target}/index.ts`];
  return candidates.find((c) => read(c) !== null) ?? null;
}

interface Walk {
  // Every file reached, mapped to the file that first reached it (null for a root).
  readonly reached: ReadonlyMap<string, string | null>;
  // Run-time references to packages and builtins, by the file that makes them.
  readonly bare: ReadonlyArray<{ readonly file: string; readonly spec: string; readonly line: number }>;
  // References the walk cannot follow: a name it cannot read, or a relative path that resolves to nothing.
  readonly unfollowed: readonly string[];
}

// Follows run-time edges from the roots through every relative import, wherever it leads in the repository.
function walkRuntime(roots: readonly string[], read: Reader): Walk {
  const reached = new Map<string, string | null>();
  const bare: Array<{ file: string; spec: string; line: number }> = [];
  const unfollowed: string[] = [];
  const pending = [...roots];
  for (const r of roots) reached.set(r, null);
  while (pending.length > 0) {
    const file = pending.shift() as string;
    if (file.endsWith(".json")) continue;
    const source = read(file);
    if (source === null) continue;
    for (const ref of moduleReferences(file, source)) {
      if (!ref.runtime) continue;
      if (ref.specifier === null) {
        unfollowed.push(`${file}:${ref.line}: ${ref.how} of a name the source does not spell out`);
        continue;
      }
      if (!ref.specifier.startsWith("./") && !ref.specifier.startsWith("../")) {
        bare.push({ file, spec: ref.specifier, line: ref.line });
        continue;
      }
      const target = resolveRelative(file, ref.specifier, read);
      if (target === null) {
        unfollowed.push(`${file}:${ref.line}: ${ref.specifier} resolves to no file`);
        continue;
      }
      if (!reached.has(target)) {
        reached.set(target, file);
        pending.push(target);
      }
    }
  }
  return { reached, bare, unfollowed };
}

// The chain of files from a root to the given file, for a failure message.
function chainTo(walk: Walk, file: string): string {
  const chain: string[] = [];
  for (let f: string | null | undefined = file; f !== null && f !== undefined; f = walk.reached.get(f))
    chain.unshift(f);
  return chain.join(" -> ");
}

interface PathFence {
  readonly name: string;
  // Repository-relative directories, each with a trailing slash.
  readonly roots: readonly string[];
  readonly why: string;
}

// Principle 1: the trees that hold authority and the license reach no model, sink or network code.
const MODEL_FREE: PathFence & { readonly forbidden: readonly string[] } = {
  name: "authority and license",
  roots: ["src/authority/", "src/license/"],
  forbidden: ["src/llm/", "src/sink/", "src/net/"],
  why: "reach nothing in src/llm, src/sink or src/net, by any path (Principle 1)",
};

// The writer gate and the auditor share nothing with the scanner's dependency tree.
const PACKAGE_FREE: PathFence = {
  name: "notary and Witness",
  roots: ["src/notary/", "src/witness/"],
  why: "reach no package by any run-time path; only node: builtins (C15)",
};

// The declaration every subsystem owns for the contract test. No bundle loads it; a bundle file that did would put it
// on a run-time path, and the walk from that file refuses whatever it reaches.
function isContractDeclaration(file: string): boolean {
  return file.endsWith("/obs.contract.ts");
}

function sourcesIn(roots: readonly string[], list: (dir: string) => string[]): string[] {
  return roots.flatMap((r) => list(r));
}

function modelFreeProblems(files: readonly string[], read: Reader): string[] {
  const problems: string[] = [];
  const inForbidden = (f: string): boolean => MODEL_FREE.forbidden.some((dir) => f.startsWith(dir));
  // The first hop, type-only included.
  for (const file of files) {
    for (const ref of moduleReferences(file, read(file) ?? "")) {
      const spec = ref.specifier;
      if (spec === null || !(spec.startsWith("./") || spec.startsWith("../"))) continue;
      const target = normalize(join(dirname(file), spec))
        .split("\\")
        .join("/");
      if (inForbidden(target)) problems.push(`${file}:${ref.line}: names ${target}`);
    }
  }
  // Every run-time path.
  const walk = walkRuntime(files, read);
  for (const f of walk.reached.keys()) if (inForbidden(f)) problems.push(`run-time path ${chainTo(walk, f)}`);
  for (const u of walk.unfollowed) problems.push(u);
  return problems;
}

function packageFreeProblems(files: readonly string[], read: Reader): string[] {
  const walk = walkRuntime(files, read);
  const problems = walk.bare
    .filter((b) => !b.spec.startsWith("node:"))
    .map(
      (b) => `${b.file}:${b.line}: ${b.spec} is a package or a bare builtin name, reached by ${chainTo(walk, b.file)}`,
    );
  return [...problems, ...walk.unfollowed];
}

describe("import boundaries on the tree", () => {
  for (const boundary of BOUNDARIES) {
    it(`${boundary.name}: ${boundary.why}`, () => {
      const files = sourceFiles(boundary.root);
      const problems = files.flatMap((f) => check(boundary, f, readFileSync(join(ROOT, f), "utf8")));
      expect(problems).toEqual([]);
    });
  }

  it("the awslite boundary walks at least the minimal client's files and its protocols", () => {
    const walked = sourceFiles("src/awslite/");
    for (const f of AWSLITE_CORE) expect(walked, f).toContain(f);
  });

  it("awslite uses every builtin it is allowed, and no other (the list stays as small as the code)", () => {
    const used = new Set<string>();
    for (const f of sourceFiles("src/awslite/")) {
      for (const ref of moduleReferences(f, readFileSync(join(ROOT, f), "utf8"))) {
        if (ref.specifier?.startsWith("node:")) used.add(ref.specifier);
      }
    }
    expect([...used].sort()).toEqual([...(BOUNDARIES[0]?.builtins ?? [])].sort());
  });

  it(`${MODEL_FREE.name}: ${MODEL_FREE.why}`, () => {
    const files = sourcesIn(MODEL_FREE.roots, sourceFiles);
    // The walk is real: it found the kernel.
    for (const f of ["src/authority/kernel/canon.ts", "src/authority/kernel/intrinsics.ts"]) expect(files).toContain(f);
    expect(modelFreeProblems(files, diskReader)).toEqual([]);
  });

  it(`${PACKAGE_FREE.name}: ${PACKAGE_FREE.why}`, () => {
    const all = sourcesIn(PACKAGE_FREE.roots, sourceFiles);
    expect(all.length).toBeGreaterThan(0);
    // The contract declarations are the only files left out, and nothing in either tree imports one.
    const files = all.filter((f) => !isContractDeclaration(f));
    for (const file of files) {
      for (const ref of moduleReferences(file, readFileSync(join(ROOT, file), "utf8"))) {
        expect(ref.specifier ?? "", `${file}:${ref.line}`).not.toMatch(/obs\.contract\.js$/);
      }
    }
    expect(packageFreeProblems(files, diskReader)).toEqual([]);
  });
});

describe("the checker refuses each shape it names", () => {
  const awslite = BOUNDARIES[0] as Boundary;
  const file = "src/awslite/x.ts";
  const refused = (src: string): string[] => check(awslite, file, src);

  it("allows a named builtin and a sibling", () => {
    expect(refused(`import { createHash } from "node:crypto";\nimport { sign } from "./sigv4.js";`)).toEqual([]);
    expect(refused(`import type { IncomingMessage } from "node:http";\nexport * from "./s3.js";`)).toEqual([]);
    expect(check(awslite, "src/awslite/svc/sts.ts", `import { sign } from "../sigv4.js";`)).toEqual([]);
  });

  it("refuses a package, type-only included", () => {
    expect(refused(`import pino from "pino";`)).toHaveLength(1);
    expect(refused(`import type { S3Client } from "@aws-sdk/client-s3";`)).toHaveLength(1);
    expect(refused(`export { x } from "@smithy/signature-v4";`)).toHaveLength(1);
    expect(refused(`type T = import("@aws-sdk/client-s3").S3Client;`)).toHaveLength(1);
  });

  it("refuses a bare builtin name and a builtin outside the list", () => {
    expect(refused(`import { createHash } from "crypto";`)).toHaveLength(1);
    expect(refused(`import { readFileSync } from "node:fs";`)).toHaveLength(1);
    expect(refused(`import { connect } from "node:dns";`)).toHaveLength(1);
  });

  it("refuses a relative import that leaves the tree", () => {
    expect(refused(`import { request } from "../net/http.js";`)).toHaveLength(1);
    expect(refused(`import { obsLine } from "../obs/line.js";`)).toHaveLength(1);
    expect(refused(`export * from "./../llm/provider.js";`)).toHaveLength(1);
  });

  it("refuses loading by name at run time, whatever the name", () => {
    expect(refused(`const m = await import("node:crypto");`)).toHaveLength(1);
    expect(refused(`const m = await import(name);`)).toHaveLength(1);
    expect(refused(`const m = require("node:crypto");`)).toHaveLength(1);
    expect(refused(`import x = require("pino");`)).toHaveLength(1);
  });
});

describe("the path fences refuse each shape they name", () => {
  // A small repository in memory. Each case adds the files it needs.
  const reader =
    (files: Record<string, string>): Reader =>
    (file) =>
      files[file] ?? null;

  const base: Record<string, string> = {
    "src/authority/kernel/fold.ts": `import { canon } from "./canon.js";\nexport const fold = canon;`,
    "src/authority/kernel/canon.ts": `export const canon = 1;`,
    "src/llm/provider.ts": `export const provider = 1;`,
    "src/net/http.ts": `import { Agent } from "https-proxy-agent";\nexport const get = Agent;`,
    "src/sink/protocol.ts": `export const frame = 1;`,
    "src/obs/line.ts": `export const obsLine = 1;`,
    "src/obs/bridge.ts": `import { provider } from "../llm/provider.js";\nexport const b = provider;`,
    "src/obs/contract.ts": `import { z } from "zod";\nimport { get } from "../net/http.js";\nexport type C = typeof z & typeof get;`,
    "src/awslite/s3.ts": `import { request } from "node:https";\nexport const s3 = request;`,
  };

  const modelFree = (file: string, source: string, extra: Record<string, string> = {}): string[] => {
    const files = { ...base, ...extra, [file]: source };
    return modelFreeProblems([file], reader(files));
  };
  const packageFree = (file: string, source: string, extra: Record<string, string> = {}): string[] => {
    const files = { ...base, ...extra, [file]: source };
    return packageFreeProblems([file], reader(files));
  };

  it("allows the kernel's own files and a type-only path through a declaration", () => {
    expect(modelFree("src/authority/read.ts", `import { fold } from "./kernel/fold.js";`)).toEqual([]);
    // obs/contract.ts reaches zod and src/net at run time, but `import type` is erased, so there is no path.
    expect(modelFree("src/authority/obs.contract.ts", `import type { C } from "../obs/contract.js";`)).toEqual([]);
    expect(modelFree("src/license/boot.ts", `import { obsLine } from "../obs/line.js";`)).toEqual([]);
  });

  it("refuses a direct import into each forbidden tree, type-only included", () => {
    expect(modelFree("src/authority/x.ts", `import { provider } from "../llm/provider.js";`)).toHaveLength(2);
    expect(modelFree("src/license/x.ts", `import type { P } from "../llm/provider.js";`)).toHaveLength(1);
    expect(modelFree("src/authority/x.ts", `export * from "../sink/protocol.js";`)).not.toEqual([]);
    expect(modelFree("src/authority/kernel/x.ts", `type T = import("../../net/http.js").T;`)).toHaveLength(1);
  });

  it("refuses a run-time path that reaches a forbidden tree through another file", () => {
    const problems = modelFree("src/authority/x.ts", `import { b } from "../obs/bridge.js";`);
    expect(problems).toEqual(["run-time path src/authority/x.ts -> src/obs/bridge.ts -> src/llm/provider.ts"]);
    // Two hops, through a side-effect import.
    expect(
      modelFree("src/license/x.ts", `import "./y.js";`, { "src/license/y.ts": `export * from "../obs/bridge.js";` }),
    ).toHaveLength(1);
  });

  it("refuses what it cannot follow", () => {
    expect(modelFree("src/authority/x.ts", `const m = await import(name);`)).toHaveLength(1);
    expect(modelFree("src/authority/x.ts", `import { gone } from "./missing.js";`)).toHaveLength(1);
    expect(packageFree("src/witness/x.ts", `const m = require(name);`)).toHaveLength(1);
  });

  it("allows node: builtins, other source files and JSON on the package-free trees", () => {
    expect(
      packageFree(
        "src/notary/handler.ts",
        `import { s3 } from "../awslite/s3.js";\nimport { createHash } from "node:crypto";`,
      ),
    ).toEqual([]);
    expect(
      packageFree(
        "src/witness/authority.ts",
        `import { fold } from "../authority/kernel/fold.js";\nimport d from "./d.json" with { type: "json" };`,
        {
          "src/witness/d.json": "{}",
        },
      ),
    ).toEqual([]);
    expect(packageFree("src/witness/obs.contract.ts", `import type { C } from "../obs/contract.js";`)).toEqual([]);
  });

  it("refuses a package and a bare builtin, directly or by any path", () => {
    expect(packageFree("src/notary/handler.ts", `import pino from "pino";`)).toHaveLength(1);
    expect(packageFree("src/notary/handler.ts", `import { createHash } from "crypto";`)).toHaveLength(1);
    expect(packageFree("src/witness/x.ts", `import { S3Client } from "@aws-sdk/client-s3";`)).toHaveLength(1);
    const deep = packageFree("src/witness/x.ts", `import { get } from "../net/http.js";`);
    expect(deep).toEqual([
      "src/net/http.ts:1: https-proxy-agent is a package or a bare builtin name, reached by src/witness/x.ts -> src/net/http.ts",
    ]);
    // A plain import of a file that itself reaches a package is a path, even when the file is only a declaration.
    expect(packageFree("src/witness/x.ts", `import { C } from "../obs/contract.js";`)).not.toEqual([]);
    // So is a bundle file that imports a contract declaration: leaving the declaration out of the roots does not
    // leave it out of a walk that reaches it.
    expect(
      packageFree("src/witness/x.ts", `import { CONTRACT } from "./obs.contract.js";`, {
        "src/witness/obs.contract.ts": `import { z } from "zod";\nexport const CONTRACT = z;`,
      }),
    ).not.toEqual([]);
    expect(isContractDeclaration("src/witness/obs.contract.ts")).toBe(true);
    expect(isContractDeclaration("src/witness/obs.contract.ts.bak.ts")).toBe(false);
    expect(isContractDeclaration("src/witness/handler.ts")).toBe(false);
  });
});
