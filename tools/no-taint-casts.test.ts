import { existsSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { DecisionBody } from "../src/model/decision.js";
import { AcctHandle, Handle, ResHandle, StrHandle, UserHandle } from "../src/model/primitives.js";

// No cast into a quarantine brand.
//
// A brand is a promise about where a value came from: a Tainted string passed quarantineString, a VocabToken passed
// admit, a SealedPayload passed the projector, a StaticPrompt is one of prompts.ts's texts, an Untrusted log field was
// hashed by untrusted(). A type assertion, a double assertion through unknown, an angle-bracket assertion or a type
// predicate can mint any of them from anything, so each is refused outside the module that owns the brand.
//
// The checker reads the product source with the TypeScript type checker, so a brand is found by what the asserted
// type contains, not by how it is spelled: `as Tainted`, `as unknown as Tainted[]`, `as { name: Tainted }` and an alias
// of any of them are the same finding. The minting statics are held to their one caller the same way: only
// src/llm/project.ts seals a payload and only src/llm/prompts.ts makes a static prompt. The projector's own exported
// doors (seal, sealProjection) are held to their named callers the same way.
//
// A decision body (the bytes a person signs) never carries a model handle (closes S6): a handle names a side-table
// row that exists for one run, so a signature over one binds nothing a later run can check.
//
// The checker is proved against in-memory sources first: each rule refuses the shape it names.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const posix = (p: string): string => p.split(sep).join("/");
const rel = (abs: string): string => posix(relative(ROOT, abs));

// Brand name → the modules that may assert it. A brand is recognised only where it is declared in one of its owner
// trees, so an unrelated type of the same name (an IAM policy `Statement`) is not one.
interface Brand {
  readonly owners: readonly string[];
  readonly declaredUnder: readonly string[];
}
const BRANDS: Readonly<Record<string, Brand>> = {
  Tainted: { owners: ["src/quarantine/types.ts", "src/normalise/untrusted.ts"], declaredUnder: ["src/quarantine/"] },
  VocabToken: { owners: ["src/quarantine/types.ts", "src/quarantine/vocab.ts"], declaredUnder: ["src/quarantine/"] },
  SealedPayload: { owners: ["src/quarantine/types.ts"], declaredUnder: ["src/quarantine/"] },
  StaticPrompt: { owners: ["src/quarantine/types.ts"], declaredUnder: ["src/quarantine/"] },
  StaticTitle: { owners: ["src/quarantine/types.ts"], declaredUnder: ["src/quarantine/"] },
  Untrusted: { owners: ["src/obs/untrusted.ts"], declaredUnder: ["src/obs/untrusted.ts"] },
  // Owned by the module that declares them (intel/fq, intel/claims).
  ValidatedQuery: { owners: [], declaredUnder: ["src/intel/", "src/quarantine/"] },
  Statement: { owners: [], declaredUnder: ["src/intel/", "src/quarantine/"] },
};

// The minting statics and their one caller each.
const MINTS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  SealedPayload: { seal: "src/llm/project.ts", sealProjection: "src/llm/project.ts" },
  StaticPrompt: { fromSource: "src/llm/prompts.ts" },
};
const MINT_DECLARED_IN = "src/quarantine/types.ts";

// The projector's exported doors onto those statics, and the modules that may name them. A Tainted string is a string,
// so a door typed by JsonValue alone would take one without a cast: the door is held to its callers by name.
const DOORS_DECLARED_IN = "src/llm/project.ts";
const DOORS: Readonly<Record<string, readonly string[]>> = {
  // the agents' payload and the tool results they read back.
  seal: [DOORS_DECLARED_IN, "src/agent/payload.ts"],
  sealProjection: [DOORS_DECLARED_IN, "src/llm/stage.ts", "src/sink/server.ts", "src/sink/router.ts"],
};

interface Finding {
  readonly file: string;
  readonly line: number;
  readonly what: string;
}

function declaredFile(decl: ts.Declaration): string {
  return rel(decl.getSourceFile().fileName);
}

function brandOfSymbol(sym: ts.Symbol | undefined): { name: string; file: string } | null {
  if (sym === undefined) return null;
  const brand = Object.hasOwn(BRANDS, sym.getName()) ? BRANDS[sym.getName()] : undefined;
  if (brand === undefined) return null;
  for (const d of sym.getDeclarations() ?? []) {
    const file = declaredFile(d);
    if (brand.declaredUnder.some((p) => file === p || (p.endsWith("/") && file.startsWith(p))))
      return { name: sym.getName(), file };
  }
  return null;
}

// The brands a type is, itself: by its alias or symbol, or, for an intersection written out by hand
// (`string & { [TAINT]: true }`), by its brand key.
function ownBrands(checker: ts.TypeChecker, t: ts.Type): string[] {
  const found: string[] = [];
  for (const s of [t.aliasSymbol, t.getSymbol()]) {
    const b = brandOfSymbol(s);
    if (b !== null) found.push(b.name);
  }
  if (t.isIntersection())
    for (const p of t.getProperties()) {
      const d = p.valueDeclaration;
      if (d === undefined || !p.getName().startsWith("__@")) continue;
      const alias = ts.findAncestor(d, ts.isTypeAliasDeclaration);
      const b = alias === undefined ? null : brandOfSymbol(checker.getSymbolAtLocation(alias.name));
      if (b !== null) found.push(b.name);
    }
  return found;
}

const fromPackage = (t: ts.Type): boolean =>
  t.getSymbol()?.getDeclarations()?.[0]?.getSourceFile().fileName.includes("/node_modules/") === true;
const isReference = (t: ts.Type): t is ts.TypeReference =>
  (t.flags & ts.TypeFlags.Object) !== 0 && ((t as ts.ObjectType).objectFlags & ts.ObjectFlags.Reference) !== 0;

// The brands a type contains: itself, a union or intersection member, a type argument (arrays, tuples, generics),
// a property, an index signature. Types declared in node_modules are walked through their arguments only.
function brandsIn(checker: ts.TypeChecker, type: ts.Type, at: ts.Node): string[] {
  const found = new Set<string>();
  const seen = new Set<ts.Type>();
  const walk = (t: ts.Type, depth: number): void => {
    if (seen.has(t) || depth > 6) return;
    seen.add(t);
    for (const b of ownBrands(checker, t)) found.add(b);
    for (const a of t.aliasTypeArguments ?? []) walk(a, depth + 1);
    if (t.isUnionOrIntersection()) {
      for (const m of t.types) walk(m, depth + 1);
      return;
    }
    if (!(t.flags & ts.TypeFlags.Object)) return;
    if (isReference(t)) for (const a of checker.getTypeArguments(t)) walk(a, depth + 1);
    if (fromPackage(t)) return;
    for (const p of t.getProperties()) walk(checker.getTypeOfSymbolAtLocation(p, at), depth + 1);
    for (const info of checker.getIndexInfosOfType(t)) walk(info.type, depth + 1);
  };
  walk(type, 0);
  return [...found];
}

// The brand an assertion from `src` to `tgt` would mint, or null when every branded part of the target is already
// branded in the source: `fields as ErrorInfo` re-asserts an object whose Untrusted field is untrusted() output, and
// mints nothing. Compared part by part (property by property, argument by argument), so a source that carries one
// Tainted field cannot vouch for a second. `any` vouches for nothing.
function minted(checker: ts.TypeChecker, src: ts.Type, tgt: ts.Type, at: ts.Node, depth = 0): string | null {
  const inTarget = brandsIn(checker, tgt, at);
  if (inTarget.length === 0) return null;
  if (!(src.flags & ts.TypeFlags.Any) && checker.isTypeAssignableTo(src, tgt)) return null;
  const first = inTarget[0] ?? null;
  if (depth > 6 || src.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return first;
  if (ownBrands(checker, tgt).length > 0 || tgt.isUnion()) return first;
  if (!(tgt.flags & ts.TypeFlags.Object) || !(src.flags & ts.TypeFlags.Object)) return first;
  if (isReference(tgt)) {
    if (!isReference(src) || src.target !== tgt.target) return first;
    const [sa, ta] = [checker.getTypeArguments(src), checker.getTypeArguments(tgt)];
    for (let i = 0; i < ta.length; i++) {
      const [s, t] = [sa[i], ta[i]];
      if (s === undefined || t === undefined) return first;
      const m = minted(checker, s, t, at, depth + 1);
      if (m !== null) return m;
    }
    return null;
  }
  for (const p of tgt.getProperties()) {
    const pt = checker.getTypeOfSymbolAtLocation(p, at);
    if (brandsIn(checker, pt, at).length === 0) continue;
    const sp = checker.getPropertyOfType(src, p.getName());
    if (sp === undefined) return first;
    const m = minted(checker, checker.getTypeOfSymbolAtLocation(sp, at), pt, at, depth + 1);
    if (m !== null) return m;
  }
  for (const info of checker.getIndexInfosOfType(tgt))
    if (brandsIn(checker, info.type, at).length > 0) {
      const si = checker.getIndexInfoOfType(
        src,
        info.keyType.flags & ts.TypeFlags.Number ? ts.IndexKind.Number : ts.IndexKind.String,
      );
      if (si === undefined) return first;
      const m = minted(checker, si.type, info.type, at, depth + 1);
      if (m !== null) return m;
    }
  return null;
}

function scan(program: ts.Program, files: ReadonlySet<string>): Finding[] {
  const checker = program.getTypeChecker();
  const out: Finding[] = [];
  for (const sf of program.getSourceFiles()) {
    const file = rel(sf.fileName);
    if (!files.has(file)) continue;
    const report = (node: ts.Node, what: string): void => {
      out.push({ file, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, what });
    };
    const checkTarget = (node: ts.Node, src: ts.Type, typeNode: ts.TypeNode, how: string): void => {
      if (ts.isTypeReferenceNode(typeNode) && typeNode.typeName.getText(sf) === "const") return;
      const name = minted(checker, src, checker.getTypeFromTypeNode(typeNode), node);
      if (name === null) return;
      const owners = Object.hasOwn(BRANDS, name) ? (BRANDS[name]?.owners ?? []) : [];
      const declared = brandOfSymbol(findBrandSymbol(checker, typeNode, name))?.file;
      if (owners.includes(file) || declared === file) return;
      report(node, `${how} ${name}`);
    };
    const visit = (node: ts.Node): void => {
      if (ts.isAsExpression(node) || ts.isTypeAssertionExpression(node))
        checkTarget(node, checker.getTypeAtLocation(node.expression), node.type, ts.isAsExpression(node) ? "as" : "<>");
      else if (ts.isTypePredicateNode(node) && node.type !== undefined) {
        // The narrowed parameter's declared type is what the predicate claims to brand.
        const sig = node.parent;
        const param = ts.isFunctionLike(sig)
          ? sig.parameters.find((p) => ts.isIdentifier(p.name) && p.name.text === node.parameterName.getText(sf))
          : undefined;
        const src = param === undefined ? checker.getUnknownType() : checker.getTypeAtLocation(param);
        checkTarget(node, src, node.type, "is");
      }
      if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
        const key = ts.isPropertyAccessExpression(node) ? node.name : node.argumentExpression;
        const sym = checker.getSymbolAtLocation(key);
        const decl = sym?.valueDeclaration;
        if (decl !== undefined && declaredFile(decl) === MINT_DECLARED_IN && ts.isMethodDeclaration(decl)) {
          const cls = ts.findAncestor(decl, ts.isClassDeclaration)?.name?.text ?? "";
          const mints = Object.hasOwn(MINTS, cls) ? MINTS[cls] : undefined;
          const name = sym?.getName() ?? "";
          const allowed = mints !== undefined && Object.hasOwn(mints, name) ? mints[name] : undefined;
          if (allowed !== undefined && allowed !== file) report(node, `${cls}.${sym?.getName()} outside ${allowed}`);
        }
      }
      if (ts.isIdentifier(node) && Object.hasOwn(DOORS, node.text)) {
        const at = checker.getSymbolAtLocation(node);
        const sym = at !== undefined && at.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(at) : at;
        const decl = sym?.valueDeclaration;
        const allowed = DOORS[node.text] ?? [];
        if (
          decl !== undefined &&
          ts.isFunctionDeclaration(decl) &&
          declaredFile(decl) === DOORS_DECLARED_IN &&
          !allowed.includes(file)
        )
          report(node, `${node.text} outside ${allowed.join(", ")}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return out;
}

// The declaring symbol of a brand named in a type node, for the "declared in this file" exemption.
function findBrandSymbol(checker: ts.TypeChecker, node: ts.Node, name: string): ts.Symbol | undefined {
  let hit: ts.Symbol | undefined;
  const visit = (n: ts.Node): void => {
    if (hit !== undefined) return;
    if (ts.isTypeReferenceNode(n)) {
      const s = checker.getSymbolAtLocation(n.typeName);
      const target = s !== undefined && s.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(s) : s;
      if (target?.getName() === name) hit = target;
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return hit;
}

function productProgram(): { program: ts.Program; files: Set<string> } {
  const host = { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined };
  const roots = new Set<string>();
  for (const cfg of ["tsconfig.json", "tsconfig.setup.json"]) {
    const parsed = ts.getParsedCommandLineOfConfigFile(join(ROOT, cfg), {}, host);
    for (const f of parsed?.fileNames ?? []) roots.add(f);
  }
  const options = ts.getParsedCommandLineOfConfigFile(join(ROOT, "tsconfig.json"), {}, host)?.options ?? {};
  const program = ts.createProgram({ rootNames: [...roots], options: { ...options, noEmit: true } });
  return { program, files: new Set([...roots].map(rel)) };
}

// The probes share the compiler options and the files read from disk; each owns its program, its probe file and its
// checker. Probe files are never kept, so a probe standing in for a product file is seen by that probe alone.
const probeOptions = {
  ...ts.getParsedCommandLineOfConfigFile(
    join(ROOT, "tsconfig.json"),
    {},
    { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined },
  )?.options,
  noEmit: true,
};
const diskFiles = new Map<string, ts.SourceFile>();
// The first program over the usual probe path. It is never checked, so no checker outlives its probe.
let firstProgram: ts.Program | undefined;
function probeProgram(source: string, at: string): ts.Program {
  const abs = join(ROOT, at);
  const probeHost = ts.createCompilerHost(probeOptions);
  const host: ts.CompilerHost = {
    ...probeHost,
    getSourceFile(name, lang, onError, shouldCreateNewSourceFile) {
      if (posix(name) === posix(abs)) return ts.createSourceFile(name, source, lang, true);
      const kept = diskFiles.get(name);
      if (kept !== undefined) return kept;
      const file = probeHost.getSourceFile(name, lang, onError, shouldCreateNewSourceFile);
      if (file !== undefined) diskFiles.set(name, file);
      return file;
    },
    fileExists(name) {
      return posix(name) === posix(abs) || probeHost.fileExists(name);
    },
  };
  return ts.createProgram({
    rootNames: [abs],
    options: probeOptions,
    host,
    ...(firstProgram === undefined ? {} : { oldProgram: firstProgram }),
  });
}
function probe(source: string, at = PROBE_AT): Finding[] {
  firstProgram ??= probeProgram(IMPORTS, PROBE_AT);
  return scan(probeProgram(source, at), new Set([at]));
}

const PROBE_AT = "src/probe/bad.ts";
const IMPORTS = `
import type { Tainted, SealedPayload, StaticPrompt, VocabToken, ModelVisible } from "../quarantine/types.js";
import { SealedPayload as SP, StaticPrompt as PR } from "../quarantine/types.js";
import type { Untrusted } from "../obs/untrusted.js";
declare const s: string;
`;

const DOOR = `import { seal, sealProjection } from "../llm/project.js";`;
const DOOR_ONE = `import { sealProjection } from "../llm/project.js";`;
const DOOR_NS = `import * as P from "../llm/project.js";`;

describe("the checker refuses each shape it names", () => {
  // The product program below is large, so the probes' files go before it is built.
  afterAll(() => {
    diskFiles.clear();
    firstProgram = undefined;
  });

  const cases: Array<[string, string]> = [
    ["as Tainted", "export const t = s as Tainted;"],
    ["as Untrusted", "export const u = {} as Untrusted;"],
    ["as unknown as", "export const t = (s as unknown) as Tainted;"],
    ["angle-bracket", "export const t = <Tainted>s;"],
    ["inside an array", "export const t = [s] as Tainted[];"],
    ["inside an object", "export const t = { n: s } as { n: Tainted };"],
    ["through a local alias", "type Name = { readonly n: Tainted }; export const t = { n: s } as Name;"],
    ["as VocabToken", "export const v = s as VocabToken;"],
    ["as SealedPayload", "export const p = { json: s } as unknown as SealedPayload;"],
    ["as StaticPrompt", "export const p = { text: s } as unknown as StaticPrompt;"],
    ["a type predicate", "export function isT(x: string): x is Tainted { return x.length > 0; }"],
    ["seal outside the projector", "export const p = SP.seal(null);"],
    ["sealProjection outside the projector", "export const p = SP.sealProjection({});"],
    ["a static prompt outside prompts.ts", "export const p = PR.fromSource('x');"],
    ["a seal reference taken for later", "export const f = SP.seal;"],
    ["the projector's sealProjection door", `${DOOR} export const p = sealProjection({ x: s });`],
    ["the projector's seal door", `${DOOR} export const p = seal({ h: "res-1" });`],
    ["a door reference taken for later", `${DOOR} export const f = sealProjection;`],
    ["a door through a namespace import", `${DOOR_NS} export const p = P.sealProjection({});`],
    ["a door re-exported", `export { sealProjection as open } from "../llm/project.js";`],
  ];
  for (const [name, body] of cases)
    it(`refuses ${name}`, () => {
      expect(probe(IMPORTS + body).length, name).toBeGreaterThan(0);
    }, 30_000);

  it("leaves ordinary assertions and ModelVisible alone", () => {
    expect(
      probe(`${IMPORTS}
        export const n = (s as unknown) as number;
        export const k = ["a"] as const;
        export const m: ModelVisible = { h: "res-1" };
        export function len(x: unknown): x is string { return typeof x === "string"; }`),
    ).toEqual([]);
  }, 30_000);

  it("allows the projector to seal and prompts.ts to make a prompt", () => {
    expect(probe(`${IMPORTS} export const p = SP.seal(null);`, "src/llm/project.ts")).toEqual([]);
    expect(probe(`${IMPORTS} export const p = PR.fromSource("x");`, "src/llm/prompts.ts")).toEqual([]);
  }, 30_000);

  it.each(["src/llm/stage.ts", "src/sink/server.ts", "src/sink/router.ts"])(
    "allows the projection door in %s",
    (at) => {
      expect(probe(`${IMPORTS} ${DOOR_ONE} export const p = sealProjection({ probe: 1 });`, at), at).toEqual([]);
    },
    30_000,
  );

  it("keeps the seal door closed to the sink", () => {
    expect(
      probe(`${IMPORTS} ${DOOR} export const p = seal({ h: "res-1" });`, "src/sink/server.ts").length,
    ).toBeGreaterThan(0);
  }, 30_000);
});

describe("the product source", () => {
  it("asserts no brand outside its owner and mints only from the one caller", () => {
    const { program, files } = productProgram();
    expect(scan(program, files)).toEqual([]);
    // Under load this took 137.4 s. The type checker must resolve brand ownership throughout both product source trees.
  }, 415_000);

  it("type-checks taint.typecheck.ts in the test program and never builds it", () => {
    const host = { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined };
    const names = (cfg: string): string[] =>
      (ts.getParsedCommandLineOfConfigFile(join(ROOT, cfg), {}, host)?.fileNames ?? []).map(rel);
    const typecheck = "src/quarantine/taint.typecheck.ts";
    expect(existsSync(join(ROOT, typecheck))).toBe(true);
    expect(names("tsconfig.test.json")).toContain(typecheck);
    expect(names("tsconfig.json")).not.toContain(typecheck);
    expect(readFileSync(join(ROOT, typecheck), "utf8")).toContain("@ts-expect-error");
  });
});

// Every string schema reachable from a schema, with the path that reaches it.
function stringSchemas(root: z.ZodType): Array<{ path: string; schema: z.ZodType }> {
  const out: Array<{ path: string; schema: z.ZodType }> = [];
  const seen = new Set<unknown>();
  const walk = (s: unknown, path: string): void => {
    if (s === null || typeof s !== "object" || seen.has(s)) return;
    seen.add(s);
    const def = (s as { _zod?: { def?: Record<string, unknown> } })._zod?.def;
    if (def === undefined) return;
    if (def.type === "string") out.push({ path, schema: s as z.ZodType });
    for (const [k, v] of Object.entries(def)) {
      if (k === "checks") continue;
      if (k === "getter" && typeof v === "function") walk((v as () => unknown)(), path);
      else if (k === "shape" && v !== null && typeof v === "object")
        for (const [field, sub] of Object.entries(v)) walk(sub, `${path}.${field}`);
      else if (Array.isArray(v))
        v.forEach((sub, i) => {
          walk(sub, `${path}[${i}]`);
        });
      else walk(v, path);
    }
  };
  walk(root, "body");
  return out;
}

const HANDLE_SCHEMAS: ReadonlySet<unknown> = new Set([Handle, ResHandle, UserHandle, StrHandle, AcctHandle]);
const HANDLE_PREFIX = /res-|user-|STR#|acct-|tok-|cred-|sess-|net-/;

function handleFields(root: z.ZodType): string[] {
  return stringSchemas(root)
    .filter(({ schema }) => {
      if (HANDLE_SCHEMAS.has(schema)) return true;
      const checks = (schema as unknown as { _zod: { def: { checks?: unknown[] } } })._zod.def.checks ?? [];
      return checks.some((c) => {
        const pattern = (c as { _zod?: { def?: { pattern?: unknown } } })._zod?.def?.pattern;
        return pattern instanceof RegExp && HANDLE_PREFIX.test(pattern.source);
      });
    })
    .map(({ path }) => path);
}

describe("a decision body carries no model handle", () => {
  it("finds a handle field in a probe schema", () => {
    const probeBody = z.strictObject({ ok: z.string(), target: z.object({ h: ResHandle }), list: z.array(AcctHandle) });
    expect(handleFields(probeBody)).toEqual(["body.target.h", "body.list"]);
    expect(handleFields(z.object({ h: z.string().regex(/^res-[0-9]+$/) }))).toEqual(["body.h"]);
  });

  it("finds none in DecisionBody", () => {
    expect(handleFields(DecisionBody)).toEqual([]);
  });
});
