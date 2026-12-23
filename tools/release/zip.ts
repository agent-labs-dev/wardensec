import { existsSync } from "node:fs";
import { builtinModules } from "node:module";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { crc32 } from "node:zlib";
import ts from "typescript";

// Trust-path zips without a bundler. A closure that reaches a package, a test, a fixture, the model or intel trees, a
// builtin named without `node:`, a computed dynamic import or a `require` is refused, so the zip needs nothing beside
// it but the runtime.

export class TrustPathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TrustPathError";
  }
}

export interface ZipFile {
  name: string;
  data: Buffer;
}

/** The emitted closure of one or more entries. */
export interface TrustPathEmit {
  /** The emitted files, named as under tsc's outDir (relative to rootDir, `/`-separated). */
  files: ZipFile[];
  /** The source file behind each emitted file, repository-relative, sorted. */
  inputs: string[];
  /** Every specifier that is not a relative path: `node:` builtins only, sorted, once each. */
  builtins: string[];
}

// Paths no trust-path closure may hold.
export const TRUST_PATH_FORBIDDEN: readonly { re: RegExp; why: string }[] = [
  { re: /(^|\/)node_modules\//, why: "a package" },
  { re: /^src\/llm\//, why: "the model client" },
  { re: /^src\/intel\//, why: "intel code" },
  { re: /\.(test|prop\.test|e2e\.test|typecheck)\.ts$/, why: "a test" },
  { re: /(^|\/)__(fixtures|vectors)__\//, why: "a fixture" },
  { re: /(^|\/)testing\//, why: "test support" },
];

/** Why a repository-relative source path may not be in a trust-path closure, or null when it may. */
export function forbiddenInput(path: string): string | null {
  for (const f of TRUST_PATH_FORBIDDEN) if (f.re.test(path)) return f.why;
  return null;
}

const BUILTINS = new Set(builtinModules.filter((m) => !m.startsWith("_")));

function posix(p: string): string {
  return p.split(sep).join("/");
}

/** The compiler options of `<root>/tsconfig.build.json`, set to emit JavaScript alone: no comments, maps or declarations. */
export function emitOptions(root: string): ts.CompilerOptions {
  const configPath = join(root, "tsconfig.build.json");
  const read = ts.readConfigFile(configPath, (p) => ts.sys.readFile(p));
  if (read.error !== undefined) throw new TrustPathError(`${configPath} cannot be read`);
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, root, undefined, configPath);
  if (parsed.errors.length > 0) throw new TrustPathError(`${configPath} has errors`);
  const o = parsed.options;
  if (o.rootDir === undefined || o.outDir === undefined)
    throw new TrustPathError("tsconfig.build.json names no rootDir/outDir");
  return {
    ...o,
    noEmit: false,
    removeComments: true,
    sourceMap: false,
    inlineSourceMap: false,
    inlineSources: false,
    declaration: false,
    declarationMap: false,
    composite: false,
    incremental: false,
    emitDeclarationOnly: false,
  };
}

/** The specifiers an emitted module imports, refusing what cannot be read without running it. */
export function importsOf(name: string, text: string): string[] {
  const sf = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const out: string[] = [];
  const visit = (node: ts.Node): void => {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier !== undefined &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      out.push(node.moduleSpecifier.text);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const arg = node.arguments[0];
      if (node.arguments.length !== 1 || arg === undefined || !ts.isStringLiteral(arg)) {
        throw new TrustPathError(`${name}: a dynamic import with a computed specifier`);
      }
      out.push(arg.text);
    } else if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require") {
      throw new TrustPathError(`${name}: calls require`);
    } else if (ts.isImportEqualsDeclaration(node)) {
      throw new TrustPathError(`${name}: an import-equals declaration`);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

/**
 * Emit the run-time closure of the entries (repository-relative source paths) with the compiler and the options of
 * `<root>/tsconfig.build.json`. Each emitted file is exactly what `tsc` writes for that source under its outDir.
 */
export function emitClosure(entries: readonly string[], root: string): TrustPathEmit {
  const options = emitOptions(root);
  const rootDir = resolve(options.rootDir as string);
  const outDir = resolve(options.outDir as string);
  const absEntries = entries.map((e) => resolve(root, e));
  for (const e of absEntries)
    if (!existsSync(e)) throw new TrustPathError(`${posix(relative(root, e))} does not exist`);
  const program = ts.createProgram({ rootNames: absEntries, options });

  const files = new Map<string, Buffer>();
  const inputs = new Set<string>();
  const builtins = new Set<string>();
  const queue = [...absEntries];
  const seen = new Set<string>();
  while (queue.length > 0) {
    const source = queue.shift() as string;
    if (seen.has(source)) continue;
    seen.add(source);
    const rel = posix(relative(root, source));
    const why = forbiddenInput(rel);
    if (why !== null) throw new TrustPathError(`${rel} is ${why}: a trust-path zip cannot hold it`);
    const within = relative(rootDir, source);
    if (within.startsWith("..") || isAbsolute(within))
      throw new TrustPathError(`${rel} is outside ${posix(relative(root, rootDir))}`);
    const sf = program.getSourceFile(source);
    if (sf === undefined) throw new TrustPathError(`${rel} is not in the compiled program`);
    const emitted: { name: string; text: string }[] = [];
    const result = program.emit(sf, (fileName, text) => {
      if (fileName.endsWith(".js") || fileName.endsWith(".json")) emitted.push({ name: fileName, text });
    });
    if (result.emitSkipped || emitted.length !== 1) throw new TrustPathError(`${rel} emitted nothing`);
    const out = emitted[0] as { name: string; text: string };
    const name = posix(relative(outDir, resolve(out.name)));
    if (name.startsWith("../")) throw new TrustPathError(`${rel} emitted outside the output directory`);
    files.set(name, Buffer.from(out.text, "utf8"));
    inputs.add(rel);
    if (source.endsWith(".json")) continue;
    for (const spec of importsOf(name, out.text)) {
      if (spec.startsWith("./") || spec.startsWith("../")) {
        queue.push(resolveSource(dirname(source), spec, rel));
      } else if (spec.startsWith("node:") && BUILTINS.has(spec.slice(5))) {
        builtins.add(spec);
      } else {
        throw new TrustPathError(`${rel} imports ${JSON.stringify(spec)}: only relative modules and node: builtins`);
      }
    }
  }
  return {
    files: [...files].map(([name, data]) => ({ name, data })).sort((a, b) => compareNames(a.name, b.name)),
    inputs: [...inputs].sort(),
    builtins: [...builtins].sort(),
  };
}

// The NodeNext rule: a relative import names the emitted file, so `./x.js` is the source `./x.ts` and `./x.json` is
// itself. Anything else (a directory, a missing extension, a .ts specifier) is refused rather than guessed at.
function resolveSource(fromDir: string, spec: string, rel: string): string {
  const target = resolve(fromDir, spec);
  if (spec.endsWith(".js")) {
    const ts_ = `${target.slice(0, -3)}.ts`;
    if (existsSync(ts_)) return ts_;
  } else if (spec.endsWith(".json") && existsSync(target)) {
    return target;
  }
  throw new TrustPathError(`${rel} imports ${JSON.stringify(spec)}, which names no source file`);
}

function compareNames(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

// 1980-01-01 00:00:00, the earliest a zip can name; -rw-r--r-- from a Unix zip 3.0; stored, not deflated.
const DOS_DATE = 0x0021;
const DOS_TIME = 0x0000;
const VERSION_MADE_BY = 0x031e;
const VERSION_NEEDED = 10;
const UTF8_FLAG = 0x0800;
const STORED = 0;
const EXTERNAL_ATTRS = (0o100644 << 16) >>> 0;
const NAME = /^[A-Za-z0-9_@-][A-Za-z0-9._@-]*(\/[A-Za-z0-9_@-][A-Za-z0-9._@-]*)*$/;

/** A name a trust-path zip may hold: relative, `/`-separated, no `.` or `..` segment, no directory entry. */
export function validZipName(name: string): boolean {
  return NAME.test(name) && name.length <= 0xffff;
}

/**
 * A trust-path zip: entries in byte order of their names, every entry stored, dated 1980-01-01 00:00:00, mode 0644, no
 * extra fields, no comments.
 */
export function storedZip(files: readonly ZipFile[]): Buffer {
  const entries = [...files].sort((a, b) => compareNames(a.name, b.name));
  if (entries.length > 0xffff) throw new TrustPathError("a zip holds at most 65535 files");
  const names = new Set<string>();
  for (const f of entries) {
    if (!validZipName(f.name)) throw new TrustPathError(`${JSON.stringify(f.name)} is not a name a zip may hold`);
    if (names.has(f.name)) throw new TrustPathError(`a zip cannot hold ${f.name} twice`);
    names.add(f.name);
  }
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const file of entries) {
    const name = Buffer.from(file.name, "utf8");
    const size = file.data.length;
    const sum = crc32(file.data) >>> 0;
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(VERSION_NEEDED, 4);
    header.writeUInt16LE(UTF8_FLAG, 6);
    header.writeUInt16LE(STORED, 8);
    header.writeUInt16LE(DOS_TIME, 10);
    header.writeUInt16LE(DOS_DATE, 12);
    header.writeUInt32LE(sum, 14);
    header.writeUInt32LE(size, 18);
    header.writeUInt32LE(size, 22);
    header.writeUInt16LE(name.length, 26);
    header.writeUInt16LE(0, 28);
    local.push(header, name, file.data);

    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(VERSION_MADE_BY, 4);
    entry.writeUInt16LE(VERSION_NEEDED, 6);
    entry.writeUInt16LE(UTF8_FLAG, 8);
    entry.writeUInt16LE(STORED, 10);
    entry.writeUInt16LE(DOS_TIME, 12);
    entry.writeUInt16LE(DOS_DATE, 14);
    entry.writeUInt32LE(sum, 16);
    entry.writeUInt32LE(size, 20);
    entry.writeUInt32LE(size, 24);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(EXTERNAL_ATTRS, 38);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, name);
    offset += header.length + name.length + size;
    if (offset > 0xffffffff) throw new TrustPathError("a zip is at most 4 GiB");
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directory, end]);
}

/** The two files a trust-path zip adds to the emitted tree: the runtime's `index.js` and the module-type marker. */
// One entry may serve more than one function, each by its own export (the Defend verifier's `handler` and `intake`):
// the template's Handler names which.
export function lambdaShim(entryOut: string, exportName: string | readonly string[]): ZipFile[] {
  const names = typeof exportName === "string" ? [exportName] : [...exportName];
  if (names.length === 0 || new Set(names).size !== names.length) throw new TrustPathError("no export names");
  for (const n of names) {
    if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(n)) throw new TrustPathError(`${n} is not an export name`);
  }
  if (!validZipName(entryOut) || !entryOut.endsWith(".js")) throw new TrustPathError(`${entryOut} is not an entry`);
  return [
    { name: "index.js", data: Buffer.from(`export { ${names.join(", ")} } from "./${entryOut}";\n`, "utf8") },
    { name: "package.json", data: Buffer.from('{"type":"module"}\n', "utf8") },
  ];
}

/** The emitted name of a repository-relative source under `<root>/tsconfig.build.json`'s rootDir. */
export function emittedName(source: string, root: string): string {
  const options = emitOptions(root);
  const within = posix(relative(resolve(options.rootDir as string), resolve(root, source)));
  if (within.startsWith("../") || !within.endsWith(".ts")) throw new TrustPathError(`${source} is not a source module`);
  return `${within.slice(0, -3)}.js`;
}

/** A Lambda zip for one trust-path entry: the shim, the marker and the emitted closure, stored. */
export function trustPathZip(
  entry: string,
  exportName: string | readonly string[],
  root: string,
): { archive: Buffer; files: string[]; inputs: string[]; builtins: string[] } {
  const emit = emitClosure([entry], root);
  const files = [...lambdaShim(emittedName(entry, root), exportName), ...emit.files];
  const archive = storedZip(files);
  return { archive, files: files.map((f) => f.name).sort(compareNames), inputs: emit.inputs, builtins: emit.builtins };
}

/**
 * Every file of a trust-path zip, read back through its central directory and checked against its local header: each
 * entry stored, named as a trust-path zip may name it, once, with the CRC its header gives.
 */
export function readStoredZip(archive: Buffer): ZipFile[] {
  const endAt = archive.length - 22;
  if (endAt < 0 || archive.readUInt32LE(endAt) !== 0x06054b50) {
    throw new TrustPathError("not a trust-path zip: no end record where one belongs");
  }
  const count = archive.readUInt16LE(endAt + 10);
  let at = archive.readUInt32LE(endAt + 16);
  const out: ZipFile[] = [];
  const names = new Set<string>();
  for (let i = 0; i < count; i++) {
    if (at + 46 > endAt || archive.readUInt32LE(at) !== 0x02014b50)
      throw new TrustPathError("the central directory is broken");
    const method = archive.readUInt16LE(at + 10);
    const sum = archive.readUInt32LE(at + 16);
    const size = archive.readUInt32LE(at + 20);
    const nameLength = archive.readUInt16LE(at + 28);
    if (archive.readUInt16LE(at + 30) !== 0 || archive.readUInt16LE(at + 32) !== 0) {
      throw new TrustPathError("a trust-path zip carries no extra fields or comments");
    }
    const name = archive.subarray(at + 46, at + 46 + nameLength).toString("utf8");
    if (method !== STORED) throw new TrustPathError(`${name} is not stored`);
    if (!validZipName(name) || names.has(name)) throw new TrustPathError(`${JSON.stringify(name)} cannot be read`);
    names.add(name);
    const local = archive.readUInt32LE(at + 42);
    if (archive.readUInt32LE(local) !== 0x04034b50 || archive.readUInt16LE(local + 26) !== nameLength) {
      throw new TrustPathError(`${name}: the local header does not match`);
    }
    const start = local + 30 + nameLength + archive.readUInt16LE(local + 28);
    const data = Buffer.from(archive.subarray(start, start + size));
    if (data.length !== size || crc32(data) >>> 0 !== sum) throw new TrustPathError(`${name}: the CRC does not match`);
    out.push({ name, data });
    at += 46 + nameLength;
  }
  return out;
}
