import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { LAMBDA_BUILD } from "../../src/install/contract.js";
import { stripYamlComments } from "./comment-text.js";
import { compactCommercialArns } from "./commercial-arns.js";
import { packFoundationTemplate } from "./inline-foundation.js";

// What a customer receives carries no code comments, no source maps and no internal build references.

/** The production compiler project: the Dockerfile's `npm run build` and the release build emit with it. */
export const BUILD_TSCONFIG = "tsconfig.build.json";
/** The setup tree's project, which extends the production one. */
export const SETUP_TSCONFIG = "tsconfig.setup.json";

export function sourceMapReference(text: string): boolean {
  return /[#@] sourceMappingURL=/.test(text);
}

// ---- YAML and shell: whole-line comments (comment-text.ts, which needs no compiler) -------------------------------

export { stripShellComments, stripYamlComments } from "./comment-text.js";

// ---- JavaScript ------------------------------------------------------------------------------------------------

/** Bundled JavaScript reprinted without comments. */
export function stripJsComments(js: string, fileName = "index.js"): string {
  const out = ts.transpileModule(js, {
    fileName,
    reportDiagnostics: false,
    compilerOptions: {
      allowJs: true,
      removeComments: true,
      sourceMap: false,
      target: ts.ScriptTarget.ESNext,
      module: ts.ModuleKind.Preserve,
      alwaysStrict: false,
      noImplicitUseStrict: true,
      verbatimModuleSyntax: false,
      esModuleInterop: false,
    },
  });
  return out.outputText;
}

/** The comments a JavaScript text still holds: each one's first 40 characters. */
export function commentsIn(js: string, fileName = "index.js"): string[] {
  const sf = ts.createSourceFile(fileName, js, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  const seen = new Set<number>();
  const found: string[] = [];
  const at = (pos: number) => {
    for (const r of [...(ts.getLeadingCommentRanges(js, pos) ?? []), ...(ts.getTrailingCommentRanges(js, pos) ?? [])]) {
      if (seen.has(r.pos)) continue;
      seen.add(r.pos);
      found.push(js.slice(r.pos, Math.min(r.end, r.pos + 40)));
    }
  };
  const visit = (node: ts.Node): void => {
    at(node.pos);
    at(node.end);
    for (const child of node.getChildren(sf)) visit(child);
  };
  visit(sf);
  return found;
}

// ---- the production compiler projects ----------------------------------------------------------------------------

export interface Project {
  options: ts.CompilerOptions;
  /** Every source file the project emits: its root files and every relative import they reach. */
  files: string[];
}

/** A tsconfig project as `tsc -p` reads it, with the closure of its relative imports. */
export function readProject(root: string, tsconfig: string): Project {
  const configPath = join(root, tsconfig);
  const read = ts.readConfigFile(configPath, (p) => ts.sys.readFile(p));
  if (read.error !== undefined) throw new Error(`${tsconfig} cannot be read`);
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, root, undefined, configPath);
  if (parsed.errors.length > 0) throw new Error(`${tsconfig} has errors`);
  const files = new Set<string>();
  const queue = parsed.fileNames.map((f) => resolve(f));
  while (queue.length > 0) {
    const f = queue.pop() as string;
    if (files.has(f)) continue;
    files.add(f);
    if (!f.endsWith(".ts")) continue;
    for (const ref of ts.preProcessFile(readFileSync(f, "utf8"), true, true).importedFiles) {
      if (!ref.fileName.startsWith(".")) continue;
      const target = resolve(dirname(f), ref.fileName).replace(/\.js$/, ".ts");
      if (target.startsWith(resolve(root, "src") + sep) && /\.(ts|json)$/.test(target)) queue.push(target);
    }
  }
  return { options: parsed.options, files: [...files].sort() };
}

/** The emitted name and text of each source file of a project, as the production build writes it. */
export function emitProject(root: string, tsconfig: string): { name: string; text: string }[] {
  const p = readProject(root, tsconfig);
  const rootDir = resolve(p.options.rootDir as string);
  return p.files.map((f) => {
    if (!f.endsWith(".ts")) return { name: relative(rootDir, f), text: readFileSync(f, "utf8") };
    {
      const out = ts.transpileModule(readFileSync(f, "utf8"), {
        fileName: f,
        reportDiagnostics: false,
        compilerOptions: p.options,
      });
      return { name: relative(rootDir, f).replace(/\.ts$/, ".js"), text: out.outputText };
    }
  });
}

// ---- the templates a release ships -------------------------------------------------------------------------------

/** A CloudFormation template as the release ships it: the checkout's bytes without their comments. */
export function shippedTemplate(bytes: Uint8Array): Buffer {
  const source = compactCommercialArns(Buffer.from(bytes).toString("utf8"));
  if (/^# @wardensec compact inline foundation$/m.test(source)) return packFoundationTemplate(Buffer.from(source));
  const lines = stripYamlComments(source).split("\n");
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    out.push(line);
    const body = /^(\s*)TemplateBody: \|\s*$/.exec(line);
    if (body === null) continue;
    const keyIndent = (body[1] as string).length;
    const block: string[] = [];
    while (i + 1 < lines.length) {
      const next = lines[i + 1] as string;
      if (next.trim() !== "" && next.length - next.trimStart().length <= keyIndent) break;
      block.push(next);
      i++;
    }
    const indent = Math.min(...block.filter((l) => l.trim() !== "").map((l) => l.length - l.trimStart().length));
    const inner = stripYamlComments(block.map((l) => l.slice(indent)).join("\n"));
    out.push(...inner.split("\n").map((l) => (l === "" ? "" : `${" ".repeat(indent)}${l}`)));
  }
  return Buffer.from(out.join("\n"), "utf8");
}

// ---- third-party notices ---------------------------------------------------------------------------------------

/** The file each bundle carries in place of the licence comments the bundler drops (src/install/contract.ts). */
export const NOTICES_FILE = LAMBDA_BUILD.notices;

const LICENCE_FILE = /^(licen[cs]e|copying|notice)(\.(md|txt))?$/i;

/** The packages a bundle's inputs come from, by their installed directory. */
function packageDirs(inputs: readonly string[], root: string): string[] {
  const dirs = new Set<string>();
  for (const input of inputs) {
    const parts = input.split("/");
    const at = parts.lastIndexOf("node_modules");
    if (at === -1) continue;
    const n = (parts[at + 1] ?? "").startsWith("@") ? 3 : 2;
    dirs.add(join(root, ...parts.slice(0, at + n)));
  }
  return [...dirs].sort();
}

/** Each bundled package's name, version, licence and licence text, in name order. */
export function thirdPartyNotices(inputs: readonly string[], root: string): string {
  const entries = packageDirs(inputs, root).map((dir) => {
    const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as {
      name: string;
      version: string;
      license?: string;
    };
    const texts = readdirSync(dir)
      .filter((f) => LICENCE_FILE.test(f))
      .sort()
      .map((f) => readFileSync(join(dir, f), "utf8").trim());
    return { id: `${pkg.name}@${pkg.version}`, licence: pkg.license ?? "see below", texts };
  });
  entries.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const unique = entries.filter((e, i) => i === 0 || entries[i - 1]?.id !== e.id);
  if (unique.length === 0) return "This function bundles no third-party code.\n";
  return `${unique.map((e) => [`${e.id} (${e.licence})`, ...e.texts].join("\n\n")).join("\n\n----\n\n")}\n`;
}
