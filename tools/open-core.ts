import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { specifiers } from "./layers.js";
import { type OpenCore, openCore, pathRule, pathSets, ROOT } from "./open-core-paths.js";

export { type OpenCore, openCore, pathRule, ROOT };

const outputDirectories = new Set([".git", "node_modules", "dist", "setup-dist", "out", ".warden-local"]);
const localFiles = /^(?:\.env(?:\..*)?|\.DS_Store|.*\.log)$/;

export function repositoryPaths(root: string): string[] {
  function walk(dir: string): string[] {
    return readdirSync(join(root, dir), { withFileTypes: true }).flatMap((entry) => {
      const path = dir ? `${dir}/${entry.name}` : entry.name;
      if (
        outputDirectories.has(entry.name) ||
        localFiles.test(entry.name) ||
        path === "coverage" ||
        path === "run-plan.local.ts"
      )
        return [];
      return entry.isDirectory() ? walk(path) : [path];
    });
  }
  return walk("").sort();
}

const isModule = /\.[cm]?[jt]sx?$/;

function imports(path: string, source: string) {
  const sf = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false);
  const names = specifiers(sf).filter((name) => name !== "<dynamic>");
  const computed: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const loader = node.expression;
      const dynamicImport = loader.kind === ts.SyntaxKind.ImportKeyword;
      const commonJs = ts.isIdentifier(loader) && loader.text === "require";
      if (dynamicImport || commonJs) {
        const [argument] = node.arguments;
        if (!argument || !ts.isStringLiteralLike(argument)) computed.push(node.getText(sf));
        else if (commonJs) names.push(argument.text);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return { names, computed: computed.sort() };
}

const localPath = (root: string, path: string): string => relative(root, path).split(sep).join("/");

export function inspectOpenCore(root: string, manifest: OpenCore) {
  const findings: string[] = [];
  const held: Record<string, string[]> = {};
  const computed: Record<string, string[]> = {};
  const counts = { open: 0, commercial: 0, generated: 0 };
  const paths = repositoryPaths(root);
  const knownPaths = new Set(paths);
  const rules = Object.values(manifest.paths).flat();
  for (const rule of new Set(rules)) {
    if (rules.indexOf(rule) !== rules.lastIndexOf(rule)) findings.push(`Duplicate classification rule: ${rule}`);
    if (posix.normalize(rule) !== rule || /^(?:\.|\/)?\.\.(?:\/|$)|^\//.test(rule))
      findings.push(`Invalid classification rule: ${rule}`);
  }

  const options: ts.CompilerOptions = {
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    resolveJsonModule: true,
    allowJs: true,
  };
  const host = ts.createCompilerHost(options);
  const cache = ts.createModuleResolutionCache(root, (file) => file, options);
  for (const path of paths) {
    const set = pathRule(manifest, path);
    if (!set) {
      findings.push(`Unclassified path: ${path}`);
      continue;
    }
    const classification = pathSets[set];
    counts[classification]++;
    if (classification === "commercial") continue;
    const file = join(root, path);
    const status = lstatSync(file, { throwIfNoEntry: false });
    if (!status) {
      findings.push(`Classified path is missing from the working tree: ${path}`);
      continue;
    }
    const targets = new Set<string>();
    if (status.isSymbolicLink()) {
      if (existsSync(file)) {
        const destination = realpathSync(file);
        targets.add(localPath(root, destination) + (lstatSync(destination).isDirectory() ? "/" : ""));
      }
    } else if (isModule.test(path)) {
      const modules = imports(path, readFileSync(file, "utf8"));
      if (modules.computed.length) computed[path] = modules.computed;
      for (const spec of modules.names) {
        if (!spec.startsWith(".") && !spec.startsWith("#") && !isAbsolute(spec)) continue;
        const resolved = ts.resolveModuleName(spec, file, options, host, cache).resolvedModule;
        if (resolved) targets.add(localPath(root, resolved.resolvedFileName));
        else if (spec.startsWith("#")) findings.push(`Unresolved local import: ${path} -> ${spec}`);
        else targets.add(localPath(root, resolve(dirname(file), spec)));
      }
    }
    for (const target of [...targets].sort()) {
      const targetSet = pathRule(manifest, target);
      if (targetSet && pathSets[targetSet] === "commercial") {
        if (Object.hasOwn(manifest.seams, path) && manifest.seams[path]?.targets.includes(target)) {
          held[path] ??= [];
          held[path].push(target);
        } else {
          findings.push(`Forbidden ${classification} import: ${path} -> ${target} (${targetSet})`);
        }
      }
    }
  }
  for (const [path, { reason, targets }] of Object.entries(manifest.seams)) {
    if (!reason.trim() || !targets.length || new Set(targets).size !== targets.length)
      findings.push(`Import seam needs a reason and distinct targets: ${path}`);
    for (const target of targets) {
      if (!held[path]?.includes(target)) findings.push(`Stale import seam: ${path} -> ${target}`);
    }
  }
  for (const path of new Set([...Object.keys(computed), ...Object.keys(manifest.computed_loads)])) {
    const entry = manifest.computed_loads[path];
    if (JSON.stringify(computed[path]) !== JSON.stringify(entry?.expressions) || !entry?.reason.trim())
      findings.push(`Unreviewed computed module load: ${path} ${JSON.stringify(computed[path] ?? [])}`);
  }
  for (const [path, reason] of Object.entries(manifest.shared_assets)) {
    if (!knownPaths.has(path) || !reason.trim() || pathRule(manifest, path) !== "open")
      findings.push(`Shared asset needs an existing core path and a reason: ${path}`);
  }
  return { findings, held, counts, total: paths.length };
}

interface Statements {
  decision_keys: Record<string, { value: unknown }>;
}

interface SiteFacts {
  decisions: Record<string, unknown>;
}

export function statementFindings(manifest: OpenCore, vendor: Statements, site: SiteFacts, security: string): string[] {
  const { publication } = manifest;
  const expected = {
    open_core_spdx_identifier: publication.core.licence,
    commercial_directory_licence: `Defend in ${publication.defend.directory} and all other paths classified as Defend in tools/open-core.json are covered by LICENSE-EE (${publication.defend.licence}).`,
    source_availability_statement: publication.source,
    governing_law_and_venue: `${publication.governing_law} law governs these terms. The ${publication.venue} are the venue for disputes.`,
  };
  const findings: string[] = [];
  for (const [key, value] of Object.entries(expected)) {
    if (vendor.decision_keys[key]?.value !== value) findings.push(`Vendor statements differ: ${key}`);
    if (site.decisions[key] !== value) findings.push(`Site facts differ: ${key}`);
  }
  for (const sentence of [expected.source_availability_statement, publication.advisory_feed.dependency]) {
    if (!security.includes(sentence)) findings.push(`SECURITY.md is missing: ${sentence}`);
  }
  for (const designation of [publication.core.licence, `Defend in ${publication.defend.directory}`]) {
    if (!security.replaceAll("`", "").includes(designation)) findings.push(`SECURITY.md is missing: ${designation}`);
  }
  if (pathRule(manifest, `${publication.defend.directory}LICENSE`) !== "defend")
    findings.push("Commercial directory is not classified as Defend");
  if (pathRule(manifest, publication.advisory_feed.client) !== "open")
    findings.push("The advisory client is not classified as core");
  if (pathRule(manifest, publication.advisory_feed.operator) !== "vendor")
    findings.push("The advisory operator is not classified as vendor-only");
  return findings;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const manifest = openCore();
  const result = inspectOpenCore(ROOT, manifest);
  const { counts, total } = result;
  process.stdout.write(
    `Paths: ${total} (${counts.open} open, ${counts.commercial} commercial, ${counts.generated} generated)\n`,
  );
  const findings = [...result.findings];
  if (process.argv.includes("--publication")) {
    for (const [path, targets] of Object.entries(result.held))
      findings.push(`${path} -> ${targets.join(", ")}: ${manifest.seams[path]?.reason}`);
    for (const [path, reason] of Object.entries(manifest.shared_assets)) findings.push(`${path}: ${reason}`);
  }
  for (const finding of findings) process.stderr.write(`${finding}\n`);
  if (findings.length) process.exitCode = 1;
}
