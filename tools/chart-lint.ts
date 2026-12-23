import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { ChartRenderError, parseTemplate } from "../src/chart/render.js";
import { ECS_NETWORK_FILE } from "../src/release/blob.js";

// The chart lint.

const REQUIRED = ["Chart.yaml", "templates", "values.schema.json", "values.yaml"];
const RUNTIME_FILES = [ECS_NETWORK_FILE];
const TOP = [...REQUIRED, "runtime"].sort();
const CHART_KEYS = ["apiVersion", "appVersion", "description", "kubeVersion", "name", "type", "version"];

export function chartLintIssues(dir: string): string[] {
  const out: string[] = [];
  if (!existsSync(dir)) return [`${dir}: no chart`];
  const top = readdirSync(dir).sort();
  for (const n of top) if (!TOP.includes(n)) out.push(`${n}: a chart holds only ${TOP.join(", ")}`);
  for (const n of REQUIRED) if (!top.includes(n)) out.push(`${n}: missing`);
  if (top.includes("runtime")) {
    const runtime = join(dir, "runtime");
    if (!lstatSync(runtime).isDirectory()) out.push("runtime: not a regular directory");
    else {
      const members = readdirSync(runtime)
        .sort()
        .map((name) => `runtime/${name}`);
      for (const file of RUNTIME_FILES) if (!members.includes(file)) out.push(`${file}: missing`);
      for (const file of members) {
        if (!RUNTIME_FILES.includes(file)) out.push(`${file}: unrecognized runtime file`);
        else if (!lstatSync(join(dir, file)).isFile()) out.push(`${file}: not a regular file`);
      }
    }
  }
  if (top.includes("Chart.yaml")) {
    let meta: unknown;
    try {
      meta = parseYaml(readFileSync(join(dir, "Chart.yaml"), "utf8"));
    } catch {
      meta = undefined;
    }
    if (meta === null || typeof meta !== "object" || Array.isArray(meta)) out.push("Chart.yaml: not a mapping");
    else {
      const m = meta as Record<string, unknown>;
      for (const k of Object.keys(m)) if (!CHART_KEYS.includes(k)) out.push(`Chart.yaml: key ${k} not allowed`);
      if (m.apiVersion !== "v2") out.push("Chart.yaml: apiVersion must be v2");
      if (m.name !== "wardensec") out.push("Chart.yaml: name must be wardensec");
      if (m.type !== "application") out.push("Chart.yaml: type must be application");
    }
  }
  const tdir = join(dir, "templates");
  if (!existsSync(tdir)) return out;
  for (const name of readdirSync(tdir).sort()) {
    const at = `templates/${name}`;
    if (!lstatSync(join(tdir, name)).isFile()) {
      out.push(`${at}: not a regular file`);
      continue;
    }
    if (!/^[a-z][a-z0-9-]*\.yaml$/.test(name) && name !== "NOTES.txt") {
      out.push(`${at}: templates are <name>.yaml manifests and NOTES.txt (no partials, helpers or other files)`);
      continue;
    }
    try {
      parseTemplate(readFileSync(join(tdir, name), "utf8"), at);
    } catch (e) {
      out.push(e instanceof ChartRenderError ? e.message : `${at}: ${String(e)}`);
    }
  }
  return out;
}

export const CHART_DIR = fileURLToPath(new URL("../charts/wardensec", import.meta.url));

export function main(argv: string[], print: (s: string) => void): number {
  if (argv.length > 1 || argv.some((a) => a.startsWith("-"))) {
    print("usage: chart-lint [<chart dir>]\n");
    return 2;
  }
  const issues = chartLintIssues(resolve(argv[0] ?? CHART_DIR));
  for (const i of issues) print(`${i}\n`);
  print(`${issues.length} issue(s)\n`);
  return issues.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
