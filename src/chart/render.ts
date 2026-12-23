import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import canonicalize from "canonicalize";
import { parseAllDocuments, parse as parseYaml } from "yaml";
import {
  type ChartFiles,
  ChartRenderError,
  parseTemplate,
  type RenderContext,
  type Rendered,
  renderNodes,
  type Schema,
  valuesIssues,
} from "./render-lite.js";

// The chart renderer over the `yaml` and `canonicalize` packages.

export {
  type ChartFiles,
  ChartRenderError,
  goJson,
  goQuote,
  parseTemplate,
  type RenderContext,
  type Rendered,
  renderNodes,
  tokenize,
  valuesIssues,
} from "./render-lite.js";

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** The content address of a ConfigMap's data: the first sixteen hex of SHA-256 over its canonical JSON (RFC 8785). */
export function configSha16(data: Record<string, string>): string {
  const c = canonicalize(data);
  if (c === undefined) throw new ChartRenderError("data does not canonicalize");
  return createHash("sha256").update(c, "utf8").digest("hex").slice(0, 16);
}

/** Every `{sha16, data}` pair in the values must carry the digest of its own data. */
export function contentAddressIssues(values: unknown, at = "values"): string[] {
  if (!isObject(values)) return [];
  const keys = Object.keys(values).sort();
  if (keys.join(",") === "data,sha16" && isObject(values.data)) {
    const want = configSha16(values.data as Record<string, string>);
    return values.sha16 === want ? [] : [`${at}.sha16: not the digest of ${at}.data`];
  }
  return Object.entries(values).flatMap(([k, v]) => contentAddressIssues(v, `${at}.${k}`));
}

/** Read a chart directory: Chart.yaml, values.yaml, values.schema.json and templates/, nothing else. */
export function readChart(dir: string): ChartFiles {
  const templates = new Map<string, string>();
  const tdir = join(dir, "templates");
  for (const name of readdirSync(tdir).sort()) {
    if (!lstatSync(join(tdir, name)).isFile()) throw new ChartRenderError(`templates/${name}: not a regular file`);
    templates.set(name, readFileSync(join(tdir, name), "utf8"));
  }
  return {
    chartYaml: readFileSync(join(dir, "Chart.yaml"), "utf8"),
    valuesYaml: readFileSync(join(dir, "values.yaml"), "utf8"),
    schemaJson: readFileSync(join(dir, "values.schema.json"), "utf8"),
    templates,
  };
}

/**
 * Render the chart with `values` (the gate's complete values; there is no merge with values.yaml, so nothing the gate
 * did not read can reach a manifest). Refuses values that fail the schema or a content address.
 */
export function renderChart(chart: ChartFiles, values: unknown, namespace = "wardensec"): Rendered {
  const schema = JSON.parse(chart.schemaJson) as Schema;
  const issues = [...valuesIssues(schema, values), ...contentAddressIssues(values)];
  if (issues.length > 0) throw new ChartRenderError(`values refused: ${issues.join("; ")}`);
  const meta = parseYaml(chart.chartYaml) as { version?: unknown };
  if (typeof meta?.version !== "string") throw new ChartRenderError("Chart.yaml: no version");
  const ctx: RenderContext = { values, chartVersion: meta.version, namespace };
  const files = new Map<string, string>();
  let notes = "";
  const objects: Record<string, unknown>[] = [];
  for (const [name, text] of chart.templates) {
    const out = renderNodes(parseTemplate(text, name), ctx, name);
    if (name === "NOTES.txt") {
      notes = out;
      continue;
    }
    files.set(name, out);
    for (const d of parseAllDocuments(out)) {
      if (d.errors.length > 0) throw new ChartRenderError(`${name}: rendered YAML does not parse`);
      const js = d.toJS() as unknown;
      if (js === null) continue;
      if (!isObject(js)) throw new ChartRenderError(`${name}: a rendered document is not a mapping`);
      objects.push(js);
    }
  }
  return { files, notes, objects };
}

/** The chart's own values.yaml, parsed. */
export function chartValues(chart: ChartFiles): unknown {
  return parseYaml(chart.valuesYaml);
}
