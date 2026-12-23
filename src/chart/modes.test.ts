import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { fullEnv } from "../install/__fixtures__/value-env.js";
import { resolveChartValues } from "../install/values.js";
import { chartValues, readChart } from "./render.js";
import { renderChartLite } from "./render-lite.js";

// file modes in the chart are written as decimal. The gate renders the chart with a YAML 1.2 reader, where `0440` is
// the decimal integer 440 (0o670, group-writable and world-readable), while a YAML 1.1 reader takes it as octal 288.
// Writing the decimal value makes every reader, and Kubernetes, agree on the permission intended.

const CHART = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
const TEMPLATES = join(CHART, "templates");
const chart = readChart(CHART);

/** The permission every mounted secret in the chart is meant to carry: owner and group read, nothing else. */
const SECRET_READ = 0o440;

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** Every `defaultMode` and `mode` in a rendered object tree, with where it sits. */
function modesOf(v: unknown, at: string, out: { at: string; value: unknown }[]): void {
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) modesOf(x, `${at}[${i}]`, out);
    return;
  }
  if (!isObject(v)) return;
  for (const [k, x] of Object.entries(v)) {
    if (k === "defaultMode" || k === "mode") out.push({ at: `${at}.${k}`, value: x });
    else modesOf(x, `${at}.${k}`, out);
  }
}

describe("chart file modes", () => {
  it("writes no octal-looking mode in any template", () => {
    const offenders: string[] = [];
    for (const file of readdirSync(TEMPLATES)) {
      const lines = readFileSync(join(TEMPLATES, file), "utf8").split("\n");
      lines.forEach((line, i) => {
        if (/\b(?:defaultMode|mode)\s*:\s*["']?0[0-9]/.test(line)) offenders.push(`${file}:${i + 1}`);
      });
    }
    expect(offenders).toEqual([]);
  });

  const full = resolveChartValues(fullEnv());
  if (!full.ok) throw new Error(`fixture values: ${full.reasons.join("; ")}`);
  for (const [name, values] of [
    ["the chart's values.yaml", chartValues(chart)],
    ["the gate's full resolved values", full.values],
  ] as const) {
    it(`renders every mode as the intended permission, 0o440, with ${name}`, () => {
      const rendered = renderChartLite(chart, values);
      const found: { at: string; value: unknown }[] = [];
      rendered.objects.forEach((o, i) => {
        const meta = isObject(o.metadata) ? o.metadata : {};
        modesOf(o, `${String(o.kind)}/${String(meta.name ?? i)}`, found);
      });
      // Every secret volume the templates mount names a mode; none is left to the cluster's default.
      const sourceCount = [...chart.templates.values()].reduce(
        (n, t) => n + (t.match(/\bdefaultMode\s*:/g) ?? []).length,
        0,
      );
      expect(sourceCount).toBeGreaterThan(0);
      expect(found.length).toBeGreaterThanOrEqual(sourceCount);
      for (const m of found) expect({ at: m.at, value: m.value }).toEqual({ at: m.at, value: SECRET_READ });
      expect(SECRET_READ).toBe(288);
    });
  }
});
