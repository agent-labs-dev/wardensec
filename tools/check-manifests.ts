import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chartValues, configSha16, readChart, renderChart } from "../src/chart/render.js";
import { policyVariableIssues } from "./admission-policy-variables.js";
import { chartLintIssues } from "./chart-lint.js";
import { type K8sDoc, podIdentityIssues, ROOT } from "./manifests.js";

// CI gate over what this repository installs into a cluster: the chart (charts/wardensec), the one delivery since the
// kustomize tree under deploy/ was retired. deploy/ must not come back: a second source of manifests would be one
// nobody installs, drifting from the chart unseen.

class CheckManifestsError extends Error {}

// The chart: every template in the subset, the chart renders with its own values, every ConfigMap is immutable and
// named by the digest of what it carries, and every ConfigMap a pod mounts by a hashed name is one the chart renders.
export function chartIssues(root: string): string[] {
  const dir = join(root, "charts", "wardensec");
  const lint = chartLintIssues(dir).map((i) => `charts/wardensec/${i}`);
  if (lint.length > 0) return lint;
  const out: string[] = [];
  let objects: Record<string, unknown>[];
  try {
    const chart = readChart(dir);
    objects = renderChart(chart, chartValues(chart)).objects;
  } catch (e) {
    return [`charts/wardensec: ${e instanceof Error ? e.message : String(e)}`];
  }
  out.push(...policyVariableIssues(objects));
  const names = new Set<string>();
  for (const o of objects) {
    if (o.kind !== "ConfigMap") continue;
    const name = String((o.metadata as { name?: unknown } | undefined)?.name);
    names.add(name);
    if (o.immutable !== true) out.push(`charts/wardensec: ConfigMap ${name} is not immutable`);
    if (!/-[0-9a-f]{16}$/.test(name) || name.slice(-16) !== configSha16((o.data ?? {}) as Record<string, string>))
      out.push(`charts/wardensec: ConfigMap ${name} is not named by the digest of its data`);
  }
  // The scanner's and the console's accounts take their AWS identity from the administrator's Pod Identity associations only.
  out.push(...podIdentityIssues("charts/wardensec", objects as K8sDoc[]));
  for (const m of JSON.stringify(objects).matchAll(/"configMap":\{"name":"(wardensec-[^"]*)"/g))
    if (!names.has(m[1] as string))
      out.push(`charts/wardensec: a pod mounts ConfigMap ${m[1]}, which the chart does not render`);
  return out;
}

export function repoIssues(root = ROOT): string[] {
  const out = chartIssues(root);
  if (existsSync(join(root, "deploy")))
    out.push("deploy/: the kustomize tree is retired; the chart under charts/wardensec is the one delivery");
  return out;
}

const USAGE = "usage: check-manifests [--root <dir>]";

export function main(argv: readonly string[], out: (s: string) => void): number {
  let root = ROOT;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === "--root") root = resolve(argv[++i] ?? root);
    else throw new CheckManifestsError(`unknown argument ${a} (${USAGE})`);
  }
  const issues = repoIssues(root);
  for (const i of issues) out(`FAIL ${i}\n`);
  out(`${issues.length} issue(s)\n`);
  return issues.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
  } catch (e: unknown) {
    process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  }
}
