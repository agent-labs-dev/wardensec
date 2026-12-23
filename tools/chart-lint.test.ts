import { cpSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { CHART_DIR, chartLintIssues, main } from "./chart-lint.js";

// Every template uses only the subset, and the chart holds nothing else.

const tmp = makeTempDir("warden-chart-lint-");
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
let n = 0;
function copy(): string {
  const dir = join(tmp, `c${n++}`);
  cpSync(CHART_DIR, dir, { recursive: true });
  return dir;
}

describe("chart-lint", () => {
  it("the shipped chart uses only the subset and the CLI exits 0", () => {
    expect(chartLintIssues(CHART_DIR)).toEqual([]);
    let out = "";
    expect(main([], (s) => (out += s))).toBe(0);
    expect(out).toBe("0 issue(s)\n");
  });

  it("refuses a helper, a function outside the subset, and a template named for anything but a manifest", () => {
    const dir = copy();
    writeFileSync(join(dir, "templates", "_helpers.tpl"), '{{ define "x" }}{{ end }}\n');
    const ns = join(dir, "templates", "namespace.yaml");
    writeFileSync(
      ns,
      readFileSync(ns, "utf8").replace(
        "{{ .Values.install.delivery | quote }}",
        '{{ .Values.install.delivery | default "setup" }}',
      ),
    );
    writeFileSync(join(dir, "templates", "extra.yaml"), '{{ include "x" . }}\n');
    expect(chartLintIssues(dir)).toEqual([
      "templates/_helpers.tpl: templates are <name>.yaml manifests and NOTES.txt (no partials, helpers or other files)",
      'templates/extra.yaml: action not in the subset: {{ include "x" . }}',
      'templates/namespace.yaml: action not in the subset: {{ .Values.install.delivery | default "setup" }}',
    ]);
  });

  it("passes the size comparison the chart uses and refuses a comparison of two values or a negation", () => {
    const chartText = ["console.yaml", "pdb.yaml"].map((f) => readFileSync(join(CHART_DIR, "templates", f), "utf8"));
    for (const t of chartText) expect(t).toContain('{{- if eq .Values.footprint.size "small" }}');
    const dir = copy();
    const pdb = join(dir, "templates", "pdb.yaml");
    writeFileSync(
      pdb,
      readFileSync(pdb, "utf8").replace(
        '{{- if eq .Values.footprint.size "small" }}',
        "{{- if eq .Values.footprint.size .Values.install.delivery }}",
      ),
    );
    const cons = join(dir, "templates", "console.yaml");
    writeFileSync(
      cons,
      readFileSync(cons, "utf8").replace(
        '{{- if eq .Values.footprint.size "small" }}',
        '{{- if not (eq .Values.footprint.size "small") }}',
      ),
    );
    expect(chartLintIssues(dir)).toEqual([
      'templates/console.yaml: action not in the subset: {{- if not (eq .Values.footprint.size "small") }}',
      "templates/pdb.yaml: action not in the subset: {{- if eq .Values.footprint.size .Values.install.delivery }}",
    ]);
  });

  it("accepts the signed network member and refuses substitutions and extra runtime content", () => {
    const dir = copy();
    const runtime = join(dir, "runtime");
    const network = join(runtime, "ecs-network-v1.yaml");
    rmSync(network);
    expect(chartLintIssues(dir)).toEqual(["runtime/ecs-network-v1.yaml: missing"]);
    symlinkSync(join(dir, "Chart.yaml"), network);
    mkdirSync(join(runtime, "extra"));
    expect(chartLintIssues(dir)).toEqual([
      "runtime/ecs-network-v1.yaml: not a regular file",
      "runtime/extra: unrecognized runtime file",
    ]);
    // The ECS bootstrap function's template is gone from the chart for good: a copy left there is refused.
    writeFileSync(join(runtime, "ecs-gate-bootstrap-v1.yaml"), "Resources: {}\n");
    expect(chartLintIssues(dir)).toContain("runtime/ecs-gate-bootstrap-v1.yaml: unrecognized runtime file");
    rmSync(runtime, { recursive: true });
    expect(chartLintIssues(dir)).toEqual([]);
    symlinkSync(join(dir, "templates"), runtime);
    expect(chartLintIssues(dir)).toEqual(["runtime: not a regular directory"]);
  });

  it("refuses subcharts, CRDs, stray files and dependencies", () => {
    const dir = copy();
    mkdirSync(join(dir, "charts"));
    mkdirSync(join(dir, "crds"));
    writeFileSync(join(dir, "Chart.yaml"), `${readFileSync(join(dir, "Chart.yaml"), "utf8")}dependencies: []\n`);
    expect(chartLintIssues(dir)).toEqual([
      "charts: a chart holds only Chart.yaml, runtime, templates, values.schema.json, values.yaml",
      "crds: a chart holds only Chart.yaml, runtime, templates, values.schema.json, values.yaml",
      "Chart.yaml: key dependencies not allowed",
    ]);
    let out = "";
    expect(main([dir], (s) => (out += s))).toBe(1);
    expect(out.endsWith("3 issue(s)\n")).toBe(true);
  });
});

// The rendered chart syncs the decoys' identifiers from Secrets Manager into Secret
// wardensec-embers and mounts it into the scanner, read-only and optional, and into no other pod.
describe("the embers Secret in the rendered chart", () => {
  type O = Record<string, unknown>;
  const chart = readChart(CHART_DIR);
  const values = chartValues(chart) as { aws: { installId: string } };
  const objects = renderChart(chart, values).objects as O[];
  const podOf = (o: O): O | null => {
    const spec = o.spec as O | undefined;
    if (spec === undefined) return null;
    if (o.kind === "CronJob") return ((((spec.jobTemplate as O).spec as O).template as O).spec as O) ?? null;
    if (o.kind === "Deployment" || o.kind === "Job" || o.kind === "DaemonSet" || o.kind === "StatefulSet")
      return ((spec.template as O | undefined)?.spec as O | undefined) ?? null;
    if (o.kind === "Pod") return spec;
    return null;
  };
  const name = (o: O) => `${o.kind} ${(o.metadata as O).name}`;

  it("is synced by an ExternalSecret from the install's own embers secret, into the one key the scanner reads", () => {
    const es = objects.find((o) => o.kind === "ExternalSecret" && (o.metadata as O).name === "wardensec-embers");
    expect(es).toBeDefined();
    const spec = (es as O).spec as O;
    expect((spec.target as O).name).toBe("wardensec-embers");
    expect(spec.secretStoreRef).toEqual({ name: "wardensec-sm", kind: "SecretStore" });
    expect(spec.data).toEqual([
      {
        secretKey: "embers.json",
        remoteRef: {
          key: `wardensec/${values.aws.installId}/embers`,
          conversionStrategy: "Default",
          decodingStrategy: "None",
          metadataPolicy: "None",
        },
      },
    ]);
    expect(spec.dataFrom).toBeUndefined();
  });

  // (wiring audit 2, A12): and into the lane, the scanner's ServiceAccount, so LR-02 sees a decoy touched.
  it("is mounted into the scanner CronJob and the lane only, read-only, optional, at /var/run/secrets/wardensec-embers", () => {
    const holders: string[] = [];
    for (const o of objects) {
      const pod = podOf(o);
      if (pod === null) continue;
      const volumes = ((pod.volumes as O[] | undefined) ?? []).filter(
        (v) => (v.secret as O | undefined)?.secretName === "wardensec-embers",
      );
      if (volumes.length === 0) continue;
      holders.push(name(o));
      // The same file mode as the scanner's own Secret (288, 0o440: written decimal so every YAML reader agrees).
      const own = ((pod.volumes as O[]) ?? []).find(
        (v) => (v.secret as O | undefined)?.secretName === "wardensec-secrets",
      );
      const mode = (own?.secret as O | undefined)?.defaultMode;
      expect(mode).toBeDefined();
      expect(volumes).toEqual([
        { name: "embers", secret: { secretName: "wardensec-embers", defaultMode: mode, optional: true } },
      ]);
      const mounts = ((pod.containers as O[]) ?? []).flatMap((c) =>
        ((c.volumeMounts as O[] | undefined) ?? []).filter((m) => m.name === "embers"),
      );
      expect(mounts).toEqual([{ name: "embers", mountPath: "/var/run/secrets/wardensec-embers", readOnly: true }]);
      expect(((pod.initContainers as O[] | undefined) ?? []).length).toBe(0);
    }
    expect(holders.sort()).toEqual(["CronJob wardensec", "Deployment wardensec-lane"]);
  });
});
