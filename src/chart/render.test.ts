// biome-ignore lint/style/noRestrictedImports: test only. Real Helm is the RE2 witness for the schema's patterns; nothing under src/ spawns at run time
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CONSOLE_REPLICAS, FOOTPRINT_SIZES } from "../install/footprint-size.js";
import {
  ChartRenderError,
  chartValues,
  configSha16,
  goJson,
  goQuote,
  parseTemplate,
  readChart,
  renderChart,
  renderNodes,
} from "./render.js";

// The subset renderer. Helm equivalence over generated values has its own suite; this one holds the
// subset's semantics, its refusals and the values gate in front of it.

const CHART = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
const chart = () => readChart(CHART);
const render = (tpl: string, values: unknown) =>
  renderNodes(parseTemplate(tpl, "t.yaml"), { values, chartVersion: "1.2.3", namespace: "wardensec" }, "t.yaml");
const base = () => structuredClone(chartValues(chart())) as Record<string, Record<string, unknown>>;

describe("the subset's semantics", () => {
  it("prints values, quotes them as Go does, and emits JSON with sorted keys and HTML escapes", () => {
    expect(render("a: {{ .Values.s }}", { s: "x" })).toBe("a: x");
    expect(render("a: {{ .Values.s | quote }}", { s: 'say "hi" \\' })).toBe('a: "say \\"hi\\" \\\\"');
    expect(render("a: {{ .Values.b | quote }} {{ .Values.b }}", { b: false })).toBe('a: "false" false');
    expect(render("d: {{ .Values.m | toJson }}", { m: { z: "1", a: "<&>" } })).toBe(
      'd: {"a":"\\u003c\\u0026\\u003e","z":"1"}',
    );
    expect(goJson({ s: "a\nb\tc\b" })).toBe('{"s":"a\\nb\\tc\\u0008"}');
    expect(render("{{ .Chart.Version }} {{ .Release.Namespace }}", {})).toBe("1.2.3 wardensec");
  });

  it("applies Go's trim markers to the neighbouring text", () => {
    const tpl = "a: 1\n{{- if .Values.on }}\nb: 2\n{{- else }}\nc: 3\n{{- end }}\nd: 4\n";
    expect(render(tpl, { on: true })).toBe("a: 1\nb: 2\nd: 4\n");
    expect(render(tpl, { on: false })).toBe("a: 1\nc: 3\nd: 4\n");
    expect(render("x  {{ .Values.s -}}   \n  y", { s: "v" })).toBe("x  vy");
  });

  it("is truthy as Go is: empty strings and collections are false", () => {
    const t = "{{- if .Values.v }}T{{- else }}F{{- end }}";
    for (const [v, want] of [
      ["", "F"],
      ["x", "T"],
      [[], "F"],
      [["a"], "T"],
      [{}, "F"],
      [{ a: "b" }, "T"],
      [false, "F"],
      [true, "T"],
    ] as const)
      expect(render(t, { v }), JSON.stringify(v)).toBe(want);
  });

  it("ranges over a list with $x and $x.<field> | quote, and an empty list renders nothing", () => {
    const tpl = "l:\n{{- range $x := .Values.l }}\n- {{ $x }}\n{{- end }}\n";
    expect(render(tpl, { l: ["a", "b"] })).toBe("l:\n- a\n- b\n");
    expect(render(tpl, { l: [] })).toBe("l:\n");
    expect(render("{{- range $p := .Values.l }}[{{ $p.n | quote }}]{{- end }}", { l: [{ n: "a" }, { n: "b" }] })).toBe(
      '["a"]["b"]',
    );
  });

  it("compares a string value with a lowercase literal by eq, as Go does, and refuses any other comparison", () => {
    const t = '{{- if eq .Values.s "small" }}A{{- else }}B{{- end }}';
    expect(render(t, { s: "small" })).toBe("A");
    expect(render(t, { s: "standard" })).toBe("B");
    expect(render(t, { s: "" })).toBe("B");
    expect(() => render(t, { s: true })).toThrow(/\.Values\.s is not a string/);
    expect(() => render(t, {})).toThrow(/not read: \.Values\.s/);
    for (const bad of [
      "{{- if eq .Values.s small }}{{- end }}",
      '{{- if eq .Values.s "Small" }}{{- end }}',
      '{{- if eq .Values.s "a b" }}{{- end }}',
      '{{- if eq .Values.s "" }}{{- end }}',
      '{{- if eq "small" .Values.s }}{{- end }}',
      "{{- if eq .Values.s .Values.t }}{{- end }}",
      '{{- if ne .Values.s "small" }}{{- end }}',
      '{{- if eq .Values.s "a" "b" }}{{- end }}',
      '{{ eq .Values.s "small" }}',
    ])
      expect(() => parseTemplate(bad, "t.yaml"), bad).toThrow(ChartRenderError);
  });

  it("a value the template names and the values lack is a refusal, never a fallback", () => {
    expect(() => render("{{ .Values.a.b }}", { a: {} })).toThrow(/not read: \.Values\.a\.b/);
    expect(() => render("{{ .Values.a }}", { a: null })).toThrow(/not read: \.Values\.a/);
    expect(() => render("{{- if .Values.a }}{{- end }}", {})).toThrow(/not read/);
    expect(() => render("{{- range $p := .Values.l }}{{ $p.n | quote }}{{- end }}", { l: [{}] })).toThrow(
      /not read: \$p\.n/,
    );
  });

  it("refuses every action outside the subset", () => {
    for (const tpl of [
      '{{ .Values.a | default "x" }}',
      '{{ required "m" .Values.a }}',
      '{{ include "t" . }}',
      "{{ tpl .Values.a . }}",
      '{{ lookup "v1" "Secret" "ns" "n" }}',
      '{{ .Files.Get "x" }}',
      '{{ printf "%s" .Values.a }}',
      "{{ .Values.a | quote | toJson }}",
      "{{ .Values.a | upper }}",
      "{{/* comment */}}",
      "{{.Values.a}}",
      "{{  .Values.a }}",
      '{{ define "x" }}{{ end }}',
      "{{ with .Values.a }}{{ end }}",
      "{{ $x }}",
      "{{ .Values.a | toJson",
      "{{- if .Values.a }}",
      "{{- end }}",
      "{{- range $x := .Values.l }}{{- range $x := .Values.l }}{{- end }}{{- end }}",
      "{{ $x.a }}",
      "{{ .Capabilities.KubeVersion }}",
      "{{ .Values.a.b-c | quote }} {{ .Values }}",
    ])
      expect(() => parseTemplate(tpl, "t.yaml"), tpl).toThrow(ChartRenderError);
  });

  it("quotes printable ASCII only, and prints only strings and booleans", () => {
    expect(goQuote("a b")).toBe('"a b"');
    expect(() => goQuote("a\nb")).toThrow(ChartRenderError);
    expect(() => goQuote("é")).toThrow(ChartRenderError);
    expect(() => render("{{ .Values.n }}", { n: 3 })).toThrow(/not a string or boolean/);
    expect(() => render("{{ .Values.m }}", { m: { a: "b" } })).toThrow(/not a string or boolean/);
  });
});

describe("the shipped chart", () => {
  it("renders with its own values: every document a mapping, the namespace PSA restricted, no signer", () => {
    const r = renderChart(chart(), chartValues(chart()));
    // 26 (two CronJobs fewer since, the lane Deployment since); the three admission policies with their bindings; the
    // identities' 15 roles and bindings; the preview CronJob and its NetworkPolicy; the embers ExternalSecret; the push
    // step's staged ExternalSecret; the scanner's reader and the console's reads, two roles and two bindings; the
    // egress proxy's Deployment; less the sinks' ExternalSecret, which nothing mounts any more
    expect(r.objects.length).toBe(59);
    expect(r.objects.every((o) => typeof o.kind === "string")).toBe(true);
    expect(JSON.stringify(r.objects)).not.toMatch(/signer|\$V\(|\{\{|<no value>/);
    const ns = r.objects.find((o) => o.kind === "Namespace") as { metadata: { labels: Record<string, string> } };
    expect(ns.metadata.labels["pod-security.kubernetes.io/enforce"]).toBe("restricted");
    expect(ns.metadata.labels["wardensec.ai/delivery"]).toBe("setup");
    expect(r.notes).toContain("Warden 0.1.0 in namespace wardensec.");
  });

  it("names every ConfigMap by the digest of its data and mounts only names that exist", () => {
    const v = base();
    const data = { "config.yaml": "instance_id: wardensec\n" };
    (v.configMaps as Record<string, unknown>).config = { sha16: configSha16(data), data };
    const r = renderChart(chart(), v);
    const cms = r.objects.filter((o) => o.kind === "ConfigMap") as {
      metadata: { name: string };
      data: Record<string, string>;
      immutable: boolean;
    }[];
    for (const cm of cms) {
      expect(cm.immutable).toBe(true);
      expect(cm.metadata.name.slice(-16)).toBe(configSha16(cm.data));
    }
    expect(cms.map((c) => c.metadata.name)).toContain(`wardensec-config-${configSha16(data)}`);
    const mounted = JSON.stringify(r.objects).match(/"configMap":\{"name":"wardensec-[a-z-]+-[0-9a-f]{16}"/g) ?? [];
    // the lane mounts the config ConfigMap too, and so does the preview CronJob; the egress pod mounts its allowlist
    expect(mounted.length).toBe(6);
    for (const m of mounted) expect(cms.map((c) => c.metadata.name)).toContain(m.slice(21, -1));
  });

  it("footprint.size standard runs two console replicas behind a budget; small runs one and no budget", () => {
    type D = { kind: string; metadata: { name: string }; spec: { replicas?: number } };
    const of = (size: string) => {
      const v = base();
      v.footprint = { size };
      return renderChart(chart(), v).objects as D[];
    };
    const replicas = (objs: D[]) =>
      objs.filter((o) => o.kind === "Deployment").map((o) => `${o.metadata.name}=${String(o.spec.replicas)}`);
    const budgets = (objs: D[]) => objs.filter((o) => o.kind === "PodDisruptionBudget").map((o) => o.metadata.name);
    // The egress proxy follows the same switch as the console.
    expect(replicas(of("standard"))).toEqual([
      "wardensec-console=2",
      "wardensec-egress=2",
      "wardensec-lane=1",
      "wardensec-preview=1",
    ]);
    expect(budgets(of("standard"))).toEqual(["wardensec-console", "wardensec-egress"]);
    // One replica under minAvailable 1 is a budget no eviction can satisfy: a node drain would hang on it forever.
    expect(replicas(of("small"))).toEqual([
      "wardensec-console=1",
      "wardensec-egress=1",
      "wardensec-lane=1",
      "wardensec-preview=1",
    ]);
    expect(budgets(of("small"))).toEqual([]);
    // R11 counts healthy targets against this table: it must say what the chart runs.
    for (const size of FOOTPRINT_SIZES) {
      expect(replicas(of(size))[0], size).toBe(`wardensec-console=${CONSOLE_REPLICAS[size]}`);
    }
    const v = base();
    v.footprint = { size: "tiny" };
    expect(() => renderChart(chart(), v)).toThrow(/values\.footprint\.size: enum/);
  });

  it("the namespace quota holds eight steady-state pods and four replacements", () => {
    const q = renderChart(chart(), base()).objects.find((o) => o.kind === "ResourceQuota") as {
      spec: { hard: Record<string, string> };
    };
    expect(q.spec.hard).toEqual({ pods: "12", "requests.cpu": "3", "limits.memory": "12032Mi" });
  });

  it("the lane has its own NetworkPolicy, the scanner's egress and no ingress, and may reach the proxy", () => {
    type NP = { kind: string; metadata: { name: string }; spec: Record<string, unknown> };
    const nps = renderChart(chart(), base()).objects.filter((o) => o.kind === "NetworkPolicy") as NP[];
    const by = (n: string) => nps.find((p) => p.metadata.name === n) as NP;
    const lane = by("wardensec-lane");
    expect(lane.spec.podSelector).toEqual({ matchLabels: { app: "wardensec-lane" } });
    expect(lane.spec.policyTypes).toEqual(["Ingress", "Egress"]);
    expect(lane.spec.ingress).toEqual([]);
    expect(lane.spec.egress).toEqual(by("wardensec-scanner").spec.egress);
    const proxyFrom = JSON.stringify((by("wardensec-egress").spec.ingress as unknown[])[0]);
    expect(proxyFrom).toContain('{"podSelector":{"matchLabels":{"app":"wardensec-lane"}}}');
  });

  it("the content address is the first sixteen hex of SHA-256 over the data's canonical JSON", () => {
    expect(configSha16({})).toBe("44136fa355b3678a");
    expect(configSha16({ b: "2", a: "1" })).toBe(configSha16({ a: "1", b: "2" }));
  });
});

// Real Helm compiles every schema pattern with Go RE2, whose program limit JavaScript RegExp does not share: a
// pattern RE2 cannot compile makes Helm refuse the whole schema before any value is checked. When a helm binary is
// on PATH this runs it; without one the case is skipped and the hosted witness is owed.
const helmOnPath = spawnSync("helm", ["version"], { encoding: "utf8" }).status === 0;
describe.skipIf(!helmOnPath)("real Helm over the shipped chart", () => {
  it("helm lint and helm template accept the chart with schema validation on", () => {
    for (const args of [
      ["lint", CHART],
      ["template", "w", CHART],
    ]) {
      const r = spawnSync("helm", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      expect(r.stderr + r.stdout, args.join(" ")).not.toMatch(/not valid regex|invalid repeat count|\[ERROR\]/);
      expect(r.status, args.join(" ")).toBe(0);
    }
  });
});

describe("the values gate in front of the renderer", () => {
  it("refuses values that miss a key, add one, or break a pattern, naming the path and never the value", () => {
    const missing = base();
    delete missing.network?.vpceIps;
    expect(() => renderChart(chart(), missing)).toThrow(/values\.network\.vpceIps: missing/);
    const extra = base();
    (extra.aws as Record<string, unknown>).license = "x";
    expect(() => renderChart(chart(), extra)).toThrow(/values\.aws\.license: not allowed/);
    const bad = base();
    (bad.aws as Record<string, unknown>).region = "us-east-1\nSECRET-TEXT";
    let msg = "";
    try {
      renderChart(chart(), bad);
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toMatch(/values\.aws\.region: pattern/);
    expect(msg).not.toContain("SECRET-TEXT");
  });

  it("holds acceptedGaps to 64 items of at most 64 characters, the bounds its RE2-sized pattern cannot spell", () => {
    const gaps = (s: string) => {
      const v = base();
      (v.genesis as Record<string, unknown>).acceptedGaps = s;
      return v;
    };
    const item = (n: number) => `G${"A".repeat(n - 1)}`;
    for (const ok of ["", "NO_TRAIL", "NO_TRAIL,NO_FLOW_LOGS", item(64), Array(64).fill(item(64)).join(",")])
      expect(() => renderChart(chart(), gaps(ok)), ok.slice(0, 24)).not.toThrow();
    expect(() => renderChart(chart(), gaps(item(65)))).toThrow(/values\.genesis\.acceptedGaps: an item longer than 64/);
    expect(() => renderChart(chart(), gaps(Array(65).fill("AB").join(",")))).toThrow(
      /values\.genesis\.acceptedGaps: more than 64/,
    );
    for (const bad of ["A", "no_trail", "NO_TRAIL,", ",NO_TRAIL", "NO TRAIL", "1ABC"])
      expect(() => renderChart(chart(), gaps(bad)), bad).toThrow(/values\.genesis\.acceptedGaps: pattern/);
  });

  it("refuses an empty peer list, which a NetworkPolicy would read as everyone", () => {
    const v = base();
    (v.console as Record<string, unknown>).edgeSubnetCidrs = [];
    expect(() => renderChart(chart(), v)).toThrow(/edgeSubnetCidrs: fewer than 1/);
  });

  it("refuses a ConfigMap or release whose name is not the digest of its data", () => {
    const v = base();
    (v.configMaps as Record<string, Record<string, unknown>>).logConfig = {
      sha16: "44136fa355b3678a",
      data: { "config.yaml": "x\n" },
    };
    expect(() => renderChart(chart(), v)).toThrow(/values\.configMaps\.logConfig\.sha16: not the digest/);
    const r = base();
    (r.release as Record<string, unknown>).data = { "release.txt": "x\n" };
    expect(() => renderChart(chart(), r)).toThrow(/values\.release\.sha16: not the digest/);
  });

  it("renders the optional objects all-or-nothing", () => {
    const off = base();
    (off.integrations as Record<string, unknown>).externalSecrets = false;
    const kinds = renderChart(chart(), off).objects.map((o) => `${o.kind}/${(o.metadata as { name: string }).name}`);
    expect(kinds.filter((k) => /secrets-reader|SecretStore|ExternalSecret/.test(k))).toEqual([]);
    const tgb = base();
    (tgb.console as Record<string, Record<string, unknown>>).loadBalancer = {
      targetGroupBinding: true,
      targetGroupArnPrefix: "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con/",
      targetGroupArn:
        "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con/0123456789abcdef",
      vpcId: "vpc-0123456789abcdef0",
    };
    expect(renderChart(chart(), tgb).objects.filter((o) => o.kind === "TargetGroupBinding")).toHaveLength(1);
    expect(renderChart(chart(), base()).objects.filter((o) => o.kind === "TargetGroupBinding")).toHaveLength(0);
  });
});
