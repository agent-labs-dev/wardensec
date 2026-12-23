import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { KUBERNETES_FALLBACK } from "../src/launch/network.js";
import { ROOT } from "./manifests.js";

// The chart's values are the install's facts and the release's bytes, never policy.
// There is no key for keepers, quorum, suppressions, allowlists, rule status, packs, notification targets, the signer
// or the license: those live in the authority ledger (or, for the signer, in the edge stack), and a key for one here
// would be a second, unsigned source of them.

const CHART = join(ROOT, "charts", "wardensec");
const TEMPLATES = join(CHART, "templates");

/** Every `.Values.<path>` a template names, and every range variable's field, as dotted paths. */
function valuePaths(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/\.Values\.([A-Za-z0-9_.]+)/g)) out.add(m[1] as string);
  return [...out].sort();
}

const FORBIDDEN = /keeper|quorum|suppress|allowlist|rulestatus|^rules?$|packs?$|notif|slack|webhook|licen[cs]e|signer/i;

describe("chart schema: the keys part 1 names (D-K1)", () => {
  it("Chart.yaml is apiVersion v2, named wardensec, with a kubeVersion floor and no dependencies", () => {
    const meta = parseYaml(readFileSync(join(CHART, "Chart.yaml"), "utf8")) as Record<string, unknown>;
    expect(meta.apiVersion).toBe("v2");
    expect(meta.name).toBe("wardensec");
    // The floor is the oldest Kubernetes minor Warden supports: the start of what EKS serves (the fallback pin).
    expect(meta.kubeVersion).toBe(`>=${KUBERNETES_FALLBACK.min}.0-0`);
    expect(meta.kubeVersion).toBe(">=1.32.0-0");
    expect(meta.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(meta.appVersion).toBe(`v${meta.version}`);
    expect(meta.dependencies).toBeUndefined();
    expect(Object.keys(meta).sort()).toEqual(
      ["apiVersion", "appVersion", "description", "kubeVersion", "name", "type", "version"].sort(),
    );
  });

  it("the part-1 templates name exactly these values", () => {
    const byFile: Record<string, string[]> = {};
    for (const f of ["namespace.yaml", "serviceaccounts.yaml", "networkpolicy.yaml", "config.yaml", "release.yaml"])
      byFile[f] = valuePaths(readFileSync(join(TEMPLATES, f), "utf8"));
    expect(byFile).toEqual({
      "namespace.yaml": [
        "aws.installId",
        "cluster.kubernetesMinor",
        "console.loadBalancer.targetGroupArn",
        "genesis.releaseSha256",
        "install.delivery",
      ],
      "serviceaccounts.yaml": ["aws.installId", "aws.secretsReaderRoleArn", "integrations.externalSecrets"],
      "networkpolicy.yaml": [
        "aws.installId",
        "console.edgeSubnetCidrs",
        "network.apiServerClusterIp",
        "network.controlPlaneIps",
        "network.s3PrefixCidrs",
        "network.vpceIps",
      ],
      "config.yaml": [
        "aws.installId",
        "configMaps.config.data",
        "configMaps.config.sha16",
        "configMaps.egressConfig.data",
        "configMaps.egressConfig.sha16",
        "configMaps.logConfig.data",
        "configMaps.logConfig.sha16",
      ],
      "release.yaml": ["aws.installId", "release.data", "release.sha16"],
    });
  });

  it("no template names a policy, license, notification or signer key", () => {
    const offenders: string[] = [];
    for (const f of readdirSync(TEMPLATES).filter((n) => n.endsWith(".yaml")))
      for (const p of valuePaths(readFileSync(join(TEMPLATES, f), "utf8")))
        if (p.split(".").some((seg) => FORBIDDEN.test(seg))) offenders.push(`${f}: ${p}`);
    expect(offenders).toEqual([]);
    // The pattern itself bites on the names it must refuse.
    for (const seg of ["keepers", "quorum", "suppressions", "allowlist", "packs", "notifications", "license", "signer"])
      expect(FORBIDDEN.test(seg), seg).toBe(true);
    for (const seg of ["config", "delivery", "externalSecrets", "edgeSubnetCidrs", "release"])
      expect(FORBIDDEN.test(seg), seg).toBe(false);
  });

  it("there is no signer template", () => {
    expect(readdirSync(TEMPLATES).filter((n) => /signer/i.test(n))).toEqual([]);
  });
});

// the schema, complete. draft 2020-12, additionalProperties false at every level, x-wardensec-source on every key from
// the six sources of 3.10.5, every key required (a missing read blocks, it never falls back), strings held to patterns.
// The walker below checks values against the keywords the schema uses and refuses any other keyword, so a keyword it
// cannot check cannot slip in unchecked.
type Schema = Record<string, unknown>;
const SOURCES = ["output", "estate", "release", "derived", "fixed", "keeper"];
const KEYWORDS = new Set([
  "$schema",
  "$id",
  "title",
  "description",
  "type",
  "properties",
  "required",
  "additionalProperties",
  "patternProperties",
  "propertyNames",
  "pattern",
  "enum",
  "items",
  "minItems",
  "x-wardensec-source",
]);
const schema = (): Schema => JSON.parse(readFileSync(join(CHART, "values.schema.json"), "utf8")) as Schema;
const values = (): unknown => parseYaml(readFileSync(join(CHART, "values.yaml"), "utf8"));

function check(s: Schema, v: unknown, at: string, out: string[]): void {
  for (const k of Object.keys(s)) if (!KEYWORDS.has(k)) out.push(`${at}: unchecked keyword ${k}`);
  const t = s.type;
  const typeOk =
    t === "object"
      ? v !== null && typeof v === "object" && !Array.isArray(v)
      : t === "array"
        ? Array.isArray(v)
        : t === "string"
          ? typeof v === "string"
          : t === "boolean"
            ? typeof v === "boolean"
            : false;
  if (!typeOk) {
    out.push(`${at}: not ${String(t)}`);
    return;
  }
  if (typeof v === "string") {
    if (typeof s.pattern === "string" && !new RegExp(s.pattern, "u").test(v)) out.push(`${at}: pattern`);
    if (Array.isArray(s.enum) && !s.enum.includes(v)) out.push(`${at}: enum`);
  }
  if (Array.isArray(v)) {
    if (typeof s.minItems === "number" && v.length < s.minItems) out.push(`${at}: fewer than ${s.minItems}`);
    for (const [i, x] of v.entries()) check(s.items as Schema, x, `${at}[${i}]`, out);
  }
  if (t === "object") {
    const o = v as Record<string, unknown>;
    const props = (s.properties ?? {}) as Record<string, Schema>;
    const pats = Object.entries((s.patternProperties ?? {}) as Record<string, Schema>);
    for (const r of (s.required ?? []) as string[]) if (!(r in o)) out.push(`${at}.${r}: missing`);
    for (const [k, x] of Object.entries(o)) {
      const names = (s.propertyNames as Schema | undefined)?.pattern;
      if (typeof names === "string" && !new RegExp(names, "u").test(k)) out.push(`${at}.${k}: name`);
      if (props[k] !== undefined) check(props[k], x, `${at}.${k}`, out);
      else {
        const p = pats.find(([re]) => new RegExp(re, "u").test(k));
        if (p !== undefined) check(p[1], x, `${at}.${k}`, out);
        else if (s.additionalProperties === false) out.push(`${at}.${k}: not allowed`);
      }
    }
  }
}
const issues = (v: unknown): string[] => {
  const out: string[] = [];
  check(schema(), v, "values", out);
  return out;
};

/** Every node of the schema with its dotted path (pattern-keyed children as `*`). */
function nodes(s: Schema, at = ""): { at: string; s: Schema }[] {
  const out = [{ at, s }];
  for (const [k, c] of Object.entries((s.properties ?? {}) as Record<string, Schema>))
    out.push(...nodes(c, at === "" ? k : `${at}.${k}`));
  for (const c of Object.values((s.patternProperties ?? {}) as Record<string, Schema>))
    out.push(...nodes(c, `${at}.*`));
  if (s.items !== undefined) out.push(...nodes(s.items as Schema, `${at}[]`));
  return out;
}

describe("chart schema, complete (D-K2)", () => {
  it("is draft 2020-12 with additionalProperties false and every property required at every object", () => {
    const s = schema();
    expect(s.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
    for (const { at, s: n } of nodes(s).filter(({ s: n }) => n.type === "object")) {
      expect(n.additionalProperties, at).toBe(false);
      expect([...((n.required ?? []) as string[])].sort(), at).toEqual(Object.keys(n.properties ?? {}).sort());
    }
  });

  it("every key carries x-wardensec-source from the six sources, and every string is held to a pattern or enum", () => {
    for (const { at, s: n } of nodes(schema())) {
      if (at === "" || at.endsWith("[]") || at.endsWith(".*")) {
        if (n.type === "string") expect(typeof n.pattern === "string" || Array.isArray(n.enum), at).toBe(true);
        continue;
      }
      expect(SOURCES, at).toContain(n["x-wardensec-source"]);
      if (n.type === "string") expect(typeof n.pattern === "string" || Array.isArray(n.enum), at).toBe(true);
    }
  });

  it("values.yaml validates, and the checker refuses a missing key, an unknown key, a quote and an empty address list", () => {
    expect(issues(values())).toEqual([]);
    const v = () => structuredClone(values()) as Record<string, Record<string, unknown>>;
    const a = v();
    delete a.network?.vpceIps;
    expect(issues(a)).toContain("values.network.vpceIps: missing");
    const b = v();
    (b.network as Record<string, unknown>).extra = "x";
    expect(issues(b)).toContain("values.network.extra: not allowed");
    const c = v();
    (c.aws as Record<string, unknown>).region = 'us-east-1"';
    expect(issues(c)).toContain("values.aws.region: pattern");
    const d = v();
    (d.console as Record<string, unknown>).edgeSubnetCidrs = [];
    expect(issues(d)).toContain("values.console.edgeSubnetCidrs: fewer than 1");
    const e = v();
    (e.network as Record<string, unknown>).controlPlaneIps = ["192.0.2.10/24"];
    expect(issues(e)).toContain("values.network.controlPlaneIps[0]: pattern");
  });

  // The admission policies read admission.allowedImageRefsBySa whole; admission.shapes waits for.
  it("the templates name exactly the schema's keys, the reference map whole, less the shapes the guard reads later", () => {
    const used = new Set<string>();
    for (const f of readdirSync(TEMPLATES))
      for (const p of valuePaths(readFileSync(join(TEMPLATES, f), "utf8"))) used.add(p);
    const leaves = nodes(schema())
      .filter(({ at, s: n }) => at !== "" && !at.includes("*") && !at.endsWith("[]") && n.properties === undefined)
      .map(({ at }) => at);
    expect([...used].sort()).toEqual(
      [...leaves.filter((l) => !l.startsWith("admission.")), "admission.allowedImageRefsBySa"].sort(),
    );
    expect(leaves.filter((l) => l.startsWith("admission."))).toEqual([
      "admission.allowedImageRefsBySa.wardensec",
      "admission.allowedImageRefsBySa.wardensec-console",
      "admission.allowedImageRefsBySa.wardensec-egress",
      "admission.shapes",
    ]);
  });

  it("no schema key carries policy, the license, a notification target or the signer", () => {
    const bad = nodes(schema())
      .map(({ at }) => at)
      .filter((at) => at.split(/[.[\]*]+/).some((seg) => seg !== "" && FORBIDDEN.test(seg)));
    expect(bad).toEqual([]);
    expect(FORBIDDEN.test("wardensec")).toBe(false);
  });

  it("every list a NetworkPolicy peer is built from needs at least one entry (an empty peer list means everyone)", () => {
    const s = schema();
    const text = readFileSync(join(TEMPLATES, "networkpolicy.yaml"), "utf8");
    for (const m of text.matchAll(/range \$x := \.Values\.([A-Za-z0-9.]+[A-Za-z0-9])/g)) {
      const path = (m[1] as string).split(".");
      let n: Schema = s;
      for (const seg of path) n = (n.properties as Record<string, Schema>)[seg] as Schema;
      expect(n.minItems, m[1]).toBe(1);
    }
  });
});
