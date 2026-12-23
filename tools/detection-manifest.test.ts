import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { canonicalJson, type Json } from "../src/release/canon.js";
import { isTemplate, RELEASE_FILES_V2 } from "../src/release/files.js";
import { HAND_SCAN } from "../src/replay/hand-scan.js";
import { replay } from "../src/replay/scenario.js";
import { STOLEN_KEY } from "../src/replay/stolen-key.js";
import { FIELD_TABLE, FIELDS_SHA256, ruleFieldsJson } from "../src/rules/custom/fields.js";
import { fieldLines } from "../src/rules/custom/upgrade.js";
import { RULES } from "../src/rules/index.js";
import { parseTemplate } from "./cfn.js";
import { DETECTOR_TYPES, detectionJson, detectionSources } from "./detection-manifest.js";

// Every alarm, filter, rule and admission rule in the templates and manifests is in
// detection.json with its pattern hash, and nothing else is; every rule id with its module's hash; the replay
// scoreboard; and each organisation-policy statement's hash. The expectations here are enumerated by a different parser
// (tools/cfn.ts, the yaml package) from the one the generator uses (the strict canonical subset).

const ROOT = new URL("../", import.meta.url);
const sha = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");
const hashJson = (v: unknown) => sha(canonicalJson(v as Json));

type Doc = {
  v: number;
  templates: { template: string; logical_id: string; type: string; sha256: string; pattern_sha256?: string }[];
  admission: { source: string; kind: string; name: string; sha256: string }[];
  rules: { id: string; module: string; sha256: string }[];
  scoreboard: string[];
  org_policies: { policy: string; sid: string; sha256: string }[];
  fields_sha256: string;
  fields: string[];
};

const sources = detectionSources(ROOT);
const doc = JSON.parse(detectionJson(sources).toString("utf8")) as Doc;

describe("detection.json", () => {
  it("holds every detector of the released templates with its pattern hash, and nothing else", () => {
    const want: string[] = [];
    for (const f of RELEASE_FILES_V2.filter(isTemplate)) {
      const url = new URL(`infra/cloudformation/${f}`, ROOT);
      if (!existsSync(url)) continue;
      const t = parseTemplate(readFileSync(url, "utf8")) as {
        Resources: Record<string, { Type: string; Properties?: Record<string, unknown> }>;
      };
      for (const [id, r] of Object.entries(t.Resources)) {
        if (!(DETECTOR_TYPES as readonly string[]).includes(r.Type)) continue;
        const pattern =
          r.Type === "AWS::Logs::MetricFilter"
            ? r.Properties?.FilterPattern
            : r.Type === "AWS::Events::Rule"
              ? r.Properties?.EventPattern
              : undefined;
        want.push(`${f} ${id} ${r.Type} ${pattern === undefined ? "-" : hashJson(pattern)}`);
      }
    }
    const got = doc.templates.map((d) => `${d.template} ${d.logical_id} ${d.type} ${d.pattern_sha256 ?? "-"}`);
    expect(got).toEqual(want.sort());
    expect(got.some((g) => g.includes("AWS::Logs::MetricFilter"))).toBe(true);
    expect(got.some((g) => g.includes("AWS::CloudWatch::Alarm"))).toBe(true);
    // A scheduled rule has no pattern and is held by its properties alone (the notary's drain).
    expect(got).toContain("wardensec-hub.yaml NotaryDrainRule AWS::Events::Rule -");
    for (const d of doc.templates) expect(d.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("holds every admission policy and binding of the chart's reference render, and nothing else", () => {
    // The source is the chart rendered with its own values.yaml, the render the gate
    // derives from. Enumerated here from the renderer's own output files by the yaml package.
    const chart = readChart(fileURLToPath(new URL("charts/wardensec/", ROOT)));
    const want: string[] = [];
    const sources: string[] = [];
    for (const [file, out] of renderChart(chart, chartValues(chart)).files) {
      for (const d of parseAllDocuments(out)) {
        const o = d.toJS() as { kind?: string; metadata?: { name?: string }; spec?: unknown } | null;
        if (o?.kind === "ValidatingAdmissionPolicy" || o?.kind === "ValidatingAdmissionPolicyBinding") {
          want.push(`${o.kind} ${o.metadata?.name} ${hashJson(o.spec)}`);
          sources.push(`templates/${file}`);
        }
      }
    }
    expect(want.length).toBeGreaterThanOrEqual(2);
    expect(doc.admission.map((a) => `${a.kind} ${a.name} ${a.sha256}`).sort()).toEqual(want.sort());
    expect([...new Set(doc.admission.map((a) => a.source))].sort()).toEqual([...new Set(sources)].sort());
  });

  it("holds every rule id with its module's hash", () => {
    expect(doc.rules.map((r) => r.id).sort()).toEqual(RULES.map((r) => r.id).sort());
    for (const r of doc.rules) {
      expect(r.module).toMatch(new RegExp(`^src/rules/[a-z-]+/${r.id}\\.ts$`));
      expect(r.sha256).toBe(sha(readFileSync(new URL(r.module, ROOT))));
    }
  });

  it("holds the replay scoreboard: the steps each scenario catches", () => {
    const want = [STOLEN_KEY, HAND_SCAN].flatMap((s) =>
      replay(s)
        .steps.filter((x) => x.detected && !("gap" in x.expected) && !("silent" in x.expected))
        .map((x) => `${s.id}/${x.id}`),
    );
    expect(want.length).toBeGreaterThan(5);
    expect(doc.scoreboard).toEqual(want.sort());
  });

  it("holds each organization-policy statement's hash", () => {
    const want: string[] = [];
    for (const f of readdirSync(new URL("infra/org/", ROOT))
      .filter((x) => /^(scp|rcp)-.*\.json$/.test(x))
      .sort()) {
      const p = JSON.parse(readFileSync(new URL(`infra/org/${f}`, ROOT), "utf8")) as { Statement: { Sid: string }[] };
      for (const s of p.Statement) want.push(`${f} ${s.Sid} ${hashJson(s)}`);
    }
    expect(want.length).toBeGreaterThanOrEqual(9);
    expect(doc.org_policies.map((o) => `${o.policy} ${o.sid} ${o.sha256}`).sort()).toEqual(want.sort());
  });

  it("carries fields_sha256, the hash of this release's rule-fields.json, and a line per field and enum value", () => {
    expect(doc.fields_sha256).toBe(FIELDS_SHA256);
    expect(sha(ruleFieldsJson(FIELD_TABLE))).toBe(doc.fields_sha256);
    expect(doc.fields).toEqual(fieldLines(FIELD_TABLE));
    expect(doc.fields).toContain("s3.bucket Versioning.Status enum one plain");
    expect(doc.fields).toContain("s3.bucket Versioning.Status = Enabled");
    expect(doc.fields.some((l) => l.startsWith("event call enum one plain"))).toBe(true);
  });

  it("is deterministic, and changes when a filter pattern changes", () => {
    expect(detectionJson(sources).equals(detectionJson(detectionSources(ROOT)))).toBe(true);
    const hub = sources.templates.find((t) => t.name === "wardensec-hub.yaml");
    if (hub === undefined) throw new Error("wardensec-hub.yaml is a released template");
    const text = hub.bytes.toString("utf8");
    const m = /FilterPattern: (.+)\n/.exec(text);
    expect(m).not.toBeNull();
    const altered = text.replace(m?.[0] as string, "FilterPattern: '{ $.eventName = \"Other\" }'\n");
    const changed = {
      ...sources,
      templates: sources.templates.map((t) => (t === hub ? { ...t, bytes: Buffer.from(altered) } : t)),
    };
    expect(detectionJson(changed).equals(detectionJson(sources))).toBe(false);
  });
});

it("dates the replay and scores each live rule on the event clock", () => {
  const source = detectionSources(ROOT, 1798761600);
  const replay = JSON.parse(detectionJson(source).toString()).replay;
  expect(replay.date).toBe("2027-01-01");
  expect(replay.basis).toBe("simulated event time");
  expect(replay.live).toEqual(
    Array.from({ length: 13 }, (_, i) => ({
      id: `LR-${String(i + 1).padStart(2, "0")}`,
      score: 1,
      outcome: "detected",
      first_hit_ms: ({ 4: 2000, 9: 5000, 10: 9000 } as Record<number, number>)[i + 1] ?? 0,
    })),
  );
  expect(replay.scenarios).toHaveLength(2);
  for (const s of replay.scenarios) {
    expect(s.outcome).toBe("passed");
    expect(s.detected).toBe(s.expected);
    expect(s.span_ms).toBeGreaterThanOrEqual(0);
  }
});

describe("scheduled Watch readiness", () => {
  const table = JSON.parse(ruleFieldsJson(FIELD_TABLE).toString());
  const coverage = JSON.parse(detectionJson(sources).toString()).readiness;
  it("keeps readiness outside the customer field table and detection field lines", () => {
    expect(table).not.toHaveProperty("readiness");
    expect(doc.fields.filter((l) => l.startsWith("readiness "))).toEqual([]);
    expect(doc.fields_sha256).toBe(sha(ruleFieldsJson({ v: 1, kinds: FIELD_TABLE.kinds, event: FIELD_TABLE.event })));
  });
  it("names every scheduled input field and the read that supplies it", () => {
    expect(coverage?.rules).toEqual([
      expect.objectContaining({
        id: "pq-listener",
        source: "elasticloadbalancing:DescribeListeners",
        field: "SslPolicy",
      }),
      expect.objectContaining({ id: "pq-certificate", source: "acm:DescribeCertificate", field: "KeyAlgorithm" }),
      expect.objectContaining({ id: "pq-key", source: "kms:DescribeKey", field: "KeySpec" }),
      { id: "pq-rest", source: "apigateway:GetRestApis", field: "securityPolicy", path: "securityPolicy" },
      { id: "pq-http", source: "apigateway:GetApis", field: "ProtocolType", path: "apiType" },
      { id: "pq-bucket", source: "s3:GetBucketPolicy", field: "Condition", path: "Policy.Statement[].Condition[].key" },
      { id: "pq-launch", source: "ec2:DescribeKeyPairs", field: "KeyType", path: "KeyPairType" },
      {
        id: "pq-domain",
        source: "apigateway:GetDomainNames",
        field: "securityPolicy",
        path: "customDomains[].securityPolicy",
      },
      {
        id: "pq-cloudfront-viewer",
        source: "cloudfront:GetDistribution",
        profile: "full",
        field: "MinimumProtocolVersion",
        path: "ViewerCertificate.MinimumProtocolVersion",
      },
      {
        id: "pq-cloudfront-origin",
        source: "cloudfront:GetDistribution",
        profile: "full",
        field: "OriginSslProtocols",
        path: "Origins.Items[].CustomOriginConfig.OriginSslProtocols",
      },
    ]);
  });
  it("names the surfaces scheduled Watch does not read and why", () => {
    expect(coverage?.unread).toMatchObject({
      "Direct Connect": expect.stringContaining("directconnect:DescribeConnections"),
      "AWS Transfer Family": expect.stringContaining("transfer:ListServers"),
      "S3 key exchange": expect.stringContaining("does not show"),
      "Host keys": expect.stringContaining("does not read which keys a host still accepts"),
      "IAM server certificate algorithms": expect.stringContaining("not read in scheduled runs"),
    });
    expect(coverage?.unread).not.toHaveProperty("CloudFront");
    expect(coverage?.unread).not.toHaveProperty("API Gateway domains");
    expect(coverage?.unread).not.toHaveProperty("Certificate algorithms");
    expect(coverage?.unread).not.toHaveProperty("EC2 key types");
  });
});
