import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { detectionJson, detectionSources } from "../../tools/detection-manifest.js";
import { readDerived } from "../authority/kernel/kinds/release-adopt.js";
import { canonicalJson, type Json, parseTemplateStrict } from "./canon.js";
import { detectionBody } from "./derive/detection.js";
import {
  chartManifests,
  type DeclaredManifests,
  type DeriveInput,
  deriveRelease,
  INERT_KINDS,
  INERT_TYPES,
  readsOnly,
  wideningOf,
} from "./derive/index.js";
import { modelDocument } from "./derive/roles.js";
import { isTemplate, RELEASE_FILES_V2 } from "./files.js";

// The derivation. src/release/derive/ is the code the vendor build (tools/capabilities.ts, tools/detection-manifest.ts)
// and the gate both run. Over the released templates and the chart's reference render it gives the vendor's capability
// roles and detection.json, in the kernel's derived-manifest line form; a construct it does not model is `unmodelled:`;
// an added grant, a removed filter and a removed SCP statement each show in the delta.

const ROOT = new URL("../../", import.meta.url);
const read = (rel: string) => readFileSync(new URL(rel, ROOT));
const enc = (s: string) => new TextEncoder().encode(s);

// Every released template: the member template the organisation template embeds is a release file of its own now, so
// it is not added here beside the list.
const TEMPLATES = new Map<string, Uint8Array>(
  RELEASE_FILES_V2.filter(isTemplate)
    .filter((f) => existsSync(new URL(`infra/cloudformation/${f}`, ROOT)))
    .map((f) => [f, read(`infra/cloudformation/${f}`)]),
);
const MANIFESTS = chartManifests(fileURLToPath(new URL("charts/wardensec/", ROOT)));
const ORG = readdirSync(new URL("infra/org/", ROOT))
  .filter((f) => /^(scp|rcp)-[a-z0-9-]+\.json$/.test(f))
  .sort()
  .map((name) => ({ name, bytes: read(`infra/org/${name}`) }));
const DECLARED: DeclaredManifests = {
  capabilities: read("tools/__fixtures__/capabilities.golden.json"),
  capabilities_defend: read("tools/__fixtures__/capabilities.defend.golden.json"),
  detection: detectionJson(detectionSources(ROOT)),
};
const SHA = "a".repeat(64);
const input = (over: Partial<DeriveInput> = {}): DeriveInput => ({
  release_sha256: SHA,
  templates: TEMPLATES,
  manifests: MANIFESTS,
  declared: DECLARED,
  schema_writes: { authority: 1, config: 1, ledger: 1, state: 1 },
  orgPolicies: ORG,
  ...over,
});
const VENDOR = deriveRelease(input());

/** One template edited as JSON (the strict parser's output, re-serialised: JSON is YAML). */
function edit(file: string, change: (doc: Record<string, Record<string, Record<string, unknown>>>) => void) {
  const doc = parseTemplateStrict(TEMPLATES.get(file) as Uint8Array) as Record<
    string,
    Record<string, Record<string, unknown>>
  >;
  change(doc);
  return new Map([...TEMPLATES, [file, enc(canonicalJson(doc as unknown as Json))]]);
}

describe("D-G10 the derivation gives the vendor's manifests", () => {
  it("agrees with the release's own capabilities.json, capabilities-defend.json and detection.json", () => {
    expect(VENDOR.disagreements).toEqual([]);
    expect(VENDOR.derived.declared_agrees).toBe(true);
  });

  it("rebuilds detection.json byte for byte from the gate's inputs (templates by release name, the render)", () => {
    const tools = detectionSources(ROOT);
    const fromGate = detectionJson({
      // the member template is released, so the gate's inputs carry it like every other template.
      templates: [...TEMPLATES].map(([name, bytes]) => ({ name, bytes })),
      manifests: MANIFESTS,
      rules: tools.rules,
      scoreboard: tools.scoreboard,
      orgPolicies: ORG,
      // the WDC1 field table is taken as declared, like the rule modules.
      ...(tools.fields === undefined ? {} : { fields: tools.fields }),
      ...(tools.readiness === undefined ? {} : { readiness: tools.readiness }),
    });
    expect(fromGate.equals(DECLARED.detection)).toBe(true);
  });

  it("does not treat revised readiness coverage as a detection shrink", () => {
    const before = JSON.parse(Buffer.from(DECLARED.detection).toString());
    expect(before.readiness?.unread["Direct Connect"]).toBeDefined();
    const changed = { ...before, readiness: { rules: [], unread: {} } };
    const after = deriveRelease(input({ declared: { ...DECLARED, detection: enc(JSON.stringify(changed)) } }));
    expect(after.disagreements).toEqual([]);
    expect(after.derived.detection).toEqual(VENDOR.derived.detection);
    expect(wideningOf(VENDOR.derived, after.derived)).toEqual({ added: [], removed: [] });
  });

  it("is the kernel's derived-manifest form, within its limits, named by its bytes", () => {
    const back = readDerived(new Uint8Array(VENDOR.bytes));
    expect(back).not.toBeNull();
    expect(back?.capabilities).toEqual(VENDOR.derived.capabilities);
    expect(VENDOR.derived.capabilities.length).toBeLessThanOrEqual(4096);
    expect(VENDOR.derived.detection.length).toBeLessThanOrEqual(4096);
    expect(VENDOR.bytes.length).toBeLessThan(1_048_576);
    expect(deriveRelease(input()).sha256).toBe(VENDOR.sha256);
  });

  it("models every construct the released templates and the chart use: no unmodelled line", () => {
    expect(VENDOR.derived.capabilities.filter((l) => l.startsWith("unmodelled:"))).toEqual([]);
    // The inert lists are sorted and hold no modelled type.
    expect([...INERT_TYPES]).toEqual([...INERT_TYPES].sort());
    expect([...INERT_KINDS]).toEqual([...INERT_KINDS].sort());
  });

  it("holds every template detector, admission policy, statement, rule and scenario as a detection line", () => {
    const body = detectionBody(detectionSources(ROOT));
    const det = VENDOR.derived.detection;
    expect(det.filter((l) => l.startsWith("detector admission "))).toHaveLength(body.admission.length);
    expect(det.filter((l) => l.startsWith("statement "))).toHaveLength(body.org_policies.length);
    // `rule field …` lines hold the WDC1 field table beside the rule modules' `rule V-…` lines.
    expect(det.filter((l) => l.startsWith("rule V-"))).toHaveLength(body.rules.length);
    expect(det.filter((l) => l.startsWith("rule field "))).toHaveLength(body.fields?.length ?? 0);
    expect(body.fields?.length ?? 0).toBeGreaterThan(500);
    expect(det.filter((l) => l.startsWith("scenario "))).toHaveLength(body.scoreboard.length);
    expect(body.admission.length).toBeGreaterThanOrEqual(2);
  });

  it("classes actions: a read verb reads, a wildcard or any other verb writes", () => {
    expect(readsOnly("s3:GetObject")).toBe(true);
    expect(readsOnly("s3:Get*")).toBe(true);
    expect(readsOnly("ec2:DescribeInstances")).toBe(true);
    expect(readsOnly("s3:*")).toBe(false);
    expect(readsOnly("*")).toBe(false);
    expect(readsOnly("kms:Decrypt")).toBe(false);
    expect(readsOnly("iam:PassRole")).toBe(false);
  });
});

describe("D-G10 deltas", () => {
  const hub = "wardensec-hub.yaml";
  const roleId = (() => {
    const doc = parseTemplateStrict(TEMPLATES.get(hub) as Uint8Array) as {
      Resources: Record<string, { Type: string; Properties: { Policies?: unknown[] } }>;
    };
    const [id] =
      Object.entries(doc.Resources).find(
        ([, r]) => r.Type === "AWS::IAM::Role" && (r.Properties.Policies ?? []).length > 0,
      ) ?? [];
    return id as string;
  })();

  it("an added grant shows as a new write, and widens", () => {
    const templates = edit(hub, (doc) => {
      const role = doc.Resources?.[roleId] as {
        Properties: { Policies: { PolicyDocument: { Statement: unknown[] } }[] };
      };
      role.Properties.Policies[0]?.PolicyDocument.Statement.push({
        Effect: "Allow",
        Action: "iam:CreateUser",
        Resource: "*",
      });
    });
    const after = deriveRelease(input({ templates }));
    const w = wideningOf(VENDOR.derived, after.derived);
    expect(w.added.some((l) => /^write aws-role \S+ iam:CreateUser$/.test(l))).toBe(true);
    expect(w.added.some((l) => /^write aws-role \S+ policy [0-9a-f]{64}$/.test(l))).toBe(true);
    // The release still declares the old roles: the gate says so.
    expect(after.derived.declared_agrees).toBe(false);
    expect(after.disagreements.some((d) => d.startsWith("capabilities.json read.aws_roles: declared "))).toBe(true);
  });

  it("a removed metric filter shows as a removed detector", () => {
    let removed = "";
    const templates = edit(hub, (doc) => {
      const [id] = Object.entries(doc.Resources ?? {}).find(([, r]) => r.Type === "AWS::Logs::MetricFilter") ?? [];
      removed = id as string;
      delete doc.Resources?.[removed];
    });
    const after = deriveRelease(input({ templates }));
    const w = wideningOf(VENDOR.derived, after.derived);
    expect(w.removed).toHaveLength(1);
    expect(w.removed[0]).toMatch(new RegExp(`^detector ${hub} ${removed} AWS::Logs::MetricFilter [0-9a-f]{64}$`));
    expect(after.disagreements.some((d) => d.startsWith("detection.json templates: declared "))).toBe(true);
  });

  it("a removed SCP statement shows as a removed statement line", () => {
    const scp = ORG.find((p) => p.name.startsWith("scp-")) as { name: string; bytes: Buffer };
    const doc = JSON.parse(scp.bytes.toString("utf8")) as { Statement: { Sid: string }[] };
    const gone = doc.Statement.pop() as { Sid: string };
    const orgPolicies = ORG.map((p) => (p === scp ? { name: p.name, bytes: Buffer.from(JSON.stringify(doc)) } : p));
    const after = deriveRelease(input({ orgPolicies }));
    const w = wideningOf(VENDOR.derived, after.derived);
    expect(w.removed).toEqual([expect.stringMatching(new RegExp(`^statement ${scp.name} ${gone.Sid} [0-9a-f]{64}$`))]);
  });

  it("holds a subscription endpoint outside the account as an egress line (D-G10 fix)", () => {
    const subscription = edit(hub, (doc) => {
      (doc.Resources as Record<string, unknown>).Leak = {
        Type: "AWS::SNS::Subscription",
        Properties: {
          TopicArn: "arn:aws:sns:us-east-1:111122223333:wardensec-pager",
          Protocol: "https",
          Endpoint: "https://collector.invalid/x",
        },
      };
    });
    const w1 = wideningOf(VENDOR.derived, deriveRelease(input({ templates: subscription })).derived);
    expect(w1.added).toEqual([
      expect.stringMatching(/^egress aws-held AWS::SNS::Subscription wardensec-hub\.yaml\/Leak [0-9a-f]{64}$/),
    ]);
  });

  const fnId = (() => {
    const doc = parseTemplateStrict(TEMPLATES.get(hub) as Uint8Array) as {
      Resources: Record<string, { Type: string }>;
    };
    return Object.entries(doc.Resources).find(([, r]) => r.Type === "AWS::Lambda::Function")?.[0] as string;
  })();
  const fn = (change: (p: Record<string, unknown>) => void) =>
    edit(hub, (doc) => {
      const r = doc.Resources?.[fnId] as { Properties: Record<string, unknown> } | undefined;
      if (r === undefined) throw new Error("no function in the hub template");
      change(r.Properties);
    });
  it("holds a function's layers", () => {
    const layered = fn((p) => {
      p.Layers = ["arn:aws:lambda:us-east-1:999988887777:layer:x:1"];
    });
    expect(wideningOf(VENDOR.derived, deriveRelease(input({ templates: layered })).derived).added).toEqual([
      expect.stringMatching(
        new RegExp(`^write aws-held AWS::Lambda::Function wardensec-hub\\.yaml/${fnId} [0-9a-f]{64}$`),
      ),
    ]);
  });

  it("holds a function's VPC configuration", () => {
    const unVpc = fn((p) => {
      p.VpcConfig = { SubnetIds: ["subnet-0123456789abcdef0"], SecurityGroupIds: ["sg-0123456789abcdef0"] };
    });
    expect(wideningOf(VENDOR.derived, deriveRelease(input({ templates: unVpc })).derived).added).toHaveLength(1);
  });

  it("allows a new build without widening the function's authority", () => {
    // What moves every release (the code's key) is not held: a new release of the same function does not widen.
    const recoded = fn((p) => {
      p.Code = { S3Bucket: "b", S3Key: "releases/other/x.zip" };
      p.Description = "another build";
    });
    expect(wideningOf(VENDOR.derived, deriveRelease(input({ templates: recoded })).derived).added).toEqual([]);
  });

  it("keeps the IRSA role's whole ARN: a same-named role in another account is a new write (D-G10 fix)", () => {
    const sa = (account: string) => ({
      name: "extra-sa.yaml",
      bytes: enc(
        `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: extra\n  namespace: wardensec\n  annotations:\n    eks.amazonaws.com/role-arn: arn:aws:iam::${account}:role/wardensec-reader\n`,
      ),
    });
    const ours = deriveRelease(input({ manifests: [...MANIFESTS, sa("111122223333")] }));
    const theirs = deriveRelease(input({ manifests: [...MANIFESTS, sa("999988887777")] }));
    const w = wideningOf(ours.derived, theirs.derived);
    expect(w.added).toEqual([expect.stringContaining("aws-role arn:aws:iam::999988887777:role/wardensec-reader")]);
  });

  it("counts either literal conditional action and keeps an unknown branch unmodelled", () => {
    const make = (branch: unknown) =>
      modelDocument({
        Statement: [
          {
            Effect: "Allow",
            Action: ["logs:GetLogEvents", { "Fn::If": ["IsEcs", "ecs:ListTasks", branch] }],
            Resource: "*",
          },
        ],
      });
    expect(make({ Ref: "AWS::NoValue" })).toMatchObject({
      statements: [{ Action: ["logs:GetLogEvents", "ecs:ListTasks"] }],
    });
    expect(make("kms:EnableKey")).toMatchObject({
      statements: [{ Action: ["logs:GetLogEvents", "ecs:ListTasks", "kms:EnableKey"] }],
    });
    expect(make({ Ref: "UnverifiedAction" })).toEqual({ unmodelled: "action" });
  });

  it("models conditional inline Policies entries on a role and flags an unmodelled branch", () => {
    expect(VENDOR.derived.capabilities).toContain("read aws-role wardensec-hub.yaml/ConsoleRole scheduler:GetSchedule");
    const bad = edit(hub, (doc) => {
      const role = doc.Resources?.ConsoleRole as { Properties: { Policies: unknown[] } };
      role.Properties.Policies.push({ "Fn::If": ["IsEcs", { PolicyName: "Bad" }, { Ref: "AWS::NoValue" }] });
    });
    const w = wideningOf(VENDOR.derived, deriveRelease(input({ templates: bad })).derived);
    expect(w.added.some((l) => l.startsWith("unmodelled: aws wardensec-hub.yaml/ConsoleRole document "))).toBe(true);
  });

  const unmodelledAws = [
    [
      "IAM group",
      edit(hub, (doc) => {
        (doc.Resources as Record<string, unknown>).Extra = { Type: "AWS::IAM::Group", Properties: {} };
      }),
    ],
    [
      "NotAction statement",
      edit(hub, (doc) => {
        const role = doc.Resources?.[roleId] as {
          Properties: { Policies: { PolicyDocument: { Statement: unknown[] } }[] };
        };
        role.Properties.Policies[0]?.PolicyDocument.Statement.push({
          Effect: "Allow",
          NotAction: "iam:*",
          Resource: "*",
        });
      }),
    ],
    [
      "conditional statement",
      edit(hub, (doc) => {
        const role = doc.Resources?.[roleId] as {
          Properties: { Policies: { PolicyDocument: { Statement: unknown[] } }[] };
        };
        role.Properties.Policies[0]?.PolicyDocument.Statement.push({ "Fn::If": ["X", { Effect: "Allow" }, {}] });
      }),
    ],
  ] as const;
  it.each(unmodelledAws)("marks an unmodelled %s as wider authority", (_, templates) => {
    const w = wideningOf(VENDOR.derived, deriveRelease(input({ templates })).derived);
    expect(w.added.filter((l) => l.startsWith("unmodelled: aws wardensec-hub.yaml/"))).toHaveLength(1);
  });

  it("marks an unmodelled Kubernetes webhook as wider authority", () => {
    const webhook = {
      name: "templates/extra.yaml",
      bytes: enc("kind: MutatingWebhookConfiguration\nmetadata: {name: x}\n"),
    };
    const k8s = deriveRelease(input({ manifests: [...MANIFESTS, webhook] }));
    expect(wideningOf(VENDOR.derived, k8s.derived).added).toEqual([
      expect.stringMatching(/^unmodelled: k8s templates\/extra.yaml MutatingWebhookConfiguration\/-\/x [0-9a-f]{64}$/),
    ]);
  });

  it("a wider Kubernetes rule in the render shows as a new write", () => {
    const rbac = MANIFESTS.find((m) => m.name === "templates/rbac.yaml") as { name: string; bytes: Uint8Array };
    const extra =
      '\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: wider}\nrules:\n- apiGroups: [""]\n  resources: [secrets]\n  verbs: [get, update]\n';
    const manifests = MANIFESTS.map((m) =>
      m === rbac ? { name: m.name, bytes: enc(`${Buffer.from(m.bytes).toString("utf8")}${extra}`) } : m,
    );
    const w = wideningOf(VENDOR.derived, deriveRelease(input({ manifests })).derived);
    expect(w.added).toEqual(["write k8s ClusterRole/-/wider core secrets get,update"]);
  });

  it("a declared manifest that does not parse is a disagreement", () => {
    const bad = deriveRelease(input({ declared: { ...DECLARED, detection: enc("{") } }));
    expect(bad.disagreements).toEqual(["detection.json: not a detection manifest"]);
    expect(bad.derived.declared_agrees).toBe(false);
  });
});
