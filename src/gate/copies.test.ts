import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FileLine } from "../release/files.js";
import { type CopyStore, copyForPlan, copyKey, lambdaCode, templateUrl } from "./apply/copies.js";
import { GATE_RESOURCE_TYPES, shapeOf, ssmValueRefusals, templateShape } from "./apply/shape.js";

// The gate's copies: one GetObject of the content-addressed key, hashed and required equal to the release's `file`
// line; then the same bytes written once to the gate's own prefix, `gate/<plan first 16 hex>/<file>`, with IfNoneMatch
// and ChecksumSHA256, and the version id taken from that put alone, never from a second read. A stocked object with
// SSE-C or a non-STANDARD storage class is GATE_OBJECT_ENCRYPTED. The template allowlist (step 3): any resource type
// outside GATE_RESOURCE_TYPES, any `{{resolve:` dynamic reference and any SSM-typed parameter (or value) outside
// `/aws/service/` is GATE_TEMPLATE_SHAPE.

const PLAN = "0123456789abcdef".repeat(4);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const BYTES = Buffer.from("AWSTemplateFormatVersion: '2010-09-09'\n");
const LINE: FileLine = { name: "wardensec-hub.yaml", sha256: sha(BYTES), bytes: BYTES.length };

type Call = { op: "get" | "put"; key: string; checksum?: string };
function store(over: Partial<CopyStore> = {}, objects = new Map([[`sha256/${LINE.sha256}`, BYTES]])) {
  const calls: Call[] = [];
  const s: CopyStore = {
    get(key) {
      calls.push({ op: "get", key });
      const bytes = objects.get(key);
      return Promise.resolve(bytes === undefined ? null : { bytes, sseCustomerAlgorithm: null, storageClass: null });
    },
    putOnce(key, _bytes, checksum) {
      calls.push({ op: "put", key, checksum });
      return Promise.resolve({ status: "put", versionId: "v-own-put" });
    },
    ...over,
  };
  return { s, calls };
}

describe("D-G11 the install service's copies", () => {
  it("reads once, hashes, puts once to its own prefix, and takes the version from its own put", async () => {
    const { s, calls } = store();
    const r = await copyForPlan(s, PLAN, LINE);
    expect(r).toEqual({
      ok: true,
      copy: { key: "gate/0123456789abcdef/wardensec-hub.yaml", version_id: "v-own-put", sha256: LINE.sha256 },
      bytes: BYTES,
    });
    expect(calls).toEqual([
      { op: "get", key: `sha256/${LINE.sha256}` },
      {
        op: "put",
        key: "gate/0123456789abcdef/wardensec-hub.yaml",
        checksum: createHash("sha256").update(BYTES).digest("base64"),
      },
    ]);
  });

  it("refuses bytes that do not hash to the file line, and puts nothing", async () => {
    const other = Buffer.from("something else");
    const { s, calls } = store({}, new Map([[`sha256/${LINE.sha256}`, other]]));
    expect(await copyForPlan(s, PLAN, LINE)).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
    expect(calls.filter((c) => c.op === "put")).toEqual([]);
  });

  it("refuses an object that is not loaded", async () => {
    const { s } = store({}, new Map());
    expect(await copyForPlan(s, PLAN, LINE)).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
  });

  it("refuses SSE-C and non-STANDARD storage classes", async () => {
    for (const meta of [
      { sseCustomerAlgorithm: "AES256", storageClass: null },
      { sseCustomerAlgorithm: null, storageClass: "GLACIER" },
    ]) {
      const { s, calls } = store({ get: async () => ({ bytes: BYTES, ...meta }) });
      expect(await copyForPlan(s, PLAN, LINE)).toMatchObject({ ok: false, code: "GATE_OBJECT_ENCRYPTED" });
      expect(calls).toEqual([]);
    }
    const { s } = store({ get: async () => ({ bytes: BYTES, sseCustomerAlgorithm: null, storageClass: "STANDARD" }) });
    expect((await copyForPlan(s, PLAN, LINE)).ok).toBe(true);
  });

  it("never takes a version from a second read: an existing copy or a put with no version refuses", async () => {
    const exists = store({ putOnce: async () => ({ status: "exists" }) });
    expect(await copyForPlan(exists.s, PLAN, LINE)).toMatchObject({ ok: false, code: "GATE_PLAN_STALE" });
    expect(exists.calls.filter((c) => c.op === "get")).toHaveLength(1);
    const unversioned = store({ putOnce: async () => ({ status: "put", versionId: "" }) });
    expect(await copyForPlan(unversioned.s, PLAN, LINE)).toMatchObject({ ok: false, code: "GATE_CHANGE_SET_FAILED" });
  });

  it("round-trips opaque S3 versions in TemplateURL and Lambda Code", async () => {
    for (const versionId of ["a+/=&%#?", "é".repeat(512)]) {
      const { s } = store({ putOnce: async () => ({ status: "put", versionId }) });
      const r = await copyForPlan(s, PLAN, LINE);
      expect(r.ok).toBe(true);
      if (!r.ok) throw new Error(r.detail);
      const url = new URL(templateUrl("b-1", "eu-west-1", r.copy));
      expect([...url.searchParams]).toEqual([["versionId", versionId]]);
      expect(lambdaCode("b-1", r.copy).S3ObjectVersion).toBe(versionId);
    }
    for (const versionId of ["null", "", "a\nb", "é".repeat(513)]) {
      const { s } = store({ putOnce: async () => ({ status: "put", versionId }) });
      expect(await copyForPlan(s, PLAN, LINE)).toMatchObject({ ok: false, code: "GATE_CHANGE_SET_FAILED" });
    }
  });

  it("refuses a plan hash or file name it would not write a key for", async () => {
    const { s, calls } = store();
    expect(await copyForPlan(s, "nothex", LINE)).toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
    expect(await copyForPlan(s, PLAN, { ...LINE, name: "../escape.yaml" })).toMatchObject({ ok: false });
    expect(calls).toEqual([]);
    expect(() => copyKey(PLAN, "a/b.yaml")).toThrow();
  });

  it("names the copy in TemplateURL and Lambda Code by the version its own put returned", () => {
    const copy = { key: "gate/0123456789abcdef/wardensec-hub.yaml", version_id: "v-1", sha256: LINE.sha256 };
    expect(templateUrl("wd-release-111122223333", "eu-west-1", copy)).toBe(
      "https://wd-release-111122223333.s3.eu-west-1.amazonaws.com/gate/0123456789abcdef/wardensec-hub.yaml?versionId=v-1",
    );
    expect(templateUrl("b-1", "cn-north-1", copy)).toBe(
      "https://b-1.s3.cn-north-1.amazonaws.com.cn/gate/0123456789abcdef/wardensec-hub.yaml?versionId=v-1",
    );
    expect(lambdaCode("b-1", copy)).toEqual({
      S3Bucket: "b-1",
      S3Key: "gate/0123456789abcdef/wardensec-hub.yaml",
      S3ObjectVersion: "v-1",
    });
  });
});

describe("D-G11 the template allowlist", () => {
  const t = (body: string) => Buffer.from(`AWSTemplateFormatVersion: "2010-09-09"\n${body}`);
  const ok = "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n";

  it("passes a template of allowed types", () => {
    expect(templateShape(t(ok))).toEqual([]);
  });

  it("refuses a type outside GATE_RESOURCE_TYPES, closed rather than open", () => {
    for (const type of [
      "AWS::CloudFormation::TypeActivation",
      "AWS::CloudFormation::HookVersion",
      "AWS::CloudFormation::LambdaHook",
      "AWS::Organizations::Policy",
      "AWS::Lambda::LayerVersion",
    ]) {
      const v = templateShape(t(`Resources:\n  X:\n    Type: ${type}\n`));
      expect(v).toEqual([
        { code: "GATE_TEMPLATE_SHAPE", detail: `X is ${type}, a type outside the install service's allowlist` },
      ]);
    }
  });

  it("the allowlist holds no custom, hook, activation, macro, module or nested-stack type", () => {
    for (const type of GATE_RESOURCE_TYPES) {
      expect(type).toMatch(/^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$/);
      expect(type).not.toMatch(/^AWS::CloudFormation::(Stack|Macro|CustomResource|TypeActivation|Hook.*|.*Hook)$/);
    }
    expect([...GATE_RESOURCE_TYPES]).toEqual([...GATE_RESOURCE_TYPES].sort());
  });

  it("refuses a {{resolve: dynamic reference anywhere, including one an intrinsic assembles", () => {
    const cases = [
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: '{{resolve:ssm:/x}}'\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Sub '{{resolve:secretsmanager:s}}'\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Join ['', ['{{', 'resolve:ssm:/x}}']]\n",
      "Outputs:\n  O:\n    Value: '{{resolve:ssm-secure:/x}}'\nResources:\n  Q:\n    Type: AWS::SQS::Queue\n",
      // Assembled with a delimiter, from a finer split, by Fn::Sub substitution, or around a non-literal
      // piece the gate cannot read.
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Join [':', ['{{resolve', 'ssm', '/x}}']]\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Join ['', ['{{reso', 'lve:ssm:/x}}']]\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Sub ['{{\u0024{A}:ssm:/x}}', {A: resolve}]\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Join ['', ['{{', !ImportValue x, ':ssm:/x}}']]\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Join ['', !Split ['|', '{|{reso|lve:s|sm:/x}}']]\n",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Join ['', ['{', !Join ['', ['{reso', 'lve:ssm:/x}}']]]]\n",
    ];
    for (const body of cases) {
      const v = templateShape(t(body));
      expect(v).toContainEqual({
        code: "GATE_TEMPLATE_SHAPE",
        detail: "the template has a {{resolve: dynamic reference",
      });
    }
  });

  it("passes intrinsics that assemble ordinary text around non-literal pieces", () => {
    const body =
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n" +
      "      QueueName: !Join ['-', [!Ref AWS::StackName, '{x}', !Sub 'arn:\u0024{AWS::Partition}:s3:::\u0024{B}/*']]\n" +
      '      Tags: [{Key: k, Value: !Sub [\'{"a": "\u0024{V}"}\', {V: !Ref AWS::Region}]}]\n';
    expect(templateShape(t(body))).toEqual([]);
  });

  it("refuses an SSM-typed parameter outside /aws/service/, and passes a public path", () => {
    const ssm = (d: string) => t(`Parameters:\n  P:\n    Type: AWS::SSM::Parameter::Value<String>\n${d}${ok}`);
    expect(templateShape(ssm("    Default: /team/value\n"))).toEqual([
      { code: "GATE_TEMPLATE_SHAPE", detail: "P is an SSM-typed parameter outside /aws/service/" },
    ]);
    expect(templateShape(ssm(""))).toHaveLength(1);
    expect(templateShape(ssm("    Default: /aws/service/eks/optimized-ami/1.33/x\n"))).toEqual([]);
  });

  it("refuses an SSM-typed parameter whose planned value leaves /aws/service/", () => {
    const tpl = {
      Parameters: {
        P: { Type: "AWS::SSM::Parameter::Value<String>", Default: "/aws/service/x" },
        Q: { Type: "String" },
      },
      Resources: { Q: { Type: "AWS::SQS::Queue" } },
    };
    expect(
      ssmValueRefusals(tpl, [
        { name: "P", value: "/aws/service/y" },
        { name: "Q", value: "/x" },
      ]),
    ).toEqual([]);
    expect(ssmValueRefusals(tpl, [{ name: "P", value: "/team/secret" }])).toEqual([
      { code: "GATE_TEMPLATE_SHAPE", detail: "P is an SSM-typed parameter given a value outside /aws/service/" },
    ]);
    expect(shapeOf(tpl)).toEqual([]);
  });
});
