import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { GATE_RESOURCE_TYPES } from "../src/gate/apply/shape.js";
import { parseTemplateStrict } from "../src/release/canon.js";
import { isTemplate, RELEASE_FILES_V2 } from "../src/release/files.js";
import { templateShape } from "./release/assemble.js";

// No released template has a Transform, a nested stack, a
// module, a non-`AWS::` type, a custom resource, a macro, Lambda layers, a `{{resolve:` reference, an SSM-typed
// parameter outside `/aws/service/`, or an ambiguous plain scalar. Assembly refuses a release that carries one
// (tools/release/two-builders.test.ts); this suite holds the checker to each construct and the repository's released
// templates to the rule.
//
// PENDING names the violations today's templates still carry. It is empty: no template carries a setup-plane custom
// resource or a cluster check. A violation fails this suite at once. Assembly has no such list. GATE_RESOURCE_TYPES (the gate's allowlist) is held equal to the
// released templates' types, less the ones this rule forbids.
const PENDING: Record<string, string[]> = {};

const t = (body: string) => Buffer.from(`AWSTemplateFormatVersion: "2010-09-09"\n${body}`);
const ok = "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n";

describe("templateShape", () => {
  it("passes a plain template", () => {
    expect(templateShape(t(ok))).toEqual([]);
  });

  it.each([
    ["a Transform", `Transform: AWS::Serverless-2016-10-31\n${ok}`, /Transform/],
    ["a nested stack", "Resources:\n  S:\n    Type: AWS::CloudFormation::Stack\n", /nested stack/],
    ["a module", "Resources:\n  M:\n    Type: Acme::Thing::Widget::MODULE\n", /module/],
    ["a third-party type", "Resources:\n  M:\n    Type: Acme::Thing::Widget\n", /non-AWS type/],
    ["a custom resource", "Resources:\n  C:\n    Type: AWS::CloudFormation::CustomResource\n", /custom resource/],
    ["a Custom:: type", "Resources:\n  C:\n    Type: Custom::Thing\n", /custom resource/],
    ["a macro", "Resources:\n  C:\n    Type: AWS::CloudFormation::Macro\n", /macro/],
    ["a hook", "Resources:\n  C:\n    Type: AWS::CloudFormation::HookVersion\n", /hook or activation/],
    ["a type activation", "Resources:\n  C:\n    Type: AWS::CloudFormation::TypeActivation\n", /hook or activation/],
    [
      "Lambda layers",
      "Resources:\n  F:\n    Type: AWS::Lambda::Function\n    Properties:\n      Layers: [x]\n",
      /layers/,
    ],
    [
      "a dynamic reference",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: '{{resolve:ssm:/x}}'\n",
      /resolve/,
    ],
    [
      "an SSM parameter type outside /aws/service/",
      `Parameters:\n  P:\n    Type: AWS::SSM::Parameter::Value<String>\n    Default: /team/value\n${ok}`,
      /SSM/,
    ],
    [
      "an SSM parameter type with no default",
      `Parameters:\n  P:\n    Type: AWS::SSM::Parameter::Value<String>\n${ok}`,
      /SSM/,
    ],
    [
      "an ambiguous plain scalar",
      "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      A: yes\n",
      /canonical/,
    ],
  ])("refuses %s", (_what, body, msg) => {
    const v = templateShape(t(body));
    expect(v.length).toBeGreaterThan(0);
    expect(v.join("\n")).toMatch(msg);
  });

  it("allows a public SSM path under /aws/service/", () => {
    const body = `Parameters:\n  Ami:\n    Type: AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>\n    Default: /aws/service/eks/optimized-ami/1.33/amazon-linux-2023/x86_64/standard/recommended/image_id\n${ok}`;
    expect(templateShape(t(body))).toEqual([]);
  });
});

describe("released templates", () => {
  const released = RELEASE_FILES_V2.filter((f) => isTemplate(f));
  const present = released.filter((f) => existsSync(new URL(`../infra/cloudformation/${f}`, import.meta.url)));

  it("are checked where they exist", () => {
    expect(present.length).toBeGreaterThanOrEqual(5);
  });

  it.each(present)("%s has no forbidden construct beyond its named pending ones", (f) => {
    const v = templateShape(readFileSync(new URL(`../infra/cloudformation/${f}`, import.meta.url)));
    expect(v).toEqual(PENDING[f] ?? []);
  });

  // The organisation stack is released but never applied by the gate: the organisation's administrator runs it in the
  // management account, which the gate cannot reach. Its organisation-policy and StackSet types stay out of the gate's
  // allowlist, so no hub stack can ever carry one; its shape is still checked above. The flow-log sensor is launched by
  // hand, and the spoke StackSet is the older installs' member stack; none is a stack
  // the gate plans, so none widens its allowlist.
  const NOT_GATE_APPLIED = ["wardensec-org.yaml", "wardensec-flowlogs.yaml", "wardensec-spoke.yaml"];

  it("GATE_RESOURCE_TYPES is exactly the released templates' allowed types (G11)", () => {
    const types = new Set<string>();
    // The administrator owns both delivery policies and the sign-in settings parameter.
    const administratorOnly = new Set([
      "AWS::Events::EventBusPolicy",
      "AWS::Logs::ResourcePolicy",
      "AWS::SSM::Parameter",
    ]);
    const foundations = new Set(["wardensec-base.yaml", "wardensec-base-sign-in.yaml", "wardensec-boundaries.yaml"]);
    for (const f of present.filter((x) => !NOT_GATE_APPLIED.includes(x))) {
      const doc = parseTemplateStrict(readFileSync(new URL(`../infra/cloudformation/${f}`, import.meta.url))) as {
        Resources?: Record<string, { Type: string }>;
      };
      for (const r of Object.values(doc.Resources ?? {})) {
        if (administratorOnly.has(r.Type)) {
          expect(foundations.has(f), `${f} ${r.Type}`).toBe(true);
        } else if (!r.Type.startsWith("Custom::") && r.Type !== "AWS::CloudFormation::CustomResource") {
          types.add(r.Type);
        }
      }
    }
    expect([...GATE_RESOURCE_TYPES]).toEqual([...types].sort());
  });

  it("names pending entries only for released templates", () => {
    for (const f of Object.keys(PENDING)) expect(released as readonly string[]).toContain(f);
  });
});

describe("the member templates", () => {
  // wardensec-member.yaml is set up per account and region from the console, not published as an act's template, so
  // the released-template loop above does not reach it; it is held to the same rule here. Its Defend half is released.
  it.each(["wardensec-member.yaml", "wardensec-member-defend.yaml"])("%s has no forbidden construct", (f) => {
    expect(templateShape(readFileSync(new URL(`../infra/cloudformation/${f}`, import.meta.url)))).toEqual([]);
  });

  it("releases the Defend half under its new name, and the old spoke names no more", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain("wardensec-member-defend.yaml");
    expect(RELEASE_FILES_V2 as readonly string[]).not.toContain("wardensec-defend-spoke.yaml");
  });
});
