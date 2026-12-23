import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { ROOT } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";

// wardensec-flowlogs is the one stack an operator launches by hand, in the flow-log bucket's region, and the gate never
// applies. Whoever launches it must be able to update and delete it later: its results bucket admits the hub role and
// the launcher the operator names, and the steps that say how are where operators read.

const template = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-flowlogs.yaml`, "utf8"));
const parameters = template.Parameters as Record<string, CfnObject>;
const P = "aws";
const ACCOUNT = "111111111111";
const REGION = "eu-west-1";
const INSTALL = "abcdefgh";
const BUCKET = `wardensec-athena-${ACCOUNT}-${REGION}-${INSTALL}`;
const SSO = `arn:${P}:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/${REGION}/AWSReservedSSO_Admins_0123456789abcdef`;
const HUB = `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`;
const RUNBOOK = "runbooks/R-flowlogs.md";

function bucketPolicy(launcher: string): Policy {
  const map: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
    refs: {
      FlowLogBucket: "flow-logs",
      FlowLogAccount: "",
      Regions: [REGION],
      StartDay: "2026/01/01",
      LauncherArn: launcher,
      InstallId: INSTALL,
      BytesScannedCutoffGB: "20",
      ResultsBucket: BUCKET,
    },
    getAtts: { "ResultsBucket.Arn": `arn:${P}:s3:::${BUCKET}` },
  };
  const full = { ...map, conditions: evaluateConditions(template, map) };
  const r = (template.Resources as Record<string, CfnObject>).ResultsBucketPolicy as CfnObject;
  return (normalise(r.Properties as CfnValue, full) as CfnObject).PolicyDocument as unknown as Policy;
}

describe("the flow-log sensor's hand launch", () => {
  // What CloudFormation calls on the results bucket, as the launcher, to update this stack or delete it.
  const MANAGE = ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:GetBucketPolicy", "s3:PutBucketTagging"];
  const verdict = (principal: string, action: string, launcher = SSO) =>
    evaluate(
      bucketPolicy(launcher),
      { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] },
      { principal, action, resource: `arn:${P}:s3:::${BUCKET}`, context: { "aws:SecureTransport": "true" } },
      ACCOUNT,
    ).verdict;

  it("admits the principal that launched it, path and all, so it can update and delete the stack later", () => {
    for (const a of MANAGE) expect(verdict(SSO, a), a).toBe("allow");
    const user = `arn:${P}:iam::${ACCOUNT}:user/alex`;
    for (const a of MANAGE) expect(verdict(user, a, user), a).toBe("allow");
    expect(verdict(HUB, "s3:GetObject")).toBe("allow");
  });

  it("admits nobody else", () => {
    for (const a of MANAGE) expect(verdict(`arn:${P}:iam::${ACCOUNT}:role/Admin`, a), a).toBe("deny");
    expect(verdict(`arn:${P}:iam::${ACCOUNT}:role/wardensec-iac-deploy`, "s3:PutBucketPolicy")).toBe("deny");
  });

  it("takes the launcher as one exact role or user ARN of this partition, never a pattern", () => {
    expect(parameters.IacDeployRoleName).toBeUndefined();
    const p = parameters.LauncherArn as CfnObject;
    expect(p.Default).toBeUndefined();
    const pattern = new RegExp(String(p.AllowedPattern));
    for (const ok of [SSO, `arn:${P}:iam::${ACCOUNT}:user/alex`, `arn:aws-us-gov:iam::${ACCOUNT}:role/Admin`])
      expect(pattern.test(ok), ok).toBe(true);
    for (const bad of [
      "",
      `arn:${P}:iam::${ACCOUNT}:role/*`,
      `arn:${P}:iam::${ACCOUNT}:role/Admin?`,
      `arn:${P}:sts::${ACCOUNT}:assumed-role/Admin/me`,
      `arn:${P}:iam::${ACCOUNT}:root`,
      `arn:${P}:iam::${ACCOUNT}:group/admins`,
    ])
      expect(pattern.test(bad), bad).toBe(false);
  });

  it("is written down where operators read: who launches it, where, with which values, and how to remove it", () => {
    const text = readFileSync(`${ROOT}/${RUNBOOK}`, "utf8");
    for (const words of [
      "wardensec-flowlogs",
      "LauncherArn",
      "FlowLogBucket",
      "InstallId",
      "the flow-log bucket's region",
      "aws cloudformation delete-stack",
      "S3UnlockBucketPolicy",
    ])
      expect(text, words).toContain(words);
    expect(readFileSync(`${ROOT}/runbooks/README.md`, "utf8")).toContain("[`R-flowlogs`](R-flowlogs.md)");
    // Every place that says the stack is launched by hand points at the steps.
    for (const file of [
      "infra/cloudformation/wardensec-flowlogs.yaml",
      "infra/cloudformation/wardensec-hub.yaml",
      "tools/acts/defaulted.ts",
      "tools/deploy-policy.ts",
    ]) {
      const body = readFileSync(`${ROOT}/${file}`, "utf8");
      expect(body, file).not.toContain("INSTALL Step 9b");
      expect(body, file).toContain("R-flowlogs");
    }
  });
});
