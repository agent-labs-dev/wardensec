import { describe, expect, it } from "vitest";
import { highEntropy } from "../fieldpolicy/packs/core.js";
import { safeEvidenceText, safeResourceName } from "./evidence-view.js";
import { identifierShape } from "./identifier-shapes.js";

const WITHHELD = "Value withheld by the secret check.";
const ACCOUNT = "123456789012";
const HEX = "a8c2d1e3f4b5a6c7d8e9f0a1b2c3d4e5";
// Credential shapes assembled at run time, so no scanner reads the source as holding one.
const KEY_ID = ["AKIA", "IOSFODNN7EXAMPLE"].join("");

// Identifiers as the AWS APIs return them; the shapes that a provider record or a posture read names.
const IDENTIFIERS: readonly (readonly [string, string | undefined])[] = [
  [`arn:aws:guardduty:us-east-1:${ACCOUNT}:detector/12abc34d567e8fa901bc2d34e56789f0/finding/${HEX}`, undefined],
  [`arn:aws:inspector2:us-east-1:${ACCOUNT}:finding/0f1e2d3c4b5a69788796a5b4c3d2e1f0`, undefined],
  [`arn:aws:iam::${ACCOUNT}:role/service-role/AWSCodePipelineServiceRole-us-east-1-prod`, undefined],
  [
    `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_9a8b7c6d5e4f3a2b`,
    undefined,
  ],
  [
    `arn:aws:eks:us-east-1:${ACCOUNT}:access-entry/prod-eks/role/${ACCOUNT}/DeployRole/4ec2b1a0-7d3f-11ee-b962-0242ac120002`,
    undefined,
  ],
  [`arn:aws:ecs:us-east-1:${ACCOUNT}:task/prod/7f3c9e1b2a4d4c5e8f6a0b1c2d3e4f5a`, undefined],
  [`arn:aws:lambda:us-east-1:${ACCOUNT}:function:Ingest-Handler-9X2kQ7mZ4pL1`, undefined],
  ["i-0abc123def4567890", undefined],
  ["eni-0a1b2c3d4e5f60718", undefined],
  [HEX, undefined],
  ["AWSCodePipelineServiceRole-us-east-1-prod", "AWS::IAM::Role"],
  ["eksctl-prod-cluster-nodegroup-ng-1-NodeInstanceRole-1X2Y3Z4A5B6C7", "AWS::IAM::Role"],
  ["prod-Cluster-2b7XyZ9aQw1Kd", "cluster"],
  ["Wardensec-Deploy", "AWS::IAM::Role"],
  ["prod-app-cluster", "AWS::EKS::Cluster"],
  ["sg-0123456789abcdef0", undefined],
];

// An opaque bearer token or a database password no shaped detector knows, written by an owner into a name or into an
// ARN's resource part: the identifier shape never spares it (assembled at run time, as above).
const TOKEN = ["Zx9Qw2Lm7Rt4", "Yp1Vb8Nc3Kd6Hf5Gs0Ja"].join("");
const PASSWORD = ["s3cr3tPa55w0rd", "Xk29Lmq7Zp"].join("");
const SPLIT = [TOKEN.slice(0, 11), TOKEN.slice(11, 22), "Qm4Wx7Ze1R"].join("+");
const PLANTED: readonly (readonly [string, string | undefined])[] = [
  [`deploy-${TOKEN}`, "AWS::IAM::Role"],
  [`prod/${PASSWORD}`, "AWS::IAM::Role"],
  [`arn:aws:iam::${ACCOUNT}:role/app/${TOKEN}`, undefined],
  [`arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/db-${PASSWORD}`, undefined],
  [`arn:aws:lambda:us-east-1:${ACCOUNT}:function:handler+${TOKEN}`, undefined],
  [`arn:aws:eks:us-east-1:${ACCOUNT}:cluster/prod@${PASSWORD}`, undefined],
  // Split by a character an IAM name allows: the entropy detector's own tokens join it again.
  [`arn:aws:iam::${ACCOUNT}:role/app/${SPLIT}`, undefined],
  [SPLIT, "AWS::IAM::Role"],
  // Percent-encoded into an ARN component: the detector decodes before it reads.
  [`arn:aws:s3:::bucket/${encodeURIComponent(`${TOKEN.slice(0, 11)}/${TOKEN.slice(11)}`)}`, undefined],
];

// Real secrets: each stays withheld, alone, inside an ARN's resource part, or as a "role name".
const SECRETS: readonly (readonly [string, string | undefined])[] = [
  [KEY_ID, undefined],
  [["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/"), undefined],
  [["ghp", "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"].join("_"), undefined],
  [
    `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:${["ghp", "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"].join("_")}`,
    undefined,
  ],
  [`arn:aws:iam::${ACCOUNT}:user/${KEY_ID}`, undefined],
  [["xoxb", "123456789012", "1234567890123", "AbCdEfGhIjKlMnOpQrStUvWx"].join("-"), "AWS::IAM::Role"],
  [
    ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"].join("."),
    "cluster",
  ],
  ["Zx9Qw2Lm7Rt4Yp1Vb8Nc3Kd6Hf5Gs0Ja", undefined],
];

describe("the secret check and AWS identifiers", () => {
  it.each(IDENTIFIERS)("never withholds the identifier %s", (value, type) => {
    expect(identifierShape(value, type)).toBeDefined();
    expect(safeResourceName(value, type)).toBe(value);
    if (type === undefined) expect(safeEvidenceText(value)).toBe(value);
  });

  it.each(SECRETS)("still withholds the secret %s", (value, type) => {
    expect(safeResourceName(value, type)).toBe(WITHHELD);
    expect(safeEvidenceText(value)).toBe(WITHHELD);
  });

  it.each(PLANTED)("withholds a token or a password an owner wrote into the identifier %s", (value, type) => {
    expect(identifierShape(value, type)).toBeDefined();
    expect(safeResourceName(value, type)).toBe(WITHHELD);
    expect(safeEvidenceText(value)).toBe(WITHHELD);
  });

  it("keeps an access key's id to the access-key detector, never an identifier", () => {
    expect(identifierShape(KEY_ID, "AWS::IAM::AccessKey")).toBeUndefined();
    expect(safeResourceName(KEY_ID, "AWS::IAM::AccessKey")).toBe(WITHHELD);
  });

  it("knows a bare name as an identifier only by its kind", () => {
    expect(identifierShape("Zx9Qw2Lm7Rt4Yp1Vb8Nc3Kd6Hf5Gs0Ja")).toBeUndefined();
    expect(identifierShape("AWSCodePipelineServiceRole-us-east-1-prod")).toBeUndefined();
    expect(safeEvidenceText("AWSCodePipelineServiceRole-us-east-1-prod")).toBe(WITHHELD);
  });
});

describe("the canonical entropy detector and the identifier policy agree across caller-written slashes", () => {
  // A key holding "/" (as base64 keys do), assembled at run time: each slash-separated piece is too short to read as a
  // key, the whole is one.
  const SLASHED = ["Zx9Qw2Lm7R", "t4Yp1Vb8Nc", "3Kd6Hf5Gs0Ja"].join("/");

  it("withholds it in a bare IAM name and in an ARN, as the detector reads the value itself", () => {
    expect(highEntropy.match(SLASHED, {})).toBe(SLASHED);
    expect({
      bare: safeResourceName(SLASHED, "AWS::IAM::Role") === WITHHELD,
      path: safeResourceName(`app/${SLASHED}`, "AWS::IAM::Role") === WITHHELD,
      arn: safeResourceName(`arn:aws:iam::${ACCOUNT}:role/${SLASHED}`) === WITHHELD,
      deep: safeResourceName(`arn:aws:iam::${ACCOUNT}:role/team/${SLASHED}/x`) === WITHHELD,
    }).toEqual({ bare: true, path: true, arn: true, deep: true });
  });

  it("still keeps ids AWS writes between slashes: the detector alone would read them joined as a key", () => {
    const generated = [
      `arn:aws:guardduty:us-east-1:${ACCOUNT}:detector/12abc34d567e8fa901bc2d34e56789f0/finding/a8c2d1e3f4b5a6c7d8e9f0a1b2c3d4e5`,
      `arn:aws:eks:us-east-1:${ACCOUNT}:access-entry/prod-eks/role/${ACCOUNT}/DeployRole/4ec2b1a0-7d3f-11ee-b962-0242ac120002`,
    ];
    for (const id of generated) {
      expect(highEntropy.match(id.split(":").slice(5).join(":"), {}), id).toBeDefined();
      expect(safeResourceName(id), id).toBe(id);
    }
  });
});
