import { expect, it } from "vitest";
import { type CfnObject, extractPolicyDocuments } from "./cfn.js";
import { loadTemplate, TEMPLATES } from "./policy-docs.js";

it("keeps the replay object out of the ledger and confines scanner access", () => {
  const template = TEMPLATES.find((t) => t.name === "hub");
  if (!template) throw new Error("missing hub fixture");
  const hub = loadTemplate(template);
  const resources = hub.Resources as Record<string, CfnObject>;
  const bucket = resources.FirstNoticeBucket;
  expect(bucket?.DeletionPolicy).toBe("RetainExceptOnCreate");
  expect(bucket?.Properties).toMatchObject({
    BucketName: { "Fn::Sub": "wardensec-advisories-${AWS::AccountId}-${InstallId}-n" },
    LifecycleConfiguration: { Rules: [{ Prefix: "r", ExpirationInDays: 3 }] },
    BucketEncryption: {
      ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }],
    },
    PublicAccessBlockConfiguration: {
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    },
  });
  expect(bucket?.Properties).not.toHaveProperty("ObjectLockEnabled");
  expect(bucket?.Properties).not.toHaveProperty("ObjectLockConfiguration");
  expect(bucket?.Properties).not.toHaveProperty("VersioningConfiguration");
  const scanner = extractPolicyDocuments(hub).find(
    (d) => d.logicalId === "HubRole" && d.path === "Policies[0].PolicyDocument",
  )?.doc;
  const arn = "arn:${AWS::Partition}:s3:::wardensec-advisories-${AWS::AccountId}-${InstallId}-n";
  expect(scanner).toEqual({
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: { "Fn::Sub": arn + "/r" } },
      { Effect: "Deny", Action: "s3:ListBucket*", Resource: { "Fn::Sub": arn } },
    ],
  });
});
