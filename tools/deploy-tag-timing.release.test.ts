import { describe, expect, it, vi } from "vitest";
import type { CfnValue } from "./cfn.js";
import { checkDeployTagProofs, deployTagProofReport, grantDigests } from "./deploy-tag-proofs.js";

vi.mock("node:child_process", () => {
  throw new Error("Grant verification must not start a subprocess or depend on Git history");
});

const RELEASE = process.env.GITHUB_REF_TYPE === "tag";
const proofReport = deployTagProofReport();

describe("create tag timing before a release", () => {
  it.runIf(RELEASE)("requires reviewed evidence for each granted handler authorization", () => {
    expect(proofReport).toEqual({ pending: [], invalid: [] });
  });

  it.skipIf(RELEASE)(
    `names what a release tag would refuse: ${[...proofReport.pending, ...proofReport.invalid].join(", ") || "none"}`,
    () => {
      expect(proofReport.invalid).toEqual([]);
    },
  );
});

const cluster = "arn:aws:eks:us-east-1:000000000000:cluster/reference-cluster";
const grants: CfnValue[] = [
  { Effect: "Allow", Action: "eks:TagResource", Resource: cluster },
  { Effect: "Allow", Action: "eks:CreateAddon", Resource: cluster },
  { Effect: "Allow", Action: "eks:TagResource", Resource: "arn:aws:eks:*:*:addon/*" },
];
const digests = grantDigests(grants);
const nodegroup = {
  candidate: "v0.1.0-alpha.5",
  commit: "a".repeat(40),
  region: "us-east-1",
  stack: "wardensec-cluster",
  logicalResource: "NodeGroup",
  createCompleteTime: "2026-01-01T01:00:00Z",
  eventName: "CreateNodegroup",
  eventID: "12345678-1234-4234-8234-123456789abc",
  eventTime: "2026-01-01T00:50:00Z",
  evidenceSha256: "a".repeat(64),
  grantSha256: digests["eks:TagResource"],
};
const addon = {
  ...nodegroup,
  eventName: "CreateAddon",
  logicalResource: "PodIdentityAgent",
  grantSha256: digests["eks:CreateAddon"],
};

describe("reviewed handler evidence follows the deploy grants", () => {
  it.each([
    ["eks:TagResource", { "eks:CreateAddon": addon }],
    ["eks:CreateAddon", { "eks:TagResource": nodegroup }],
  ] as const)("refuses missing evidence for %s even when the other record is present", (action, records) => {
    expect(checkDeployTagProofs(grants, records)).toEqual({ pending: [action], invalid: [] });
  });

  it("requires no record for a grant that is gone or a tag grant that only reaches an addon", () => {
    expect(checkDeployTagProofs(grants.slice(1), { "eks:CreateAddon": addon })).toEqual({
      pending: [],
      invalid: [],
    });
    expect(checkDeployTagProofs(grants.slice(1), { "eks:TagResource": nodegroup }).invalid).toHaveLength(1);
  });

  it.each([
    { evidenceSha256: undefined },
    { grantSha256: undefined },
    { eventID: "not-a-uuid" },
    { eventTime: "2026-02-31T00:00:00Z" },
    { eventTime: "2026-01-01T02:00:01Z" },
    { commit: "not-a-commit" },
    { evidenceSha256: "not-a-digest" },
    { eventName: "TagResource" },
    { logicalResource: "PodIdentityAgent" },
  ])("refuses malformed or unrelated evidence: %j", (changes) => {
    expect(checkDeployTagProofs(grants, { "eks:TagResource": { ...nodegroup, ...changes } }).invalid).toHaveLength(1);
  });

  it("accepts matching grant digests and refuses proof after a condition changes", () => {
    const conditionalGrant = (install: string): CfnValue => ({
      "Fn::If": [
        "InstallerClusterNamed",
        {
          Effect: "Allow",
          Action: "eks:TagResource",
          Resource: {
            "Fn::Sub": `arn:\${AWS::Partition}:eks:\${AWS::Region}:\${AWS::AccountId}:cluster/\${InstallerClusterName}`,
          },
          Condition: { StringEquals: { "aws:RequestTag/wardensec:install": install } },
        },
        { Ref: "AWS::NoValue" },
      ],
    });
    const original = conditionalGrant(`\${InstallId}`);
    const [addonGrant, tagAddonGrant] = grants.slice(1) as [CfnValue, CfnValue];
    const originalGrants = [original, addonGrant, tagAddonGrant];
    const records = {
      "eks:TagResource": { ...nodegroup, grantSha256: grantDigests(originalGrants)["eks:TagResource"] },
      "eks:CreateAddon": addon,
    };
    expect(checkDeployTagProofs(originalGrants, records)).toEqual({ pending: [], invalid: [] });
    expect(checkDeployTagProofs([conditionalGrant("other"), addonGrant, tagAddonGrant], records)).toEqual({
      pending: [],
      invalid: ["eks:TagResource: the grant changed since it was proven"],
    });
  });

  it("keeps the original add-on proof across repacking and refuses changes to its cluster authorization", () => {
    const proved = [{ Effect: "Allow", Action: ["eks:CreateAddon", "ec2:CreateVpc"], Resource: [cluster, "*"] }];
    const clusterGrant = { Effect: "Allow", Action: ["eks:CreateAddon"], Resource: ["*"] };
    const records = {
      "eks:CreateAddon": { ...addon, grantSha256: grantDigests(proved)["eks:CreateAddon"] },
    };
    const otherService = "arn:aws:ec2:us-east-1:000000000000:vpc/*";
    const original = [{ ...clusterGrant, Resource: [cluster, otherService] }];
    const originalRecords = {
      "eks:CreateAddon": { ...addon, grantSha256: grantDigests(original)["eks:CreateAddon"] },
    };
    expect(checkDeployTagProofs([{ ...clusterGrant, Resource: [cluster] }], originalRecords, original)).toEqual({
      pending: [],
      invalid: [],
    });
    expect(checkDeployTagProofs([clusterGrant], originalRecords, original).invalid).toEqual([
      "eks:CreateAddon: the grant changed since it was proven",
    ]);
    expect(checkDeployTagProofs([{ ...clusterGrant, Resource: [cluster] }], records, original).invalid).toHaveLength(1);
  });

  it("refuses unknown action keys", () => {
    expect(checkDeployTagProofs(grants, { "eks:CreateNodegroup": nodegroup }).invalid).toHaveLength(1);
  });
});
