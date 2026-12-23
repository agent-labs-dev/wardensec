import { describe, expect, it } from "vitest";
import { canonTemplate } from "../release/canon.js";
import { recordingAws, sha256, verifiedWith } from "./__fixtures__/verified.js";
import { memberArtifactKeys, readMemberDeploymentInventory, reviewMemberDeployments } from "./member-deployment.js";

const account = "111111111111";
const region = "eu-central-1";
const installId = "abcdefgh";
const member = "222222222222";
const id = "wardensec-member-defend:64f02cd7-8911-42f9-bad0-d18c519d66f9";
const template = Buffer.from("Resources: {}\n");
const previous = "a".repeat(64);
const incoming = "b".repeat(64);
const profile_arn = `arn:aws:signer:${region}:${account}:/signing-profiles/wardensec`;
const profile_version = "abcde12345";
const fence = `arn:aws:iam::${member}:policy/wardensec/Wardensec-Defend-Fence-${installId}`;
const archiveFields = (digest: string, version: string) => ({
  FenceWriterSignedKey: `member-code/${digest}`,
  FenceWriterSignedVersion: version,
  FenceWriterCodeSha256: Buffer.from(digest, "hex").toString("base64"),
});
const defaults = {
  InstallId: installId,
  HubAccountId: account,
  HubRegion: region,
  DefendEip: "203.0.113.1",
  DefendStsVpce: "vpce-00000000000000002",
  DefendS3Vpce: "vpce-00000000000000003",
  ProtectedPrincipals: "",
  BlockSets: "no",
  Release: "v1.0.0",
  SigningProfileVersionArn: `${profile_arn}/${profile_version}`,
  DefendEnabled: "no",
  MemberExecutionRoleName: "",
  FencePolicyArn: "",
  ...archiveFields(previous, "old-version"),
};
const parameters = (map: Record<string, string>) =>
  Object.entries(map).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }));

function estate({ status = "CURRENT", enrolled = true } = {}) {
  return recordingAws({
    "cloudformation:DescribeStackSet": () => ({
      StackSet: {
        StackSetId: id,
        StackSetARN: `arn:aws:cloudformation:${region}:${account}:stackset/${id}`,
        StackSetName: "wardensec-member-defend",
        Status: "ACTIVE",
        TemplateBody: template.toString(),
        AdministrationRoleARN: `arn:aws:iam::${account}:role/Wardensec-MemberAdmin`,
        ExecutionRoleName: "Wardensec-MemberExec",
        PermissionModel: "SELF_MANAGED",
        Parameters: parameters(defaults),
        Tags: [{ Key: "wardensec:member-executor", Value: installId }],
      },
    }),
    "cloudformation:ListStackInstances": (input) =>
      input.NextToken === undefined
        ? { Summaries: [{ Account: member, Region: region, Status: status }], NextToken: "next" }
        : { Summaries: [{ Account: member, Region: "us-east-1", Status: "CURRENT" }] },
    "cloudformation:DescribeStackInstance": (input) => ({
      StackInstance: {
        Account: member,
        Region: input.StackInstanceRegion,
        StackSetId: id,
        Status: "CURRENT",
        ParameterOverrides: parameters({
          MemberExecutionRoleName: "Wardensec-MemberExec",
          DefendEnabled: "yes",
          FencePolicyArn: enrolled ? fence : fence.replace(member, account),
          ...archiveFields(previous, "instance-held"),
        }),
      },
    }),
  });
}
const scope = { account, region, installId };
const release = verifiedWith({
  "wardensec-member-defend.yaml": { bytes: template, canon_sha256: sha256(canonTemplate(template)) },
  "wardensec-fence-writer.zip": { bytes: Buffer.from("fence") },
});
const evidence = {
  v: 1 as const,
  input_sha256: sha256("fence"),
  profile_arn,
  profile_version,
  job_id: "fixture",
  signer_output: { key: "signed/wardensec-fence-writer/fixture", version: "signer-version" },
  output: { key: `member-code/${incoming}`, version: "new-version", sha256: incoming },
};

describe("keeper review of admitted member instances", () => {
  it("binds the exact fence archive, role and live overrides for both target Regions", async () => {
    const inventory = await readMemberDeploymentInventory({ ...scope, aws: estate() });
    expect(memberArtifactKeys(inventory, [release])).toEqual([
      `templates/wardensec-member-defend/${sha256(template)}.yaml`,
      `member-code/${previous}`,
    ]);
    expect(() => memberArtifactKeys(inventory, [])).toThrow("outside verified release history");
    const reviewed = await reviewMemberDeployments(scope, inventory, release, evidence, new Set([member]));
    expect(reviewed.map(({ target }) => target)).toEqual(
      ["us-east-1", region].map((instance_region) => ({
        kind: "member-instances",
        name: "wardensec-member-defend",
        stackset_id: id,
        accounts: [member],
        instance_region,
      })),
    );
    for (const plan of reviewed) {
      expect(plan.parameters).toEqual({
        ...defaults,
        DefendEnabled: "yes",
        Release: release.text.release,
        MemberExecutionRoleName: "Wardensec-MemberExec",
        FencePolicyArn: fence,
        ...archiveFields(incoming, "new-version"),
      });
      expect(plan.code).toEqual({ FenceWriterFunction: evidence.input_sha256 });
    }
    const disabled = await reviewMemberDeployments(scope, inventory, release, evidence, new Set());
    expect(disabled.map(({ target }) => target.kind === "member-instances" && target.instance_region)).toEqual([
      region,
      "us-east-1",
    ]);
    expect(reviewed[0]?.before_sha256).not.toBe(reviewed[1]?.before_sha256);
  });

  it("commits to the signed preparation outputs and protected principals for each member Region", async () => {
    const inventory = await readMemberDeploymentInventory({ ...scope, aws: estate() });
    const activation = {
      DefendEip: "203.0.113.7",
      DefendStsVpce: "vpce-00000000000000001",
      DefendS3Vpce: "vpce-00000000000000003",
      ProtectedPrincipals: `arn:aws:iam::${member}:role/BreakGlass`,
      BlockSets: "no",
    } as const;
    const reviewed = await reviewMemberDeployments(scope, inventory, release, evidence, new Set([member]), activation);
    expect(reviewed).toHaveLength(2);
    for (const intent of reviewed) expect(intent.parameters).toMatchObject(activation);
  });

  it("refuses incomplete inventory and a fence in another account", async () => {
    await expect(readMemberDeploymentInventory({ ...scope, aws: estate({ status: "OUTDATED" }) })).rejects.toThrow(
      "outside the settled deployment scope",
    );
    const inventory = await readMemberDeploymentInventory({ ...scope, aws: estate({ enrolled: false }) });
    await expect(reviewMemberDeployments(scope, inventory, release, evidence, new Set([member]))).rejects.toThrow(
      "enrollment",
    );
  });
});
