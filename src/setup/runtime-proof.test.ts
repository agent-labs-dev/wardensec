import { expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { sha256Hex } from "../model/primitives.js";
import { runtimeDocKey } from "../runtime/ecs-runtime-inputs.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { prepareRuntimeProof, readRuntimeVersion, runtimeSource } from "./runtime-proof.js";

const owner = "111122223333";
const bucket = `wardensec-release-${owner}-abcd2345`;
const bytes = Buffer.from('{"region":"eu-central-1","enabled":true}');
const document = {
  bytes,
  sha256: sha256Hex(bytes),
  key: runtimeDocKey(sha256Hex(bytes)),
  versionParameter: "ConfigVersion",
  label: "config document",
};

it("reads the exact version on the expected owner's bucket", async () => {
  const aws = recordingAws({
    "s3:GetObject": () => ({
      VersionId: "v1",
      ContentLength: bytes.length,
      Body: { transformToByteArray: () => Promise.resolve(bytes) },
    }),
  });
  await expect(readRuntimeVersion(aws, bucket, document, "v1", owner)).resolves.toBeUndefined();
  expect(aws.calls).toEqual([
    {
      service: "s3",
      action: "GetObject",
      input: { Bucket: bucket, Key: document.key, VersionId: "v1", ExpectedBucketOwner: owner },
    },
  ]);
});

it("refuses version-read AccessDenied for an older installer", async () => {
  const aws = recordingAws({
    "s3:GetObject": () => {
      throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
    },
  });
  await expect(readRuntimeVersion(aws, bucket, document, "v1", owner)).rejects.toThrow("could not be read by version");
  expect(aws.calls).toHaveLength(1);
});

it("names a mismatched document field without revealing either value", async () => {
  const altered = Buffer.from('{"region":"eu-west-1","enabled":true}');
  const aws = recordingAws({
    "s3:GetObject": () => ({
      VersionId: "v1",
      ContentLength: altered.length,
      Body: { transformToByteArray: () => Promise.resolve(altered) },
    }),
  });
  await expect(readRuntimeVersion(aws, bucket, document, "v1", owner)).rejects.toThrow(
    `ConfigVersion object ${document.key} differs at region`,
  );
});

it.each(["", "V2", "alpha.4"])("verifies the runtime stack against the home base generation %s", async (generation) => {
  const suffix = generation === "V2" ? "V2" : "";
  const journal =
    generation === "alpha.4" ? [] : [{ ParameterKey: "DeployJournalVersion", ParameterValue: suffix ? "version" : "" }];
  const stack = "wardensec-hub";
  const scope = { account: owner, partition: "aws", region: "eu-west-1", installId: "abcd2345" };
  const template = Buffer.from("Parameters: {InstallId: {Type: String}}\nResources: {}\n");
  const release = { verified: verifiedWith({ "wardensec-hub.yaml": { bytes: template } }), read: () => template };
  const id = (name: string) =>
    `arn:aws:cloudformation:eu-west-1:${owner}:stack/${name}/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee`;
  const legacy = `arn:aws:iam::${owner}:role/Wardensec-Deploy`;
  const parameters = [{ ParameterKey: "InstallId", ParameterValue: scope.installId }];
  let baseRole = legacy + suffix;
  let baseInstall = scope.installId;
  const home = recordingAws({
    "cloudformation:DescribeStacks": () => ({
      Stacks: [
        {
          StackId: id("wardensec-base"),
          StackStatus: "CREATE_COMPLETE",
          Parameters: [{ ParameterKey: "InstallId", ParameterValue: baseInstall }, ...journal],
          Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: baseRole }],
        },
      ],
    }),
  });
  let role = legacy + suffix;
  const aws = recordingAws({
    "cloudformation:DescribeStacks": () => ({
      Stacks: [{ StackId: id(stack), StackStatus: "CREATE_COMPLETE", RoleARN: role, Parameters: parameters }],
    }),
    "cloudformation:GetTemplate": () => ({ TemplateBody: template.toString() }),
  });
  const read = () => runtimeSource(aws, release, scope, stack, scope.region, undefined, home);
  await expect(read()).resolves.toMatchObject({ id: id(stack) });
  baseRole = legacy + (suffix ? "" : "V2");
  await expect(read()).rejects.toThrow(/verified/);
  baseRole = legacy + suffix;
  baseInstall = "zzzz2345";
  await expect(read()).rejects.toThrow(/verified/);
  baseInstall = scope.installId;
  role = legacy + (suffix ? "" : "V2");
  await expect(read()).rejects.toThrow(/verified/);
});

it.each(["wardensec-base", "wardensec-base-sign-in"])(
  "refuses a service role on administrator-owned %s",
  async (name) => {
    const scope = { account: owner, partition: "aws", region: "eu-west-1", installId: "abcd2345" };
    const template = Buffer.from("Parameters: {InstallId: {Type: String}}\nResources: {}\n");
    const release = { verified: verifiedWith({ [`${name}.yaml`]: { bytes: template } }), read: () => template };
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:eu-west-1:${owner}:stack/${name}/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee`,
            StackStatus: "CREATE_COMPLETE",
            RoleARN: `arn:aws:iam::${owner}:role/Wardensec-Deploy`,
            Parameters: [{ ParameterKey: "InstallId", ParameterValue: scope.installId }],
          },
        ],
      }),
      "cloudformation:GetTemplate": () => ({ TemplateBody: template.toString() }),
    });
    await expect(runtimeSource(aws, release, scope, name)).rejects.toThrow(name);
    expect(aws.calls.map((c) => c.action)).toEqual(["DescribeStacks"]);
  },
);

it("uses the home base while preparing the global runtime source", async () => {
  const scope = { account: owner, partition: "aws", region: "eu-west-1", installId: "abcd2345" };
  const template = Buffer.from("Parameters: {InstallId: {Type: String}}\nResources: {}\n");
  const names = [
    "wardensec-base",
    "wardensec-hub",
    "wardensec-ecs",
    "wardensec-edge",
    "wardensec-gate",
    "wardensec-hub-global",
  ];
  const release = {
    verified: verifiedWith(Object.fromEntries(names.map((name) => [`${name}.yaml`, { bytes: template }]))),
    read: () => template,
  };
  const role = `arn:aws:iam::${owner}:role/Wardensec-Deploy`;
  const regional = (region: string) =>
    recordingAws({
      "cloudformation:DescribeStacks": ({ StackName }) => {
        if (region !== scope.region && StackName !== "wardensec-hub-global") throw new Error("wrong regional client");
        return {
          Stacks: [
            {
              StackId: `arn:aws:cloudformation:${region}:${owner}:stack/${StackName}/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee`,
              StackStatus: "CREATE_COMPLETE",
              Parameters: [{ ParameterKey: "InstallId", ParameterValue: scope.installId }],
              Tags: [{ Key: "wardensec:install", Value: scope.installId }],
              ...(StackName === "wardensec-base"
                ? { Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: role }] }
                : { RoleARN: role }),
            },
          ],
        };
      },
      "cloudformation:GetTemplate": () => ({ TemplateBody: template.toString() }),
    });
  const home = regional(scope.region),
    global = regional("us-east-1");
  const approved: string[] = [];
  await expect(
    prepareRuntimeProof({
      scope,
      release,
      founder: "owner",
      inRegion: (region) => (region === scope.region ? home : global),
      approveSource(name) {
        approved.push(name);
        return name === "wardensec-hub-global"
          ? Promise.reject(new Error("global source reached approval"))
          : Promise.resolve();
      },
    }),
  ).rejects.toThrow("global source reached approval");
  expect(approved).toEqual(names);
  expect(global.calls.map((c) => c.action)).toEqual(["DescribeStacks", "GetTemplate"]);
  expect(home.calls.at(-1)?.input).toEqual({ StackName: "wardensec-base" });
});
