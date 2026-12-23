import { describe, expect, it } from "vitest";
import { deploymentSha256 } from "../authority/kernel/genesis-deployment.js";
import { PLANNED_ID, targetArns } from "../defend/who-can-change.js";
import { readOnlyAws } from "../install/checks/types.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { SDK_ACCOUNT, SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { setupAws } from "./aws.js";
import { discoverDeploymentPath } from "./deployment-targets.js";
import { setupDispatch } from "./dispatch.js";

const at = { partition: "aws", account: SDK_ACCOUNT, region: "eu-west-1" };
const keyId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const keyArn = `arn:aws:kms:${at.region}:${at.account}:key/${keyId}`;
const keyReads = ["present", "missing", "denied", "unusable", "placeholder"] as const;
type KeyRead = (typeof keyReads)[number];
function inventory(
  existing: boolean,
  denied = false,
  suffix: string | null = "",
  key: KeyRead = "present",
  stage = "active",
) {
  return sdkLoader({
    "iam:ListRoles": () => ({ Roles: [] }),
    "iam:ListUsers": () => ({ Users: [] }),
    "iam:ListGroups": () => ({ Groups: [] }),
    "iam:ListPolicies": () => ({ Policies: [] }),
    "cloudformation:DescribeStacks": ({ StackName }) => {
      if (StackName === "wardensec-defend" && !existing) {
        const e = new SdkError("ValidationError", 400);
        e.message = "Stack with id wardensec-defend does not exist";
        throw e;
      }
      return {
        Stacks: [
          {
            StackId: "stack-id",
            StackName,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date(0),
            Parameters: [
              { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
              { ParameterKey: "Hosting", ParameterValue: "eks" },
              ...(StackName === "wardensec-defend" ? [{ ParameterKey: "DeploymentStage", ParameterValue: stage }] : []),
              ...(suffix === null ? [] : [{ ParameterKey: "DeployRoleSuffix", ParameterValue: suffix }]),
            ],
            Outputs: [
              { OutputKey: "CodeSigningProfileName", OutputValue: "profile" },
              {
                OutputKey: "CodeSigningConfigArn",
                OutputValue: `arn:aws:lambda:eu-west-1:${SDK_ACCOUNT}:code-signing-config:csc-01234567`,
              },
            ],
          },
        ],
      };
    },
    "cloudformation:DescribeStackResources": ({ StackName, LogicalResourceId }) => {
      if (StackName !== "wardensec-boundaries" || LogicalResourceId !== "ConfirmKey" || key === "missing")
        throw new SdkError("ValidationError", 400, "Stack resource does not exist");
      if (key === "denied") throw new SdkError("AccessDenied", 403);
      return {
        StackResources: [
          {
            LogicalResourceId: "ConfirmKey",
            ResourceType: "AWS::KMS::Key",
            ResourceStatus: key === "unusable" ? "DELETE_IN_PROGRESS" : "CREATE_COMPLETE",
            PhysicalResourceId: key === "placeholder" ? PLANNED_ID : keyId,
          },
        ],
      };
    },
    "cloudformation:DescribeStackSet": ({ StackSetName }) => {
      if (denied) throw new SdkError("AccessDenied", 403);
      if (!existing) throw new SdkError("StackSetNotFoundException", 404);
      return {
        StackSet: {
          StackSetName,
          Status: "ACTIVE",
          StackSetARN: `arn:aws:cloudformation:eu-west-1:${SDK_ACCOUNT}:stackset/${StackSetName}:${keyId}`,
        },
      };
    },
  });
}
function read(existing: boolean, denied = false, suffix: string | null = "") {
  const options = { loader: inventory(existing, denied, suffix).loader, region: at.region };
  return discoverDeploymentPath(setupAws(options), readOnlyAws(options), at);
}
describe("setup discovery for the signed resource inventory", () => {
  it.each(keyReads)("checks the boundaries key before EKS activation from prepare (%s)", async (key) => {
    const { loader, calls } = inventory(true, false, "", key, "prepare");
    const options = { loader, region: at.region };
    const check = discoverDeploymentPath(setupAws(options), readOnlyAws(options), at);
    if (key === "present") await expect(check).resolves.toMatchObject({ confirmKey: keyArn });
    else await expect(check).rejects.toThrow();
    expect(calls.filter((c) => c.action === "DescribeStackResources").map((c) => c.input)).toEqual([
      { StackName: "wardensec-boundaries", LogicalResourceId: "ConfirmKey" },
    ]);
  });

  it.each(keyReads)("runs defend readback only with the boundaries key (%s)", async (key) => {
    const { loader } = inventory(true, false, "", key);
    const out: string[] = [],
      err: string[] = [];
    const previews: unknown[] = [];
    const code = await setupDispatch(
      ["setup", "defend", "readback", "--region", at.region, "--journal", makeTempDir("readback-")],
      {
        env: { AWS_REGION: at.region, AWS_PROFILE: "example" },
        stdout: (line) => out.push(line),
        stderr: (line) => err.push(line),
        exists: () => false,
        isTTY: false,
        loader,
        now: () => Date.parse("2026-10-20T10:00:00Z"),
        gateInvoke:
          () =>
          ({ path_targets }) => {
            previews.push(path_targets);
            const facts = {
              path_targets: path_targets as string[],
              deploy_assumers: [],
              path_access: [],
              alarm_targets: [],
              network: ["VpcId: local"],
              concurrency: "shared" as const,
            };
            return Promise.resolve({
              ok: true,
              op: "readback",
              deployment: { facts, sha256: deploymentSha256(facts) },
            });
          },
      },
    );
    if (key === "present") {
      expect(code, err.join("")).toBe(0);
      expect(previews).toEqual([expect.arrayContaining([keyArn])]);
      expect(out.join("")).toContain(`Measured target: ${keyArn}`);
    } else {
      expect(code).toBe(1);
      expect(err.join("")).toContain("Defend deployment access could not be read.");
      expect(err.join("")).toContain("deployment roles and boundary key");
      expect(err.join("")).toContain("wardensec-hub");
      expect(previews).toEqual([]);
    }
  });

  it("keeps the legacy role on an alpha.4 hub with no suffix parameter", async () => {
    const targets = targetArns(await read(true, false, null));
    const legacy = `arn:aws:iam::${SDK_ACCOUNT}:role/Wardensec-Deploy`;
    expect(targets).toContain(legacy);
    expect(targets).not.toContain(`${legacy}V2`);
  });
  it("discovers the installed deploy role from the protected hub", async () => {
    const targets = targetArns(await read(true, false, "V2"));
    const role = "arn:aws:iam::" + SDK_ACCOUNT + ":role/Wardensec-Deploy";
    expect(targets).toContain(role + "V2");
    expect(targets).not.toContain(role);
    await expect(read(true, false, "V3")).rejects.toThrow();
  });
  it("uses a zero ID only before creation and signs the allocated ID on the next reading", async () => {
    const planned = await read(false),
      created = await read(true);
    expect(planned.stacksets.stacksets.every((a) => a.endsWith(PLANNED_ID))).toBe(true);
    expect(planned.confirmKey.endsWith(PLANNED_ID)).toBe(true);
    expect(created.stacksets.stacksets.every((a) => a.endsWith(keyId))).toBe(true);
    expect(created.confirmKey.endsWith(keyId)).toBe(true);
    expect(targetArns(created)).not.toEqual(targetArns(planned));
  });
  it("does not turn a denied target lookup into a planned target", async () => {
    await expect(read(true, true)).rejects.toThrow();
  });
});
