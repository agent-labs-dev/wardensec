import { describe, expect, it } from "vitest";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../../install/__fixtures__/regional-window.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { recordingAws, verifiedWith } from "../__fixtures__/verified.js";
import { applyGateCode, type GateCodePlan } from "./gate-code.js";
import { type BootstrapDeps, bootstrapStack, followStore, sha256 } from "./index.js";

// Every bootstrap execute that sends StackName as the stack ARN must bind under the real serial journal:
// gate code (the base-update path) is exercised here end to end; deploy creates without a receipt and the
// store follow are exercised by the fresh A02 serial journey, whose window is the same journal.

const REGION = "eu-central-1";
const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const GATE = "wardensec-gate";
const GATE_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${GATE}/00000000-0000-4000-8000-000000000001`;
const BASE_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-base/00000000-0000-4000-8000-000000000003`;
const CHANGE_SET = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/wd-test/00000000-0000-4000-8000-000000000002`;
const ZIP_SHA = "c".repeat(64);
const STORE = "wardensec-release";
const STORE_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${STORE}/00000000-0000-4000-8000-000000000004`;
const STORE_CS = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/wd-store/00000000-0000-4000-8000-000000000005`;
const NODE_OLD = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Node-Old`;
const NODE_NEW = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Node-New`;

describe("bootstrap executes through a real V2 serial journal", () => {
  it("executes gate code with StackName bound to the exact stack ARN", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, GATE, "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    let executed = false;
    const parameters = (zipSha: string) => [
      { ParameterKey: "InstallId", ParameterValue: INSTALL },
      { ParameterKey: "DeployRoleSuffix", ParameterValue: "V2" },
      { ParameterKey: "GateBootstrap", ParameterValue: "yes" },
      { ParameterKey: "GateZipSha256", ParameterValue: zipSha },
    ];
    const aws = recordingAws({
      "cloudformation:DescribeStacks": (input) =>
        input.StackName === "wardensec-base"
          ? {
              Stacks: [
                {
                  StackId: BASE_ID,
                  StackName: "wardensec-base",
                  StackStatus: "CREATE_COMPLETE",
                  Parameters: [{ ParameterKey: "InstallId", ParameterValue: INSTALL }],
                  Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: serial.roleArn }],
                },
              ],
            }
          : {
              Stacks: [
                {
                  StackId: GATE_ID,
                  StackName: GATE,
                  StackStatus: executed ? "UPDATE_COMPLETE" : "CREATE_COMPLETE",
                  RoleARN: serial.roleArn,
                  CreationTime: new Date(world.nowMs),
                  Parameters: parameters(executed ? ZIP_SHA : "a".repeat(64)),
                },
              ],
            },
      "cloudformation:ExecuteChangeSet": (input) =>
        serial.send(REGION, "ExecuteChangeSet", input, () => {
          executed = true;
          world.op(REGION, GATE, String(input.ClientRequestToken));
          return Promise.resolve({});
        }),
      "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    });
    const plan: Extract<GateCodePlan, { state: "planned" }> = {
      state: "planned",
      read: { zip: { live: "a".repeat(64), release: ZIP_SHA }, template: { live: null, release: "t" }, genesis: false },
      changeSetId: CHANGE_SET,
      stackId: GATE_ID,
      name: "wd-test-123456",
      rows: [],
      release: "v0.0.0-test",
    };
    const result = await applyGateCode(
      {
        aws,
        window: serial.window,
        region: REGION,
        sleep: () => Promise.resolve(),
        pollMs: 1,
        gateStatus: () => Promise.resolve({ genesis_hash: null, mode: "pre_genesis", generation: null } as never),
        now: () => world.nowMs,
      },
      plan,
    );
    expect(result).toEqual({ ok: true });
    expect(executed).toBe(true);
    expect(serial.markers()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it.each([
    ["UsePreviousValue", true],
    ["omitted", false],
  ])("follows the release store on V2 when the change set carries InstallId as %s", async (_label, usePrevious) => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STORE, "UPDATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    let executed = false;
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackId: STORE_ID,
            StackName: STORE,
            StackStatus: "UPDATE_COMPLETE",
            Parameters: [
              { ParameterKey: "InstallId", ParameterValue: INSTALL },
              { ParameterKey: "NodeRoleArn", ParameterValue: executed ? NODE_NEW : NODE_OLD },
            ],
          },
        ],
      }),
      "cloudformation:CreateChangeSet": () => ({ Id: STORE_CS }),
      "cloudformation:DescribeChangeSet": () => ({
        ChangeSetId: STORE_CS,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        Parameters: [
          { ParameterKey: "NodeRoleArn", ParameterValue: NODE_NEW },
          ...(usePrevious ? [{ ParameterKey: "InstallId", UsePreviousValue: true }] : []),
        ],
        Changes: [
          {
            Type: "Resource",
            ResourceChange: {
              Action: "Modify",
              LogicalResourceId: "ChartRepository",
              ResourceType: "AWS::ECR::Repository",
              Replacement: "False",
            },
          },
        ],
      }),
      "cloudformation:ExecuteChangeSet": (input) =>
        serial.send(REGION, "ExecuteChangeSet", input, () => {
          executed = true;
          world.op(REGION, STORE, String(input.ClientRequestToken));
          return Promise.resolve({});
        }),
      "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    });
    const deps: BootstrapDeps = {
      aws,
      window: serial.window,
      region: REGION,
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
    };
    const release = { release_sha256: "b".repeat(64) } as unknown as VerifiedRelease;
    const out = await followStore(deps, release, serial.roleArn, { NodeRoleArn: NODE_NEW });
    expect(out).toEqual({ state: "updated" });
    expect(executed).toBe(true);
    expect(serial.markers()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("creates the release store without a receipt, bound to its exact stack ARN", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STORE, "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const template = new TextEncoder().encode(
      "AWSTemplateFormatVersion: '2010-09-09'\nDescription: release store\nResources: {}\n",
    );
    const zip = new TextEncoder().encode("PK gate zip bytes");
    const gate = new TextEncoder().encode("Resources: {}\n");
    const release = verifiedWith({
      "wardensec-release.yaml": { bytes: template, delivery: ["inline"] },
      "wardensec-gate.yaml": { bytes: gate, delivery: ["bucket"] },
      "wardensec-gate.zip": { bytes: zip },
    });
    const parameters: Record<string, string> = {
      BootstrapPrincipalArn: `arn:aws:iam::${ACCOUNT}:role/Admin`,
      GateTemplateSha256: sha256(gate),
      GateZipSha256: sha256(zip),
      InstallId: INSTALL,
      NodeRoleArn: "",
      Retiring: "no",
      DeployRoleSuffix: "V2",
    };
    let executed = false;
    const seen: unknown[] = [];
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () =>
        executed
          ? {
              Stacks: [
                {
                  StackId: STORE_ID,
                  StackName: STORE,
                  StackStatus: "CREATE_COMPLETE",
                  Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
                    ParameterKey,
                    ParameterValue,
                  })),
                },
              ],
            }
          : { Stacks: [] },
      "cloudformation:CreateChangeSet": () => ({ Id: STORE_CS, StackId: STORE_ID }),
      "cloudformation:DescribeChangeSet": () => ({
        ChangeSetId: STORE_CS,
        StackId: STORE_ID,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
          ParameterKey,
          ParameterValue,
        })),
        Changes: [],
      }),
      "cloudformation:ExecuteChangeSet": (input) =>
        serial.send(REGION, "ExecuteChangeSet", input, () => {
          seen.push(...serial.markers());
          executed = true;
          world.op(REGION, STORE, String(input.ClientRequestToken));
          return Promise.resolve({});
        }),
      "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    });
    const deps: BootstrapDeps = {
      aws,
      window: serial.window,
      region: REGION,
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
    };
    const out = await bootstrapStack(deps, {
      stack: STORE,
      release,
      template,
      parameters,
      roleArn: serial.roleArn,
    });
    expect(out, JSON.stringify(out)).toMatchObject({ state: "executed" });
    expect(executed).toBe(true);
    expect(seen.at(-1)).toMatchObject({ stack: STORE, exact: { stackId: STORE_ID, owner: INSTALL } });
    expect(serial.markers()).toEqual([]);
  });

  it("refuses gate code without executing when the install owner cannot be verified", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, GATE, "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    let executed = false;
    const aws = recordingAws({
      "cloudformation:DescribeStacks": (input) =>
        input.StackName === "wardensec-base"
          ? {
              Stacks: [
                {
                  StackId: BASE_ID,
                  StackName: "wardensec-base",
                  StackStatus: "CREATE_COMPLETE",
                  Parameters: [{ ParameterKey: "InstallId", ParameterValue: INSTALL }],
                  Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: serial.roleArn }],
                },
              ],
            }
          : {
              Stacks: [
                {
                  StackId: GATE_ID,
                  StackName: GATE,
                  StackStatus: "CREATE_COMPLETE",
                  RoleARN: serial.roleArn,
                  CreationTime: new Date(world.nowMs),
                  Parameters: [
                    { ParameterKey: "DeployRoleSuffix", ParameterValue: "V2" },
                    { ParameterKey: "GateBootstrap", ParameterValue: "yes" },
                    { ParameterKey: "GateZipSha256", ParameterValue: "a".repeat(64) },
                  ],
                },
              ],
            },
      "cloudformation:ExecuteChangeSet": () => {
        executed = true;
        return {};
      },
    });
    const plan: Extract<GateCodePlan, { state: "planned" }> = {
      state: "planned",
      read: { zip: { live: "a".repeat(64), release: ZIP_SHA }, template: { live: null, release: "t" }, genesis: false },
      changeSetId: CHANGE_SET,
      stackId: GATE_ID,
      name: "wd-test-123456",
      rows: [],
      release: "v0.0.0-test",
    };
    const result = await applyGateCode(
      {
        aws,
        window: serial.window,
        region: REGION,
        sleep: () => Promise.resolve(),
        pollMs: 1,
        gateStatus: () => Promise.resolve({ genesis_hash: null, mode: "pre_genesis", generation: null } as never),
        now: () => world.nowMs,
      },
      plan,
    );
    expect(result).toMatchObject({ ok: false, code: "stale" });
    expect(result.ok === false ? result.detail : "").toContain("InstallId could not be verified");
    expect(executed).toBe(false);
  });
});
