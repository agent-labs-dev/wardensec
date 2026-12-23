import { describe, expect, it } from "vitest";
import { serialEstateFixture } from "../../install/__fixtures__/serial-estate.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { serialPhysicalRole, serialRoleArn } from "../../install/serial-window-authority.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import {
  detachSerialFuseForBaseDeletion,
  freezeRemovalWindow,
  JOURNAL_DELETED,
  serialRemovalOrder,
} from "./window-freeze.js";

const scope = { partition: "aws", account: "111122223333", region: "us-east-1", install: "abcd2345" };
const bucket = `wardensec-release-${scope.account}-${scope.install}`;

describe("the removal's journal freeze", () => {
  it("names the administrator removal, not a resume, when journal history remains without a current journal", async () => {
    const actions: string[] = [];
    const aws: AwsCaller = {
      call: (service, action, _input, output) => {
        actions.push(action);
        if (action === "GetObject") return Promise.reject(new AwsCallError(service, action, "NoSuchKey", 404));
        if (action === "ListObjectVersions")
          return Promise.resolve(
            output.parse({
              IsTruncated: false,
              Versions: [{ Key: "release/one.tgz", VersionId: "v1" }],
              DeleteMarkers: [{ Key: "deploy-window.json", VersionId: "d1" }],
            }),
          );
        return Promise.reject(new Error(`unexpected ${action}`));
      },
    };
    const inspected = { bucket, versions: [{ Key: "release/one.tgz", VersionId: "v1" }] };
    const error = await freezeRemovalWindow(aws, scope, "stack-arn", { dir: "/j", files: memoryNamesIo() }, inspected)
      .then(() => null)
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toBe(JOURNAL_DELETED);
    expect(JOURNAL_DELETED).toContain("administrator removal");
    expect(JOURNAL_DELETED).not.toMatch(/\bResume\b/);
    expect(actions).not.toContain("PutObject");
  });
});

describe("the serial fuse's role-deleting boundary", () => {
  it.each([
    "clear",
    "ghost lease",
    "changed ghost lease",
    "wrong role",
    "window tag",
    "inline grant",
    "managed grant",
    "release present",
    // A02 stopped before it made the release store: the proof names the store, which is read again by name.
    "store never made",
    "store made since",
    // Review: an inconclusive read of the store, by its ARN or by its name, never lets the detach through.
    ...(["arn", "store"] as const).flatMap((by) =>
      (["paged", "empty", "other stack", "validation", "denied", "timeout", "network"] as const).map(
        (read) => `${by} read ${read}` as const,
      ),
    ),
  ] as const)("rechecks the physical role and all inventories before a detach (%s)", async (condition) => {
    const files = memoryNamesIo();
    const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-base/deadbeef`;
    const release = condition.startsWith("store")
      ? "wardensec-release"
      : `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-release/abcdef`;
    const described: string[] = [];
    const arn = serialRoleArn(scope.account, scope.partition);
    const roleId = "AROAEXAMPLEEXAMPLE01";
    const fuse = `arn:aws:iam::${scope.account}:policy/Wardensec-Deploy-Fuse`;
    const detach: string[] = [];
    const ghost = "wardensec:window:admin:0000000000000001";
    const writes: string[] = [];
    let tagReads = 0;
    files.mkdir(`/j/${scope.install}`);
    files.write(
      `/j/${scope.install}/uninstall-window-freeze-stopped-serial`,
      JSON.stringify({
        base: stackId,
        release,
        role: serialPhysicalRole(arn, roleId),
        version: "frozen-version",
      }),
    );
    const aws: AwsCaller = {
      call: (service, action, input, output) => {
        switch (action) {
          case "DescribeStacks": {
            described.push(String(input.StackName));
            const fault = /read (.+)$/.exec(condition)?.[1];
            if (fault === "paged") return Promise.resolve(output.parse({ Stacks: [], NextToken: "more" }));
            if (fault === "empty") return Promise.resolve(output.parse({ Stacks: [] }));
            if (fault === "other stack")
              return Promise.resolve(
                output.parse({
                  Stacks: [{ StackId: stackId, StackName: "wardensec-base", StackStatus: "DELETE_COMPLETE" }],
                }),
              );
            if (fault === "validation")
              return Promise.reject(new AwsCallError(service, action, "ValidationError", 400, "Rate exceeded"));
            if (fault === "denied") return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
            if (fault === "timeout") return Promise.reject(new AwsCallError(service, action, "Timeout", null));
            if (fault === "network") return Promise.reject(new Error("socket hang up"));
            if (condition === "release present" || condition === "store made since")
              return Promise.resolve(
                output.parse({
                  Stacks: [{ StackId: release, StackName: "wardensec-release", StackStatus: "CREATE_COMPLETE" }],
                }),
              );
            // CloudFormation still describes a deleted stack by its ARN; a name it never had does not exist.
            if (String(input.StackName).startsWith("arn:"))
              return Promise.resolve(
                output.parse({
                  Stacks: [{ StackId: release, StackName: "wardensec-release", StackStatus: "DELETE_COMPLETE" }],
                }),
              );
            return Promise.reject(new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist"));
          }
          case "GetRole":
            return Promise.resolve(
              output.parse({
                Role: {
                  RoleName: "Wardensec-DeployV2",
                  Arn: arn,
                  Path: "/",
                  RoleId: condition === "wrong role" ? "AROAEXAMPLEEXAMPLE02" : roleId,
                },
              }),
            );
          case "ListRoleTags":
            tagReads += 1;
            return Promise.resolve(
              output.parse({
                IsTruncated: false,
                Tags: [
                  { Key: "product", Value: "wardensec" },
                  { Key: "wardensec:hosting", Value: "eks" },
                  { Key: "wardensec:install", Value: scope.install },
                  ...(condition === "window tag"
                    ? [{ Key: "wardensec:window:stack:0000000000000001", Value: "1" }]
                    : []),
                  ...((condition === "ghost lease" || condition === "changed ghost lease") && !writes.includes("untag")
                    ? [{ Key: ghost, Value: condition === "changed ghost lease" && tagReads > 1 ? "2" : "1" }]
                    : []),
                ],
              }),
            );
          case "ListAttachedRolePolicies":
            return Promise.resolve(
              output.parse({
                IsTruncated: false,
                AttachedPolicies: [
                  ...(detach.length === 0 ? [{ PolicyArn: fuse }] : []),
                  ...(condition === "managed grant" ? [{ PolicyArn: `${fuse}-unexpected` }] : []),
                ],
              }),
            );
          case "ListRolePolicies":
            return Promise.resolve(
              output.parse({ IsTruncated: false, PolicyNames: condition === "inline grant" ? ["other"] : [] }),
            );
          case "DetachRolePolicy":
            expect(input).toEqual({ RoleName: "Wardensec-DeployV2", PolicyArn: fuse });
            detach.push(fuse);
            writes.push("detach");
            return Promise.resolve(output.parse({}));
          case "UntagRole":
            expect(input).toEqual({ RoleName: "Wardensec-DeployV2", TagKeys: [ghost] });
            writes.push("untag");
            return Promise.resolve(output.parse({}));
          default:
            return Promise.reject(new Error(`unexpected ${action}`));
        }
      },
    };
    const result = detachSerialFuseForBaseDeletion({
      aws,
      scope,
      stackId,
      local: { dir: "/j", files },
      run: "stopped",
      frozenVersion: "frozen-version",
      baseParameters: { DeployJournalVersion: "admission", InstallId: scope.install, Hosting: "eks" },
    });
    const passes = condition === "clear" || condition === "ghost lease" || condition === "store never made";
    if (passes) await expect(result).resolves.toBeUndefined();
    else await expect(result).rejects.toThrow();
    expect(detach).toEqual(passes ? [fuse] : []);
    expect(writes).toEqual(condition === "ghost lease" ? ["untag", "detach"] : passes ? ["detach"] : []);
    if (condition.startsWith("store")) expect(described).toContain("wardensec-release");
  });
});

it.each(["active recovery", "base update"])("refuses to freeze a serial journal held by %s", async (hold) => {
  const f = await serialEstateFixture(scope);
  const base = f.bound;
  const holder =
    hold === "base update"
      ? {
          baseUpdate: {
            id: base.state.owner,
            stackId: f.stackArn("wardensec-base-deploy"),
            changeSetId: `arn:aws:cloudformation:${scope.region}:${scope.account}:changeSet/update/abc`,
            token: "update",
          },
        }
      : { phase: "recovery" as const };
  const current = await f.journal.replace(base, { ...base.state, ...holder });
  const aws = f.door({
    call: (_service, action, _input, output) => {
      if (action === "DescribeStacks") return Promise.resolve(output.parse({ Stacks: [f.baseStack()] }));
      if (action === "ListObjectVersions")
        return Promise.resolve(
          output.parse({
            IsTruncated: false,
            Versions: [{ Key: "deploy-window.json", VersionId: current.version }],
          }),
        );
      return Promise.reject(new Error(`unexpected ${action}`));
    },
  });
  await expect(
    freezeRemovalWindow(
      aws,
      scope,
      f.stackArn("wardensec-release"),
      { dir: "/j", files: memoryNamesIo() },
      { bucket, versions: [] },
    ),
  ).rejects.toThrow(/still holds a window/);
  expect(f.calls).not.toContain("PutObject");
});

it("preserves a conflicting protocol-one journal hold without looking up the base", async () => {
  const calls: string[] = [];
  const body = Buffer.from(JSON.stringify({ protocol: 1, bad: true }));
  const aws: AwsCaller = {
    call: (_service, action, _input, output) => {
      calls.push(action);
      if (action !== "GetObject") return Promise.reject(new Error("must preserve the original hold"));
      return Promise.resolve(
        output.parse({
          VersionId: "1",
          ETag: '"1"',
          ContentLength: body.length,
          Body: { transformToByteArray: () => Promise.resolve(body) },
        }),
      );
    },
  };
  await expect(
    freezeRemovalWindow(aws, scope, "stack-arn", { dir: "/j", files: memoryNamesIo() }, { bucket, versions: [] }),
  ).rejects.toThrow(/conflicting evidence/);
  expect(calls).toEqual(["GetObject"]);
});

it("keeps the serial fuse policy stack until after the role-deleting base stack", () => {
  const found = new Map([
    ["wardensec-release", {}],
    ["wardensec-base-deploy", {}],
    ["wardensec-base", { Parameters: [{ ParameterKey: "DeployJournalVersion", ParameterValue: "1" }] }],
  ]);
  expect([...serialRemovalOrder(found).keys()]).toEqual([
    "wardensec-release",
    "wardensec-base",
    "wardensec-base-deploy",
  ]);
  expect([...found.keys()]).toEqual(["wardensec-release", "wardensec-base-deploy", "wardensec-base"]);
});

it("puts the foundation last when stopped removal discovers it first", () => {
  const found = new Map([
    ["wardensec-release-foundation", {}],
    ["wardensec-release", {}],
    ["wardensec-base-deploy", {}],
    ["wardensec-base", { Parameters: [{ ParameterKey: "DeployJournalVersion", ParameterValue: "1" }] }],
  ]);
  expect([...serialRemovalOrder(found).keys()]).toEqual([
    "wardensec-release",
    "wardensec-base",
    "wardensec-base-deploy",
    "wardensec-release-foundation",
  ]);
});
