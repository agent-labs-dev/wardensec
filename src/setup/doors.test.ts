import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { FuseLockStoreAbsent } from "../install/deploy-window.js";
import { missingStackError, SDK_ACCOUNT, SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { setupAws } from "./aws.js";
import { bootstrapAws } from "./bootstrap/door.js";
import { administratorDoorOf, doorStackOps } from "./doors.js";
import { edgeDoorAws } from "./edge-door.js";

// The administrator door's stack writes: a reply lost after AWS accepted is read back through the same
// administrator session's read caller, and no send is ever repeated to find out.

const REGION = "eu-west-1";
it("allows twenty seconds for each setup door without changing explicit call deadlines", async () => {
  const signals: AbortSignal[] = [];
  class Client {
    send(_command: unknown, { abortSignal }: { abortSignal: AbortSignal }) {
      signals.push(abortSignal);
      return new Promise(() => undefined);
    }
  }
  class Command {}
  const opts = {
    region: REGION,
    account: new WindowWorld().account,
    partition: "aws",
    loader: () =>
      Promise.resolve({
        CloudFormationClient: Client,
        STSClient: Client,
        DescribeStacksCommand: Command,
        GetCallerIdentityCommand: Command,
        DeleteChangeSetCommand: Command,
      }),
  };
  vi.useFakeTimers();
  try {
    const admin = administratorDoorOf(opts);
    const setup = setupAws(opts);
    const single = { singleAttempt: true };
    const calls = [
      setup.call("sts", "GetCallerIdentity", {}, z.unknown(), { ...single, timeoutMs: 100 }),
      setup.call("sts", "GetCallerIdentity", {}, z.unknown(), single),
      bootstrapAws(opts).call("cloudformation", "DescribeStacks", {}, z.unknown(), single),
      admin.read.call("cloudformation", "DescribeStacks", {}, z.unknown(), single),
      admin.aws.call("cloudformation", "DeleteChangeSet", {}, z.unknown(), single),
      edgeDoorAws(opts).door.call("cloudformation", "DeleteChangeSet", {}, z.unknown(), single),
    ].map((call) => call.catch((error: unknown) => error));
    await vi.advanceTimersByTimeAsync(19_999);
    expect(signals.map((s) => s.aborted)).toEqual([true, false, false, false, false, false]);
    await vi.advanceTimersByTimeAsync(1);
    expect(signals.every((s) => s.aborted)).toBe(true);
    for (const error of await Promise.all(calls)) expect(error).toMatchObject({ code: "Timeout" });
  } finally {
    vi.useRealTimers();
  }
});
describe.each([administratorDoorOf, edgeDoorAws])("administrator window %s", (makeDoor) => {
  it.each(["NoSuchEntity", "AccessDenied"])(
    "checks the fuse role when the lock bucket is missing (%s)",
    async (code) => {
      const { loader, calls } = sdkLoader({
        "cloudformation:DescribeStacks": ({ StackName }) => {
          if (StackName !== "wardensec-base") throw missingStackError(StackName);
          return {
            Stacks: [
              {
                StackName,
                StackId: "arn:aws:cloudformation:" + REGION + ":" + SDK_ACCOUNT + ":stack/wardensec-base/1",
                Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcd2345" }],
              },
            ],
          };
        },
        "s3:GetObject": () => {
          throw new SdkError("NoSuchBucket", 404);
        },
        "iam:GetRole": () => {
          throw new SdkError(code, code === "NoSuchEntity" ? 404 : 403);
        },
      });
      const { window } = makeDoor({ loader, region: REGION, account: SDK_ACCOUNT, partition: "aws" });
      const selected = await window.openingPort?.();
      const lock = selected?.fuse.lock?.get("ecs");
      if (code === "NoSuchEntity") await expect(lock).rejects.toBeInstanceOf(FuseLockStoreAbsent);
      else await expect(lock).rejects.toThrow("AccessDenied");
      expect(calls.filter((c) => c.service === "iam")).toEqual([
        { service: "iam", action: "GetRole", input: { RoleName: "Wardensec-Applier-Fuse" } },
      ]);
    },
  );
});

const STACK_ID = `arn:aws:cloudformation:${REGION}:111122223333:stack/wardensec-hub/00000000-0000-4000-8000-000000000001`;
const CHANGE_SET_ID = `arn:aws:cloudformation:${REGION}:111122223333:changeSet/wd-x/00000000-0000-4000-8000-000000000002`;
const lost = (action: string) => new AwsCallError("cloudformation", action, "ServiceUnavailable", 503);
const gone = () => new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);

function door(lose: ReadonlySet<string>) {
  const world = new WindowWorld();
  let changeSetPresent = false;
  let protection = false;
  const aws = recordingAws({
    "cloudformation:CreateChangeSet": () => {
      changeSetPresent = true;
      if (lose.has("CreateChangeSet")) throw lost("CreateChangeSet");
      return { Id: CHANGE_SET_ID, StackId: STACK_ID };
    },
    "cloudformation:ExecuteChangeSet": (input) => {
      world.op(REGION, "wardensec-hub", input.ClientRequestToken as string);
      if (lose.has("ExecuteChangeSet")) throw lost("ExecuteChangeSet");
      return {};
    },
    "cloudformation:DeleteChangeSet": () => {
      changeSetPresent = false;
      if (lose.has("DeleteChangeSet")) throw lost("DeleteChangeSet");
      return {};
    },
    "cloudformation:UpdateTerminationProtection": () => {
      protection = true;
      if (lose.has("UpdateTerminationProtection")) throw lost("UpdateTerminationProtection");
      return {};
    },
  });
  const read = recordingAws({
    "cloudformation:DescribeChangeSet": (input) => {
      if (lose.has("DescribeChangeSet")) throw lost("DescribeChangeSet");
      if (!changeSetPresent) throw gone();
      return {
        ChangeSetId: CHANGE_SET_ID,
        ChangeSetName: String(input.ChangeSetName).startsWith("arn:") ? "wd-x" : input.ChangeSetName,
        StackId: STACK_ID,
        StackName: "wardensec-hub",
      };
    },
    "cloudformation:DescribeStacks": () => {
      if (lose.has("DescribeStacks")) throw lost("DescribeStacks");
      return { Stacks: [{ StackId: STACK_ID, EnableTerminationProtection: protection }] };
    },
  });
  return { aws, read, ops: doorStackOps({ aws, read, window: world.port() }, "A18") };
}

const sends = (aws: ReturnType<typeof door>["aws"]) => aws.calls.map((c) => c.action);

describe("the administrator door's guarded sends", () => {
  it("tells the caller as an execute leaves, and a throw there keeps it from leaving", async () => {
    const { aws, ops } = door(new Set());
    const execute = { changeSetId: CHANGE_SET_ID, stackId: STACK_ID, clientToken: "tok", region: REGION };
    const onSend = vi.fn(() => {
      throw new Error("stopped");
    });
    await expect(ops.executeChangeSet({ ...execute, onSend })).rejects.toThrow("stopped");
    expect(onSend).toHaveBeenCalledOnce();
    expect(sends(aws)).toEqual([]);
  });

  it("reads back an execute whose reply was lost, by its request token, sending it once", async () => {
    const { aws, ops } = door(new Set(["ExecuteChangeSet"]));
    await ops.executeChangeSet({ changeSetId: CHANGE_SET_ID, stackId: STACK_ID, clientToken: "tok", region: REGION });
    expect(sends(aws)).toEqual(["ExecuteChangeSet"]);
  });

  it.each(["CreateChangeSet", "DeleteChangeSet", "UpdateTerminationProtection"] as const)(
    "reads back a lost %s reply after acceptance, sending it once",
    async (action) => {
      const { aws, read, ops } = door(new Set([action, ...(action === "DeleteChangeSet" ? [] : [])]));
      if (action === "DeleteChangeSet")
        await ops.createChangeSet({ StackName: "wardensec-hub", ChangeSetName: "wd-x", ClientToken: "tok" }, REGION);
      const before = sends(aws).length;
      const run =
        action === "CreateChangeSet"
          ? ops.createChangeSet({ StackName: "wardensec-hub", ChangeSetName: "wd-x", ClientToken: "tok" }, REGION)
          : action === "DeleteChangeSet"
            ? ops.deleteChangeSet({ changeSetId: CHANGE_SET_ID, stackId: STACK_ID, region: REGION })
            : ops.enableTerminationProtection?.(STACK_ID, REGION);
      await expect(run).resolves.not.toThrow();
      expect(sends(aws).slice(before)).toEqual([action]);
      expect(read.calls.length).toBeGreaterThan(0);
    },
  );

  it("holds a lost reply unknown when the door's own read also fails, and sends it once", async () => {
    const { aws, ops } = door(new Set(["CreateChangeSet", "DescribeChangeSet"]));
    await expect(
      ops.createChangeSet({ StackName: "wardensec-hub", ChangeSetName: "wd-x", ClientToken: "tok" }, REGION),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation: "CreateChangeSet" });
    expect(sends(aws)).toEqual(["CreateChangeSet"]);
  });

  it("passes a definite refusal through with no readback and no second send", async () => {
    const refused = new AwsCallError("cloudformation", "CreateChangeSet", "ValidationError", 400);
    const aws = recordingAws({
      "cloudformation:CreateChangeSet": () => {
        throw refused;
      },
    });
    const read = recordingAws({});
    const ops = doorStackOps({ aws, read, window: new WindowWorld().port() }, "A18");
    await expect(
      ops.createChangeSet({ StackName: "wardensec-hub", ChangeSetName: "wd-x", ClientToken: "tok" }, REGION),
    ).rejects.toBe(refused);
    expect(sends(aws)).toEqual(["CreateChangeSet"]);
    expect(read.calls).toEqual([]);
  });
});
