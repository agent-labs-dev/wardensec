import { describe, expect, it, vi } from "vitest";
import { applyWindowOf } from "../gate/apply/window.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { openWindow, type WindowLease, type WindowPort } from "../install/deploy-window.js";
import { serialStackRequest } from "../install/window-context.js";
import { dispatchWindowQuery } from "../install/window-dispatch.js";
import {
  attemptProof,
  executeRecordedRollback,
  rollbackAttemptKey,
  rollbackTarget,
  signedConfiguration,
  signedConfigurationKey,
} from "./rollback.js";

const scope = {
  stack: "wardensec-hub",
  account: "111122223333",
  region: "us-east-1",
  role: "arn:aws:iam::111122223333:role/Wardensec-Deploy",
};
const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${scope.stack}/id`;
const token = "wd-window-fixture";
const last = "a".repeat(64);

function fixture() {
  const stack = { stackId, roleArn: scope.role, stackStatus: "UPDATE_ROLLBACK_FAILED" };
  const event = {
    stackId,
    resourceType: "AWS::CloudFormation::Stack",
    resourceStatus: "UPDATE_ROLLBACK_FAILED",
    clientRequestToken: token,
  };
  const cfn = {
    describeStacks: vi.fn().mockResolvedValue({ items: [stack], next: null }),
    describeStackEvents: vi.fn().mockResolvedValue({ items: [event], next: null }),
  };
  const objects = new Map([
    [rollbackAttemptKey(stackId, token), attemptProof(stackId, last)],
    [signedConfigurationKey(stackId, last), signedConfiguration(stackId, last)],
  ]);
  const read = (key: string) => Promise.resolve(objects.get(key) ?? null);
  return { stack, event, cfn, objects, read };
}

describe("continuing an already started rollback", () => {
  it("requires an exact failed operation and its previously signed destination", async () => {
    const { cfn, read, objects } = fixture();
    await expect(rollbackTarget(cfn, read, scope)).resolves.toEqual({ stackId, token, beforeSha256: last });
    objects.delete(signedConfigurationKey(stackId, last));
    await expect(rollbackTarget(cfn, read, scope)).resolves.toBeNull();
  });

  it("refuses an unrelated operation or a different role", async () => {
    const { cfn, read, stack, event } = fixture();
    cfn.describeStackEvents.mockResolvedValue({ items: [{ ...event, clientRequestToken: "other" }], next: null });
    await expect(rollbackTarget(cfn, read, scope)).resolves.toBeNull();
    cfn.describeStackEvents.mockResolvedValue({ items: [event], next: null });
    cfn.describeStacks.mockResolvedValue({ items: [{ ...stack, roleArn: "other" }], next: null });
    await expect(rollbackTarget(cfn, read, scope)).resolves.toBeNull();
  });
});

it("does not send a continuation when signed removal starts during the rollback receipt write", async () => {
  let removal = false;
  const sends: string[] = [];
  await expect(
    executeRecordedRollback(
      () => {
        removal = true;
        return Promise.resolve();
      },
      () => Promise.resolve(!removal),
      () => {
        sends.push("continue");
        return Promise.resolve();
      },
    ),
  ).rejects.toThrow("rollback authority changed");
  expect(sends).toEqual([]);
});

describe("serial rollback dispatch guards", () => {
  const owner = "abcd2345";
  async function open(options: { held?: boolean; legacy?: boolean; revoke?: boolean; noAuthority?: boolean } = {}) {
    const world = new WindowWorld(scope.account);
    world.tags.set("wardensec:hosting", "eks");
    world.stack(scope.region, scope.stack, "UPDATE_ROLLBACK_COMPLETE");
    const noop = () => Promise.resolve();
    const finish = vi.fn(noop);
    const activate = vi.fn((_lease: WindowLease) => Promise.resolve());
    const raw = world.port();
    const stackStatus = vi.fn(raw.stackStatus);
    const serial: WindowPort = {
      ...raw,
      roleGeneration: "2",
      stackStatus,
      serialWindow: {
        now: () => Promise.resolve(world.nowMs),
        activate,
        finish,
        begin: noop,
        claim: noop,
        dispatch: noop,
        terminal: noop,
        park: noop,
        reopen: noop,
        reconcile: noop,
      },
    };
    const port = options.legacy ? raw : { ...raw, stackStatus, openingPort: () => Promise.resolve(serial) };
    const prior = options.held ? await openWindow(port, "gate") : null;
    if (prior && !prior.ok) throw new Error(prior.detail);
    const send = vi.fn(noop);
    const canDispatch = vi.fn(() => Promise.resolve(!options.revoke || !serialStackRequest.getStore()));
    const execution = await applyWindowOf(
      { port, timeLeftMs: () => 0 },
      {
        rollbackOwner: owner,
        ...(options.noAuthority ? {} : { canDispatch }),
        execute: (arn, token) =>
          dispatchWindowQuery("ContinueUpdateRollback", send, scope.region, {
            StackName: arn,
            ClientRequestToken: token,
            RoleARN: `${scope.role}V2`,
          }),
        read: () => Promise.resolve({ status: "UPDATE_ROLLBACK_FAILED", updated: null }),
        regionOf: () => scope.region,
      },
      prior?.lease,
    )();
    if (!execution.ok) throw new Error(execution.issue.detail);
    return { execution, send, canDispatch, world, activate, stackStatus, finish };
  }

  it.each(["held", "legacy", "create", "change set"])(
    "refuses a %s window or target before rollback dispatch",
    async (cause) => {
      const { execution, send } = await open({ held: cause === "held", legacy: cause === "legacy" });
      const arn = cause === "change set" ? stackId.replace(":stack/", ":changeSet/") : stackId;
      const original = cause === "create" ? { stackId, owner, token } : undefined;
      await expect(execution.execute(arn, scope.stack, original)).rejects.toThrow(
        "own serial window and exact stack ARN",
      );
      expect(send).not.toHaveBeenCalled();
    },
  );

  it.each(["revoked", "absent"])("stops at transport when rollback authority is %s", async (cause) => {
    const { execution, send, canDispatch } = await open({
      revoke: cause === "revoked",
      noAuthority: cause === "absent",
    });
    await expect(execution.execute(stackId, scope.stack)).rejects.toThrow("rollback authority changed");
    if (cause === "revoked") {
      expect(canDispatch).toHaveReturnedWith(expect.any(Promise));
      expect(await canDispatch.mock.results[0]?.value).toBe(true);
      expect(await canDispatch.mock.results.at(-1)?.value).toBe(false);
    }
    expect(send).not.toHaveBeenCalled();
  });

  it("does not start a close or read the marked stack after lease verification fails", async () => {
    const { execution, send, activate, stackStatus, finish, world } = await open();
    await execution.execute(stackId, scope.stack);
    expect(send).toHaveBeenCalledOnce();
    const lease = activate.mock.calls[0]?.[0];
    if (!lease?.marker) throw new Error("missing rollback marker");
    lease.verificationFailure = "lost lease evidence";
    await execution.close();
    expect(stackStatus).not.toHaveBeenCalled();
    expect(finish).not.toHaveBeenCalled();
    expect(world.open()).toBe(true);
  });

  it("keeps the original operation error when the close also fails", async () => {
    const { execution, finish, send } = await open();
    const failure = new Error("continuation refused");
    send.mockRejectedValue(failure);
    finish.mockRejectedValue(new Error("close failed"));
    await expect(execution.execute(stackId, scope.stack).finally(execution.close)).rejects.toBe(failure);
    expect(finish).toHaveBeenCalledOnce();
  });
});
