import { describe, expect, it, vi } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import { AwsCallError } from "./aws-call.js";
import {
  ambiguousCloudFormationReply,
  reconcileRecordedCloudFormationRequest,
  startObservedStackOperation,
} from "./cfn-reconciliation.js";
import { CFN_OUTCOME_READS, CFN_RECONCILIATION } from "./cfn-reconciliation-table.js";

const token = "saved-request";
const ref = {
  region: "eu-west-1",
  stack: "wardensec-hub",
  token,
  exact: {
    stackId: "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-hub/00000000-0000-4000-8000-000000000001",
    owner: "aaaaaaaa",
  },
};
const lost = new TransportError("deadline", "lost reply");

describe.each(["ExecuteChangeSet", "CreateStack", "UpdateStack", "DeleteStack"] as const)("%s", (operation) => {
  it.each([0, 2])("continues after acceptance with %i lagging reads", async (lag) => {
    let reads = 0;
    const start = vi.fn().mockRejectedValue(lost);
    const stackOperation = vi.fn(async () => {
      await Promise.resolve();
      return reads++ < lag ? null : token;
    });
    const replay = { operation, authorize: vi.fn().mockResolvedValue(true) };
    await startObservedStackOperation(start, { stackOperation, sleep: vi.fn() }, ref, replay);
    expect(start).toHaveBeenCalledOnce();
    expect(stackOperation).toHaveBeenNthCalledWith(lag + 1, ref);
    expect(replay.authorize).not.toHaveBeenCalled();
  });

  it("keeps empty observations inconclusive at the documented spacing", async () => {
    const start = vi.fn().mockRejectedValue(lost);
    let time = 0;
    const times: number[] = [];
    const authorize = vi.fn().mockResolvedValue(true);
    await expect(
      startObservedStackOperation(
        start,
        {
          stackOperation: () => {
            times.push(time);
            return Promise.resolve(null);
          },
          sleep: (ms) => {
            time += ms;
            return Promise.resolve();
          },
        },
        ref,
        { operation, authorize },
      ),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(times).toEqual([0, 1_000, 2_000, 3_000]);
    expect(authorize).not.toHaveBeenCalled();
    expect(start).toHaveBeenCalledOnce();
  });

  it("keeps the receipt when a second opener takes over before retry", async () => {
    const start = vi.fn().mockRejectedValueOnce(lost);
    const port = { stackOperation: vi.fn().mockResolvedValue(null), sleep: vi.fn() };
    await expect(
      startObservedStackOperation(start, port, ref, { operation, authorize: vi.fn().mockResolvedValue(false) }),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(start).toHaveBeenCalledOnce();
  });
});

it("keeps a denied execute separate from an interrupted send", async () => {
  const error = new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403, undefined, null, null, {
    attempts: 2,
    elapsedMs: 1_000,
  });
  const send = vi.fn().mockRejectedValue(error);
  const stackOperation = vi.fn();
  const authorize = vi.fn();
  await expect(
    startObservedStackOperation(send, { stackOperation, sleep: vi.fn() }, ref, {
      operation: "ExecuteChangeSet",
      authorize,
    }),
  ).rejects.toBe(error);
  expect(send).toHaveBeenCalledOnce();
  expect(stackOperation).not.toHaveBeenCalled();
  expect(authorize).not.toHaveBeenCalled();
});

it.each([
  new AwsCallError("cloudformation", "DeleteChangeSet", "AccessDenied", 403),
  new AwsCallError("cloudformation", "DeleteChangeSet", "ValidationError", 400),
  new AwsError("cloudformation", "DeleteChangeSet", "denied", 403, "AccessDenied", null),
])("passes the cleanup response through without an outcome read ($code)", async (error) => {
  expect(ambiguousCloudFormationReply(error)).toBe(false);
  const send = vi.fn().mockRejectedValue(error);
  const stackOperation = vi.fn();
  await expect(startObservedStackOperation(send, { stackOperation, sleep: vi.fn() }, ref)).rejects.toBe(error);
  expect(send).toHaveBeenCalledOnce();
  expect(stackOperation).not.toHaveBeenCalled();
});

it.each([
  new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403),
  new AwsCallError("cloudformation", "ExecuteChangeSet", "Throttling", 429),
  new AwsError("cloudformation", "ExecuteChangeSet", "server", 500, "InternalError", null),
  lost,
])("keeps the original unknown after an unsuccessful resend ($name)", async (error) => {
  const sendSavedRequest = vi.fn().mockRejectedValue(error);
  await expect(
    reconcileRecordedCloudFormationRequest({
      operation: "ExecuteChangeSet",
      target: ref.exact.stackId,
      read: () => Promise.resolve({ notPresent: true }),
      sleep: vi.fn(),
      replay: { operation: "ExecuteChangeSet", authorize: () => Promise.resolve(true), sendSavedRequest },
    }),
  ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", cause: error });
  expect(sendSavedRequest).toHaveBeenCalledOnce();
});

it.each(["TokenAlreadyExists", "InvalidChangeSetStatus"] as const)(
  "checks the recorded execution after a documented replay response (%s)",
  async (code) => {
    const repeated = new AwsError("cloudformation", "ExecuteChangeSet", "client", 400, code, null);
    let replayed = false;
    const sendSavedRequest = vi.fn(() => {
      replayed = true;
      return Promise.reject(repeated);
    });
    await expect(
      reconcileRecordedCloudFormationRequest({
        operation: "ExecuteChangeSet",
        target: ref.exact.stackId,
        read: () => Promise.resolve(replayed ? { accepted: "same execution" } : { notPresent: true }),
        sleep: vi.fn(),
        replay: { operation: "ExecuteChangeSet", authorize: () => Promise.resolve(true), sendSavedRequest },
      }),
    ).resolves.toBe("same execution");
    expect(sendSavedRequest).toHaveBeenCalledOnce();
  },
);

it("treats a server error as uncertain", async () => {
  const error = new AwsCallError("cloudformation", "DeleteChangeSet", "ServiceUnavailable", 503);
  const stackOperation = vi.fn().mockResolvedValue(null);
  await expect(
    startObservedStackOperation(() => Promise.reject(error), { stackOperation, sleep: vi.fn() }, ref),
  ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(stackOperation).toHaveBeenCalledTimes(CFN_OUTCOME_READS);
});

describe.each(Object.keys(CFN_RECONCILIATION) as (keyof typeof CFN_RECONCILIATION)[])(
  "%s recorded request recovery contract",
  (operation) => {
    it.each(["before send", "after send", "after reply", "restart after losing the fence"] as const)(
      "recovers a fresh session after interruption %s",
      async (cutoff) => {
        // Only the request receipt and the provider's observed state cross the session boundary.
        const receipt = JSON.stringify({ operation, target: ref.exact.stackId, token: ref.token });
        const leaseStillHeld = cutoff !== "restart after losing the fence";
        let executions = cutoff === "after send" || cutoff === "after reply" ? 1 : 0;
        const restarted = JSON.parse(receipt) as { operation: typeof operation; target: string; token: string };
        const authorize = vi.fn().mockResolvedValue(leaseStillHeld);
        const sendSavedRequest = vi.fn(async () => {
          await Promise.resolve();
          expect(restarted.token).toBe(ref.token);
          expect(executions).toBe(0);
          executions++;
          return "accepted";
        });
        const recovered = reconcileRecordedCloudFormationRequest({
          operation: restarted.operation,
          target: restarted.target,
          read: () => Promise.resolve(executions ? { accepted: "accepted" } : { notPresent: true }),
          sleep: vi.fn(),
          replay: { operation, authorize, sendSavedRequest },
        });
        const canReplay = cutoff === "before send" && CFN_RECONCILIATION[operation].resend !== "never";
        if (executions || canReplay) await expect(recovered).resolves.toBe("accepted");
        else await expect(recovered).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation });
        expect(sendSavedRequest).toHaveBeenCalledTimes(canReplay ? 1 : 0);
        expect(executions).toBeLessThanOrEqual(1);
        expect(JSON.stringify(restarted)).toBe(receipt);
      },
    );
  },
);
