import { describe, expect, it, vi } from "vitest";
import { TransportError } from "../awslite/http.js";
import { AwsCallError } from "./aws-call.js";
import { guardedCloudFormationSend, unreadCloudFormationOutcome } from "./cfn-guarded-send.js";
import { CloudFormationOutcomeUnknown } from "./cfn-reconciliation.js";
import { CFN_OUTCOME_READS, CFN_RECONCILIATION } from "./cfn-reconciliation-table.js";

const stackId =
  "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-hub/00000000-0000-4000-8000-000000000001";
const lost = new TransportError("deadline", "lost reply");
const noSleep = () => Promise.resolve();

const operations = Object.keys(CFN_RECONCILIATION) as (keyof typeof CFN_RECONCILIATION)[];

describe.each(operations)("guarded %s", (operation) => {
  it("records the request before the send and returns the send's answer", async () => {
    const order: string[] = [];
    const out = await guardedCloudFormationSend({
      operation,
      target: stackId,
      recordIntent: () => {
        order.push("record");
        return true;
      },
      onAcknowledged: () => void order.push("acknowledged"),
      send: () => {
        order.push("send");
        return Promise.resolve("sent");
      },
      read: () => Promise.resolve(null),
      sleep: noSleep,
    });
    expect(out).toBe("sent");
    expect(order).toEqual(["record", "send", "acknowledged"]);
  });

  it("settles a lost reply after acceptance by readback, with no second send", async () => {
    let reads = 0;
    const send = vi.fn().mockRejectedValue(lost);
    const out = await guardedCloudFormationSend({
      operation,
      target: stackId,
      recordIntent: () => true,
      send,
      read: () => Promise.resolve(reads++ < 1 ? null : { accepted: "readback" }),
      sleep: noSleep,
    });
    expect(out).toBe("readback");
    expect(send).toHaveBeenCalledOnce();
  });

  it("holds a lost reply before acceptance as unknown and never resends in the same session", async () => {
    const send = vi.fn().mockRejectedValue(lost);
    const read = vi.fn().mockResolvedValue({ notPresent: true as const });
    await expect(
      guardedCloudFormationSend({ operation, target: stackId, recordIntent: () => true, send, read, sleep: noSleep }),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation });
    expect(send).toHaveBeenCalledOnce();
    expect(read).toHaveBeenCalledTimes(CFN_OUTCOME_READS);
  });

  it("holds as unknown when every readback fails", async () => {
    const send = vi.fn().mockRejectedValue(lost);
    const read = vi.fn().mockRejectedValue(new TransportError("network", "read lost"));
    await expect(
      guardedCloudFormationSend({ operation, target: stackId, recordIntent: () => true, send, read, sleep: noSleep }),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation });
    expect(send).toHaveBeenCalledOnce();
  });

  it("on restart, reconciles the recorded request by readback before any send", async () => {
    const send = vi.fn().mockResolvedValue("resent");
    const out = await guardedCloudFormationSend({
      operation,
      target: stackId,
      recordIntent: () => false,
      send,
      read: () => Promise.resolve({ accepted: "already" }),
      sleep: noSleep,
      authorizeResend: () => Promise.resolve(true),
    });
    expect(out).toBe("already");
    expect(send).not.toHaveBeenCalled();
  });

  it("on restart, an empty read is unknown, never a resend", async () => {
    const send = vi.fn().mockResolvedValue("resent");
    const authorizeResend = vi.fn().mockResolvedValue(true);
    await expect(
      guardedCloudFormationSend({
        operation,
        target: stackId,
        recordIntent: () => false,
        send,
        read: () => Promise.resolve(null),
        sleep: noSleep,
        authorizeResend,
      }),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation });
    expect(send).not.toHaveBeenCalled();
    expect(authorizeResend).not.toHaveBeenCalled();
  });

  it("on restart, replays the saved request only when absence is proven and the table allows it", async () => {
    const send = vi.fn().mockResolvedValue("resent");
    const run = guardedCloudFormationSend({
      operation,
      target: stackId,
      recordIntent: () => false,
      send,
      read: () => Promise.resolve({ notPresent: true as const }),
      sleep: noSleep,
      authorizeResend: () => Promise.resolve(true),
    });
    if (CFN_RECONCILIATION[operation].resend === "never") {
      await expect(run).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation });
      expect(send).not.toHaveBeenCalled();
    } else {
      await expect(run).resolves.toBe("resent");
      expect(send).toHaveBeenCalledOnce();
    }
  });

  it("passes a pre-effect refusal through untouched and releases the recorded request", async () => {
    const refusal = new AwsCallError("cloudformation", operation, "ValidationError", 400);
    const discardRejected = vi.fn();
    const read = vi.fn();
    await expect(
      guardedCloudFormationSend({
        operation,
        target: stackId,
        recordIntent: () => true,
        discardRejected,
        send: () => Promise.reject(refusal),
        read,
        sleep: noSleep,
      }),
    ).rejects.toBe(refusal);
    expect(discardRejected).toHaveBeenCalledOnce();
    expect(read).not.toHaveBeenCalled();
  });
});

it("holds a send whose acknowledgement cannot be recorded as unknown", async () => {
  await expect(
    guardedCloudFormationSend({
      operation: "ExecuteChangeSet",
      target: stackId,
      recordIntent: () => true,
      onAcknowledged: () => {
        throw new Error("journal full");
      },
      send: () => Promise.resolve("sent"),
      read: () => Promise.resolve(null),
      sleep: noSleep,
    }),
  ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation: "ExecuteChangeSet" });
});

it("gives this layer's readback its chance when a port below already held the outcome unknown", async () => {
  const inner = new CloudFormationOutcomeUnknown("CreateChangeSet", stackId, lost);
  const send = vi.fn().mockRejectedValue(inner);
  await expect(
    guardedCloudFormationSend({
      operation: "CreateChangeSet",
      target: stackId,
      send,
      read: () => Promise.resolve({ accepted: "outer readback" }),
      sleep: noSleep,
    }),
  ).resolves.toBe("outer readback");
  expect(send).toHaveBeenCalledOnce();
  await expect(
    guardedCloudFormationSend({
      operation: "CreateChangeSet",
      target: stackId,
      send,
      read: () => Promise.resolve(null),
      sleep: noSleep,
    }),
  ).rejects.toBe(inner);
});

it("a door with no reader sends once and holds every lost reply unknown", async () => {
  const send = vi.fn().mockRejectedValue(lost);
  await expect(
    guardedCloudFormationSend({
      operation: "DeleteChangeSet",
      target: stackId,
      send,
      read: unreadCloudFormationOutcome,
      sleep: noSleep,
    }),
  ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation: "DeleteChangeSet" });
  expect(send).toHaveBeenCalledOnce();
});

describe("the five senders that held no reader", () => {
  const hubStackId = stackId;
  const edgeStackId = stackId.replace("wardensec-hub", "wardensec-edge");
  const changeSetId = `arn:aws:cloudformation:eu-west-1:111122223333:changeSet/wd-x/00000000-0000-4000-8000-000000000002`;

  it("administrator door create: reads back by exact name on its stack, sending once", async () => {
    const { WindowWorld } = await import("./__fixtures__/deploy-window.js");
    const { recordingAws } = await import("../setup/__fixtures__/verified.js");
    const { doorStackOps } = await import("../setup/doors.js");
    let sends = 0;
    const aws = recordingAws({
      "cloudformation:CreateChangeSet": () => {
        sends++;
        throw lost;
      },
    });
    const read = recordingAws({
      "cloudformation:DescribeChangeSet": (input) => ({
        ChangeSetId: changeSetId,
        ChangeSetName: input.ChangeSetName,
        StackId: hubStackId,
        StackName: "wardensec-hub",
      }),
    });
    const ops = doorStackOps({ aws, read, window: new WindowWorld().port() }, "A18");
    await expect(
      ops.createChangeSet({ StackName: "wardensec-hub", ChangeSetName: "wd-x", ClientToken: "tok" }, "eu-west-1"),
    ).resolves.toEqual({ id: changeSetId, stackId: hubStackId });
    expect(sends).toBe(1);
  });

  it("administrator door delete: reads back the change set's absence, sending once", async () => {
    const { WindowWorld } = await import("./__fixtures__/deploy-window.js");
    const { recordingAws } = await import("../setup/__fixtures__/verified.js");
    const { doorStackOps } = await import("../setup/doors.js");
    let sends = 0;
    let present = true;
    const aws = recordingAws({
      "cloudformation:DeleteChangeSet": () => {
        sends++;
        present = false;
        throw lost;
      },
    });
    const read = recordingAws({
      "cloudformation:DescribeChangeSet": () => {
        if (!present) throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
        return { ChangeSetId: changeSetId, StackId: hubStackId };
      },
    });
    const ops = doorStackOps({ aws, read, window: new WindowWorld().port() }, "A18");
    await expect(ops.deleteChangeSet({ changeSetId, stackId: hubStackId, region: "eu-west-1" })).resolves.not.toThrow();
    expect(sends).toBe(1);
  });

  it("administrator door termination protection: reads the stack's own flag back, sending once", async () => {
    const { WindowWorld } = await import("./__fixtures__/deploy-window.js");
    const { recordingAws } = await import("../setup/__fixtures__/verified.js");
    const { doorStackOps } = await import("../setup/doors.js");
    let sends = 0;
    let protection = false;
    const aws = recordingAws({
      "cloudformation:UpdateTerminationProtection": () => {
        sends++;
        protection = true;
        throw lost;
      },
    });
    const read = recordingAws({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [{ StackId: hubStackId, EnableTerminationProtection: protection }],
      }),
    });
    const ops = doorStackOps({ aws, read, window: new WindowWorld().port() }, "A18");
    await expect(ops.enableTerminationProtection?.(hubStackId, "eu-west-1")).resolves.not.toThrow();
    expect(sends).toBe(1);
  });

  it("removal caller's edge create: reads back through the session's own caller, sending once", async () => {
    const { WindowWorld } = await import("./__fixtures__/deploy-window.js");
    const { recordingAws } = await import("../setup/__fixtures__/verified.js");
    const { createEdgeUpdate, EDGE_STACK } = await import("../setup/edge-door.js");
    const token = "wd-edge-unprotect-test";
    let sends = 0;
    const door = recordingAws({
      "cloudformation:CreateChangeSet": () => {
        sends++;
        throw lost;
      },
    });
    const read = recordingAws({
      "cloudformation:DescribeChangeSet": () => ({
        ChangeSetId: changeSetId.replace("wd-x", token),
        ChangeSetName: token,
        StackId: edgeStackId,
        StackName: EDGE_STACK,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        Changes: [],
      }),
    });
    const out = await createEdgeUpdate(
      { door, read, window: new WindowWorld().port(), region: "eu-west-1", sleep: noSleep },
      {
        stack: edgeStackId,
        token,
        capabilities: [],
        parameterKeys: ["EdgeDeletionProtection"],
        setting: { key: "EdgeDeletionProtection", value: "off" },
      },
      (result) => result.Id ?? null,
      true,
    );
    expect(out).toMatchObject({ ok: true });
    expect(sends).toBe(1);
  });

  it("receipted delete with no proposal reader: reads back through the bootstrap caller, sending once", async () => {
    const { recordingAws } = await import("../setup/__fixtures__/verified.js");
    const { deleteReceiptedChangeSet } = await import("../setup/bootstrap/door.js");
    let sends = 0;
    let present = true;
    const aws = recordingAws({
      "cloudformation:DeleteChangeSet": () => {
        sends++;
        present = false;
        throw lost;
      },
      "cloudformation:DescribeChangeSet": () => {
        if (!present) throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
        return { ChangeSetId: changeSetId, StackId: hubStackId };
      },
    });
    await expect(deleteReceiptedChangeSet(aws, changeSetId, hubStackId)).resolves.not.toThrow();
    expect(sends).toBe(1);
  });
});
