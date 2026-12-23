import { describe, expect, it } from "vitest";
import { A10 } from "../../tools/acts/a10.js";
import type { AwsCaller } from "../install/aws-call.js";
import type { Act } from "./act.js";
import { awaitGateStack, stillRunningLines } from "./execute.js";

// After the gate applies a pre-genesis act, setup waits for the stack as long as the act itself says it takes.

const STACK_ID = "arn:aws:cloudformation:eu-central-1:111122223333:stack/wardensec-edge/0b1c2d3e";
const act = {
  id: A10.id,
  stack: { name: "wardensec-edge", region: "eu-central-1" },
  disclosure: { typicalMs: A10.typicalMs },
} as unknown as Act;

function edgeStack(statusAt: (minute: number) => string, events: Record<string, unknown>[] = []) {
  let ms = 0;
  const aws = {
    call: (_service: string, action: string) => {
      if (action === "DescribeStacks") {
        return Promise.resolve({ Stacks: [{ StackId: STACK_ID, StackStatus: statusAt(ms / 60_000) }] });
      }
      if (action === "DescribeStackEvents") return Promise.resolve({ StackEvents: events });
      return Promise.reject(new Error(action));
    },
  } as unknown as AwsCaller;
  const sleep = (n: number) => {
    ms += n;
    return Promise.resolve();
  };
  return { aws, sleep, minutes: () => ms / 60_000 };
}

describe("waiting for a gate-applied stack", () => {
  it("waits out a 16-minute create of the front door, longer than the old fixed 15", async () => {
    const e = edgeStack((m) => (m < 16 ? "CREATE_IN_PROGRESS" : "CREATE_COMPLETE"));
    expect(await awaitGateStack(e.aws, act, { sleep: e.sleep, now: () => 0 })).toEqual({ state: "settled" });
    expect(e.minutes()).toBeGreaterThanOrEqual(16);
  });

  it("says still in progress, not failed, when the create outlasts three times the act's typical time", async () => {
    const e = edgeStack(() => "CREATE_IN_PROGRESS");
    const end = await awaitGateStack(e.aws, act, { sleep: e.sleep, now: () => 0 });
    expect(end).toEqual({
      state: "running",
      line: "wardensec-edge still reads CREATE_IN_PROGRESS after 60 minutes",
    });
    expect(e.minutes()).toBeGreaterThanOrEqual(59);
    expect(stillRunningLines(act, end.state === "running" ? end.line : "")[0]).toBe(
      "A10 is still in progress, which is not failed: wardensec-edge still reads CREATE_IN_PROGRESS after 60 minutes.",
    );
  });

  it("prints the stack's events as they come, and names the first failure when it rolls back", async () => {
    const at = new Date(1000).toISOString();
    const events = [
      {
        EventId: "e2",
        Timestamp: at,
        LogicalResourceId: "Certificate",
        ResourceType: "AWS::CertificateManager::Certificate",
        ResourceStatus: "CREATE_FAILED",
        ResourceStatusReason: "CAA record does not allow amazon.com",
      },
      {
        EventId: "e1",
        Timestamp: at,
        LogicalResourceId: "Certificate",
        ResourceType: "AWS::CertificateManager::Certificate",
        ResourceStatus: "CREATE_IN_PROGRESS",
        ResourceStatusReason: "",
      },
    ];
    const e = edgeStack((m) => (m < 1 ? "CREATE_IN_PROGRESS" : "ROLLBACK_FAILED"), events);
    const out: string[] = [];
    const end = await awaitGateStack(e.aws, act, { sleep: e.sleep, now: () => 0, out: (l) => out.push(l) });
    expect(end).toEqual({
      state: "failed",
      line: "wardensec-edge did not settle: ROLLBACK_FAILED; first failure Certificate: CAA record does not allow amazon.com",
    });
    expect(out.some((l) => l.includes("CREATE_IN_PROGRESS") && l.includes("Certificate"))).toBe(true);
  });
});
