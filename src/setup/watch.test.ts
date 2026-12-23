import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { awsError, fakeAws, STACK_ID } from "./__fixtures__/acts.js";
import {
  eventLine,
  firstFailure,
  inProgress,
  newStackEvents,
  type StackEvent,
  survivingResources,
  watchStack,
} from "./watch.js";

const T = (seconds: number) => new Date(Date.UTC(2026, 8, 12, 14, 50, seconds)).toISOString();

const event = (over: Partial<StackEvent> = {}): StackEvent => ({
  eventId: "e1",
  timestamp: T(0),
  logicalId: "StateBucket",
  resourceType: "AWS::S3::Bucket",
  status: "CREATE_IN_PROGRESS",
  reason: "",
  ...over,
});

function awsEvent(e: StackEvent) {
  return {
    EventId: e.eventId,
    Timestamp: new Date(e.timestamp),
    LogicalResourceId: e.logicalId,
    ResourceType: e.resourceType,
    ResourceStatus: e.status,
    ...(e.reason === "" ? {} : { ResourceStatusReason: e.reason }),
  };
}

const stack = (status: string) => ({
  Stacks: [{ StackId: STACK_ID, StackName: "wardensec-hub", StackStatus: status }],
});

describe("what counts as terminal", () => {
  it("is 'not in progress', so a CREATE_FAILED with a rollback still running is not it", () => {
    expect(inProgress("CREATE_IN_PROGRESS")).toBe(true);
    expect(inProgress("ROLLBACK_IN_PROGRESS")).toBe(true);
    expect(inProgress("UPDATE_COMPLETE_CLEANUP_IN_PROGRESS")).toBe(true);
    expect(inProgress("REVIEW_IN_PROGRESS")).toBe(true);
    expect(inProgress("CREATE_COMPLETE")).toBe(false);
    expect(inProgress("ROLLBACK_COMPLETE")).toBe(false);
  });
});

describe("reading new events", () => {
  it("returns them oldest first and never returns one twice", async () => {
    const pages = [
      { StackEvents: [awsEvent(event({ eventId: "e2", timestamp: T(2) })), awsEvent(event({ eventId: "e1" }))] },
      { StackEvents: [awsEvent(event({ eventId: "e3", timestamp: T(3) })), awsEvent(event({ eventId: "e2" }))] },
    ];
    let call = 0;
    const { aws } = fakeAws(() => pages[Math.min(call++, 1)] ?? {});
    const seen = new Set<string>();
    const first = await newStackEvents(aws, STACK_ID, seen, new Date(T(0)));
    expect(first.map((e) => e.eventId)).toEqual(["e1", "e2"]);
    const second = await newStackEvents(aws, STACK_ID, seen, new Date(T(0)));
    expect(second.map((e) => e.eventId)).toEqual(["e3"]);
  });

  it("stops paging at an event older than the watch itself", async () => {
    const { aws, calls } = fakeAws(() => ({
      StackEvents: [awsEvent(event({ eventId: "new", timestamp: T(9) })), awsEvent(event({ eventId: "old" }))],
      NextToken: "more",
    }));
    const found = await newStackEvents(aws, STACK_ID, new Set(), new Date(T(5)));
    expect(found.map((e) => e.eventId)).toEqual(["new"]);
    expect(calls).toHaveLength(1);
  });

  it("prints time, status, logical id, type and the reason where there is one", () => {
    expect(eventLine(event({ timestamp: T(2) }))).toBe(
      "14:50:02  CREATE_IN_PROGRESS           StateBucket (AWS::S3::Bucket)",
    );
    expect(eventLine(event({ reason: "Resource creation Initiated" }))).toContain(
      "\n           Resource creation Initiated",
    );
  });
});

describe("the watch", () => {
  const deps = (handler: Parameters<typeof fakeAws>[0], out: string[] = []) => {
    const { aws, calls } = fakeAws(handler);
    return {
      deps: { aws, now: () => new Date(), sleep: () => Promise.resolve(), out: (l: string) => void out.push(l) },
      calls,
      out,
    };
  };

  it("prints every event as it lands and ends at the terminal status", async () => {
    const statuses = ["CREATE_IN_PROGRESS", "CREATE_COMPLETE"];
    let poll = 0;
    const printed: string[] = [];
    const { deps: d } = deps((action) => {
      if (action === "DescribeStacks") return stack(statuses[Math.min(poll++, 1)] ?? "CREATE_COMPLETE");
      return {
        StackEvents: [awsEvent(event({ eventId: `e${poll}`, timestamp: T(poll), status: "CREATE_IN_PROGRESS" }))],
      };
    }, printed);
    const end = await watchStack(d, { stack: STACK_ID, since: new Date(T(0)), budgetMs: 60_000, intervalMs: 0 });
    expect(end.end).toBe("terminal");
    expect(end.end === "terminal" && end.status).toBe("CREATE_COMPLETE");
    expect(printed.length).toBeGreaterThan(0);
  });

  // Running out of time is not the stack failing. CloudFormation goes on building whether anyone is looking or not.
  it("ends UNKNOWN, not failed, when it runs out of time", async () => {
    let at = 0;
    const { aws } = fakeAws((action) => (action === "DescribeStacks" ? stack("CREATE_IN_PROGRESS") : {}));
    const end = await watchStack(
      { aws, now: () => new Date(at++ * 10_000), sleep: () => Promise.resolve(), out: () => undefined },
      { stack: STACK_ID, since: new Date(0), budgetMs: 20_000, intervalMs: 0 },
    );
    expect(end.end).toBe("timeout");
    expect(end.end === "timeout" && end.lastStatus).toBe("CREATE_IN_PROGRESS");
  });

  it("hands the error back rather than guessing, and remembers the last status it saw", async () => {
    let poll = 0;
    const { aws } = fakeAws((action) => {
      if (action !== "DescribeStacks") return {};
      return poll++ === 0 ? stack("CREATE_IN_PROGRESS") : awsError("ExpiredToken", 403);
    });
    const end = await watchStack(
      { aws, now: () => new Date(), sleep: () => Promise.resolve(), out: () => undefined },
      { stack: STACK_ID, since: new Date(0), budgetMs: 60_000, intervalMs: 0 },
    );
    expect(end.end).toBe("error");
    expect(end.end === "error" && end.lastStatus).toBe("CREATE_IN_PROGRESS");
    expect(end.end === "error" && end.error).toBeInstanceOf(AwsCallError);
    expect(end.end === "error" && (end.error as AwsCallError).code).toBe("ExpiredToken");
  });
});

describe("reading a failure out of the event stream", () => {
  // A failed stack writes one failure for the resource that broke and then one for every resource the rollback
  // touches. The first by time is the cause; the rest are consequences.
  it("takes the first failure by time, not the first AWS happened to return", () => {
    const events = [
      event({ eventId: "a", timestamp: T(20), status: "CREATE_FAILED", logicalId: "Alarm", reason: "cancelled" }),
      event({
        eventId: "b",
        timestamp: T(10),
        status: "CREATE_FAILED",
        logicalId: "HubReadOnlyRole",
        reason: "AccessDenied on iam:CreateRole",
      }),
      event({
        eventId: "c",
        timestamp: T(30),
        status: "ROLLBACK_IN_PROGRESS",
        resourceType: "AWS::CloudFormation::Stack",
      }),
    ];
    expect(firstFailure(events)?.logicalId).toBe("HubReadOnlyRole");
    expect(firstFailure([])).toBeNull();
  });

  it("names what is still standing, and forgets what the rollback removed", () => {
    const events = [
      event({ eventId: "1", status: "CREATE_COMPLETE", logicalId: "StateBucket" }),
      event({ eventId: "2", status: "CREATE_COMPLETE", logicalId: "StateKey" }),
      event({ eventId: "3", status: "DELETE_COMPLETE", logicalId: "StateKey" }),
      event({
        eventId: "4",
        status: "CREATE_COMPLETE",
        logicalId: "ignored",
        resourceType: "AWS::CloudFormation::Stack",
      }),
    ];
    expect(survivingResources(events)).toEqual(["StateBucket"]);
  });
});
