import { describe, expect, it } from "vitest";
import type { StackEventSummary } from "../../awslite/svc/cloudformation.js";
import { ecsBlockersDeleted, ecsRemovalSettlement } from "../../install/ecs-removal-settlement.js";

const id = "original-stack-arn";
const token = "original-removal-token";
const event = (at: number, status: string, fields: Partial<StackEventSummary> = {}): StackEventSummary => ({
  stackId: id,
  clientRequestToken: token,
  logicalResourceId: "wardensec-ecs",
  resourceType: "AWS::CloudFormation::Stack",
  resourceStatus: status,
  resourceStatusReason: null,
  timestamp: new Date(at),
  ...fields,
});
const root = event(3000, "DELETE_FAILED");
const child = event(2000, "DELETE_FAILED", {
  logicalResourceId: "Cluster",
  resourceType: "AWS::ECS::Cluster",
  resourceStatusReason: "ClusterContainsTasksException private provider detail",
});
const start = event(1000, "DELETE_IN_PROGRESS");
const read = (
  events: StackEventSummary[],
  status: "DELETE_FAILED" | "DELETE_COMPLETE" = "DELETE_FAILED",
  after = Number.NEGATIVE_INFINITY,
) =>
  ecsRemovalSettlement(
    { describeStackEvents: async () => ({ items: events, next: null }) },
    id,
    token,
    status,
    () => true,
    after,
  );

describe("latest ECS removal operation attribution", () => {
  it("reads a complete interval across all pages and returns a typed cause without provider prose", async () => {
    const tokens: (string | null)[] = [];
    const result = await ecsRemovalSettlement(
      {
        describeStackEvents: (arn, next) => {
          expect(arn).toBe(id);
          tokens.push(next);
          return Promise.resolve(
            next === null ? { items: [root, child], next: "page2" } : { items: [start], next: null },
          );
        },
      },
      id,
      token,
      "DELETE_FAILED",
    );
    expect(tokens).toEqual([null, "page2"]);
    expect(result).toMatchObject({
      cause: "tasks",
      failure: "RETIRE_DELETE_FAILED",
      operation: { start: 1000, end: 3000 },
    });
    expect(JSON.stringify(result)).not.toContain("private provider detail");
  });
  it.each([
    [root],
    [root, child],
    [root, child, event(1500, "DELETE_IN_PROGRESS"), start],
    [root, child, { ...start, timestamp: undefined }],
    [root, child, { ...start, clientRequestToken: "foreign" }],
    [event(4000, "UPDATE_IN_PROGRESS", { clientRequestToken: "foreign" }), root, child, start],
    [event(4000, "DELETE_IN_PROGRESS"), root, child, start],
    [root, { ...child, timestamp: new Date(3000) }, start],
    [root, { ...child, clientRequestToken: "foreign" }, start],
    [child, root, start],
    [root, child, { ...start, timestamp: new Date(3000) }],
  ])("refuses missing, foreign, unordered or ambiguous boundaries %#", async (...events) => {
    expect(await read(events)).toMatchObject({ cause: "unproven", failure: "RETIRE_INCOMPLETE" });
  });
  it("does not borrow the historical child cause when deterministic tokens repeat", async () => {
    const latest = [event(6000, "DELETE_FAILED"), event(4000, "DELETE_IN_PROGRESS"), root, child, start];
    expect(await read(latest)).toMatchObject({ cause: "other", operation: { start: 4000, end: 6000, blockers: [] } });
    expect(await read([event(6000, "DELETE_COMPLETE"), ...latest.slice(1)], "DELETE_COMPLETE")).toBe(true);
    expect(await read([root, child, start], "DELETE_FAILED", 3000)).toMatchObject({ cause: "unproven" });
  });
  it("uses each child's latest status within this operation", async () => {
    const complete = { ...child, timestamp: new Date(2500), resourceStatus: "DELETE_COMPLETE" };
    expect(await read([root, complete, child, start])).toMatchObject({ cause: "other", operation: { blockers: [] } });
    expect(await read([root, { ...child }, child, start])).toMatchObject({ cause: "unproven" });
  });

  it("refuses unread, repeated and exhausted pagination even with a historical match", async () => {
    for (const mode of ["unread", "repeat", "exhaust"] as const) {
      let calls = 0;
      const result = await ecsRemovalSettlement(
        {
          describeStackEvents: () => {
            calls++;
            if (mode === "unread") return Promise.reject(new Error("unread"));
            return Promise.resolve({
              items: calls === 1 ? [root, child, start] : [],
              next: mode === "repeat" ? "repeat" : String(calls),
            });
          },
        },
        id,
        token,
        "DELETE_FAILED",
      );
      expect(result).toMatchObject({ cause: "unproven" });
      expect(calls).toBeLessThanOrEqual(10);
    }
  });
  it("requires complete independent blocker reads with exact resource type and status", async () => {
    const result = await read([root, child, start]);
    const row = {
      logicalResourceId: "Cluster",
      resourceType: "AWS::ECS::Cluster",
      physicalResourceId: "wardensec",
      resourceStatus: "DELETE_COMPLETE",
    };
    expect(
      await ecsBlockersDeleted(
        {
          listStackResources: async (_id, next) =>
            next === null ? { items: [], next: "next" } : { items: [row], next: null },
        },
        id,
        result,
      ),
    ).toBe(true);
    for (const change of [{ resourceStatus: "DELETE_FAILED" }, { resourceType: "AWS::IAM::Role" }])
      expect(
        await ecsBlockersDeleted(
          { listStackResources: async () => ({ items: [{ ...row, ...change }], next: null }) },
          id,
          result,
        ),
      ).toBe(false);
    expect(
      await ecsBlockersDeleted({ listStackResources: async () => ({ items: [row], next: "repeated" }) }, id, result),
    ).toBe(false);
  });

  it("reserves time for closure without another evidence read", async () => {
    const result = await ecsRemovalSettlement(
      {
        describeStackEvents: () => {
          throw new Error("must not read");
        },
      },
      id,
      token,
      "DELETE_FAILED",
      () => false,
    );
    expect(result).toMatchObject({ cause: "unproven" });
  });
});
