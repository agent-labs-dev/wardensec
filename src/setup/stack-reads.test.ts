import { describe, expect, it } from "vitest";
import { z } from "zod";
import { AwsCallError } from "../install/aws-call.js";
import { awsError, fakeAws } from "./__fixtures__/acts.js";
import { listStackSummaries } from "./a02.js";
import {
  describeEachResource,
  describeOneStack,
  pacedAll,
  STACK_READ_GAP_MS,
  STACK_READS_IN_FLIGHT,
} from "./stack-reads.js";

const Out = z.object({ StackResources: z.array(z.object({ LogicalResourceId: z.string() })) });
const ids = Array.from({ length: 155 }, (_, i) => `R${String(i).padStart(3, "0")}`);
const tick = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

describe("stack absence evidence", () => {
  it.each([
    ["Stack does not exist", true],
    ["Stack with id example does not exist", true],
    ["Stack [example] does not exist", true],
    ["Stack with id other does not exist", false],
    ["Stack [other] does not exist", false],
    ["Stack [example] does not exist today", false],
    ["Invalid template parameter", false],
    [undefined, false],
  ] as const)("binds a typed validation failure to the requested stack (%s)", async (detail, absent) => {
    const error = new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, detail);
    const read = describeOneStack({ call: () => Promise.reject(error) }, "example", true);
    if (absent) await expect(read).resolves.toBeNull();
    else await expect(read).rejects.toBe(error);
  });

  it("does not infer a stack identity from an unqualified provider message", async () => {
    const error = Object.assign(awsError("ValidationError", 400), { message: "Stack does not exist" });
    const { aws } = fakeAws(() => error, [["cloudformation", "DescribeStacks"]]);
    await expect(describeOneStack(aws, "example")).rejects.toMatchObject({ code: "ValidationError", detail: null });
  });
});

describe("the paced per-id stack reads", () => {
  it("never has more than 4 in flight over 155 ids, and keeps the order of the ids", async () => {
    let inFlight = 0;
    let peak = 0;
    const calls: string[] = [];
    const aws = {
      async call<T>(
        _s: "cloudformation",
        _a: "DescribeStackResources",
        input: Readonly<Record<string, unknown>>,
      ): Promise<T> {
        const id = String(input.LogicalResourceId);
        calls.push(id);
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        await tick(id.endsWith("7") ? 5 : 1);
        inFlight -= 1;
        return { StackResources: [{ LogicalResourceId: id }] } as T;
      },
    };
    const out = await describeEachResource(
      aws,
      ids.map((logicalId) => ({ stack: "wardensec-hub", logicalId })),
      Out,
      { gapMs: 0 },
    );
    expect(STACK_READS_IN_FLIGHT).toBe(4);
    expect(peak).toBe(4);
    expect(out.map((o) => o?.StackResources[0]?.LogicalResourceId)).toEqual(ids);
    expect(calls).toHaveLength(155);
    expect(new Set(calls).size).toBe(155);
  });

  it.each([
    "Stack [example] does not exist",
    "Stack with id example does not exist",
    "Stack [other] does not exist",
    "Stack [example] does not exist today",
  ])("binds absence to the exact resource read for %s", async (message) => {
    const error = Object.assign(awsError("ValidationError", 400), { message });
    const { aws } = fakeAws(() => error, [["cloudformation", "DescribeStackResources"]]);
    const read = describeEachResource(aws, [{ stack: "example", logicalId: "One" }], Out);
    if (message.includes("example") && message.endsWith("exist")) await expect(read).resolves.toEqual([null]);
    else await expect(read).rejects.toMatchObject({ code: "ValidationError" });
  });

  it("does not treat a validation failure without the requested resource as evidence of absence", async () => {
    const error = new AwsCallError(
      "cloudformation",
      "DescribeStackResources",
      "ValidationError",
      400,
      "Invalid parameter",
    );
    await expect(
      describeEachResource({ call: () => Promise.reject(error) }, [{ stack: "example", logicalId: "One" }], Out),
    ).rejects.toBe(error);
  });

  it("plans no two starts closer than the gap", async () => {
    // Time stands still, so each wait asked for is that call's planned start: they climb by the gap, one per call.
    const waits: number[] = [];
    await pacedAll(ids.slice(0, 40), () => tick(1), {
      gapMs: STACK_READ_GAP_MS,
      now: () => 0,
      sleep: (ms) => {
        waits.push(ms);
        return Promise.resolve();
      },
    });
    expect(waits).toEqual(Array.from({ length: 39 }, (_, i) => (i + 1) * STACK_READ_GAP_MS));
  });

  it("reads a stack or resource that is not there as null, and any other failure as a failure", async () => {
    const reads = [
      { stack: "a", logicalId: "One" },
      { stack: "a", logicalId: "Gone" },
      { stack: "a", logicalId: "Two" },
    ];
    const answer = (fail: string | null) => ({
      call<T>(
        _s: "cloudformation",
        _a: "DescribeStackResources",
        input: Readonly<Record<string, unknown>>,
      ): Promise<T> {
        if (input.LogicalResourceId === "Gone" && fail !== null) {
          return Promise.reject(
            new AwsCallError(
              "cloudformation",
              "DescribeStackResources",
              fail,
              400,
              fail === "ValidationError" ? "Stack resource does not exist" : undefined,
            ),
          );
        }
        return Promise.resolve({ StackResources: [{ LogicalResourceId: String(input.LogicalResourceId) }] } as T);
      },
    });
    const out = await describeEachResource(answer("ValidationError"), reads, Out, { gapMs: 0 });
    expect(out.map((o) => o === null)).toEqual([false, true, false]);
    await expect(describeEachResource(answer("Throttling"), reads, Out, { gapMs: 0 })).rejects.toMatchObject({
      code: "Throttling",
    });
  });
});

describe("paged stack summaries", () => {
  const stack = "wardensec-hub";
  const page = { StackResourceSummaries: [], NextToken: "next" };
  it.each([
    ["AccessDenied", 403],
    ["AccessDeniedException", 403],
    ["Throttling", 400],
    ["TimeoutError", null],
    ["ValidationError", 400],
  ] as const)("handles %s on the first and second page", async (code, status) => {
    for (const first of [true, false]) {
      const { aws, calls } = fakeAws(
        (_action, { NextToken }) => (!first && !NextToken ? page : awsError(code, status)),
        [["cloudformation", "ListStackResources"]],
      );
      const read = listStackSummaries(aws, stack);
      if (first && status === 403) await expect(read).resolves.toBeNull();
      else await expect(read).rejects.toMatchObject({ code });
      expect(calls[0]?.input).toEqual({ StackName: stack });
      if (!first) expect(calls[1]?.input).toEqual({ StackName: stack, NextToken: "next" });
    }
  });

  it.each([{}, { StackResourceSummaries: [{}] }, page])(
    "rejects an incomplete listing or repeated token",
    async (bad) => {
      const { aws } = fakeAws(
        (_action, { NextToken }) => (NextToken ? bad : page),
        [["cloudformation", "ListStackResources"]],
      );
      await expect(listStackSummaries(aws, stack)).rejects.toThrow();
    },
  );
});
