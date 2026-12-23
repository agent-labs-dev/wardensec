import { describe, expect, it } from "vitest";
import { answer, Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { dynamoDbTables } from "./dynamodb.js";

const JSON10 = "application/x-amz-json-1.0";

describe("DynamoDB DescribeTable: whether a table the run made still exists", () => {
  it("reads the status and the creation time", async () => {
    const fake = new Fake(() =>
      jsonAnswer({ Table: { TableStatus: "ACTIVE", CreationDateTime: 1_788_000_000 } }, 200, JSON10),
    );
    expect(await dynamoDbTables(serviceOptions(fake.transport)).describeTable("wdp-r7k2m9qa-t1")).toEqual({
      status: "ACTIVE",
      created_at: "2026-08-29T10:40:00.000Z",
    });
    expect(fake.requests).toHaveLength(1);
  });

  it("answers null for a table that is not there, and passes every other refusal on", async () => {
    const gone = new Fake(() =>
      answer(400, "{}", { "content-type": JSON10, "x-amzn-ErrorType": "ResourceNotFoundException" }),
    );
    expect(await dynamoDbTables(serviceOptions(gone.transport)).describeTable("wdp-r7k2m9qa-t1")).toBeNull();
    const denied = new Fake(() =>
      answer(400, "{}", { "content-type": JSON10, "x-amzn-ErrorType": "AccessDeniedException" }),
    );
    expect(
      await rejection(dynamoDbTables(serviceOptions(denied.transport)).describeTable("wdp-r7k2m9qa-t1")),
    ).toMatchObject({
      code: "AccessDeniedException",
    });
  });

  it("refuses a name that is not a table's, before any request", async () => {
    const fake = new Fake(() => answer(200, "{}"));
    expect(await rejection(dynamoDbTables(serviceOptions(fake.transport)).describeTable("a b"))).toBeDefined();
    expect(fake.requests).toHaveLength(0);
  });
});
