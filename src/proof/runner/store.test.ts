import { describe, expect, it } from "vitest";
import { dynamoDbClient } from "../../awslite/svc/dynamodb.js";
import { answer, Fake, jsonAnswer, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { dynamoStore } from "./store.js";
import { newRun, runTick } from "./tick.js";

const JSON10 = "application/x-amz-json-1.0";
const TABLE = "wardensec-proof-runs";
const STATE = newRun({
  run: "abc123",
  window: { start: "2026-11-02T09:00:00Z", end: "2026-11-02T15:00:00Z" },
  ceiling_usd: 40,
  anchor: "lake",
});

const conditionFailed = () =>
  answer(400, JSON.stringify({ __type: "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException" }), {
    "content-type": JSON10,
  });

const bodyOf = (f: Fake, i: number): Record<string, unknown> =>
  JSON.parse(Buffer.from(f.requests[i]?.body ?? "").toString("utf8")) as Record<string, unknown>;

describe("the tick's store on DynamoDB", () => {
  it("creates a run's item only when there is none, and writes later only under the version it read", async () => {
    const f = new Fake((_, n) => (n === 0 ? jsonAnswer({}, 200, JSON10) : conditionFailed()));
    const store = dynamoStore(dynamoDbClient(serviceOptions(f.transport)), TABLE);

    expect(await store.put(STATE, null)).toBe(true);
    expect(f.requests[0]?.headers["x-amz-target"]).toBe("DynamoDB_20120810.PutItem");
    expect(bodyOf(f, 0)).toEqual({
      TableName: TABLE,
      Item: { run: { S: "abc123" }, version: { N: "0" }, state: { S: JSON.stringify(STATE) } },
      ConditionExpression: "attribute_not_exists(#r)",
      ExpressionAttributeNames: { "#r": "run" },
    });

    expect(await store.put(STATE, 4)).toBe(false);
    expect(bodyOf(f, 1)).toMatchObject({
      Item: { version: { N: "5" } },
      ConditionExpression: "#v = :v",
      ExpressionAttributeNames: { "#v": "version" },
      ExpressionAttributeValues: { ":v": { N: "4" } },
    });
  });

  it("reads the item strongly consistent and checks it is a state this runner wrote", async () => {
    const item = { run: { S: "abc123" }, version: { N: "3" }, state: { S: JSON.stringify(STATE) } };
    const f = new Fake(() => jsonAnswer({ Item: item }, 200, JSON10));
    const store = dynamoStore(dynamoDbClient(serviceOptions(f.transport)), TABLE);
    expect(await store.get("abc123")).toEqual({ state: STATE, version: 3 });
    expect(f.requests[0]?.headers["x-amz-target"]).toBe("DynamoDB_20120810.GetItem");
    expect(bodyOf(f, 0)).toEqual({ TableName: TABLE, Key: { run: { S: "abc123" } }, ConsistentRead: true });

    const bad = (state: string) =>
      dynamoStore(
        dynamoDbClient(
          serviceOptions(new Fake(() => jsonAnswer({ Item: { ...item, state: { S: state } } }, 200, JSON10)).transport),
        ),
        TABLE,
      ).get("abc123");
    await expect(bad(JSON.stringify({ ...STATE, phase: "anything" }))).rejects.toThrow();
    await expect(bad(JSON.stringify({ ...STATE, run: "other1" }))).rejects.toThrow(/another run/);
    const none = dynamoStore(
      dynamoDbClient(serviceOptions(new Fake(() => jsonAnswer({}, 200, JSON10)).transport)),
      TABLE,
    );
    expect(await none.get("abc123")).toBeNull();
  });

  it("drives one tick end to end: read, step, conditional write, then act", async () => {
    let stored = { run: { S: "abc123" }, version: { N: "0" }, state: { S: JSON.stringify(STATE) } };
    const f = new Fake((req) => {
      const target = req.headers["x-amz-target"];
      if (target === "DynamoDB_20120810.GetItem") return jsonAnswer({ Item: stored }, 200, JSON10);
      const body = JSON.parse(Buffer.from(req.body ?? "").toString("utf8")) as { Item: typeof stored };
      stored = body.Item;
      return jsonAnswer({}, 200, JSON10);
    });
    const acted: string[] = [];
    const out = await runTick({
      store: dynamoStore(dynamoDbClient(serviceOptions(f.transport)), TABLE),
      run: "abc123",
      now: () => new Date("2026-11-02T09:00:30Z"),
      observe: () => Promise.resolve({ window_armed: true }),
      act: (e) => {
        acted.push(e.kind);
        return Promise.resolve();
      },
    });
    expect(out).toMatchObject({ wrote: true, version: 1 });
    expect(acted).toEqual(["deploy"]);
    expect(stored.version).toEqual({ N: "1" });
    expect(JSON.parse(stored.state.S)).toMatchObject({ phase: "deploying" });
  });
});
