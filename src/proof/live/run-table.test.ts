import { describe, expect, it } from "vitest";
import type { Condition, DynamoDbClient, Item } from "../../awslite/svc/dynamodb.js";
import { RUN } from "../__fixtures__/scope.js";
import { newRun } from "../runner/tick.js";
import { dynamoRunTable, launchKey } from "./run-table.js";

// The run-state table adapter over a fake DynamoDB that holds items by key and evaluates the conditions the store
// and the adapter send (and refuses any other, so a new condition cannot slip through untested).

function fakeDb(): DynamoDbClient & { items: Map<string, Item>; conditions: string[] } {
  const items = new Map<string, Item>();
  const conditions: string[] = [];
  const val = (item: Item | undefined, name: string): string | null => {
    const v = item?.[name];
    return v === undefined ? null : "S" in v ? v.S : v.N;
  };
  const holds = (had: Item | undefined, c: Condition): boolean => {
    const n = c.names ?? {};
    const v = c.values ?? {};
    const lit = (k: string): string | null => {
      const a = v[k];
      return a === undefined ? null : "S" in a ? a.S : a.N;
    };
    switch (c.expression) {
      case "attribute_not_exists(#r)":
        return had === undefined;
      case "#v = :v":
        return val(had, n["#v"] as string) === lit(":v");
      case "#s = :s AND #h = :none":
        return val(had, n["#s"] as string) === lit(":s") && val(had, n["#h"] as string) === lit(":none");
      default:
        throw new Error(`untested condition ${c.expression}`);
    }
  };
  return {
    items,
    conditions,
    getItem: (_t, key) => Promise.resolve(items.get(val(key, "run") as string) ?? null),
    putItem: (_t, item, c) => {
      conditions.push(c.expression);
      const k = val(item, "run") as string;
      if (!holds(items.get(k), c)) return Promise.resolve(false);
      items.set(k, item);
      return Promise.resolve(true);
    },
  };
}

const LAUNCH = { text: '{"order":{}}', sha256: "a".repeat(64) };

describe("the run-state table as the runner client reaches it", () => {
  it("keeps the launch beside the state, under a key no run id can take", async () => {
    const db = fakeDb();
    const t = dynamoRunTable(db, "wardensec-proof-runs");
    expect(launchKey(RUN)).toBe(`launch#${RUN}`);
    expect(() => launchKey("launch#x")).toThrow(/not a run id/);
    expect(await t.putLaunch(RUN, LAUNCH)).toBe(true);
    expect(
      await t.put(
        newRun({
          run: RUN,
          window: { start: "2026-11-02T09:00:00Z", end: "2026-11-02T15:00:00Z" },
          ceiling_usd: 5,
          anchor: "lake",
        }),
        null,
      ),
    ).toBe(true);
    expect([...db.items.keys()].sort()).toEqual([`launch#${RUN}`, RUN]);
    expect(await t.getLaunch(RUN)).toEqual({ ...LAUNCH, handed_at: null });
    expect((await t.get(RUN))?.version).toBe(0);
  });

  it("writes a launch only where there is none, and marks it taken once, only while it is the same launch", async () => {
    const db = fakeDb();
    const t = dynamoRunTable(db, "wardensec-proof-runs");
    await t.putLaunch(RUN, LAUNCH);
    expect(await t.putLaunch(RUN, { ...LAUNCH, sha256: "b".repeat(64) })).toBe(false);
    expect(await t.markHanded(RUN, "b".repeat(64), "2026-11-02T09:00:00.000Z")).toBe(false);
    expect(await t.markHanded(RUN, LAUNCH.sha256, "2026-11-02T09:00:00.000Z")).toBe(true);
    expect(await t.markHanded(RUN, LAUNCH.sha256, "2026-11-02T09:05:00.000Z")).toBe(false);
    expect(await t.getLaunch(RUN)).toEqual({ ...LAUNCH, handed_at: "2026-11-02T09:00:00.000Z" });
    expect(await t.getLaunch("abcdef")).toBeNull();
  });

  it("refuses a launch item it did not write", async () => {
    const db = fakeDb();
    db.items.set(`launch#${RUN}`, { run: { S: `launch#${RUN}` }, launch: { S: "x" } });
    await expect(dynamoRunTable(db, "wardensec-proof-runs").getLaunch(RUN)).rejects.toThrow(/not one the client wrote/);
  });
});
