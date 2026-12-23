import { ListObjectsV2Command } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { stateKeys } from "../model/manifest.js";
import { ulid } from "../model/ulid.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "./__fixtures__/fakes.js";
import { StateStore } from "./s3.js";

const start = Date.parse("2026-10-22T06:00:00Z");
const id = (n: number) => ulid(start + n, new Uint8Array(10));
const key = (n: number) => ({ Key: stateKeys.consoleMeasureRun(INSTANCE, id(n)) });

function harness() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  return { store, mock: mockClient(bucket.client) };
}

describe("bounded measurement request listings", () => {
  it("selects the newest 16 across 1,001 keys, an empty middle page and the upper time bound", async () => {
    const { store, mock } = harness();
    mock
      .on(ListObjectsV2Command)
      .resolvesOnce({
        Contents: Array.from({ length: 1000 }, (_, i) => key(i + 1)),
        IsTruncated: true,
        NextContinuationToken: "middle",
      })
      .resolvesOnce({ Contents: [], IsTruncated: true, NextContinuationToken: "tail" })
      .resolvesOnce({ Contents: [key(1001), key(1002)], IsTruncated: true, NextContinuationToken: "future" });
    expect(await store.listMeasureRequests(start, start + 1001, 16)).toEqual({
      ids: Array.from({ length: 16 }, (_, i) => id(1001 - i)),
      truncated: false,
    });
    const calls = mock.commandCalls(ListObjectsV2Command).map((c) => c.args[0].input);
    expect(calls.map((c) => c.ContinuationToken)).toEqual([undefined, "middle", "tail"]);
    expect(calls[0]?.StartAfter).toBeDefined();
    expect(calls[1]?.StartAfter).toBeUndefined();
  });

  it("retains the prefix with an explicit interruption on a later page", async () => {
    const { store, mock } = harness();
    const denied = Object.assign(new Error("refused"), { name: "AccessDenied" });
    mock
      .on(ListObjectsV2Command)
      .resolvesOnce({ Contents: [key(1)], IsTruncated: true, NextContinuationToken: "next" })
      .rejects(denied);
    expect(await store.listMeasureRequests(start, start + 10, 4)).toMatchObject({
      ids: [id(1)],
      truncated: true,
      error: { name: "AccessDenied" },
    });
  });

  it.each(["limit", "missing", "repeated"])("stops unread on a %s continuation", async (kind) => {
    const { store, mock } = harness();
    let n = 0;
    mock.on(ListObjectsV2Command).callsFake(() => ({
      Contents: [key(++n)],
      IsTruncated: true,
      NextContinuationToken: kind === "missing" ? undefined : kind === "repeated" ? "same" : String(n),
    }));
    const result = await store.listMeasureRequests(start, start + 100, 2);
    expect(n).toBe(kind === "limit" ? 8 : kind === "repeated" ? 2 : 1);
    expect(result.truncated).toBe(true);
    expect(result.ids[0]).toBe(id(n));
    expect(result.ids.length).toBeLessThanOrEqual(2);
  });
});
