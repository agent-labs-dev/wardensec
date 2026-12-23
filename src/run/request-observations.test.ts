import { describe, expect, it, vi } from "vitest";
import { stateKeys } from "../model/manifest.js";
import { ulid } from "../model/ulid.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { refusedRunRequests } from "./steps/scope.js";

const now = new Date("2026-10-22T12:00:00Z");
const denied = Object.assign(new Error("refused"), { name: "AccessDenied" });

function seeded(count: number) {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  for (let i = 0; i < count; i++) {
    const id = ulid(now.getTime() - i, new Uint8Array(10));
    bucket.putJson(stateKeys.runRequested(INSTANCE, id), {
      v: 1,
      request_id: id,
      instance_id: INSTANCE,
      verdict: "refused",
      why: "signature",
      decided: now.toISOString(),
    });
  }
  return { store, bucket };
}

describe("optional daily refusal count", () => {
  it("distinguishes a denied listing from an observed zero", async () => {
    const { store, bucket } = seeded(0);
    expect(await refusedRunRequests(store, now)).toEqual({ count: 0, complete: true });
    bucket.failList = denied;
    expect(await refusedRunRequests(store, now)).toMatchObject({
      count: 0,
      complete: false,
      reason: "AccessDenied",
      api: "s3:ListObjectsV2",
    });
  });

  it("keeps the confirmed lower bound for a denied or missing record", async () => {
    const { store } = seeded(6);
    vi.spyOn(store, "getRunRequestRecord").mockRejectedValueOnce(denied);
    expect(await refusedRunRequests(store, now)).toMatchObject({
      count: 5,
      complete: false,
      reason: "AccessDenied",
      api: "s3:GetObject",
    });
    vi.spyOn(store, "getRunRequestRecord").mockResolvedValueOnce(null);
    expect(await refusedRunRequests(store, now)).toMatchObject({ count: 5, complete: false, reason: "RecordMissing" });
  });

  it("follows short pages within the budget, retaining the gate's single-page limit", async () => {
    const { store, bucket } = seeded(4);
    bucket.pageSize = 1;
    expect((await store.listRunRequestRecords(0)).truncated).toBe(true);
    expect(await refusedRunRequests(store, now)).toEqual({ count: 4, complete: true });
    const more = seeded(5);
    more.bucket.pageSize = 1;
    expect(await refusedRunRequests(more.store, now)).toMatchObject({
      count: 4,
      complete: false,
      reason: "PaginationIncomplete",
    });
  });

  it("bounds record reads and reports omitted IDs", async () => {
    const { store } = seeded(65);
    const get = vi.spyOn(store, "getRunRequestRecord");
    expect(await refusedRunRequests(store, now)).toMatchObject({ count: 64, complete: false, reason: "RecordLimit" });
    expect(get).toHaveBeenCalledTimes(64);
  });
});
