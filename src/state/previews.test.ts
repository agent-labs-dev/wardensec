import { describe, expect, it } from "vitest";
import type { PreviewRequest } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "./__fixtures__/fakes.js";
import { isStateError } from "./errors.js";
import { StateStore } from "./s3.js";

// previews in the state bucket. A request is the console's one write for the feature, under console/runs/ and named so
// the tick gate never reads it as a run request; a preview file is written once.

const NOW = Date.parse("2026-10-22T06:00:00Z");
const request = (key: string): PreviewRequest =>
  ({
    v: 1,
    kind: "preview",
    instance_id: INSTANCE,
    created: new Date(NOW).toISOString(),
    not_after: new Date(NOW + 9 * 60_000).toISOString(),
    actor: "K-1",
    nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbg",
    key,
    match: { over: "asset", kind: "s3.bucket", where: { eq: ["Versioning.Status", "Enabled"] } },
  }) as PreviewRequest;

function storeOn() {
  const bucket = fakeBucket();
  return {
    bucket,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
}

describe("preview requests and files in the state bucket", () => {
  it("queues a request under console/runs/ that the run-request listing does not see", async () => {
    const { store } = storeOn();
    const id = ulid(NOW, new Uint8Array(10).fill(1));
    await store.putPreviewRequest(id, request("a".repeat(64)));
    expect(await store.getPreviewRequest(id)).toEqual(request("a".repeat(64)));
    expect(await store.listPreviewRequests(NOW - 60_000, NOW + 60_000)).toEqual({ ids: [id], truncated: false });
    // The tick gate's listing neither returns it nor warns about it.
    expect(await store.listRunRequests(0, 8.64e15)).toEqual({ ids: [], truncated: false });
  });

  it("bounds the listing by the ULID time, since the console chooses the keys", async () => {
    const { store } = storeOn();
    const old = ulid(NOW - 3_600_000, new Uint8Array(10).fill(1));
    const future = ulid(NOW + 86_400_000, new Uint8Array(10).fill(2));
    const now = ulid(NOW, new Uint8Array(10).fill(3));
    for (const id of [old, future, now]) await store.putPreviewRequest(id, request("b".repeat(64)));
    expect((await store.listPreviewRequests(NOW - 60_000, NOW + 60_000)).ids).toEqual([now]);
  });

  it("refuses an overwrite of a request, a request for another instance and an id that is not a ULID", async () => {
    const { store } = storeOn();
    const id = ulid(NOW, new Uint8Array(10).fill(1));
    await store.putPreviewRequest(id, request("a".repeat(64)));
    await expect(store.putPreviewRequest(id, request("c".repeat(64)))).rejects.toSatisfy((e) =>
      isStateError(e, "STATE_PRECONDITION_FAILED"),
    );
    await expect(
      store.putPreviewRequest(ulid(NOW, new Uint8Array(10).fill(9)), {
        ...request("a".repeat(64)),
        instance_id: "other" as never,
      }),
    ).rejects.toThrow();
    await expect(store.putPreviewRequest("not-a-ulid", request("a".repeat(64)))).rejects.toSatisfy((e) =>
      isStateError(e, "STATE_KEY_FOREIGN"),
    );
  });

  it("writes previews/<key>.json once: the same bytes again are idempotent, other bytes are refused and the first stands", async () => {
    const { store } = storeOn();
    const key = "d".repeat(64);
    expect(await store.getPreviewBytes(key)).toBeNull();
    const a = new TextEncoder().encode('{"v":1}');
    expect(await store.putPreviewOnce(key, a)).toBe("written");
    expect(await store.putPreviewOnce(key, a)).toBe("idempotent");
    await expect(store.putPreviewOnce(key, new TextEncoder().encode('{"v":2}'))).rejects.toSatisfy((e) =>
      isStateError(e, "STATE_OVERWRITE_REFUSED"),
    );
    expect(Buffer.from((await store.getPreviewBytes(key)) as Uint8Array).toString("utf8")).toBe('{"v":1}');
    await expect(store.getPreviewBytes("../x")).rejects.toSatisfy((e) => isStateError(e, "STATE_KEY_FOREIGN"));
  });
});
