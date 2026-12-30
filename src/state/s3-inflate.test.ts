import { describe, expect, it } from "vitest";
import { z } from "zod";
import { stateKeys } from "../model/manifest.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_A, RUN_B, RUN_C, silentLog } from "./__fixtures__/fakes.js";
import { StateStore } from "./s3.js";

const KEY = stateKeys.snapshot(INSTANCE, RUN_A);
const MiB = 1024 * 1024;

function storeOn(maxInflated?: number) {
  const bucket = fakeBucket();
  const store = new StateStore({
    s3: bucket.client,
    bucket: BUCKET,
    instance_id: INSTANCE,
    log: silentLog,
    ...(maxInflated === undefined ? {} : { max_inflated_bytes: maxInflated }),
  });
  return { bucket, store };
}

describe("StateStore reads of gzipped objects", () => {
  it("lets a timer fire while a large object inflates, and answers the same text", async () => {
    const { bucket, store } = storeOn();
    const large = "warden ".repeat((48 * MiB) / 7);
    bucket.putGzJson(KEY, large);

    const order: string[] = [];
    // The text is parsed only once it is inflated, so a timer before "parsed" fired during the inflate.
    const Text = z.string().transform((text) => {
      order.push("parsed");
      return text;
    });
    const timer = setInterval(() => order.push("timer"), 1);
    try {
      const read = await store.getGzJson(Text, KEY);
      expect(read === large).toBe(true);
    } finally {
      clearInterval(timer);
    }
    expect(order.indexOf("parsed")).toBeGreaterThan(1);
  });

  it("inflates one object at a time, so overlapping reads do not hold several inflated, and goes on past a failure", async () => {
    const { bucket, store } = storeOn();
    const keys = [RUN_A, RUN_B, RUN_C].map((run) => stateKeys.snapshot(INSTANCE, run)) as [string, string, string];
    bucket.putGzJson(keys[0], "warden ".repeat((16 * MiB) / 7));
    bucket.objects.set(keys[1], new Uint8Array(Buffer.from("not gzip")));
    bucket.putGzJson(keys[2], "small");

    const order: string[] = [];
    const read = (name: string, key: string) =>
      store.getGzJson(z.string(), key).then(
        () => order.push(name),
        () => order.push(`${name} refused`),
      );
    await Promise.all([read("large", keys[0]), read("broken", keys[1]), read("small", keys[2])]);
    expect(order).toEqual(["large", "broken refused", "small"]);
  });

  it("refuses an object that inflates past the ceiling, and reads one at the ceiling", async () => {
    const text = "a".repeat(4_096);
    const size = Buffer.byteLength(JSON.stringify(text));
    const over = storeOn(size - 1);
    over.bucket.putGzJson(KEY, text);
    await expect(over.store.getGzJson(z.string(), KEY)).rejects.toMatchObject({ code: "STATE_OBJECT_INVALID" });
    const at = storeOn(size);
    at.bucket.putGzJson(KEY, text);
    await expect(at.store.getGzJson(z.string(), KEY)).resolves.toBe(text);
  });

  it("refuses bytes that are not gzip", async () => {
    const { bucket, store } = storeOn();
    bucket.objects.set(KEY, new Uint8Array(Buffer.from("not gzip")));
    await expect(store.getGzJson(z.string(), KEY)).rejects.toMatchObject({ code: "STATE_OBJECT_INVALID" });
  });
});
