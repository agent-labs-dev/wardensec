import type { DestinationStream } from "pino";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/manifest.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { isStateError } from "../state/errors.js";
import { StateStore } from "../state/s3.js";
import { loadIntentKey } from "./intentkey.js";

const NOW = new Date("2026-09-12T10:00:00.000Z");
const KEY = stateKeys.consoleIntentKey(INSTANCE);

function storeOn(bucket = fakeBucket()) {
  return {
    bucket,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
}

function capture() {
  const lines: string[] = [];
  const destination: DestinationStream = {
    write: (msg: string) => {
      lines.push(msg);
    },
  };
  return { lines, log: createObsLogger({ level: "info", destination }) };
}

describe("loadIntentKey", () => {
  it("writes the install's key once and hands every later replica the same bytes", async () => {
    const { bucket, store } = storeOn();
    const first = await loadIntentKey(store, NOW, silentLog);
    expect(first.source).toBe("written");
    const second = await loadIntentKey(store, NOW, silentLog);
    expect(second.source).toBe("read");
    // The two replicas the deployment runs: a form rendered by one is submitted to the other about half the time.
    const token = first.signer.issue("sub-op", "draft:config", NOW.getTime());
    expect(second.signer.verify(token, "sub-op", "draft:config", NOW.getTime() + 1_000)).toBe(true);
    expect(second.signer.keyId).toBe(first.signer.keyId);
    expect(second.signer.actorHash("sub-op")).toBe(first.signer.actorHash("sub-op"));
    // Written under the prefix the console role already writes, as one object, with If-None-Match.
    expect(KEY).toBe("wardensec/wardensec/console/intent-key.json");
    expect(bucket.trace.filter((t) => t.startsWith("s3:put"))).toEqual([`s3:put ${KEY}`]);
    expect(bucket.getJson(KEY)).toMatchObject({ v: 1, created: NOW.toISOString() });
  });

  it("adopts the winner's key when two replicas start together", async () => {
    // Both read nothing, both generate, one lands. Overwriting the winner would refuse every form it had already
    // issued, so the loser drops its own bytes and reads what is there.
    const { bucket, store } = storeOn();
    const other = storeOn(bucket).store;
    const raced = await Promise.all([loadIntentKey(store, NOW, silentLog), loadIntentKey(other, NOW, silentLog)]);
    const sources = raced.map((r) => r.source).sort();
    expect(sources).toEqual(["adopted", "written"]);
    expect(raced[1]?.signer.keyId).toBe(raced[0]?.signer.keyId);
    const token = raced[0]?.signer.issue("sub-op", "draft:config", NOW.getTime()) as string;
    expect(raced[1]?.signer.verify(token, "sub-op", "draft:config", NOW.getTime())).toBe(true);
    expect(bucket.trace.filter((t) => t.startsWith("s3:put"))).toEqual([`s3:put ${KEY}`, `s3:put ${KEY}`]);
  });

  it("refuses an object that is not an intent key rather than signing with something short", async () => {
    for (const bad of [
      { v: 2, created: NOW.toISOString(), key: Buffer.alloc(32, 1).toString("base64") },
      { v: 1, created: "not a time", key: Buffer.alloc(32, 1).toString("base64") },
      { v: 1, created: NOW.toISOString(), key: Buffer.alloc(16, 1).toString("base64") },
      { v: 1, created: NOW.toISOString(), key: "short" },
    ]) {
      const { bucket, store } = storeOn();
      bucket.putJson(KEY, bad);
      const caught = await loadIntentKey(store, NOW, silentLog).catch((e: unknown) => e);
      expect(isStateError(caught, "STATE_OBJECT_INVALID"), JSON.stringify(bad)).toBe(true);
    }
  });

  it("names the key by its id in the boot line and never writes the key itself", async () => {
    const { bucket, store } = storeOn();
    const { lines, log } = capture();
    const { signer } = await loadIntentKey(store, NOW, log);
    const line = lines.map((l) => JSON.parse(l) as Record<string, unknown>).find((l) => l.msg === "console.intent_key");
    expect(line).toMatchObject({ intent_key: signer.keyId, source: "written" });
    expect(lines.join("\n")).not.toContain((bucket.getJson(KEY) as { key: string }).key);
  });
});
