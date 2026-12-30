import { gzipSync } from "node:zlib";
import type { z } from "zod";
import { LIVE_SNAPSHOT_READ_MAX_BYTES } from "../model/live-snapshot.js";
import { canonicalJson } from "./chain.js";
import { StateError } from "./errors.js";

// What the store checks before a write, so it never leaves an object its own read refuses.

/** A write refused because the store's own read of the object would refuse it. Nothing was sent. */
export class UnreadableWrite extends StateError {
  constructor(
    key: string,
    readonly measure: "stored" | "inflated",
    readonly bytes: number,
    readonly maxBytes: number,
  ) {
    super("STATE_OBJECT_INVALID", `refusing to write: ${bytes} bytes ${measure}, and a read stops at ${maxBytes}`, {
      key,
    });
  }
}

export function assertReadable(key: string, measure: "stored" | "inflated", bytes: number, maxBytes: number): void {
  if (bytes > maxBytes) throw new UnreadableWrite(key, measure, bytes, maxBytes);
}

/** Holds the bytes about to be sent to the console's read of the live snapshot, whichever writer made them. */
export function assertLiveReadable(key: string, liveKey: string, bytes: Uint8Array): void {
  if (key === liveKey) assertReadable(key, "stored", bytes.byteLength, LIVE_SNAPSHOT_READ_MAX_BYTES);
}

export function encodeCanonical(key: string, value: unknown): string {
  try {
    return canonicalJson(value);
  } catch (e) {
    // Past the longest string the runtime holds, which is just under the inflated ceiling.
    if (!(e instanceof RangeError)) throw e;
    throw new StateError("STATE_OBJECT_INVALID", "refusing to write: too large to encode", { key, cause: e });
  }
}

// No time or name in the gzip header, so a retried write-once put compares equal.
export function gzBytes(text: string): Uint8Array {
  return new Uint8Array(gzipSync(Buffer.from(text, "utf8")));
}

function issueDetail(error: z.ZodError, prefix: readonly PropertyKey[] = []): string {
  return error.issues
    .slice(0, 5)
    .map((i) => `${[...prefix, ...i.path].map(String).join(".") || "<root>"}: ${i.message}`)
    .join("; ");
}

/** A stored document as its schema reads it. `prefix` names where in the object the document sits. */
export function parseStored<S extends z.ZodType>(
  schema: S,
  key: string,
  doc: unknown,
  prefix: readonly PropertyKey[] = [],
): z.output<S> {
  const r = schema.safeParse(doc);
  if (!r.success) throw new StateError("STATE_OBJECT_INVALID", issueDetail(r.error, prefix), { key });
  return r.data;
}

/** A value as its schema stores it, in canonical JSON. One the schema refuses is never written. */
export function encodeStored(schema: z.ZodType, key: string, value: unknown): string {
  const r = schema.safeParse(value);
  if (!r.success) throw new StateError("STATE_OBJECT_INVALID", `refusing to write: ${issueDetail(r.error)}`, { key });
  return encodeCanonical(key, r.data);
}

/** JSON is stored as it is read, so its one size is held to both of its read's ceilings. */
export function readableJson(key: string, bytes: Uint8Array, maxBytes: number, maxInflated: number): Uint8Array {
  assertReadable(key, "stored", bytes.byteLength, maxBytes);
  assertReadable(key, "inflated", bytes.byteLength, maxInflated);
  return bytes;
}

export function readableGz(key: string, text: string, maxBytes: number, maxInflated: number): Uint8Array {
  assertReadable(key, "inflated", Buffer.byteLength(text, "utf8"), maxInflated);
  const bytes = gzBytes(text);
  assertReadable(key, "stored", bytes.byteLength, maxBytes);
  return bytes;
}
