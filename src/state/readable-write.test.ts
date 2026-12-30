import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { assertReadable, encodeCanonical, gzBytes, UnreadableWrite } from "./readable-write.js";

const throwing = (error: Error) => ({
  toJSON: () => {
    throw error;
  },
});

describe("what the store checks before a write", () => {
  it("accepts a size at the ceiling and names the size it refuses", () => {
    expect(() => assertReadable("k", "stored", 10, 10)).not.toThrow();
    expect(() => assertReadable("k", "inflated", 11, 10)).toThrow(UnreadableWrite);
    expect(() => assertReadable("k", "inflated", 11, 10)).toThrow("11 bytes inflated, and a read stops at 10");
  });

  it("answers a document too long for one string with the store's own error, and no other failure", () => {
    const tooLong = new RangeError("Invalid string length");
    expect(() => encodeCanonical("k", throwing(tooLong))).toThrow(
      expect.objectContaining({ code: "STATE_OBJECT_INVALID", key: "k", cause: tooLong }),
    );
    const other = new Error("other");
    expect(() => encodeCanonical("k", throwing(other))).toThrow(other);
  });

  it("compresses the same text to the same bytes", () => {
    expect(gzBytes("warden")).toEqual(gzBytes("warden"));
    expect(gunzipSync(gzBytes("warden")).toString("utf8")).toBe("warden");
  });
});
