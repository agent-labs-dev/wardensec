import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { HMAC_KEY_B64 } from "../model/__fixtures__/samples.js";
import { ConfigInvalidError, fingerprintKeyIdOf } from "../model/index.js";
import { Keyring, keyedHash, keyringFromSecrets } from "./hmac.js";

const KEY = Buffer.alloc(32, 7);
const KEY2 = Buffer.alloc(32, 9);

describe("keyedHash", () => {
  it("is HMAC-SHA256(key, value) truncated to 32 hex characters, stable across calls", () => {
    const expected = createHmac("sha256", KEY).update("AKIAIOSFODNN7EXAMPLE").digest("hex").slice(0, 32);
    expect(keyedHash(KEY, "AKIAIOSFODNN7EXAMPLE")).toBe(expected);
    expect(keyedHash(KEY, "AKIAIOSFODNN7EXAMPLE")).toMatch(/^[0-9a-f]{32}$/);
    expect(keyedHash(KEY, "a")).not.toBe(keyedHash(KEY2, "a"));
    expect(keyedHash(KEY, "a")).not.toBe(keyedHash(KEY, "b"));
  });

  it("refuses a key shorter than 32 bytes with exit 65", () => {
    expect(() => keyedHash(Buffer.alloc(31, 1), "x")).toThrow(ConfigInvalidError);
    expect(() => new Keyring(Buffer.alloc(16, 1))).toThrow(ConfigInvalidError);
    expect(() => new Keyring(KEY, Buffer.alloc(8, 1))).toThrow(ConfigInvalidError);
  });
});

describe("Keyring", () => {
  it("hashes under the current key and, while rotating, under the previous key too", () => {
    const ring = new Keyring(KEY, KEY2);
    expect(ring.rotating).toBe(true);
    expect(ring.keyId).toBe(fingerprintKeyIdOf(KEY));
    expect(ring.prevKeyId).toBe(fingerprintKeyIdOf(KEY2));
    expect(ring.hash("v")).toBe(keyedHash(KEY, "v"));
    expect(ring.hashPrev("v")).toBe(keyedHash(KEY2, "v"));
    expect(ring.hashBoth("v")).toEqual({ current: keyedHash(KEY, "v"), prev: keyedHash(KEY2, "v") });
  });

  it("carries no previous hash when not rotating", () => {
    const ring = new Keyring(KEY);
    expect(ring.rotating).toBe(false);
    expect(ring.prevKeyId).toBeUndefined();
    expect(ring.hashPrev("v")).toBeUndefined();
    expect(ring.hashBoth("v")).toEqual({ current: keyedHash(KEY, "v") });
  });

  it("serializes to key ids only; the key bytes are not reachable through enumeration", () => {
    const ring = new Keyring(KEY, KEY2);
    expect(JSON.parse(JSON.stringify(ring))).toEqual({ key_id: ring.keyId, prev_key_id: ring.prevKeyId });
    expect(Object.keys(ring)).toEqual(["keyId", "prevKeyId"]);
    expect(JSON.stringify(ring)).not.toContain(KEY.toString("base64"));
  });

  it("builds from the scanner secret files", () => {
    const ring = keyringFromSecrets({ fingerprint_hmac_key: HMAC_KEY_B64 });
    expect(ring.hash("x")).toBe(keyedHash(Buffer.from(HMAC_KEY_B64, "base64"), "x"));
    const rotating = keyringFromSecrets({
      fingerprint_hmac_key: HMAC_KEY_B64,
      fingerprint_hmac_key_prev: KEY2.toString("base64"),
    });
    expect(rotating.hashPrev("x")).toBe(keyedHash(KEY2, "x"));
  });
});
