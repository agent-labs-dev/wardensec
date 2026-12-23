import { describe, expect, it } from "vitest";
import { sha256Hex } from "../model/index.js";
import {
  ABSENT_HASH,
  ahashFor,
  canonicalHash,
  canonicalJson,
  invalidLeafPaths,
  leafPaths,
  vhashFor,
} from "./canonical.js";

describe("canonicalJson", () => {
  it("is RFC 8785: sorted keys, no whitespace, shortest number form, escaped strings", () => {
    expect(canonicalJson({ b: 1, a: [true, null, "x"], c: { z: 1.5, y: 1e21 } })).toBe(
      '{"a":[true,null,"x"],"b":1,"c":{"y":1e+21,"z":1.5}}',
    );
    expect(canonicalJson("é\n")).toBe('"é\\n"');
  });

  it("hashes equal trees identically regardless of key order", () => {
    expect(canonicalHash({ x: { b: 2, a: 1 } })).toBe(canonicalHash({ x: { a: 1, b: 2 } }));
    expect(canonicalHash({ a: 1 })).not.toBe(canonicalHash({ a: 2 }));
  });

  it("rejects values outside JSON", () => {
    expect(() => canonicalJson(Number.NaN)).toThrow();
    expect(() => canonicalJson(Number.POSITIVE_INFINITY)).toThrow();
    expect(() => canonicalJson("\ud800")).toThrow();
  });
});

describe("ahashFor / vhashFor", () => {
  it("keys the union so a fingerprint never collides with a material field", () => {
    const a = ahashFor({ x: 1 }, {});
    const b = ahashFor({}, { x: 1 });
    expect(a).not.toBe(b);
    expect(a).toBe(sha256Hex('{"fingerprints":{},"material":{"x":1}}'));
  });

  it("a swapped inline credential fingerprint moves the ahash; volatile never does", () => {
    const fp1 = { "spec.env[0].value": { detector: "aws_access_key_id", hmac: "a".repeat(32) } };
    const fp2 = { "spec.env[0].value": { detector: "aws_access_key_id", hmac: "b".repeat(32) } };
    expect(ahashFor({ same: true }, fp1)).not.toBe(ahashFor({ same: true }, fp2));
    expect(vhashFor({ LastUsed: "2026-09-08T00:00:00Z" })).not.toBe(vhashFor({ LastUsed: "2026-09-09T00:00:00Z" }));
    expect(ABSENT_HASH).not.toBe(canonicalHash(null));
  });
});

describe("leafPaths", () => {
  it("enumerates leaves with dotted paths and array indices in sorted key order", () => {
    const leaves = leafPaths({ b: [1, { c: null }], a: {}, d: [] }, "material");
    expect([...leaves.entries()]).toEqual([
      ["material.a", {}],
      ["material.b[0]", 1],
      ["material.b[1].c", null],
      ["material.d", []],
    ]);
  });

  it("flags leaf paths that are not valid FieldPaths", () => {
    expect(invalidLeafPaths({ "aws:SourceArn": 1, ok: { fine_1: true } }, "material")).toEqual([
      "material.aws:SourceArn",
    ]);
    expect(invalidLeafPaths({ Statement: [{ Effect: "Allow" }] }, "material")).toEqual([]);
  });
});
