import { expect, it } from "vitest";
import { type AttributeFilter, snsDelivers } from "./sns-filter.js";

// The cases of https://docs.aws.amazon.com/sns/latest/dg/attribute-key-matching.html and the string matching page beside
// it, for a filter on message attributes.
it.each<[string, AttributeFilter | undefined, Record<string, string>, boolean]>([
  ["no filter, no attribute", undefined, {}, true],
  ["an empty filter, no attribute", {}, {}, true],
  ["exists false, no attribute at all", { audience: [{ exists: false }] }, {}, false],
  ["exists false, another attribute", { audience: [{ exists: false }] }, { kind: "alarm" }, true],
  ["exists false, that attribute", { audience: [{ exists: false }] }, { audience: "owner" }, false],
  ["exists true, that attribute", { audience: [{ exists: true }] }, { audience: "owner" }, true],
  ["one of two values", { audience: ["team", "owner"] }, { audience: "owner" }, true],
  ["another value", { audience: ["team"] }, { audience: "owner" }, false],
  ["two names, one missing", { audience: ["owner"], kind: ["alarm"] }, { audience: "owner" }, false],
  ["anything-but, another value", { audience: [{ "anything-but": ["team"] }] }, { audience: "owner" }, true],
  ["anything-but, the attribute missing", { audience: [{ "anything-but": "team" }] }, { kind: "alarm" }, false],
  ["prefix", { audience: [{ prefix: "own" }] }, { audience: "owner" }, true],
  ["suffix", { audience: [{ suffix: "own" }] }, { audience: "owner" }, false],
])("%s", (_case, filter, attributes, delivered) => {
  expect(snsDelivers(filter, attributes)).toBe(delivered);
});

it("throws on a matcher it does not model", () => {
  expect(() => snsDelivers({ size: [{ numeric: [">", 1] }] }, { kind: "alarm" })).toThrow("is not modeled");
});
