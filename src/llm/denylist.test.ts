import { describe, expect, it } from "vitest";
import { denylistHits, isModelSafeString } from "./denylist.js";

describe("free-text denylist (G7)", () => {
  it("passes plain narrative with known handles", () => {
    expect(denylistHits("user-7 minted 3 keys then listed secrets in 4 regions", new Set(["user-7"]))).toEqual([]);
  });

  it.each([
    ["URL", "see https://example.com/x"],
    ["URL", "see www.example.com"],
    ["MENTION", "ping @channel"],
    ["ANGLE_BRACKET", "a < b"],
    ["BACKTICK", "run `ls`"],
    ["FENCE", "```json"],
    ["DIGIT_RUN", "account 123456789012"],
    ["SLACK_CONTROL", "<!here>"],
    ["CONTROL_CHAR", "a​b"],
  ])("flags %s", (code, text) => {
    expect(denylistHits(text).map((h) => h.code)).toContain(code);
  });

  it("flags a handle that is not in the side table", () => {
    expect(denylistHits("user-99 did it", new Set(["user-7"])).map((h) => h.code)).toEqual(["UNKNOWN_HANDLE"]);
    expect(denylistHits("user-99 did it")).toEqual([]);
  });

  it("accepts only handles, ids and static titles as payload strings", () => {
    const titles = new Set(["Access keys minted across users in a burst"]);
    expect(isModelSafeString("user-7", titles)).toBe(true);
    expect(isModelSafeString("e/9Qa2Ttz7Kx1m", titles)).toBe(true);
    expect(isModelSafeString("Access keys minted across users in a burst", titles)).toBe(true);
    expect(isModelSafeString("ci-deployer-2", titles)).toBe(false);
  });
});
