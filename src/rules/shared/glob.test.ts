import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { globMatch, globMeets, type Piece } from "./glob.js";

describe("globMatch", () => {
  it("matches IAM action globs", () => {
    expect(globMatch("sqs:*", "sqs:sendmessage")).toBe(true);
    expect(globMatch("sqs:send*", "sqs:sendmessage")).toBe(true);
    expect(globMatch("sqs:?endmessage", "sqs:sendmessage")).toBe(true);
    expect(globMatch("*message", "sqs:sendmessage")).toBe(true);
    expect(globMatch("sqs:*a*e", "sqs:sendmessage")).toBe(true);
    expect(globMatch("sqs:receive*", "sqs:sendmessage")).toBe(false);
    expect(globMatch("sqs:sendmessag", "sqs:sendmessage")).toBe(false);
    expect(globMatch("", "")).toBe(true);
    expect(globMatch("**", "")).toBe(true);
  });

  it("answers a backtracking pattern against a long action at once", () => {
    const elapsedCpuMs = startCpuTimer();
    expect(globMatch(`sqs:${"*a".repeat(12)}*b`, `sqs:${"a".repeat(60)}`)).toBe(false);
    expect(globMatch(`${"*a".repeat(128)}*b`, "a".repeat(4096))).toBe(false);
    expect(elapsedCpuMs()).toBeLessThan(500);
  });
});

describe("globMeets", () => {
  const letters: Piece = { takes: /[a-z-]/, many: true };
  const digit: Piece = { takes: /[0-9]/ };

  it("says whether a pattern matches some text of a shape", () => {
    const app = [..."app-", letters];
    const region = [letters, "-", digit];
    for (const [pattern, shape, meets] of [
      ["", [], true],
      ["*", [], true],
      ["?", [], false],
      ["", [letters], true],
      ["", [digit], false],
      ["*-ci", app, true],
      ["app-?", app, true],
      ["app-", app, true],
      ["a*c", ["a", "b"], false],
      ["web-*", app, false],
      ["app-7", app, false],
      ["us-east-1", region, true],
      ["us-east-?", region, true],
      ["us-east", region, false],
      ["*1", region, true],
      ["iam", region, false],
      // The wildcard of a pattern takes any character, and a run in the text only its own.
      ["a:b:c", ["a", ":", letters, ":", "c"], true],
      ["a:b:x:c", ["a", ":", letters, ":", "c"], false],
      ["a*c", ["a", ":", letters, ":", "c"], true],
      ["a:?:c", ["a", ":", letters, ":", "c"], true],
    ] as const)
      expect(globMeets(pattern, shape), pattern).toBe(meets);
  });

  it("answers a backtracking pattern against a shape of many runs at once", () => {
    const elapsedCpuMs = startCpuTimer();
    const shape = Array.from({ length: 50 }, () => [letters, "a"]).flat();
    expect(globMeets(`${"*a".repeat(500)}*b`, [...shape, "c"])).toBe(false);
    expect(elapsedCpuMs()).toBeLessThan(500);
  });
});
