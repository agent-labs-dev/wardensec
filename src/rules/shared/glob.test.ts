import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { globMatch } from "./glob.js";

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
