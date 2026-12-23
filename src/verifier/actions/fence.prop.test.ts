import { describe, expect, it } from "vitest";
import { canonicalHost, FENCE_DOCUMENT, fenceBoxSeconds, readsAsFencePolicy } from "./fence.js";

describe("the fixed deny policy and shared host parsing", () => {
  it("recognizes only the unconditional deny document", async () => {
    const accepts = (value: unknown) =>
      readsAsFencePolicy(
        {
          getPolicy: async () => ({ defaultVersionId: "v1" }),
          getPolicyVersion: async () => ({ document: JSON.stringify(value) }),
        },
        "fixed",
      );
    expect(await accepts(FENCE_DOCUMENT)).toBe(true);
    for (const extra of [
      { Effect: "Allow" },
      { Condition: { DateLessThan: { "aws:TokenIssueTime": "2026-11-27" } } },
      { Resource: "arn:aws:s3:::example" },
      { Action: "iam:*" },
    ]) {
      expect(await accepts({ ...FENCE_DOCUMENT, Statement: [{ ...FENCE_DOCUMENT.Statement[0], ...extra }] })).toBe(
        false,
      );
    }
    expect(await accepts({ ...FENCE_DOCUMENT, Statement: [...FENCE_DOCUMENT.Statement, { Effect: "Allow" }] })).toBe(
      false,
    );
  });

  it("canonicalises IPv6 hosts by RFC 5952 and refuses any other spelling", () => {
    expect(canonicalHost("2001:db8::1/128")).toBe("2001:db8::1/128");
    expect(canonicalHost("2001:db8:0:0:0:0:0:1/128")).toBeNull();
    expect(canonicalHost("2001:db8:0:1:1:1:1:1/128")).toBe("2001:db8:0:1:1:1:1:1/128");
    expect(canonicalHost("2001:db8::1:1:1:1:1/128")).toBeNull();
    expect(canonicalHost("2001:0:0:1::1/128")).toBe("2001:0:0:1::1/128");
    expect(canonicalHost("::/128")).toBe("::/128");
    expect(canonicalHost("1.2.3.4/32")).toBe("1.2.3.4/32");
  });
});

describe("readFenceDocument", () => {
  it("boxes a role fence at its longest session plus five minutes, at least an hour and at most 72", () => {
    expect(fenceBoxSeconds(3600)).toBe(3900);
    expect(fenceBoxSeconds(null)).toBe(3600);
    expect(fenceBoxSeconds(43200)).toBe(43500);
    expect(fenceBoxSeconds(10 ** 9)).toBe(72 * 3600);
  });
});
