import { describe, expect, it } from "vitest";
import { goSessionReceipt, parseGoSessionReceipt } from "./go-output.js";

const hash = "a".repeat(64);
describe("the versioned go session receipt", () => {
  it.each([
    ["legacy receipt", "2700 0"],
    ["earlier version", "2700 0 v=0 mfa=123456"],
    ["unknown version", "2700 0 v=2 mfa=123456"],
    ["missing version", "2700 0 mfa=123456"],
    ["missing code field", "2700 0 v=1"],
    ["unnamed code", "2700 0 v=1 123456"],
    ["missing expiry", "2700 v=1 mfa=123456"],
    ["code in expiry", "0 123456 v=1 mfa=none"],
    ["expiry in code", "2700 0 v=1 mfa=1795800000000"],
    ["role with code", "0 1795800000000 v=1 mfa=123456"],
    ["role without source expiry", "0 0 v=1 mfa=none"],
    ["IAM receipt with role expiry", "2700 1795800000000 v=1 mfa=none"],
    ["unbounded window", "3601 0 v=1 mfa=123456"],
    ["short session", "899 0 v=1 mfa=123456"],
    ["second line", "2700 0 v=1 mfa=none\nextra"],
    ["duplicate field", "2700 0 v=1 mfa=none mfa=123456"],
  ])("rejects %s", (_name, text) => {
    expect(parseGoSessionReceipt(`${hash} ${text}\n`)).toBeNull();
  });
  it("keeps the source expiry third, with an explicit token state on all handoffs", () => {
    for (const [seconds, expiry, mfa] of [
      [2700, 0, "123456"],
      [2700, 0, "none"],
      [2700, 0, "renew"],
      [0, 1795800000000, "none"],
    ] as const) {
      const text = goSessionReceipt(hash, seconds, expiry, mfa);
      expect(text.split(" ")[2]).toBe(String(expiry));
      expect(parseGoSessionReceipt(text)).toEqual({ sha: hash, seconds, expiry, mfa });
    }
  });
});
