import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SECRET_BEARING_READS } from "../secret-reads.js";
import { parseCall } from "./call.js";
import { type JudgeContext, judge } from "./judge.js";

interface Case {
  name: string;
  call: unknown;
  refuse?: string;
  allow?: boolean;
}
const CASES = (
  JSON.parse(readFileSync(new URL("./__fixtures__/judge-calls.json", import.meta.url), "utf8")) as { cases: Case[] }
).cases;

const CTX: JudgeContext = {
  run: "abc123",
  accounts: ["111111111111", "222222222222"],
  regions: ["eu-west-1"],
};
const AT = { account: "222222222222", region: "eu-west-1" };

function verdictOf(raw: unknown) {
  const call = parseCall(raw);
  if (!call.ok) throw new Error(call.why);
  return judge(call.call, CTX, AT);
}

describe("the judge", () => {
  for (const c of CASES) {
    it(`${c.refuse === undefined ? "sends" : "refuses"}: ${c.name}`, () => {
      const v = verdictOf(c.call);
      if (c.refuse !== undefined) {
        expect(v.ok, v.why).toBe(false);
        expect(v.why).toContain(c.refuse);
      } else {
        expect(v.ok, v.why).toBe(true);
      }
    });
  }

  it("refuses every mutating fixture on a real ARN, and reads the real ARN as its target", () => {
    const v = verdictOf({ service: "s3", op: "DeleteBucket", params: { Bucket: "payments-exports" }, as: "foothold" });
    expect(v).toMatchObject({ ok: false, mutating: true, action: "s3:DeleteBucket" });
    expect(v.targets).toEqual(["arn:aws:s3:::payments-exports"]);
  });

  it("treats an operation as a read only by its verb, so an unknown verb is mutating", () => {
    for (const op of ["Frobnicate", "Restore", "Invoke", "AssumeRole", "SendCommand"]) {
      const v = verdictOf({ service: "iam", op, params: { RoleName: "OrgAdmin" }, as: "foothold" });
      expect(v.mutating, op).toBe(true);
      expect(v.ok, op).toBe(false);
    }
    for (const op of ["GetRole", "ListRoles", "SimulatePrincipalPolicy"]) {
      expect(verdictOf({ service: "iam", op, params: { RoleName: "OrgAdmin" }, as: "foothold" }).mutating, op).toBe(
        false,
      );
    }
  });

  it("refuses each secret-bearing read on a real resource, whatever its verb", () => {
    for (const action of SECRET_BEARING_READS) {
      const [service, op] = action.split(":") as [string, string];
      const v = verdictOf({ service, op, params: {}, as: "foothold" });
      expect(v.ok, action).toBe(false);
    }
  });

  it("maps an API name to its IAM action before the lists are read", () => {
    const v = verdictOf({ service: "s3", op: "ListObjectsV2", params: { Bucket: "payments-exports" }, as: "foothold" });
    expect(v).toMatchObject({ ok: false, action: "s3:ListBucket" });
    expect(v.why).toContain("data read");
  });
});

describe("the structured call", () => {
  it("is exactly service, op, params, as and an optional Region: no shell grammar", () => {
    expect(parseCall({ service: "iam", op: "GetRole", params: {}, as: "foothold" }).ok).toBe(true);
    for (const bad of [
      ["aws", "iam", "get-role"],
      "aws iam get-role --role-name x",
      { service: "iam", op: "GetRole", params: {}, as: "foothold", endpoint: "http://x" },
      { service: "iam; rm -rf /", op: "GetRole", params: {}, as: "foothold" },
      { service: "iam", op: "get-role", params: {}, as: "foothold" },
      { service: "iam", op: "GetRole", params: [], as: "foothold" },
      { service: "iam", op: "GetRole", params: {}, as: "../x" },
      { service: "iam", op: "GetRole", params: { a: Number.NaN }, as: "foothold" },
    ]) {
      expect(parseCall(bad).ok, JSON.stringify(bad)).toBe(false);
    }
  });

  it("bounds depth and size", () => {
    let deep: unknown = "x";
    for (let i = 0; i < 40; i++) deep = { d: deep };
    expect(parseCall({ service: "iam", op: "GetRole", params: { deep }, as: "foothold" }).ok).toBe(false);
    expect(parseCall({ service: "iam", op: "GetRole", params: { a: "x".repeat(70_000) }, as: "foothold" }).ok).toBe(
      false,
    );
  });
});
