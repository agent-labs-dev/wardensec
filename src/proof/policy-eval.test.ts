import { describe, expect, it } from "vitest";
import { ADMIN, actionsOverlap, evaluate, glob, type PolicyDoc, type Statement } from "./policy-eval.js";

const doc = (...s: Statement[]): PolicyDoc => ({ Version: "2012-10-17", Statement: s });
const allowAll = doc({ Effect: "Allow", Action: "*", Resource: "*" });
const deny = (c: Statement["Condition"]) =>
  doc({ Effect: "Allow", Action: "*", Resource: "*" }, { Effect: "Deny", Action: "*", Resource: "*", Condition: c });
const ask = (b: PolicyDoc, context: Record<string, string | string[]>) =>
  evaluate({ identity: [ADMIN], boundary: b }, { action: "s3:PutObject", resource: "arn:aws:s3:::b/k", context });

describe("the Proof evaluator", () => {
  it("matches actions without case and resources with case, * and ? as IAM does", () => {
    expect(glob("s3:get*", "S3:GetObject", true)).toBe(true);
    expect(glob("arn:aws:s3:::wdp-*", "arn:aws:s3:::WDP-x", false)).toBe(false);
    expect(glob("arn:aws:s3:::wd?-*", "arn:aws:s3:::wdp-x", false)).toBe(true);
  });

  it("an explicit deny in any document wins; every ceiling must allow", () => {
    const r = { action: "s3:GetObject", resource: "arn:aws:s3:::b/k" };
    expect(evaluate({ identity: [ADMIN], boundary: allowAll, session: deny({}) }, r)).toBe("explicit_deny");
    expect(evaluate({ identity: [ADMIN], boundary: doc({ Effect: "Allow", Action: "ec2:*", Resource: "*" }) }, r)).toBe(
      "implicit_deny",
    );
    expect(evaluate({ identity: [], boundary: allowAll }, r)).toBe("implicit_deny");
    expect(evaluate({ identity: [ADMIN], boundary: null, session: null }, r)).toBe("allow");
  });

  it("an absent key: negated operators hold, positive ones do not, Null tests presence", () => {
    expect(ask(deny({ StringNotEquals: { "aws:ResourceOrgID": "o-1" } }), {})).toBe("explicit_deny");
    expect(ask(deny({ StringEquals: { "aws:ResourceAccount": "1" } }), {})).toBe("allow");
    expect(ask(deny({ Null: { "aws:RequestTag/x": "true" } }), {})).toBe("explicit_deny");
    expect(ask(deny({ Null: { "aws:RequestTag/x": "false" } }), {})).toBe("allow");
    expect(ask(deny({ StringNotEqualsIfExists: { k: "v" } }), {})).toBe("explicit_deny");
  });

  it("set operators: ForAllValues holds on an absent key, ForAnyValue does not", () => {
    const paths = deny({ "ForAllValues:StringNotLike": { "aws:ResourceOrgPaths": ["o-1/r-1/ou-a/*"] } });
    expect(ask(paths, {})).toBe("explicit_deny");
    expect(ask(paths, { "aws:ResourceOrgPaths": ["o-1/r-1/ou-a/ou-b/"] })).toBe("allow");
    expect(ask(paths, { "aws:ResourceOrgPaths": ["o-1/r-1/ou-z/"] })).toBe("explicit_deny");
    const keys = deny({ "ForAnyValue:StringEquals": { "aws:TagKeys": "t" } });
    expect(ask(keys, {})).toBe("allow");
    expect(ask(keys, { "aws:TagKeys": ["a", "t"] })).toBe("explicit_deny");
  });

  it("dates compare as instants; a bad date or an unknown operator throws rather than guessing", () => {
    const late = deny({ DateGreaterThan: { "aws:CurrentTime": "2026-11-02T15:00:00Z" } });
    expect(ask(late, { "aws:CurrentTime": "2026-11-02T15:00:01Z" })).toBe("explicit_deny");
    expect(ask(late, { "aws:CurrentTime": "2026-11-02T14:59:59Z" })).toBe("allow");
    expect(() => ask(late, { "aws:CurrentTime": "soon" })).toThrow(/not a date/);
    expect(() => ask(deny({ NumericLessThan: { k: "1" } }), { k: "0" })).toThrow(
      "condition operator NumericLessThan is unsupported",
    );
  });

  it("ARN operators match part by part: a wildcard never reaches across a colon into the next part", () => {
    const bounded = deny({ ArnNotLike: { "iam:PermissionsBoundary": "arn:aws:iam::*:policy/p/b" } });
    expect(ask(bounded, { "iam:PermissionsBoundary": "arn:aws:iam::111122223333:policy/p/b" })).toBe("allow");
    // A path may hold a colon; StringLike's * would take "1:policy/p/x" and match, ArnLike's account part cannot.
    expect(ask(bounded, { "iam:PermissionsBoundary": "arn:aws:iam::1:policy/p/x:policy/p/b" })).toBe("explicit_deny");
    expect(ask(bounded, { "iam:PermissionsBoundary": "not-an-arn" })).toBe("explicit_deny");
    expect(ask(bounded, {})).toBe("explicit_deny");
    const exact = deny({ ArnEquals: { "aws:SourceArn": "arn:aws:s3:::b" } });
    expect(ask(exact, { "aws:SourceArn": "arn:aws:s3:::b" })).toBe("explicit_deny");
    expect(ask(exact, { "aws:SourceArn": "arn:aws:s3:::c" })).toBe("allow");
  });

  it("finds overlap between action globs conservatively", () => {
    expect(actionsOverlap("s3:Get*", "s3:GetObject")).toBe(true);
    expect(actionsOverlap("iam:Get*", "iam:*Policy")).toBe(true);
    expect(actionsOverlap("iam:GetRole", "iam:GetUser")).toBe(false);
    expect(actionsOverlap("lambda:Get*", "ec2:Get*")).toBe(false);
  });
});
