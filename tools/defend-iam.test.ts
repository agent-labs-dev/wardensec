import { describe, expect, it } from "vitest";
import { NOISE_NAMES } from "../src/lane/noise.js";
import { property, type Rand } from "../src/testing/rng.js";
import { ACTION_MODES } from "../src/verifier/modes.js";
import { type CfnObject, type CfnValue, extractPolicyDocuments, findPolicyDoc, normalise } from "./cfn.js";
import {
  type Documents,
  evaluate,
  type Policy,
  type Request,
  type Statement,
  UnmodelledFeature,
} from "./defend-iam.js";
import { actPolicies, fenceWriterPolicy, k8sPolicy, renderSub } from "./defend-policy.js";
import { type EventPattern, matchesEvent } from "./event-match.js";
import { envelope, matchesPattern, type Pattern } from "./forward-pattern.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, TEMPLATES } from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

// The offline IAM evaluator: the features Defend's documents use, modelled as AWS documents them,
// and every other feature refused.

const ACCOUNT = "111122223333";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`;
const SESSION = `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Defend-Act/wd-0123456789ab`;
const TARGET = `arn:aws:iam::${ACCOUNT}:role/app-backend`;
const DENY_ALL = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;

const doc = (...Statement: Statement[]): Policy => ({ Version: "2012-10-17", Statement });
const allow = (Action: string | string[], Resource: string | string[] = "*", Condition?: Statement["Condition"]) =>
  doc({ Effect: "Allow", Action, Resource, ...(Condition ? { Condition } : {}) });
const ALLOW_ALL = allow("*");

function req(
  action: string,
  resource: string,
  context: Request["context"] = {},
  extra: Partial<Request> = {},
): Request {
  return { principal: ROLE, sessionArn: SESSION, action, resource, context, ...extra };
}
const verdict = (d: Documents, r: Request) => evaluate(d, r).verdict;
const statementsOfDoc = (p: Policy): Statement[] =>
  Array.isArray(p.Statement) ? [...p.Statement] : [p.Statement as Statement];

describe("actions, resources and explicit deny", () => {
  it("actions match without case, resources with it; an explicit Deny wins over any Allow", () => {
    const identity = [allow("IAM:attachrolepolicy", "arn:aws:iam::*:role/app-*")];
    expect(verdict({ identity }, req("iam:AttachRolePolicy", TARGET))).toBe("allow");
    expect(verdict({ identity }, req("iam:AttachRolePolicy", TARGET.replace("app-", "App-")))).toBe("implicit deny");
    const denied = evaluate(
      { identity: [...identity, doc({ Sid: "NeverSelf", Effect: "Deny", Action: "iam:*", Resource: "*" })] },
      req("iam:AttachRolePolicy", TARGET),
    );
    expect(denied).toEqual({ verdict: "explicit deny", deniedBy: ["identity[1] NeverSelf"], missingAllow: [] });
  });

  it("NotAction and NotResource invert the match", () => {
    const identity = [
      doc({ Effect: "Allow", NotAction: "iam:Delete*", NotResource: "arn:aws:iam::*:role/Wardensec-*" }),
    ];
    expect(verdict({ identity }, req("iam:TagRole", TARGET))).toBe("allow");
    expect(verdict({ identity }, req("iam:DeleteRole", TARGET))).toBe("implicit deny");
    expect(verdict({ identity }, req("iam:TagRole", ROLE))).toBe("implicit deny");
  });
});

describe("IgnoreCase operators", () => {
  const tagDeny = doc({
    Sid: "HoldTag",
    Effect: "Deny",
    Action: "iam:UntagRole",
    Resource: "*",
    Condition: { "ForAnyValue:StringEqualsIgnoreCase": { "aws:TagKeys": "wardensec-held" } },
  });

  it("StringEqualsIgnoreCase matches a tag key in any case; StringEquals does not", () => {
    for (const key of ["wardensec-held", "WARDENSEC-HELD", "Wardensec-Held"]) {
      expect(verdict({ identity: [ALLOW_ALL, tagDeny] }, req("iam:UntagRole", TARGET, { "aws:TagKeys": [key] }))).toBe(
        "explicit deny",
      );
    }
    const caseSensitive = doc({
      Effect: "Deny",
      Action: "iam:UntagRole",
      Resource: "*",
      Condition: { "ForAnyValue:StringEquals": { "aws:TagKeys": "wardensec-held" } },
    });
    expect(
      verdict(
        { identity: [ALLOW_ALL, caseSensitive] },
        req("iam:UntagRole", TARGET, { "aws:TagKeys": ["WARDENSEC-HELD"] }),
      ),
    ).toBe("allow");
  });

  it("StringNotEqualsIgnoreCase holds only when no value matches in any case, and when the key is absent", () => {
    const d = (ctx: Request["context"]) =>
      verdict(
        {
          identity: [
            ALLOW_ALL,
            doc({
              Effect: "Deny",
              Action: "*",
              Resource: "*",
              Condition: { StringNotEqualsIgnoreCase: { "aws:PrincipalTag/wd-mode": ["act", "revert"] } },
            }),
          ],
        },
        req("iam:TagRole", TARGET, ctx),
      );
    expect(d({ "aws:PrincipalTag/wd-mode": "ACT" })).toBe("allow");
    expect(d({ "aws:PrincipalTag/wd-mode": "observe" })).toBe("explicit deny");
    expect(d({})).toBe("explicit deny");
  });

  it("condition key names compare without case", () => {
    const identity = [allow("*", "*", { StringEquals: { "AWS:PRINCIPALTAG/WD-MODE": "act" } })];
    expect(verdict({ identity }, req("iam:TagRole", TARGET, { "aws:PrincipalTag/wd-mode": "act" }))).toBe("allow");
  });
});

describe("aws:SourceIp and aws:SourceVpce", () => {
  const enclave = doc({
    Sid: "OnlyFromTheEnclave",
    Effect: "Deny",
    Action: "*",
    Resource: "*",
    Condition: {
      NotIpAddress: { "aws:SourceIp": ["203.0.113.7/32", "2001:db8:1::/48"] },
      StringNotEquals: { "aws:SourceVpce": ["vpce-0a1b2c3d4e5f60718"] },
    },
  });
  const v = (ctx: Request["context"]) => verdict({ identity: [ALLOW_ALL, enclave] }, req("iam:TagRole", TARGET, ctx));

  it("allows from the enclave address or its endpoint, and denies from anywhere else", () => {
    expect(v({ "aws:SourceIp": "203.0.113.7" })).toBe("allow");
    expect(v({ "aws:SourceIp": "2001:db8:1:ffff::1" })).toBe("allow");
    expect(v({ "aws:SourceIp": "10.0.0.5", "aws:SourceVpce": "vpce-0a1b2c3d4e5f60718" })).toBe("allow");
    expect(v({ "aws:SourceIp": "203.0.113.8" })).toBe("explicit deny");
    expect(v({ "aws:SourceIp": "2001:db8:2::1" })).toBe("explicit deny");
    expect(v({ "aws:SourceIp": "10.0.0.5", "aws:SourceVpce": "vpce-0fffffffffffffff0" })).toBe("explicit deny");
    // A call with no source address at all (an AWS service on the caller's behalf) is off-enclave.
    expect(v({})).toBe("explicit deny");
    // An address of the other family never falls in the range.
    expect(v({ "aws:SourceIp": "::ffff:203.0.113.7" })).toBe("explicit deny");
  });

  it("IpAddress holds for a range, a bare address and an IPv6 range; not for text that is not an address", () => {
    const at = (cidr: string, ip: string) =>
      verdict(
        { identity: [allow("*", "*", { IpAddress: { "aws:SourceIp": cidr } })] },
        req("s3:GetObject", "x", { "aws:SourceIp": ip }),
      );
    expect(at("10.0.0.0/8", "10.255.1.2")).toBe("allow");
    expect(at("10.0.0.0/8", "11.0.0.1")).toBe("implicit deny");
    expect(at("192.0.2.1", "192.0.2.1")).toBe("allow");
    expect(at("0.0.0.0/0", "198.51.100.1")).toBe("allow");
    expect(at("2001:db8::/32", "2001:db8:abcd::1")).toBe("allow");
    expect(at("::/0", "2001:db8::1")).toBe("allow");
    expect(at("10.0.0.0/8", "AWS Internal")).toBe("implicit deny");
  });
});

describe("policy variables", () => {
  const scoped = allow("iam:AttachRolePolicy", "arn:aws:iam::*:role/${aws:PrincipalTag/wd-target}", {
    ArnEquals: { "iam:PolicyARN": "arn:aws:iam::${aws:PrincipalAccount}:policy/wardensec/Wardensec-Defend-DenyAll" },
  });

  it("substitutes into Resource and condition values from the request context", () => {
    const ctx = { "aws:PrincipalTag/wd-target": "app-backend", "iam:PolicyARN": DENY_ALL };
    expect(verdict({ identity: [scoped] }, req("iam:AttachRolePolicy", TARGET, ctx))).toBe("allow");
    expect(
      verdict({ identity: [scoped] }, req("iam:AttachRolePolicy", TARGET.replace("app-backend", "other"), ctx)),
    ).toBe("implicit deny");
    expect(
      verdict(
        { identity: [scoped] },
        req("iam:AttachRolePolicy", TARGET, {
          ...ctx,
          "iam:PolicyARN": `arn:aws:iam::${ACCOUNT}:policy/AdministratorAccess`,
        }),
      ),
    ).toBe("implicit deny");
  });

  it("a variable naming an absent key matches nothing: no grant from an Allow, and no deny from a Deny", () => {
    expect(verdict({ identity: [scoped] }, req("iam:AttachRolePolicy", TARGET, { "iam:PolicyARN": DENY_ALL }))).toBe(
      "implicit deny",
    );
    const deny = doc({ Effect: "Deny", Action: "*", Resource: "arn:aws:iam::*:role/${aws:PrincipalTag/protected}" });
    expect(verdict({ identity: [ALLOW_ALL, deny] }, req("iam:TagRole", TARGET))).toBe("allow");
  });

  it("a substituted value is literal text; a value holding a wildcard is refused, never widened", () => {
    expect(
      verdict(
        { identity: [scoped] },
        req("iam:AttachRolePolicy", `arn:aws:iam::${ACCOUNT}:role/app?backend`, {
          "aws:PrincipalTag/wd-target": "app-backend",
          "iam:PolicyARN": DENY_ALL,
        }),
      ),
    ).toBe("implicit deny");
    expect(() =>
      evaluate(
        { identity: [scoped] },
        req("iam:AttachRolePolicy", TARGET, { "aws:PrincipalTag/wd-target": "*", "iam:PolicyARN": DENY_ALL }),
      ),
    ).toThrow(UnmodelledFeature);
  });

  it("the escapes ${*}, ${?} and ${$} are the literal characters", () => {
    const identity = [allow("s3:GetObject", "arn:aws:s3:::b/${*}${?}${$}", { StringLike: { "s3:prefix": "a${*}" } })];
    expect(verdict({ identity }, req("s3:GetObject", "arn:aws:s3:::b/*?$", { "s3:prefix": "a*" }))).toBe("allow");
    expect(verdict({ identity }, req("s3:GetObject", "arn:aws:s3:::b/xy$", { "s3:prefix": "a*" }))).toBe(
      "implicit deny",
    );
    expect(verdict({ identity }, req("s3:GetObject", "arn:aws:s3:::b/*?$", { "s3:prefix": "ab" }))).toBe(
      "implicit deny",
    );
  });
});

describe("session policies and the permissions boundary intersect with the identity side", () => {
  const identity = [allow(["iam:TagRole", "iam:AttachRolePolicy", "iam:UpdateAccessKey"])];
  const boundary = allow(["iam:TagRole", "iam:AttachRolePolicy"]);
  const session = [allow(["iam:TagRole", "iam:UpdateAccessKey"])];

  it("allowed only where identity, boundary and session all allow", () => {
    const d = { identity, boundary, session };
    expect(verdict(d, req("iam:TagRole", TARGET))).toBe("allow");
    expect(evaluate(d, req("iam:AttachRolePolicy", TARGET))).toMatchObject({
      verdict: "implicit deny",
      missingAllow: ["session"],
    });
    expect(evaluate(d, req("iam:UpdateAccessKey", TARGET))).toMatchObject({
      verdict: "implicit deny",
      missingAllow: ["boundary"],
    });
    expect(evaluate(d, req("iam:DeleteRole", TARGET))).toMatchObject({
      verdict: "implicit deny",
      missingAllow: ["identity"],
    });
    // A boundary or session policy grants nothing on its own.
    expect(verdict({ boundary: ALLOW_ALL, session: [ALLOW_ALL] }, req("iam:TagRole", TARGET))).toBe("implicit deny");
  });

  it("a Deny in a boundary or session policy is an explicit deny", () => {
    const d: Documents = {
      identity: [ALLOW_ALL],
      boundary: doc(
        { Effect: "Allow", Action: "*", Resource: "*" },
        { Sid: "B", Effect: "Deny", Action: "sts:*", Resource: "*" },
      ),
    };
    expect(evaluate(d, req("sts:AssumeRole", ROLE))).toMatchObject({
      verdict: "explicit deny",
      deniedBy: ["boundary B"],
    });
  });

  it("a same-account resource policy naming the session is limited by neither; naming the role, by both", () => {
    const naming = (who: string): Policy =>
      doc({ Effect: "Allow", Principal: { AWS: who }, Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" });
    const tight: Documents = {
      identity: [],
      boundary: allow("sts:GetCallerIdentity"),
      session: [allow("sts:GetCallerIdentity")],
    };
    expect(verdict({ ...tight, resource: naming(SESSION) }, req("s3:GetObject", "arn:aws:s3:::b/k"))).toBe("allow");
    expect(verdict({ ...tight, resource: naming(ROLE) }, req("s3:GetObject", "arn:aws:s3:::b/k"))).toBe(
      "implicit deny",
    );
    expect(verdict({ identity: [], resource: naming(ROLE) }, req("s3:GetObject", "arn:aws:s3:::b/k"))).toBe("allow");
    // The account root delegates to the identity side.
    expect(verdict({ identity: [], resource: naming(ACCOUNT) }, req("s3:GetObject", "arn:aws:s3:::b/k"))).toBe(
      "implicit deny",
    );
  });

  it("across accounts both the identity side and the resource policy must allow", () => {
    const resource = doc({ Effect: "Allow", Principal: { AWS: ROLE }, Action: "sts:AssumeRole", Resource: "*" });
    const r = req("sts:AssumeRole", "arn:aws:iam::444455556666:role/x", {}, { resourceAccount: "444455556666" });
    expect(verdict({ identity: [ALLOW_ALL], resource }, r)).toBe("allow");
    expect(verdict({ identity: [], resource }, r)).toBe("implicit deny");
    expect(verdict({ identity: [ALLOW_ALL] }, r)).toBe("implicit deny");
  });
});

describe("SCPs and RCPs", () => {
  it("every SCP level must allow; a Deny at any level wins", () => {
    const full = [allow("*")];
    const r = req("iam:TagRole", TARGET);
    expect(verdict({ identity: [ALLOW_ALL], scps: [full, full] }, r)).toBe("allow");
    expect(evaluate({ identity: [ALLOW_ALL], scps: [full, [allow("s3:*")]] }, r)).toMatchObject({
      verdict: "implicit deny",
      missingAllow: ["scp level 1"],
    });
    const hold = doc({
      Sid: "Hold",
      Effect: "Deny",
      Action: "iam:UntagRole",
      Resource: "*",
      Condition: { ArnNotLike: { "aws:PrincipalArn": `arn:aws:iam::*:role/Wardensec-Defend-*` } },
    });
    const untag = req("iam:UntagRole", TARGET, {}, { principal: `arn:aws:iam::${ACCOUNT}:role/Admin` });
    expect(evaluate({ identity: [ALLOW_ALL], scps: [full, [ALLOW_ALL, hold]] }, untag)).toMatchObject({
      verdict: "explicit deny",
      deniedBy: ["scp level 1[1] Hold"],
    });
    expect(verdict({ identity: [ALLOW_ALL], scps: [full, [ALLOW_ALL, hold]] }, req("iam:UntagRole", TARGET))).toBe(
      "allow",
    );
  });

  it("RCP levels name everyone and are gates of their own", () => {
    const rcpFull = doc({ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" });
    const rcpDeny = doc({
      Sid: "Sts",
      Effect: "Deny",
      Principal: "*",
      Action: "sts:AssumeRole",
      Resource: "*",
      Condition: { StringNotEqualsIfExists: { "aws:PrincipalOrgID": "o-abcdefghij" } },
    });
    const r = (ctx: Request["context"]) => req("sts:AssumeRole", ROLE, ctx);
    expect(
      verdict({ identity: [ALLOW_ALL], rcps: [[rcpFull, rcpDeny]] }, r({ "aws:PrincipalOrgID": "o-abcdefghij" })),
    ).toBe("allow");
    expect(
      verdict({ identity: [ALLOW_ALL], rcps: [[rcpFull, rcpDeny]] }, r({ "aws:PrincipalOrgID": "o-zzzzzzzzzz" })),
    ).toBe("explicit deny");
    // IfExists makes an absent key hold, so a caller with no organisation is denied too.
    expect(verdict({ identity: [ALLOW_ALL], rcps: [[rcpFull, rcpDeny]] }, r({}))).toBe("explicit deny");
    expect(verdict({ identity: [ALLOW_ALL], rcps: [[rcpDeny]] }, r({ "aws:PrincipalOrgID": "o-abcdefghij" }))).toBe(
      "implicit deny",
    );
  });
});

describe("the remaining operators, as AWS documents them", () => {
  const one = (op: string, key: string, want: string | string[], ctx: Request["context"]) =>
    verdict({ identity: [allow("*", "*", { [op]: { [key]: want } })] }, req("ec2:CreateTags", "x", ctx));

  it("StringLike and StringNotLike glob; absent keys fail positive operators and pass negated ones", () => {
    expect(
      one("StringLike", "eks:username", "wardensec-suspended:*", { "eks:username": "wardensec-suspended:0a" }),
    ).toBe("allow");
    expect(one("StringLike", "eks:username", "wardensec-suspended:*", { "eks:username": "admin" })).toBe(
      "implicit deny",
    );
    expect(one("StringNotLike", "eks:username", "admin*", { "eks:username": "wardensec" })).toBe("allow");
    expect(one("StringLike", "eks:username", "*", {})).toBe("implicit deny");
    expect(one("StringNotLike", "eks:username", "*", {})).toBe("allow");
    expect(one("StringEqualsIfExists", "eks:username", "a", {})).toBe("allow");
  });

  it("ArnLike compares the six parts one by one", () => {
    expect(one("ArnLike", "aws:PrincipalArn", "arn:aws:iam::*:role/Wardensec-*", { "aws:PrincipalArn": ROLE })).toBe(
      "allow",
    );
    // A * in the account part does not reach across a colon.
    expect(one("ArnLike", "aws:PrincipalArn", "arn:aws:iam::*", { "aws:PrincipalArn": ROLE })).toBe("implicit deny");
    expect(one("ArnLike", "aws:PrincipalArn", "arn:aws:iam::*:*", { "aws:PrincipalArn": ROLE })).toBe("allow");
    expect(one("ArnEquals", "aws:PrincipalArn", ROLE, { "aws:PrincipalArn": "not an arn" })).toBe("implicit deny");
  });

  it("DateLessThan and DateGreaterThan compare instants; an absent key fails both; a bad date is refused", () => {
    const t = { "aws:CurrentTime": "2026-11-02T12:00:00Z" };
    expect(one("DateLessThan", "aws:CurrentTime", "2026-11-02T15:00:00Z", t)).toBe("allow");
    expect(one("DateLessThan", "aws:CurrentTime", "2026-11-02T09:00:00Z", t)).toBe("implicit deny");
    expect(one("DateGreaterThan", "aws:CurrentTime", "2026-11-02T09:00:00Z", t)).toBe("allow");
    expect(one("DateGreaterThan", "aws:CurrentTime", "2026-11-02T12:00:00Z", t)).toBe("implicit deny");
    expect(one("DateGreaterThan", "aws:CurrentTime", "2026-11-02T09:00:00Z", {})).toBe("implicit deny");
    expect(() => one("DateLessThan", "aws:CurrentTime", "soon", t)).toThrow(UnmodelledFeature);
  });

  it("Bool and Null", () => {
    expect(one("Bool", "aws:ViaAWSService", "false", { "aws:ViaAWSService": "FALSE" })).toBe("allow");
    expect(one("Null", "aws:PrincipalTag/wd-action", "true", {})).toBe("allow");
    expect(one("Null", "aws:PrincipalTag/wd-action", "true", { "aws:PrincipalTag/wd-action": "isolate" })).toBe(
      "implicit deny",
    );
    expect(one("Null", "aws:TagKeys", "false", { "aws:TagKeys": [] })).toBe("implicit deny");
  });

  it("ForAllValues holds when every value matches, and when the key is absent; ForAnyValue needs one", () => {
    const keys = (v: string[] | undefined): Request["context"] => (v === undefined ? {} : { "aws:TagKeys": v });
    expect(one("ForAllValues:StringEquals", "aws:TagKeys", ["wardensec-held"], keys(["wardensec-held"]))).toBe("allow");
    expect(one("ForAllValues:StringEquals", "aws:TagKeys", ["wardensec-held"], keys(["wardensec-held", "x"]))).toBe(
      "implicit deny",
    );
    expect(one("ForAllValues:StringEquals", "aws:TagKeys", ["wardensec-held"], keys(undefined))).toBe("allow");
    expect(one("ForAnyValue:StringEquals", "aws:TagKeys", ["x"], keys(undefined))).toBe("implicit deny");
    expect(one("ForAnyValue:StringLike", "aws:TagKeys", ["ward*"], keys(["a", "wardensec-held"]))).toBe("allow");
    expect(one("ForAllValues:StringNotEquals", "aws:TagKeys", ["x"], keys(["a", "b"]))).toBe("allow");
  });

  // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_Date
  describe("DateGreaterThan and DateLessThan on aws:CurrentTime, which only the request supplies", () => {
    const AT = "2026-10-29T12:00:00Z";
    const now = (t: string): Request["context"] => ({ "aws:CurrentTime": t });

    it("DateGreaterThan allows after the time and refuses at it and before it", () => {
      expect(one("DateGreaterThan", "aws:CurrentTime", AT, now("2026-10-29T12:00:01Z"))).toBe("allow");
      expect(one("DateGreaterThan", "aws:CurrentTime", AT, now("2026-10-29T12:00:00.001Z"))).toBe("allow");
      expect(one("DateGreaterThan", "aws:CurrentTime", AT, now(AT))).toBe("implicit deny");
      expect(one("DateGreaterThan", "aws:CurrentTime", AT, now("2026-10-29T12:00:00.000Z"))).toBe("implicit deny");
      expect(one("DateGreaterThan", "aws:CurrentTime", AT, now("2026-10-29T11:59:59Z"))).toBe("implicit deny");
    });

    it("DateLessThan allows before the time and refuses at it and after it", () => {
      expect(one("DateLessThan", "aws:CurrentTime", AT, now("2026-10-29T11:59:59.999Z"))).toBe("allow");
      expect(one("DateLessThan", "aws:CurrentTime", AT, now(AT))).toBe("implicit deny");
      expect(one("DateLessThan", "aws:CurrentTime", AT, now("2026-10-29T12:00:01Z"))).toBe("implicit deny");
    });

    it("compares instants, not text: offsets, the minute form and fractions of a second", () => {
      // 13:30+01:00 is 12:30Z; 12:00 in New York's EDT is 16:00Z; the minute form is the minute's first second.
      expect(one("DateGreaterThan", "aws:CurrentTime", AT, now("2026-10-29T13:30:00+01:00"))).toBe("allow");
      expect(one("DateLessThan", "aws:CurrentTime", AT, now("2026-10-29T12:30:00+01:00"))).toBe("allow");
      expect(one("DateLessThan", "aws:CurrentTime", "2026-10-29T12:00:00-04:00", now("2026-10-29T15:59:59Z"))).toBe(
        "allow",
      );
      expect(one("DateLessThan", "aws:CurrentTime", "2026-10-29T12:00:00-04:00", now("2026-10-29T16:00:00Z"))).toBe(
        "implicit deny",
      );
      expect(one("DateLessThan", "aws:CurrentTime", "2026-10-29T12:00Z", now("2026-10-29T11:59:59.9Z"))).toBe("allow");
      expect(one("DateLessThan", "aws:CurrentTime", "2026-10-29T12:00Z", now(AT))).toBe("implicit deny");
      expect(one("DateGreaterThan", "aws:CurrentTime", "2026-10-29T12:00:00.1Z", now("2026-10-29T12:00:00.10Z"))).toBe(
        "implicit deny",
      );
      expect(
        one("DateGreaterThan", "aws:CurrentTime", "2026-10-29T12:00:00.1Z", now("2026-10-29T12:00:00.1001Z")),
      ).toBe("allow");
      // Across a year and a leap day.
      expect(one("DateGreaterThan", "aws:CurrentTime", "2028-02-28T23:59:59Z", now("2028-02-29T00:00:00Z"))).toBe(
        "allow",
      );
      expect(one("DateLessThan", "aws:CurrentTime", "2027-01-01T00:00:00Z", now("2026-12-31T23:59:59+00:00"))).toBe(
        "allow",
      );
    });

    it("matches when any one of the policy's times holds", () => {
      const both = ["2026-10-29T13:00:00Z", AT];
      expect(one("DateLessThan", "aws:CurrentTime", both, now("2026-10-29T12:30:00Z"))).toBe("allow");
      expect(one("DateLessThan", "aws:CurrentTime", both, now("2026-10-29T13:00:00Z"))).toBe("implicit deny");
    });

    it("has no current time by default: an absent aws:CurrentTime fails both operators, and IfExists holds", () => {
      expect(one("DateGreaterThan", "aws:CurrentTime", "1970-01-01T00:00:00Z", {})).toBe("implicit deny");
      expect(one("DateLessThan", "aws:CurrentTime", "9999-12-31T23:59:59Z", {})).toBe("implicit deny");
      expect(one("DateLessThanIfExists", "aws:CurrentTime", AT, {})).toBe("allow");
      expect(one("DateLessThanIfExists", "aws:CurrentTime", AT, now("2026-10-29T12:00:01Z"))).toBe("implicit deny");
    });

    it("a time-boxed Deny binds on each side of its time exactly as written", () => {
      const boxed: Documents = {
        identity: [
          doc(
            { Effect: "Allow", Action: "*", Resource: "*" },
            {
              Sid: "Closed",
              Effect: "Deny",
              Action: "*",
              Resource: "*",
              Condition: { DateGreaterThan: { "aws:CurrentTime": AT } },
            },
          ),
        ],
      };
      expect(evaluate(boxed, req("a:b", "x", now("2026-10-29T11:00:00Z"))).verdict).toBe("allow");
      expect(evaluate(boxed, req("a:b", "x", now(AT))).verdict).toBe("allow");
      const after = evaluate(boxed, req("a:b", "x", now("2026-10-29T12:00:01Z")));
      expect(after.verdict).toBe("explicit deny");
      expect(after.deniedBy).toEqual(["identity Closed"]);
    });
  });
});

describe("refuses any feature it does not model", () => {
  const bad: Array<[string, () => unknown]> = [
    ["version 2008-10-17", () => evaluate({ identity: [{ Version: "2008-10-17", Statement: [] }] }, req("a:b", "x"))],
    [
      "a Binary operator on a key the request supplies",
      () =>
        evaluate(
          { identity: [allow("*", "*", { BinaryEquals: { "aws:CurrentTime": "MjAyNi0wMS0wMVQwMDowMDowMFo=" } })] },
          req("a:b", "x", { "aws:CurrentTime": "2026-01-01T00:00:00Z" }),
        ),
    ],
    ...["DateEquals", "DateNotEquals", "DateLessThanEquals", "DateGreaterThanEquals"].map(
      (op): [string, () => unknown] => [
        `the Date operator ${op}`,
        () =>
          evaluate(
            { identity: [allow("*", "*", { [op]: { "aws:CurrentTime": "2026-01-01T00:00:00Z" } })] },
            req("a:b", "x", { "aws:CurrentTime": "2026-01-01T00:00:00Z" }),
          ),
      ],
    ),
    ...[
      ["a date with no time", "2026-01-01"],
      ["a year and month", "2026-01"],
      ["epoch seconds", "1767225600"],
      ["a time with no zone", "2026-01-01T00:00:00"],
      ["a day the month does not have", "2026-02-29T00:00:00Z"],
      ["hour 24", "2026-01-01T24:00:00Z"],
      ["a leap second", "2026-06-30T23:59:60Z"],
      ["an offset with no colon", "2026-01-01T00:00:00+0100"],
      ["a wildcard", "2026-01-01T*"],
      ["a policy variable", "${aws:TokenIssueTime}"],
    ].map(([what, value]): [string, () => unknown] => [
      `a Date operator's value: ${what}`,
      () =>
        evaluate(
          { identity: [allow("*", "*", { DateLessThan: { "aws:CurrentTime": value as string } })] },
          req("a:b", "x"),
        ),
    ]),
    [
      "a request time that is not an ISO 8601 date and time",
      () =>
        evaluate(
          { identity: [allow("*", "*", { DateLessThan: { "aws:CurrentTime": "2026-01-01T00:00:00Z" } })] },
          req("a:b", "x", { "aws:CurrentTime": "1767225600" }),
        ),
    ],
    [
      "a set qualifier on aws:CurrentTime",
      () =>
        evaluate(
          {
            identity: [allow("*", "*", { "ForAnyValue:DateLessThan": { "aws:CurrentTime": "2026-01-01T00:00:00Z" } })],
          },
          req("a:b", "x"),
        ),
    ],
    [
      "aws:CurrentTime given as a set",
      () => evaluate({ identity: [ALLOW_ALL] }, req("a:b", "x", { "aws:CurrentTime": ["2026-01-01T00:00:00Z"] })),
    ],
    [
      "a Numeric operator",
      () =>
        evaluate(
          { identity: [allow("*", "*", { NumericLessThan: { "aws:MultiFactorAuthAge": "3600" } })] },
          req("a:b", "x"),
        ),
    ],
    ["BinaryEquals", () => evaluate({ identity: [allow("*", "*", { BinaryEquals: { k: "AA==" } })] }, req("a:b", "x"))],
    ["NullIfExists", () => evaluate({ identity: [allow("*", "*", { NullIfExists: { k: "true" } })] }, req("a:b", "x"))],
    [
      "an unknown qualifier",
      () =>
        evaluate({ identity: [allow("*", "*", { "ForSome:StringEquals": { "aws:TagKeys": "a" } })] }, req("a:b", "x")),
    ],
    [
      "a set qualifier on a single-valued key",
      () =>
        evaluate(
          { identity: [allow("*", "*", { "ForAnyValue:StringEquals": { "aws:username": "a" } })] },
          req("a:b", "x"),
        ),
    ],
    [
      "a single-valued operator on a multivalued key",
      () => evaluate({ identity: [allow("*", "*", { StringEquals: { "aws:TagKeys": "a" } })] }, req("a:b", "x")),
    ],
    [
      "NotPrincipal",
      () =>
        evaluate(
          {
            resource: doc({
              Effect: "Deny",
              NotPrincipal: { AWS: ROLE },
              Action: "*",
              Resource: "*",
            } as unknown as Statement),
          },
          req("a:b", "x"),
        ),
    ],
    [
      "a Principal in an identity policy",
      () =>
        evaluate({ identity: [doc({ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" })] }, req("a:b", "x")),
    ],
    [
      "a federated principal",
      () =>
        evaluate({ resource: doc({ Effect: "Allow", Principal: { Federated: "x" }, Action: "*" }) }, req("a:b", "x")),
    ],
    [
      "an RCP naming a principal",
      () =>
        evaluate(
          { rcps: [[doc({ Effect: "Allow", Principal: { AWS: ROLE }, Action: "*", Resource: "*" })]] },
          req("a:b", "x"),
        ),
    ],
    ["a variable with a default", () => evaluate({ identity: [allow("*", "${aws:username, 'x'}")] }, req("a:b", "x"))],
    [
      "a variable naming a multivalued key",
      () => evaluate({ identity: [allow("*", "${aws:TagKeys}")] }, req("a:b", "x", { "aws:TagKeys": ["a"] })),
    ],
    [
      "an unrendered template escape",
      () => evaluate({ identity: [allow("*", "arn:aws:iam::*:role/${!aws:PrincipalTag/wd-target}")] }, req("a:b", "x")),
    ],
    [
      "a malformed address range",
      () =>
        evaluate({ identity: [allow("*", "*", { IpAddress: { "aws:SourceIp": "10.0.0.0/33" } })] }, req("a:b", "x")),
    ],
    [
      "an unknown statement field",
      () =>
        evaluate(
          { identity: [doc({ Effect: "Allow", Action: "*", Resource: "*", Extra: 1 } as unknown as Statement)] },
          req("a:b", "x"),
        ),
    ],
    [
      "a statement with Action and NotAction",
      () =>
        evaluate(
          { identity: [doc({ Effect: "Allow", Action: "*", NotAction: "x:y", Resource: "*" })] },
          req("a:b", "x"),
        ),
    ],
    [
      "a multivalued key given one value",
      () => evaluate({ identity: [ALLOW_ALL] }, req("a:b", "x", { "aws:TagKeys": "a" })),
    ],
  ];
  for (const [what, call] of bad) {
    it(what, () => {
      expect(call).toThrow(UnmodelledFeature);
    });
  }
});

describe("properties", () => {
  const ACTIONS = ["iam:TagRole", "iam:UntagRole", "iam:AttachRolePolicy", "ec2:CreateTags", "s3:GetObject"];
  const RESOURCES = [
    TARGET,
    ROLE,
    "arn:aws:s3:::b/k",
    "arn:aws:ec2:eu-west-1:111122223333:instance/i-0abc1234def567890",
  ];
  const randomStatement = (rand: Rand, effect: "Allow" | "Deny"): Statement => ({
    Effect: effect,
    Action: rand.chance(0.3) ? "*" : rand.pick(ACTIONS),
    Resource: rand.chance(0.3) ? "*" : rand.pick(RESOURCES),
    ...(rand.chance(0.4)
      ? { Condition: { StringEqualsIgnoreCase: { "aws:PrincipalTag/wd-mode": rand.pick(["act", "revert"]) } } }
      : {}),
  });
  const randomDoc = (rand: Rand) =>
    doc(...Array.from({ length: rand.int(1, 3) }, () => randomStatement(rand, rand.chance(0.7) ? "Allow" : "Deny")));

  it("adding a boundary, a session policy, an SCP level or a Deny never turns a refusal into an allow", () => {
    property({ seed: 0x5e18, runs: 2000 }, (rand) => {
      const base: Documents = { identity: [randomDoc(rand)] };
      const r = req(rand.pick(ACTIONS), rand.pick(RESOURCES), {
        "aws:PrincipalTag/wd-mode": rand.pick(["act", "ACT", "revert", "observe"]),
      });
      const before = verdict(base, r);
      const extra = randomDoc(rand);
      for (const more of [
        { ...base, boundary: extra },
        { ...base, session: [extra] },
        { ...base, scps: [[extra]] },
        { ...base, identity: [...(base.identity ?? []), doc(randomStatement(rand, "Deny"))] },
      ]) {
        const after = verdict(more, r);
        if (before !== "allow") expect(after).not.toBe("allow");
      }
    });
  });

  it("an action no identity Allow names is never allowed, whatever the other documents say", () => {
    property({ seed: 0x5e19, runs: 1000 }, (rand) => {
      const identity = randomDoc(rand);
      const d: Documents = { identity: [identity], boundary: ALLOW_ALL, session: [ALLOW_ALL], scps: [[ALLOW_ALL]] };
      const named = statementsOfDoc(identity).some((s) => s.Effect === "Allow" && s.Action === "*");
      const v = verdict(
        d,
        req("kms:ScheduleKeyDeletion", "arn:aws:kms:eu-west-1:111122223333:key/k", {
          "aws:PrincipalTag/wd-mode": "act",
        }),
      );
      if (!named) expect(v).not.toBe("allow");
    });
  });
});

// ---- (5.): the generated IAM for the new acts. ------------------------------------

describe("the generated IAM for the fences and the perimeter", () => {
  const VARS = {
    "AWS::Partition": "aws",
    "AWS::AccountId": ACCOUNT,
    "AWS::Region": "us-east-1",
    HubAccountId: "444455556666",
    HubRegion: "us-east-1",
    InstanceName: "prod",
    DefendEip: "198.51.100.20",
    DefendStsVpce: "vpce-0a1b2c3d4e5f60718",
    DefendS3Vpce: "vpce-00000000000000003",
  };

  it("admits no action in a mode it does not have: every statement's wd-mode is within the action's modes", () => {
    let checked = 0;
    for (const s of [...actPolicies(), k8sPolicy()].flatMap((p) => p.Statement as Statement[])) {
      const eq = (s.Condition?.StringEquals ?? {}) as Record<string, string | string[]>;
      const ids = [eq["aws:PrincipalTag/wd-action"] ?? []].flat();
      const modes = [eq["aws:PrincipalTag/wd-mode"] ?? []].flat();
      expect(ids.length, s.Sid).toBeGreaterThan(0);
      for (const id of ids) {
        expect(ACTION_MODES[id], `${s.Sid} ${id}`).toBeDefined();
        for (const m of modes) expect(ACTION_MODES[id], `${s.Sid} ${id} ${m}`).toContain(m);
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(40);
    expect(ACTION_MODES["aws.iam.role.fence"]).toEqual(["observe", "act", "revert", "confirm"]);
    expect(ACTION_MODES["aws.iam.role.perimeter"]).toEqual(["observe", "act", "revert", "confirm"]);
    expect(ACTION_MODES["aws.ec2.instance.isolate"]).toEqual([
      "observe",
      "prepare",
      "dryrun",
      "act",
      "revert",
      "confirm",
    ]);
  });

  it("gives every new act only its own verbs: invoke the writer, attach the perimeter, tag its own key", () => {
    const act = (action: string, mode: string, a: string, resource: string, context: Request["context"] = {}) =>
      evaluate(
        { identity: actPolicies().map((p) => renderSub(p, VARS)) },
        {
          principal: SESSION,
          action: a,
          resource,
          context: {
            "aws:PrincipalTag/wd-action": action,
            "aws:PrincipalTag/wd-mode": mode,
            "aws:PrincipalTag/wd-target": "app-backend",
            ...context,
          },
        },
      ).verdict;
    const writer = `arn:aws:lambda:us-east-1:${ACCOUNT}:function:wardensec-fence-writer:live`;
    const perimeter = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-Perimeter`;
    expect(act("aws.iam.role.fence", "act", "lambda:InvokeFunction", writer)).toBe("allow");
    expect(act("aws.iam.user.fence", "revert", "lambda:InvokeFunction", writer)).toBe("allow");
    const recovery = writer.replace(":live", ":recovery");
    const ready = writer.replace(":live", ":ready");
    expect(act("aws.iam.role.fence", "act", "lambda:InvokeFunction", ready)).toBe("allow");
    expect(act("aws.iam.role.fence", "act", "lambda:InvokeFunction", recovery)).not.toBe("allow");
    expect(act("aws.iam.role.fence", "revert", "lambda:InvokeFunction", recovery)).toBe("allow");
    expect(act("aws.iam.role.quarantine", "revert", "lambda:InvokeFunction", recovery)).not.toBe("allow");
    const marker = { "aws:TagKeys": ["wardensec-fence-removing"] };
    expect(act("aws.iam.role.fence", "act", "iam:TagRole", TARGET, marker)).not.toBe("allow");
    expect(act("aws.iam.role.fence", "revert", "iam:TagRole", TARGET, marker)).toBe("allow");
    expect(act("aws.iam.user.fence", "observe", "lambda:InvokeFunction", writer)).not.toBe("allow");
    expect(act("aws.iam.role.fence", "act", "lambda:InvokeFunction", writer.replace(":live", ":1"))).not.toBe("allow");
    expect(act("aws.iam.role.fence", "act", "lambda:InvokeFunction", writer.replace(ACCOUNT, "999988887777"))).not.toBe(
      "allow",
    );
    expect(act("aws.iam.role.fence", "act", "lambda:InvokeFunction", writer.replace(":live", ""))).not.toBe("allow");
    expect(act("aws.iam.role.fence", "act", "iam:PutRolePolicy", TARGET)).not.toBe("allow");
    expect(act("aws.iam.role.quarantine", "act", "lambda:InvokeFunction", writer)).not.toBe("allow");
    expect(act("aws.iam.role.fence", "act", "iam:TagRole", TARGET, { "aws:TagKeys": ["wardensec-fenced"] })).toBe(
      "allow",
    );
    expect(act("aws.iam.role.fence", "act", "iam:TagRole", TARGET, { "aws:TagKeys": ["wardensec-held"] })).not.toBe(
      "allow",
    );
    expect(act("aws.iam.role.perimeter", "act", "iam:AttachRolePolicy", TARGET, { "iam:PolicyARN": perimeter })).toBe(
      "allow",
    );
    expect(
      act("aws.iam.role.perimeter", "act", "iam:AttachRolePolicy", TARGET, { "iam:PolicyARN": DENY_ALL }),
    ).not.toBe("allow");
    expect(
      act("aws.iam.role.perimeter", "act", "iam:AttachRolePolicy", TARGET, {
        "iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess",
      }),
    ).not.toBe("allow");
    expect(
      act("aws.iam.role.quarantine", "act", "iam:AttachRolePolicy", TARGET, { "iam:PolicyARN": perimeter }),
    ).not.toBe("allow");
    expect(act("aws.iam.role.perimeter", "observe", "iam:GetPolicyVersion", perimeter)).toBe("allow");
  });

  it("refuses the fence writer's role to any function but the writer itself", () => {
    const fn = (name: string) => `arn:aws:lambda:${VARS.HubRegion}:${ACCOUNT}:function:${name}`;
    const from = (source: string) =>
      evaluate(
        { identity: [renderSub(fenceWriterPolicy(), VARS)] },
        {
          principal: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-FenceWriter`,
          action: "iam:AttachRolePolicy",
          resource: TARGET,
          context: {
            "lambda:SourceFunctionArn": source,
            "iam:PolicyARN": `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-Fence-${VARS.InstanceName}`,
          },
        },
      );
    expect(from(fn("wardensec-fence-writer")).verdict).toBe("allow");
    expect(
      evaluate(
        { identity: [renderSub(fenceWriterPolicy(), VARS)] },
        {
          principal: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-FenceWriter`,
          action: "iam:GetRole",
          resource: TARGET,
          context: {},
        },
      ).verdict,
    ).toBe("explicit deny");
    for (const other of [
      fn("attacker"),
      fn("wardensec-fence-writer-2"),
      fn("wardensec-fence-writer").replace(VARS.HubRegion as string, "us-west-2"),
    ]) {
      const d = from(other);
      expect(d.verdict, other).toBe("explicit deny");
      expect(JSON.stringify(d), other).toContain("OnlyOwnFunction");
    }
  });
});

// ---- the released templates' key policies (install audit finding 3). -------------------------------------------------

// KMS refuses a key policy whose principal does not exist yet (CreateKey: "the principals in the key policy must exist
// and be visible to AWS KMS"), and CloudFormation orders a key after a role only when the key refers to it. A key
// policy that names a role its own template makes, as a principal, races that role's creation: it names the account
// and holds the role by aws:PrincipalArn instead, which IAM accepts before the role exists.
describe("key policies name no principal their own stack makes (install audit 3)", () => {
  const P = INSTALL_VALUES.P as string;
  const HUB = INSTALL_VALUES.HUB_ACCT as string;
  // Each key's principals, as written: a GetAtt or Ref orders the key after what it names; a name written as text does
  // not, so a role the same template makes, named so, races it unless the key DependsOn that role.
  const keys = TEMPLATES.flatMap((t) => {
    const template = loadTemplate(t);
    const resources = template.Resources as Record<string, CfnObject>;
    const made = new Map(
      Object.entries(resources)
        .filter(([, r]) => r.Type === "AWS::IAM::Role")
        .map(([id, r]) => [((r.Properties ?? {}) as Record<string, CfnValue>).RoleName, id] as const)
        .filter((e): e is [string, string] => typeof e[0] === "string"),
    );
    return Object.entries(resources)
      .filter(([, r]) => r.Type === "AWS::KMS::Key")
      .map(([id, r]) => {
        const raw = findPolicyDoc(extractPolicyDocuments(template), id, "KeyPolicy") as CfnObject;
        const after = new Set([r.DependsOn ?? []].flat() as string[]);
        const racing: string[] = [];
        for (const st of [raw.Statement ?? []].flat() as CfnObject[]) {
          const principal = st.Principal as CfnObject | string | undefined;
          if (principal === undefined || typeof principal === "string") continue;
          for (const e of [principal.AWS ?? []].flat() as CfnValue[]) {
            if (typeof e === "object" && e !== null && ("Fn::GetAtt" in e || "Ref" in e)) continue;
            const arn = renderJson(normalise(e, t.map), INSTALL_VALUES, {
              strict: true,
            }) as string;
            const role = made.get(/:role\/(.+)$/.exec(arn)?.[1] ?? "");
            if (role !== undefined && !after.has(role)) racing.push(`${String(st.Sid)} ${arn}`);
          }
        }
        const policy = renderJson(placeholderDoc(raw, t.map), INSTALL_VALUES, {
          strict: true,
        }) as Policy;
        return { at: `${t.name}.${id}`, racing, policy };
      });
  });

  it("orders every key after each role its policy names that its own template makes", () => {
    expect(keys.map((k) => k.at)).toContain("boundaries.ConfirmKey");
    for (const k of keys) expect(k.racing, k.at).toEqual([]);
  });

  it("still lets only the verifier compute the confirmation words, through its own grant", () => {
    const key = keys.find((k) => k.at === "boundaries.ConfirmKey")?.policy;
    if (!key) throw new Error("missing administrator confirmation key");
    const KEY = `arn:${P}:kms:us-east-1:${HUB}:key/0123`;
    const VERIFIER = `arn:${P}:iam::${HUB}:role/Wardensec-Defend-Verifier`;
    const mac = (principal: string, identity: Policy[]) =>
      evaluate(
        { identity, resource: key },
        {
          principal,
          action: "kms:GenerateMac",
          resource: KEY,
          context: { "kms:MacAlgorithm": "HMAC_SHA_256" },
        },
      );
    expect(mac(VERIFIER, [ALLOW_ALL]).verdict).toBe("allow");
    expect(mac(VERIFIER, []).verdict).toBe("implicit deny");
    expect(mac(`arn:${P}:iam::${HUB}:role/an-administrator`, [ALLOW_ALL]).verdict).toBe("explicit deny");
  });
});

// ---- the acted pages, from every Defend account and Region. --------------------------------------------------------

// A Defend write recorded in any account of Defend's signed scope, in any Region, takes the one hub-bound path: the
// member stack's forwarder in that account and Region puts it on the hub's trail bus in the hub's Region (an event bus
// is the one target EventBridge reaches in another account from another Region), a forwarded event keeps the account
// and Region it was recorded in, and the Defend stack's rule on that bus publishes it to the pager beside it.
describe("the acted pages reach the pager from every Defend account and Region, through the hub's trail bus", () => {
  const P = INSTALL_VALUES.P as string;
  const HUB = INSTALL_VALUES.HUB_ACCT as string;
  const SPOKE = INSTALL_VALUES.SPOKE_ACCT as string;
  const ORG = INSTALL_VALUES.ORG_ID as string;
  const OUTSIDE = "999988887777";
  const HUB_REGION = INSTALL_VALUES.REGION as string;
  const REGIONS = [HUB_REGION, "us-east-1", "eu-west-1", "sa-east-1"];
  const TRAIL_BUS = `arn:${P}:events:${HUB_REGION}:${HUB}:event-bus/wardensec-trail`;
  const PAGER = `arn:${P}:sns:${HUB_REGION}:${HUB}:wardensec-pager`;
  const template = (name: string) => {
    const t = TEMPLATES.find((x) => x.name === name);
    if (t === undefined) throw new Error(name);
    return { t, cfn: loadTemplate(t) };
  };
  const resource = (name: string, id: string) =>
    (template(name).cfn.Resources as Record<string, CfnObject>)[id] as CfnObject;
  const render = (name: string, v: CfnValue): unknown => {
    const { t } = template(name);
    const map = { ...t.map, refs: { ...t.map.refs, DefendAccounts: [HUB, SPOKE] } };
    return (renderJson(placeholderDoc({ v } as CfnValue, map), INSTALL_VALUES, { strict: true }) as { v: unknown }).v;
  };
  const rendered = (name: string, raw: CfnValue): Policy =>
    renderJson(placeholderDoc(raw, template(name).t.map), INSTALL_VALUES, { strict: true }) as Policy;
  const docOf = (name: string, id: string, path = "PolicyDocument"): Policy =>
    rendered(name, findPolicyDoc(extractPolicyDocuments(template(name).cfn), id, path));

  // A CloudTrail record of a Defend session's write, as the account's default bus emits it in the Region it was made.
  const write = (account: string, region: string, over: Record<string, unknown> = {}, role = "Wardensec-Defend-Act") =>
    envelope({
      eventVersion: "1.09",
      eventTime: "2026-10-29T00:00:00Z",
      eventSource: "iam.amazonaws.com",
      eventName: "AttachRolePolicy",
      awsRegion: region,
      recipientAccountId: account,
      readOnly: false,
      userIdentity: {
        type: "AssumedRole",
        arn: `arn:${P}:sts::${account}:assumed-role/${role}/wd-0123456789ab`,
        sessionContext: { sessionIssuer: { type: "Role", arn: `arn:${P}:iam::${account}:role/${role}` } },
      },
      ...over,
    });

  it("carries a Defend write from every Region of every account in scope onto the hub's trail bus", () => {
    const forwarder = resource("member", "TrailForwarder");
    // Every member stack holds it except one in the hub account's own Region (ForwarderHere), where the hub stack
    // holds the same rule under the same name, with the same pattern, onto the same bus.
    expect(forwarder.Condition).toBe("ForwarderHere");
    const conditions = template("member").cfn.Conditions as Record<string, CfnValue>;
    expect(conditions.ForwarderHere).toEqual({ "Fn::Not": [{ "Fn::Condition": "HubStackForwards" }] });
    expect(conditions.HubStackForwards).toEqual({
      "Fn::And": [
        { "Fn::Condition": "InHubAccount" },
        { "Fn::Equals": [{ Ref: "AWS::Region" }, { Ref: "HubRegion" }] },
      ],
    });
    const hubForwarder = resource("hub", "HubTrailForwarder");
    expect(hubForwarder.Condition).toBeUndefined();
    expect((hubForwarder.Properties as CfnObject).Name).toBe((forwarder.Properties as CfnObject).Name);
    expect((hubForwarder.Properties as CfnObject).EventPattern).toEqual(
      (forwarder.Properties as CfnObject).EventPattern,
    );
    // The hub stack's own trail bus: the one TRAIL_BUS names.
    expect(render("hub", ((hubForwarder.Properties as CfnObject).Targets as CfnObject[])[0]?.Arn as CfnValue)).toBe(
      TRAIL_BUS,
    );
    const pattern = (forwarder.Properties as CfnObject).EventPattern as Pattern;
    const [target] = (forwarder.Properties as CfnObject).Targets as CfnObject[];
    // The hub's Region and account, whatever Region the member stack is in.
    expect(target?.Arn).toEqual({
      "Fn::Sub": "arn:${AWS::Partition}:events:${HubRegion}:${HubAccountId}:event-bus/wardensec-trail",
    });
    expect(render("member", target?.Arn as CfnValue)).toBe(TRAIL_BUS);
    const bus = {
      Version: "2012-10-17",
      Statement: ["TrailBusPermission", "TrailBusDenyOtherWriters"].map((id) =>
        render("boundaries", (resource("boundaries", id).Properties as CfnObject).Statement as CfnValue),
      ),
    } as Policy;
    const own = {
      [SPOKE]: docOf("member", "TrailForwardRole", "Policies[0].PolicyDocument"),
      [HUB]: docOf("boundaries", "TrailForwardRole", "Policies[0].PolicyDocument"),
    };
    for (const account of [HUB, SPOKE]) {
      for (const region of REGIONS) {
        for (const e of [write(account, region), write(account, region, { errorCode: "AccessDenied" })]) {
          expect(matchesPattern(pattern, e), `${account} ${region}`).toBe(true);
          expect([e.account, e.region]).toEqual([account, region]);
        }
      }
      const put = evaluate(
        { identity: [own[account] as Policy], resource: bus },
        {
          principal: `arn:${P}:iam::${account}:role/Wardensec-Trail-Forward`,
          action: "events:PutEvents",
          resource: TRAIL_BUS,
          resourceAccount: HUB,
          context: { "aws:PrincipalOrgID": ORG, "aws:PrincipalAccount": account },
        },
      );
      expect(put.verdict, account).toBe("allow");
    }
  });

  it("pages from the trail bus on exactly an AWS-recorded write of a Defend session in an account of the scope", () => {
    const rule = resource("defend", "ActedPageRule");
    // The hub provides the bus. The watcher starts when Defend activates.
    expect(rule.Condition).toBe("DefendActive");
    const props = rule.Properties as CfnObject;
    expect(props.EventBusName).toBe("wardensec-trail");
    expect(String(render("defend", (props.Targets as CfnObject[])[0]?.Arn as CfnValue))).toBe(PAGER);
    const raw = props.EventPattern as CfnObject;
    // PutEvents refuses a source starting with "aws." from any caller, so a forged event cannot match.
    expect(raw.source).toEqual([{ prefix: "aws." }]);
    expect(raw.account).toEqual({ Ref: "DefendAccounts" });
    const pattern = render("defend", raw) as EventPattern;
    for (const account of [HUB, SPOKE]) {
      for (const region of REGIONS) {
        expect(matchesEvent(pattern, write(account, region)), `${account} ${region}`).toBe(true);
        expect(matchesEvent(pattern, write(account, region, { errorCode: "AccessDenied" }))).toBe(true);
        expect(matchesEvent(pattern, write(account, region, {}, "Wardensec-Defend-FenceWriter"))).toBe(true);
      }
    }
    // An account outside the signed scope, another session, a read and a dry run never page.
    expect(matchesEvent(pattern, write(OUTSIDE, HUB_REGION))).toBe(false);
    expect(matchesEvent(pattern, write(SPOKE, "eu-west-1", {}, "Admin"))).toBe(false);
    expect(matchesEvent(pattern, write(SPOKE, "eu-west-1", {}, "Wardensec-Spoke-ReadOnly"))).toBe(false);
    expect(matchesEvent(pattern, write(SPOKE, "eu-west-1", { readOnly: true, eventName: "GetRole" }))).toBe(false);
    const dry = { eventSource: "ec2.amazonaws.com", eventName: "ModifyNetworkInterfaceAttribute" };
    expect(matchesEvent(pattern, write(SPOKE, "eu-west-1", { ...dry, errorCode: "Client.DryRunOperation" }))).toBe(
      false,
    );
    expect(matchesEvent(pattern, write(SPOKE, "eu-west-1", dry))).toBe(true);
  });

  it("pages from the trail bus on any change to a fence writer or to a fixed policy Defend attaches, by anyone", () => {
    const rule = resource("defend", "SpokeWatcherRule");
    expect(rule.Condition).toBe("DefendActive");
    const props = rule.Properties as CfnObject;
    expect(props.EventBusName).toBe("wardensec-trail");
    expect(String(render("defend", (props.Targets as CfnObject[])[0]?.Arn as CfnValue))).toBe(PAGER);
    const pattern = render("defend", props.EventPattern as CfnObject) as EventPattern;
    const lambda = (account: string, eventName: string, requestParameters: Record<string, unknown>) =>
      write(account, HUB_REGION, { eventSource: "lambda.amazonaws.com", eventName, requestParameters }, "Admin");
    const fn = `arn:${P}:lambda:${HUB_REGION}:${SPOKE}:function:wardensec-fence-writer`;
    for (const eventName of [
      "UpdateFunctionCode20150331v2",
      "UpdateFunctionConfiguration20150331v2",
      "DeleteFunctionCodeSigningConfig",
      "PutFunctionCodeSigningConfig",
      "PublishVersion20150331",
      "UpdateAlias20150331",
      "AddPermission20150331v2",
      "DeleteFunction20150331",
    ]) {
      for (const functionName of ["wardensec-fence-writer", fn, `${fn}:live`]) {
        expect(matchesEvent(pattern, lambda(SPOKE, eventName, { functionName })), `${eventName} ${functionName}`).toBe(
          true,
        );
      }
      expect(matchesEvent(pattern, lambda(SPOKE, eventName, { functionName: "orders-api" })), eventName).toBe(false);
      expect(matchesEvent(pattern, lambda(OUTSIDE, eventName, { functionName: fn })), eventName).toBe(false);
    }
    const borrowed = { functionName: "x", role: `arn:${P}:iam::${SPOKE}:role/Wardensec-Defend-FenceWriter` };
    expect(matchesEvent(pattern, lambda(SPOKE, "CreateFunction20150331", borrowed))).toBe(true);
    expect(
      matchesEvent(pattern, lambda(SPOKE, "CreateFunction20150331", { ...borrowed, role: "arn:aws:iam::1:role/app" })),
    ).toBe(false);
    for (const name of ["Wardensec-Defend-DenyAll", "Wardensec-Defend-DenyAllBoundary", "Wardensec-Defend-Perimeter"]) {
      const exact = `arn:${P}:iam::${SPOKE}:policy/wardensec/${name}`;
      for (const eventName of [
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "DeletePolicyVersion",
        "DeletePolicy",
      ]) {
        for (const policyArn of [exact, exact.toLowerCase(), exact.toUpperCase()]) {
          const e = write(SPOKE, "us-east-1", { eventName, requestParameters: { policyArn } }, "Admin");
          expect(matchesEvent(pattern, e), `${eventName} ${policyArn}`).toBe(true);
        }
      }
    }
    const other = {
      eventName: "CreatePolicyVersion",
      requestParameters: { policyArn: `arn:${P}:iam::${SPOKE}:policy/app` },
    };
    expect(matchesEvent(pattern, write(SPOKE, "us-east-1", other, "Admin"))).toBe(false);
  });

  // The forwarder drops only its closed noise list. Of those calls a Defend role is granted only CreateLogStream, the
  // log stream Lambda opens for its own function, which is not an act; any other would be a Defend write that never pages.
  it("grants no Defend role a write the forwarder drops, but its own functions' log streams", () => {
    const IAM_ACTION: Record<string, string> = {
      CreateLogStream: "logs:CreateLogStream",
      DeliverConfigSnapshot: "config:DeliverConfigSnapshot",
      PutComplianceItems: "ssm:PutComplianceItems",
      PutEvaluations: "config:PutEvaluations",
      PutInventory: "ssm:PutInventory",
      RetireGrant: "kms:RetireGrant",
      UpdateInstanceAssociationStatus: "ssm:UpdateInstanceAssociationStatus",
      UpdateInstanceInformation: "ssm:UpdateInstanceInformation",
    };
    expect(Object.keys(IAM_ACTION).sort()).toEqual([...NOISE_NAMES].sort());
    const granted = new Set<string>();
    for (const name of ["member-defend", "defend"]) {
      for (const d of extractPolicyDocuments(template(name).cfn)) {
        if (d.type !== "AWS::IAM::Role" && d.type !== "AWS::IAM::ManagedPolicy") continue;
        if (d.path === "AssumeRolePolicyDocument") continue;
        for (const st of statementsOfDoc(rendered(name, d.doc))) {
          if (st.Effect !== "Allow") continue;
          // The action list alone: whatever the statement's resources and conditions, the role may make the call.
          const bare = doc({
            Effect: "Allow",
            ...(st.Action === undefined ? { NotAction: st.NotAction } : { Action: st.Action }),
            Resource: "*",
          } as Statement);
          for (const action of Object.values(IAM_ACTION))
            if (verdict({ identity: [bare] }, req(action, "*")) === "allow") granted.add(action);
        }
      }
    }
    expect([...granted]).toEqual(["logs:CreateLogStream"]);
  });

  // the gate subscribes the first keeper's address to the pager as it does to the confirm topic; the gate's grant
  // names those two topics only, and the pager's own policy admits Subscribe from the deploy role and the gate alone.
  it("lets only the deploy role and the gate subscribe to the pager, and the gate only to its two topics", () => {
    const CONFIRM = `arn:${P}:sns:${HUB_REGION}:${HUB}:wardensec-defend-confirm`;
    const gateRole = `arn:${P}:iam::${HUB}:role/Wardensec-Gate`;
    const topic = docOf("gate", "PagerTopicPolicy");
    const subscribing = (s: Statement) =>
      s.Effect === "Allow" && [s.Action ?? []].flat().some((a) => /^sns:(\*|Subscribe)$/i.test(a));
    // Only the gate's SNS statements: the rest of its documents use operators this evaluator does not model.
    const sns = (d: Policy) =>
      doc(...statementsOfDoc(d).filter((s) => [s.Action ?? []].flat().some((a) => /^sns:/i.test(a))));
    const identity = sns(docOf("gate", "GateRole", "Policies[0].PolicyDocument"));
    const boundary = sns(docOf("boundaries", "GateBoundary"));
    for (const d of [identity, boundary]) {
      const resources = statementsOfDoc(d)
        .filter(subscribing)
        .flatMap((s) => [s.Resource ?? []].flat())
        .filter((arn) => !/^arn:[^:]+:(?:cloudformation|lambda|s3|iam|kms|secretsmanager):/.test(arn));
      expect(resources.sort()).toEqual([CONFIRM, PAGER].sort());
    }
    const ask = (principal: string, resource: string, docs: Documents) =>
      verdict(docs, { principal, action: "sns:Subscribe", resource, resourceAccount: HUB });
    expect(ask(gateRole, PAGER, { identity: [identity], boundary, resource: topic })).toBe("allow");
    expect(ask(gateRole, CONFIRM, { identity: [identity], boundary })).toBe("allow");
    expect(ask(gateRole, `arn:${P}:sns:${HUB_REGION}:${HUB}:wardensec-notice`, { identity: [identity] })).not.toBe(
      "allow",
    );
    expect(ask(`arn:${P}:iam::${HUB}:role/Wardensec-Deploy`, PAGER, { identity: [ALLOW_ALL], resource: topic })).toBe(
      "allow",
    );
    for (const other of [`arn:${P}:iam::${HUB}:role/Admin`, `arn:${P}:iam::${HUB}:role/Wardensec-Defend-Verifier`])
      expect(ask(other, PAGER, { identity: [ALLOW_ALL], resource: topic })).toBe("explicit deny");
  });

  it("leaves the pager topic to its own account's alarms and rules", () => {
    const topic = docOf("gate", "PagerTopicPolicy");
    expect(JSON.stringify(topic)).not.toContain("Wardensec-Defend-");
    expect(
      evaluate(
        { identity: [ALLOW_ALL], resource: topic },
        {
          principal: `arn:${P}:iam::${SPOKE}:role/Wardensec-Trail-Forward`,
          action: "sns:Publish",
          resource: PAGER,
          resourceAccount: HUB,
        },
      ).verdict,
    ).toBe("implicit deny");
  });
});
