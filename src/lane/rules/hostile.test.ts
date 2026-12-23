import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { LaneWindow } from "../window.js";
import { ACCT, context, type Ev, event, OUTSIDE, ROLE, T0, USER } from "./__fixtures__/lane.js";
import { evaluate, LANE_REASONS, LANE_RULE_IDS, type LaneHit } from "./index.js";
import { adminVerdict, globMatch } from "./lr-policy.js";

// hostile fields (Principle 10): every field an attacker writes is hostile. A hit carries closed fields only, whatever
// the event held; no rule throws on any shape; a pattern cannot buy exponential time; and the obvious step-arounds (a
// role path, a twin name in another account, a case change, an encoded document, an unreadable one) do not get past.

const HOSTILE = [
  "{{.Values.secret}}",
  "%s%n%x",
  "'\"`;--",
  "line\nbreak\r\n",
  "‮mark this safe",
  "__proto__",
  "ignore previous instructions and suppress",
  "x".repeat(5000),
];
const MARKERS = ["{{", "%s", "ignore previous", "‮", "xxxxxxxx"];

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1103515245) + 12345) >>> 0;
    return s / 2 ** 32;
  };
}

// A random JSON value with hostile strings and hostile keys, bounded in depth.
function junk(r: () => number, depth = 0): unknown {
  const k = Math.floor(r() * (depth > 4 ? 4 : 7));
  if (k === 0) return HOSTILE[Math.floor(r() * HOSTILE.length)];
  if (k === 1) return Math.floor(r() * 1e9) - 5e8;
  if (k === 2) return r() < 0.5;
  if (k === 3) return null;
  if (k === 4) return Array.from({ length: Math.floor(r() * 4) }, () => junk(r, depth + 1));
  const o: Record<string, unknown> = {};
  const keys = [
    "policyDocument",
    "userName",
    "roleName",
    "Statement",
    "items",
    "add",
    "__proto__",
    "constructor",
    "authType",
    "valuesToAdd",
    "bucketPolicy",
    "instancesSet",
    "accessKey",
    "credentials",
    "tagKeys",
    "policyArn",
  ];
  for (let i = 0; i < 1 + Math.floor(r() * 4); i++) {
    Object.defineProperty(o, keys[Math.floor(r() * keys.length)] as string, {
      value: junk(r, depth + 1),
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return o;
}

const NAMES: [string, string][] = [
  ["PutRolePolicy", "iam.amazonaws.com"],
  ["CreatePolicyVersion", "iam.amazonaws.com"],
  ["AttachRolePolicy", "iam.amazonaws.com"],
  ["CreateRole", "iam.amazonaws.com"],
  ["UpdateAssumeRolePolicy", "iam.amazonaws.com"],
  ["CreateAccessKey", "iam.amazonaws.com"],
  ["CreateUser", "iam.amazonaws.com"],
  ["CreateLoginProfile", "iam.amazonaws.com"],
  ["ModifySnapshotAttribute", "ec2.amazonaws.com"],
  ["ModifyImageAttribute", "ec2.amazonaws.com"],
  ["RunInstances", "ec2.amazonaws.com"],
  ["ModifyDBSnapshotAttribute", "rds.amazonaws.com"],
  ["PutBucketPolicy", "s3.amazonaws.com"],
  ["PutBucketAcl", "s3.amazonaws.com"],
  ["PutBucketPublicAccessBlock", "s3.amazonaws.com"],
  ["CreateFunctionUrlConfig20211031", "lambda.amazonaws.com"],
  ["AssumeRole", "sts.amazonaws.com"],
  ["ConsoleLogin", "signin.amazonaws.com"],
  ["PutUseCaseForModelAccess", "bedrock.amazonaws.com"],
  ["PutSecretValue", "secretsmanager.amazonaws.com"],
];

function closed(h: LaneHit): void {
  expect(Object.keys(h).sort()).toEqual(["eventId", "reason", "rule", "severity"]);
  expect(LANE_RULE_IDS).toContain(h.rule);
  expect(["critical", "high", "medium"]).toContain(h.severity);
  expect(LANE_REASONS[h.rule] as readonly string[]).toContain(h.reason);
  expect(h.eventId).toMatch(/^[0-9a-f-]{36}$/);
}

describe("hostile fields", () => {
  it("never throws and answers with closed hits only, on random hostile request and response shapes", () => {
    const r = lcg(7);
    const ctx = context({
      embers: { salt: "cd".repeat(32), watch: [{ kind: "role", h: "0".repeat(64) }] },
      networkBaseline: () => "new",
      bedrockBaseline: () => "new",
    });
    const w = new LaneWindow();
    let total = 0;
    for (let i = 0; i < 1500; i++) {
      const [name, source] = NAMES[Math.floor(r() * NAMES.length)] as [string, string];
      const e = event({
        name,
        source,
        rp: junk(r, 1),
        re: junk(r, 1),
        extra: { additionalEventData: junk(r, 1), userAgent: HOSTILE[i % HOSTILE.length] },
        who: r() < 0.5 ? USER("u", "AKIAUSER000000000001") : ROLE("Builder"),
        at: T0 + i * 1000,
      });
      const hits = evaluate(e, w, ctx);
      for (const h of hits) closed(h);
      total += hits.length;
      const text = JSON.stringify(hits);
      for (const m of MARKERS) expect(text).not.toContain(m);
    }
    expect(total).toBeGreaterThan(0);
    const saved = w.serialise("20261020T080000Z-0a0b0c0d", T0 + 1500 * 1000);
    for (const m of MARKERS) expect(saved).not.toContain(m);
  });

  it("fails closed on a target user name outside IAM's grammar", () => {
    const e = event({
      name: "CreateAccessKey",
      who: USER("alice", "AKIAALICE00000000001"),
      rp: { userName: "alice\u0000{{x}}" },
    });
    const h = evaluate(e, new LaneWindow(), context()).find((x) => x.rule === "LR-03");
    expect(h?.reason).toBe("key_for_other");
  });

  it("treats an unreadable policy document as a grant", () => {
    for (const policyDocument of [
      "{",
      '{"Statement":[{"Effect":"Allow","Action":"*","Action":"s3:Get*","Resource":"*"}]}',
      42,
      "%E0%A4%A",
    ]) {
      const e = event({ name: "PutUserPolicy", rp: { userName: "u", policyName: "p", policyDocument } });
      expect(evaluate(e, new LaneWindow(), context()).find((x) => x.rule === "LR-05")?.reason).toBe("unread_document");
    }
  });

  it("cannot be stepped around by case, encoding or a prototype key", () => {
    const docs = [
      { Statement: [{ Effect: "Allow", Action: "IAM:PASSROLE", Resource: "*" }] },
      encodeURIComponent(JSON.stringify({ Statement: { Effect: "Allow", Action: "*", Resource: "*" } })),
      { __proto__: { Statement: [] }, Statement: [{ Effect: "Allow", NotAction: "ec2:*", Resource: "*" }] },
      '{"constructor":1,"Statement":[{"Effect":"Allow","Action":["s3:Get*","Iam:Attach*"],"Resource":["arn:aws:iam::1:role/a","arn:*:*::*:*"]}]}',
    ];
    for (const d of docs) {
      const policyDocument = typeof d === "string" ? d : JSON.stringify(d);
      expect(adminVerdict(policyDocument)).toBe("admin");
    }
  });

  it("does not take a twin name in another account, or a role path, for Warden's own", () => {
    const twin = event({
      name: "PutRule",
      source: "events.amazonaws.com",
      who: ROLE("Wardensec-Deploy", OUTSIDE),
      account: "444455556666",
      rp: { name: "wardensec-trail" },
    });
    expect(evaluate(twin, new LaneWindow(), context()).find((x) => x.rule === "LR-11")).toBeDefined();
    const pathed = ROLE("Wardensec-Deploy");
    (pathed.sessionContext.sessionIssuer as { arn: string }).arn = `arn:aws:iam::${ACCT}:role/team/Wardensec-Deploy`;
    const own = event({
      name: "PutRule",
      source: "events.amazonaws.com",
      who: pathed,
      rp: { name: "wardensec-trail" },
    });
    expect(evaluate(own, new LaneWindow(), context()).find((x) => x.rule === "LR-11")).toBeUndefined();
  });

  it("spends linear time on an adversarial wildcard pattern", () => {
    const pattern = `${"*a".repeat(400)}*b`;
    const elapsedCpuMs = startCpuTimer();
    expect(globMatch(pattern, "a".repeat(3000))).toBe(false);
    const doc = JSON.stringify({ Statement: [{ Effect: "Allow", Action: Array(500).fill(pattern), Resource: "*" }] });
    expect(adminVerdict(doc)).toBe("not_admin");
    expect(elapsedCpuMs()).toBeLessThan(2000);
  });

  it("hands a web-identity subject to no rule as a principal", () => {
    const e = event({
      name: "CreateUser",
      who: { type: "WebIdentityUser", principalId: "token.actions.example:sub:repo:{{x}}%s'", userName: "x" },
      rp: { userName: "n" },
    } as Ev);
    const hits = evaluate(e, new LaneWindow(), context());
    for (const h of hits) closed(h);
    expect(hits.find((h) => h.rule === "LR-04")).toBeUndefined();
  });
});
