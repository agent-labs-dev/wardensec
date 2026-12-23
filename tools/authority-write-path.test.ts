import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, extractPolicyDocuments, findPolicyDoc, findResource } from "./cfn.js";
import { type Statement as GrantStatement, evaluate as grants } from "./lambda-grants.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, ROOT, TEMPLATES, type Template } from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

// The authority bucket's write path, proven offline (authority-and-license.md 3.4 and section 6).
//
// The bucket policy is read out of the hub template and rendered for one install, then judged by a small evaluator
// that knows exactly the condition operators the policy uses. For the one request the notary sends, it must answer
// allow. For the same request from any other role, or with any header a writer could add to change how the object is
// kept, it must answer deny. No principal may set or stretch retention, and nobody but the deploy role may change the
// bucket itself.
//
// The evaluator is strict on purpose. An operator it does not model throws rather than guessing, because a guess in
// either direction would let this test pass over a policy it did not understand.

type Values = string | readonly string[];
type Block = Readonly<Record<string, Values>>;
interface Statement {
  Sid?: string;
  Effect: "Allow" | "Deny";
  Principal?: "*" | { AWS: Values };
  Action?: Values;
  NotAction?: Values;
  Resource?: Values;
  NotResource?: Values;
  Condition?: Readonly<Record<string, Block>>;
}
interface Policy {
  Version: string;
  Statement: readonly Statement[];
}

interface Request {
  principal: string;
  action: string;
  resource: string;
  // Every key the request carries. A key that is not here is absent from the request, never unknown.
  context?: Readonly<Record<string, string>>;
}

type Verdict = "allow" | "deny" | "implicit deny";

interface Decision {
  verdict: Verdict;
  deniedBy: string[];
}

const OPERATORS = [
  "ArnEquals",
  "ArnNotEquals",
  "ArnLike",
  "ArnNotLike",
  "Null",
  "StringEquals",
  "StringNotEquals",
  "Bool",
] as const;

const asList = (v: Values | undefined): string[] => (v === undefined ? [] : typeof v === "string" ? [v] : [...v]);

// IAM's two wildcards, anchored. Actions compare without case; ARNs and condition values with it.
function glob(pattern: string, value: string, ignoreCase: boolean): boolean {
  const body = [...pattern]
    .map((c) => (c === "*" ? ".*" : c === "?" ? "." : c.replace(/[.+^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${body}$`, ignoreCase ? "i" : "").test(value);
}

function operatorHolds(operator: string, want: readonly string[], have: string | undefined): boolean {
  const ifExists = operator.endsWith("IfExists");
  const base = ifExists ? operator.slice(0, -"IfExists".length) : operator;
  if (!(OPERATORS as readonly string[]).includes(base)) {
    throw new Error(`the evaluator does not model the condition operator ${operator}`);
  }
  if (base === "Null") {
    if (ifExists) throw new Error("NullIfExists is not an operator");
    // "true" holds when the key is absent; "false" when it is present.
    return want.some((w) => (w === "true" ? have === undefined : have !== undefined));
  }
  if (have === undefined) {
    // IfExists makes an absent key pass. Without it, a positive operator fails and a negated one holds.
    if (ifExists) return true;
    return base.includes("Not");
  }
  switch (base) {
    case "ArnEquals":
    case "ArnLike":
      return want.some((w) => glob(w, have, false));
    case "ArnNotEquals":
    case "ArnNotLike":
      return !want.some((w) => glob(w, have, false));
    case "StringEquals":
      return want.includes(have);
    case "StringNotEquals":
      return !want.includes(have);
    case "Bool":
      return want.includes(have);
    default:
      throw new Error(`unreachable operator ${operator}`);
  }
}

function conditionHolds(s: Statement, context: Readonly<Record<string, string>>): boolean {
  for (const [operator, keys] of Object.entries(s.Condition ?? {})) {
    for (const [key, want] of Object.entries(keys)) {
      if (!operatorHolds(operator, asList(want), context[key])) return false;
    }
  }
  return true;
}

const accountOf = (arn: string): string => arn.split(":")[4] ?? "";

// How a statement's Principal meets the caller. "exact" names the caller (or everyone); "account" names the caller's
// account root, which in a same-account resource policy delegates to the caller's own identity policy rather than
// granting anything by itself.
function principalMatch(s: Statement, caller: string): "exact" | "account" | "none" {
  if (s.Principal === undefined) return "exact";
  if (s.Principal === "*") return "exact";
  const named = asList(s.Principal.AWS);
  if (named.includes("*") || named.includes(caller)) return "exact";
  if (named.some((n) => n.endsWith(":root") && accountOf(n) === accountOf(caller))) return "account";
  return "none";
}

function statementApplies(s: Statement, req: Request, context: Readonly<Record<string, string>>): boolean {
  const action =
    s.NotAction !== undefined
      ? !asList(s.NotAction).some((p) => glob(p, req.action, true))
      : asList(s.Action).some((p) => glob(p, req.action, true));
  const resource =
    s.NotResource !== undefined
      ? !asList(s.NotResource).some((p) => glob(p, req.resource, false))
      : asList(s.Resource).some((p) => glob(p, req.resource, false));
  return action && resource && conditionHolds(s, context);
}

// A bucket's default Object Lock retention, as S3 applies it to a put.
interface DefaultRetention {
  mode: string;
  retainUntil: string;
}

// What S3 judges a PutObject by beyond the request's own headers (on a locked bucket): a put that
// sends no lock mode or date is judged with both keys filled from the bucket's default retention, so a Deny with
// Null false on either refuses it. A put that names its own retention (or a legal hold) is also an
// s3:PutObjectRetention (or s3:PutObjectLegalHold) request, and must pass the policy as that action too.
function s3Requests(req: Request, lock: DefaultRetention | undefined): Request[] {
  if (req.action.toLowerCase() !== "s3:putobject") return [req];
  const own = req.context ?? {};
  const filled: Record<string, string> = lock
    ? { "s3:object-lock-mode": lock.mode, "s3:object-lock-retain-until-date": lock.retainUntil }
    : {};
  const out: Request[] = [{ ...req, context: { ...filled, ...own } }];
  if (own["s3:object-lock-mode"] !== undefined || own["s3:object-lock-retain-until-date"] !== undefined) {
    out.push({ ...req, action: "s3:PutObjectRetention" });
  }
  if (own["s3:object-lock-legal-hold"] !== undefined) out.push({ ...req, action: "s3:PutObjectLegalHold" });
  return out;
}

// One same-account request against the bucket policy and the caller's own identity policy. Given the bucket's default
// retention, a put is judged as S3 judges it (s3Requests): every action it takes must be allowed.
function evaluate(bucket: Policy, identity: Policy, req: Request, lock?: DefaultRetention): Decision {
  const parts = s3Requests(req, lock).map((r) => evaluateOne(bucket, identity, r));
  const deniedBy = [...new Set(parts.flatMap((d) => d.deniedBy))];
  if (deniedBy.length > 0) return { verdict: "deny", deniedBy };
  return { verdict: parts.every((d) => d.verdict === "allow") ? "allow" : "implicit deny", deniedBy };
}

function evaluateOne(bucket: Policy, identity: Policy, req: Request): Decision {
  const context = { "aws:PrincipalArn": req.principal, ...(req.context ?? {}) };
  const deniedBy: string[] = [];
  let allowed = false;
  for (const s of identity.Statement) {
    if (!statementApplies(s, req, context)) continue;
    if (s.Effect === "Deny") deniedBy.push(`identity ${s.Sid ?? "statement"}`);
    else allowed = true;
  }
  for (const s of bucket.Statement) {
    const who = principalMatch(s, req.principal);
    if (who === "none" || !statementApplies(s, req, context)) continue;
    if (s.Effect === "Deny") deniedBy.push(s.Sid ?? "statement");
    else if (who === "exact") allowed = true;
  }
  return { verdict: deniedBy.length > 0 ? "deny" : allowed ? "allow" : "implicit deny", deniedBy };
}

// ---- the install -----------------------------------------------------------------------------------------------------

const hubTemplate = TEMPLATES.find((t) => t.name === "hub") as Template;
const hub = loadTemplate(hubTemplate);
const RETENTION = (
  (findResource(hub, "AuthorityBucket").Properties as CfnObject).ObjectLockConfiguration as unknown as {
    Rule: { DefaultRetention: { Mode: string; Years: number } };
  }
).Rule.DefaultRetention;
// The bucket's own default, as S3 would fill it for a put made today.
const LOCK: DefaultRetention = {
  mode: RETENTION.Mode,
  retainUntil: new Date(Date.UTC(new Date().getUTCFullYear() + Number(RETENTION.Years), 0, 1)).toISOString(),
};
const BUCKET_POLICY = renderJson(
  placeholderDoc(findPolicyDoc(extractPolicyDocuments(hub), "AuthorityBucketPolicy"), {
    ...hubTemplate.map,
    conditions: { ...hubTemplate.map.conditions, CreateConsole: true, DefendOn: true },
  }),
  INSTALL_VALUES,
  { strict: true },
) as unknown as Policy;

const P = INSTALL_VALUES.P as string;
const ACCOUNT = INSTALL_VALUES.HUB_ACCT as string;
const NAME = INSTALL_VALUES.AUTHORITY_BUCKET as string;
const BUCKET = `arn:${P}:s3:::${NAME}`;
const RECORD = `${BUCKET}/r/000000000001.json`;
const GENESIS = `${BUCKET}/r/000000000000.json`;
const role = (name: string): string => `arn:${P}:iam::${ACCOUNT}:role/${name}`;

const NOTARY = role("Wardensec-Authority-Notary");
const HUB = role("Wardensec-Hub-ReadOnly");
const CONSOLE = role("Wardensec-Console");
const ANALYST = role(INSTALL_VALUES.ANALYST_ROLE as string);
const OPERATOR = role(INSTALL_VALUES.OPERATOR_ROLE as string);
// the hub names the base stack's Wardensec-Deploy by ARN.
const DEPLOY = role("Wardensec-Deploy");
const VERIFIER = role("Wardensec-Defend-Verifier");
const WITNESS = role("Wardensec-Witness-Reader");
// The two retire roles fold the ledger to prove an in-force decommission (src/gate/retire/wiring.ts).
const RETIRE = role("Wardensec-Gate-Retire");
const RETIRE_KUBE = role("Wardensec-Gate-Retire-Kube");
const READERS = [HUB, CONSOLE, ANALYST, NOTARY, VERIFIER, DEPLOY, WITNESS, RETIRE, RETIRE_KUBE];

// The notary's own grant, as the design writes it ("The notary"): the four calls on this bucket and nothing else. Every
// other caller here is given every S3 action on everything, so whatever stops it is the bucket.
const NOTARY_IDENTITY: Policy = {
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Action: ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"],
      Resource: [BUCKET, `${BUCKET}/*`],
    },
  ],
};
const EVERYTHING: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] };
const identityOf = (principal: string): Policy => (principal === NOTARY ? NOTARY_IDENTITY : EVERYTHING);

// Exactly what the notary sends: If-None-Match: *, a SHA-256 checksum and a content type, over TLS, and no lock header.
// Only If-None-Match is a condition key; the bucket's default retention adds the two lock keys (LOCK).
const NOTARY_PUT = { "aws:SecureTransport": "true", "s3:if-none-match": "*" } as const;

const put = (principal: string, extra: Readonly<Record<string, string>> = {}): Decision =>
  evaluate(
    BUCKET_POLICY,
    identityOf(principal),
    {
      principal,
      action: "s3:PutObject",
      resource: RECORD,
      context: { ...NOTARY_PUT, ...extra },
    },
    LOCK,
  );

const call = (principal: string, action: string, resource: string): Decision =>
  evaluate(
    BUCKET_POLICY,
    identityOf(principal),
    {
      principal,
      action,
      resource,
      context: { "aws:SecureTransport": "true" },
    },
    LOCK,
  );

describe("the evaluator is strict about what it models", () => {
  const policy = (Condition: Statement["Condition"]): Policy => ({
    Version: "2012-10-17",
    Statement: [{ Sid: "S", Effect: "Deny", Principal: "*", Action: "s3:PutObject", Resource: "*", Condition }],
  });
  const verdict = (p: Policy, context: Record<string, string>): Verdict =>
    evaluate(p, EVERYTHING, { principal: HUB, action: "s3:PutObject", resource: RECORD, context }).verdict;

  it("throws on an operator it does not model, rather than guessing", () => {
    expect(() => verdict(policy({ IpAddress: { "aws:SourceIp": "10.0.0.0/8" } }), {})).toThrow(/does not model/);
    expect(() => verdict(policy({ NullIfExists: { "s3:x": "true" } }), {})).toThrow(/not an operator/);
  });

  it("reads Null as absence and presence", () => {
    expect(verdict(policy({ Null: { "s3:if-none-match": "true" } }), {})).toBe("deny");
    expect(verdict(policy({ Null: { "s3:if-none-match": "true" } }), { "s3:if-none-match": "*" })).toBe("allow");
    expect(verdict(policy({ Null: { "s3:object-lock-mode": "false" } }), {})).toBe("allow");
    expect(verdict(policy({ Null: { "s3:object-lock-mode": "false" } }), { "s3:object-lock-mode": "X" })).toBe("deny");
  });

  // S3 judges a put to a bucket with default retention as if it named that retention. The IAM simulator and an
  // evaluator that reads only the request's headers both miss this, and so passed the Denies that refused genesis.
  it("fills the lock mode and date from the bucket's default retention when a put sends neither", () => {
    const lock: DefaultRetention = { mode: "COMPLIANCE", retainUntil: "2036-11-05T00:00:00.000Z" };
    const req = (context: Record<string, string>) => ({
      principal: HUB,
      action: "s3:PutObject",
      resource: RECORD,
      context,
    });
    for (const key of ["s3:object-lock-mode", "s3:object-lock-retain-until-date"]) {
      const deny = policy({ Null: { [key]: "false" } });
      expect(evaluate(deny, EVERYTHING, req({}), lock).verdict, key).toBe("deny");
      expect(evaluate(deny, EVERYTHING, req({})).verdict, key).toBe("allow");
    }
    // A legal hold has no default, so nothing fills it.
    const hold = policy({ Null: { "s3:object-lock-legal-hold": "false" } });
    expect(evaluate(hold, EVERYTHING, req({}), lock).verdict).toBe("allow");
  });

  it("judges a put that names its own retention or hold as that action too", () => {
    const noRetention: Policy = {
      Version: "2012-10-17",
      Statement: [{ Sid: "R", Effect: "Deny", Principal: "*", Action: "s3:PutObjectRetention", Resource: "*" }],
    };
    const req = (context: Record<string, string>) => ({
      principal: HUB,
      action: "s3:PutObject",
      resource: RECORD,
      context,
    });
    expect(evaluate(noRetention, EVERYTHING, req({ "s3:object-lock-mode": "GOVERNANCE" })).deniedBy).toEqual(["R"]);
    expect(evaluate(noRetention, EVERYTHING, req({})).verdict).toBe("allow");
  });

  // IAM: "If the key is not present, evaluate the condition element as true", whatever the operator. So IfExists
  // cannot make a Deny skip a request that lacks the header; it makes the Deny apply to it.
  it("reads IfExists as true on an absent key, so a Deny with it refuses a request that sends no header", () => {
    const ifExists = policy({ StringNotEqualsIfExists: { "s3:x-amz-storage-class": "STANDARD" } });
    expect(verdict(ifExists, {})).toBe("deny");
    expect(verdict(ifExists, { "s3:x-amz-storage-class": "STANDARD" })).toBe("allow");
    expect(verdict(ifExists, { "s3:x-amz-storage-class": "GLACIER" })).toBe("deny");
    // "Present and different", the shape the template uses, passes the header-less request and nothing else.
    const present = policy({
      StringNotEquals: { "s3:x-amz-storage-class": "STANDARD" },
      Null: { "s3:x-amz-storage-class": "false" },
    });
    expect(verdict(present, {})).toBe("allow");
    expect(verdict(present, { "s3:x-amz-storage-class": "STANDARD" })).toBe("allow");
    expect(verdict(present, { "s3:x-amz-storage-class": "GLACIER" })).toBe("deny");
  });

  it("holds a negated operator on an absent key and fails a positive one", () => {
    expect(verdict(policy({ StringNotEquals: { "s3:k": "v" } }), {})).toBe("deny");
    expect(verdict(policy({ StringEquals: { "s3:k": "v" } }), {})).toBe("allow");
    expect(verdict(policy({ Bool: { "aws:SecureTransport": "false" } }), {})).toBe("allow");
  });

  it("does not let an account principal grant a same-account caller anything by itself", () => {
    const grant: Policy = {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { AWS: `arn:${P}:iam::${ACCOUNT}:root` },
          Action: "s3:GetObject",
          Resource: "*",
        },
      ],
    };
    const nothing: Policy = { Version: "2012-10-17", Statement: [] };
    const req = { principal: HUB, action: "s3:GetObject", resource: RECORD };
    expect(evaluate(grant, nothing, req).verdict).toBe("implicit deny");
    expect(evaluate(grant, EVERYTHING, req).verdict).toBe("allow");
  });
});

describe("only the notary writes an authority record, and only one way (authority 3.4)", () => {
  it("renders the policy for one install", () => {
    expect(BUCKET_POLICY.Version).toBe("2012-10-17");
    expect(NAME).toBe(`wardensec-authority-${ACCOUNT}-${INSTALL_VALUES.INSTALL_ID as string}-g01`);
  });

  it("allows the exact request the notary sends", () => {
    expect(put(NOTARY)).toEqual({ verdict: "allow", deniedBy: [] });
    // The genesis record's key too (the first write a new install makes).
    const genesis = {
      principal: NOTARY,
      action: "s3:PutObject",
      resource: `${BUCKET}/r/000000000000.json`,
      context: NOTARY_PUT,
    };
    expect(evaluate(BUCKET_POLICY, NOTARY_IDENTITY, genesis, LOCK)).toEqual({
      verdict: "deny",
      deniedBy: ["GenesisUsesClaimAwareWriter"],
    });
    expect(
      evaluate(
        BUCKET_POLICY,
        NOTARY_IDENTITY,
        {
          ...genesis,
          context: { ...NOTARY_PUT, "s3:x-amz-server-side-encryption": "AES256" },
        },
        LOCK,
      ),
    ).toEqual({ verdict: "allow", deniedBy: [] });
  });

  it("denies the same request from the hub, console, operator, analyst, verifier, Witness and deploy roles", () => {
    for (const who of [HUB, CONSOLE, OPERATOR, ANALYST, VERIFIER, WITNESS, DEPLOY]) {
      const d = put(who);
      expect(d.verdict, who).toBe("deny");
      expect(d.deniedBy, who).toContain("NotaryOnlyWrites");
    }
    // And from a role nobody listed, which falls to DenyEveryoneElse as well.
    const stranger = put(role("Wardensec-Something-New"));
    expect(stranger.deniedBy).toEqual(expect.arrayContaining(["NotaryOnlyWrites", "DenyEveryoneElse"]));
  });

  it("denies a write that does not carry If-None-Match, so no record is ever replaced", () => {
    const d = evaluate(
      BUCKET_POLICY,
      NOTARY_IDENTITY,
      {
        principal: NOTARY,
        action: "s3:PutObject",
        resource: RECORD,
        context: { "aws:SecureTransport": "true" },
      },
      LOCK,
    );
    expect(d).toEqual({ verdict: "deny", deniedBy: ["WriteOnce"] });
  });

  it("denies every storage class but the standard one", () => {
    for (const cls of [
      "REDUCED_REDUNDANCY",
      "STANDARD_IA",
      "ONEZONE_IA",
      "INTELLIGENT_TIERING",
      "GLACIER",
      "GLACIER_IR",
      "DEEP_ARCHIVE",
      "EXPRESS_ONEZONE",
    ]) {
      expect(put(NOTARY, { "s3:x-amz-storage-class": cls }), cls).toEqual({
        verdict: "deny",
        deniedBy: ["StandardClassOnly"],
      });
    }
    // Naming the default is harmless; the notary still sends no class at all.
    expect(put(NOTARY, { "s3:x-amz-storage-class": "STANDARD" }).verdict).toBe("allow");
  });

  it("denies a customer-supplied key and any KMS key", () => {
    expect(put(NOTARY, { "s3:x-amz-server-side-encryption-customer-algorithm": "AES256" })).toEqual({
      verdict: "deny",
      deniedBy: ["NoCustomerKey"],
    });
    for (const kms of ["aws:kms", "aws:kms:dsse"]) {
      expect(put(NOTARY, { "s3:x-amz-server-side-encryption": kms }), kms).toEqual({
        verdict: "deny",
        deniedBy: ["S3ManagedKeyOnly"],
      });
    }
    expect(put(NOTARY, { "s3:x-amz-server-side-encryption": "AES256" }).verdict).toBe("allow");
  });

  it("denies every lock header, so retention comes only from the bucket's default", () => {
    const cases: [string, string, string][] = [
      ["s3:object-lock-mode", "COMPLIANCE", "NoObjectMutation"],
      ["s3:object-lock-mode", "GOVERNANCE", "NoObjectMutation"],
      ["s3:object-lock-retain-until-date", "2099-01-01T00:00:00Z", "NoObjectMutation"],
      ["s3:object-lock-legal-hold", "ON", "NoExplicitLegalHold"],
      ["s3:object-lock-legal-hold", "OFF", "NoExplicitLegalHold"],
    ];
    for (const [key, value, sid] of cases) {
      const d = put(NOTARY, { [key]: value });
      expect(d.verdict, `${key}=${value}`).toBe("deny");
      expect(d.deniedBy, `${key}=${value}`).toContain(sid);
    }
  });

  // Genesis can be refused by NoExplicitLockMode and NoExplicitRetainUntil, each on its own, because S3
  // filled both keys from the default retention. No Deny may name either key.
  it("names no Deny on a lock key S3 fills from the default retention, so the notary's put passes", () => {
    expect(LOCK.mode).toBe("COMPLIANCE");
    const filled = ["s3:object-lock-mode", "s3:object-lock-retain-until-date"];
    for (const s of BUCKET_POLICY.Statement) {
      if (s.Effect !== "Deny") continue;
      const keys = Object.values(s.Condition ?? {}).flatMap((block) => Object.keys(block));
      expect(
        keys.filter((k) => filled.includes(k)),
        s.Sid,
      ).toEqual([]);
    }
    expect(put(NOTARY)).toEqual({ verdict: "allow", deniedBy: [] });
    // Either of the two restrictive statements, put back, refuses the same put on its own.
    for (const key of filled) {
      const old: Statement = {
        Sid: "Old",
        Effect: "Deny",
        Principal: "*",
        Action: "s3:PutObject",
        Resource: `${BUCKET}/*`,
        Condition: { Null: { [key]: "false" } },
      };
      const withOld: Policy = { ...BUCKET_POLICY, Statement: [...BUCKET_POLICY.Statement, old] };
      const req = {
        principal: NOTARY,
        action: "s3:PutObject",
        resource: GENESIS,
        context: { ...NOTARY_PUT, "s3:x-amz-server-side-encryption": "AES256" },
      };
      expect(evaluate(withOld, NOTARY_IDENTITY, req, LOCK), key).toEqual({ verdict: "deny", deniedBy: ["Old"] });
    }
  });

  it("denies the notary's own write over plain HTTP", () => {
    expect(put(NOTARY, { "aws:SecureTransport": "false" })).toEqual({
      verdict: "deny",
      deniedBy: ["DenyInsecureTransport"],
    });
  });
});

describe("nobody alters, removes or re-locks a record once written (authority 3.4)", () => {
  const MUTATIONS = [
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "s3:PutObjectRetention",
    "s3:PutObjectLegalHold",
    "s3:BypassGovernanceRetention",
    "s3:PutObjectAcl",
    "s3:PutObjectVersionAcl",
    "s3:RestoreObject",
  ];

  it("denies every object mutation to every principal, the notary and the deploy role included", () => {
    for (const who of [...READERS, OPERATOR]) {
      for (const action of MUTATIONS) {
        const d = call(who, action, RECORD);
        expect(d.verdict, `${who} ${action}`).toBe("deny");
        expect(d.deniedBy, `${who} ${action}`).toContain("NoObjectMutation");
      }
    }
  });

  it("grants no principal s3:PutObjectRetention: the default is the only retention there is", () => {
    for (const who of [...READERS, OPERATOR, role("anything")]) {
      expect(call(who, "s3:PutObjectRetention", RECORD).verdict, who).toBe("deny");
    }
  });
});

describe("only the deploy role reconfigures the bucket (authority 3.4)", () => {
  const RECONFIGURE = [
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:PutBucketObjectLockConfiguration",
    "s3:PutLifecycleConfiguration",
    "s3:PutBucketVersioning",
    "s3:PutEncryptionConfiguration",
    "s3:PutReplicationConfiguration",
    "s3:PutBucketNotification",
    "s3:PutBucketOwnershipControls",
    "s3:DeleteBucket",
  ];

  it("denies every bucket reconfiguration to every principal but the deploy role", () => {
    for (const who of [HUB, CONSOLE, ANALYST, NOTARY, VERIFIER, WITNESS, OPERATOR]) {
      for (const action of RECONFIGURE) {
        const d = call(who, action, BUCKET);
        expect(d.verdict, `${who} ${action}`).toBe("deny");
      }
    }
    for (const action of RECONFIGURE) {
      const d = call(NOTARY, action, BUCKET);
      expect(d.deniedBy, action).toContain("NoBucketReconfigure");
    }
  });

  it("leaves the deploy role able to apply the template that made it", () => {
    for (const action of RECONFIGURE)
      expect(call(DEPLOY, action, BUCKET), action).toEqual({ verdict: "allow", deniedBy: [] });
  });
});

describe("the readers read, and nobody else touches the bucket (authority 3.4)", () => {
  const READS: [string, string][] = [
    ["s3:GetObject", RECORD],
    ["s3:GetObjectVersion", RECORD],
    ["s3:GetObjectAttributes", RECORD],
    ["s3:ListBucket", BUCKET],
    ["s3:ListBucketVersions", BUCKET],
  ];

  // Each reader is given every S3 action here, so what is tested is the bucket's answer alone. What each reader's own
  // role allows is that role's business (the notary's, for one, has no GetObjectAttributes).
  it("lets every listed reader read records and list versions", () => {
    for (const who of READERS) {
      for (const [action, resource] of READS) {
        const d = evaluate(
          BUCKET_POLICY,
          EVERYTHING,
          {
            principal: who,
            action,
            resource,
            context: { "aws:SecureTransport": "true" },
          },
          LOCK,
        );
        expect(d, `${who} ${action}`).toEqual({ verdict: "allow", deniedBy: [] });
      }
    }
  });

  it("lets the Witness reader inspect the bucket's configuration and a record's retention", () => {
    expect(RETENTION.Mode).toBe("COMPLIANCE");
    expect(readFileSync(join(ROOT, "runbooks/R-object-lock.md"), "utf8")).toContain("`Wardensec-Witness-Reader`");
    const INSPECTS: [string, string][] = [
      ["s3:GetBucketPolicy", BUCKET],
      ["s3:GetLifecycleConfiguration", BUCKET],
      ["s3:GetBucketObjectLockConfiguration", BUCKET],
      ["s3:GetBucketVersioning", BUCKET],
      ["s3:GetEncryptionConfiguration", BUCKET],
      ["s3:GetObjectRetention", RECORD],
    ];
    for (const [action, resource] of INSPECTS) {
      expect(call(WITNESS, action, resource), action).toEqual({ verdict: "allow", deniedBy: [] });
    }
  });

  it("denies every read to a principal that is not a reader, the operator role included", () => {
    for (const who of [OPERATOR, role("Wardensec-Lookalike"), role("wardensec-console")]) {
      for (const [action, resource] of READS) {
        const d = call(who, action, resource);
        expect(d.verdict, `${who} ${action}`).toBe("deny");
        expect(d.deniedBy, `${who} ${action}`).toContain("DenyEveryoneElse");
      }
    }
  });

  it("denies the retention read to an outside account with the same reader name", () => {
    const unrelated = `arn:${P}:iam::999999999999:role/Wardensec-Witness-Reader`;
    expect(call(unrelated, "s3:GetBucketObjectLockConfiguration", BUCKET).deniedBy).toContain("DenyEveryoneElse");
    expect(call(OPERATOR, "s3:GetBucketObjectLockConfiguration", BUCKET).deniedBy).toContain("DenyEveryoneElse");
  });

  it("names each reader by its full ARN, so a role in another account with the same name is no reader", () => {
    const elsewhere = `arn:${P}:iam::999999999999:role/Wardensec-Authority-Notary`;
    expect(call(elsewhere, "s3:GetObject", RECORD).deniedBy).toContain("DenyEveryoneElse");
    const d = evaluate(
      BUCKET_POLICY,
      NOTARY_IDENTITY,
      {
        principal: elsewhere,
        action: "s3:PutObject",
        resource: RECORD,
        context: NOTARY_PUT,
      },
      LOCK,
    );
    expect(d.deniedBy).toEqual(expect.arrayContaining(["NotaryOnlyWrites", "DenyEveryoneElse"]));
  });
});

// The bucket's answer alone is not the whole decision: in one account the Readers allow names the account, so each
// reader's own policy must allow the read, its boundary must too, and nothing may deny it. These read the hub role's
// and the two retire roles' real policies out of the templates, as the console role's are read in
// tools/capabilities.test.ts, so a reader the bucket admits but its own role never grants is caught.
describe("the scanner and the retire roles can fold the records with their own policies", () => {
  const boundaries = TEMPLATES.find((t) => t.name === "boundaries") as Template;
  const gateTemplate = TEMPLATES.find((t) => t.name === "gate") as Template;
  const render = (t: Template, id: string, path = "PolicyDocument"): GrantStatement[] =>
    (
      renderJson(
        placeholderDoc(findPolicyDoc(extractPolicyDocuments(loadTemplate(t)), id, path), t.map),
        INSTALL_VALUES,
        { strict: true },
      ) as { Statement: GrantStatement[] }
    ).Statement;
  const BUCKET_STATEMENTS = BUCKET_POLICY.Statement as unknown as GrantStatement[];
  const ROLES: Record<string, { identity: GrantStatement[]; boundary: GrantStatement[] }> = {
    [HUB]: {
      identity: [
        ...render(hubTemplate, "ReadExtras"),
        ...render(hubTemplate, "DenySecrets"),
        ...render(hubTemplate, "DenyDataPlane"),
      ],
      boundary: render(boundaries, "Boundary"),
    },
    [RETIRE]: {
      identity: render(gateTemplate, "RetireRole", "Policies[0].PolicyDocument"),
      boundary: render(boundaries, "RetireBoundary"),
    },
    [RETIRE_KUBE]: {
      identity: render(gateTemplate, "RetireKubeRole", "Policies[0].PolicyDocument"),
      boundary: render(boundaries, "GateBoundary"),
    },
    [NOTARY]: {
      identity: render(hubTemplate, "NotaryRole", "Policies[0].PolicyDocument"),
      boundary: render(boundaries, "NotaryBoundary"),
    },
  };
  const may = (
    who: string,
    action: string,
    resource: string,
    bucketStatements = BUCKET_STATEMENTS,
    extra: Readonly<Record<string, string>> = {},
  ): string[] => {
    const r = ROLES[who] as (typeof ROLES)[string];
    const req = {
      action,
      resource,
      context: {
        "aws:PrincipalArn": who,
        "aws:SecureTransport": "true",
        "aws:SourceVpce": (INSTALL_VALUES.VPCE_IDS as string[])[0] as string,
        "aws:ViaAWSService": "false",
        ...extra,
      },
      unproven: "ignore",
    } as const;
    const identity = grants(r.identity, req);
    const boundary = grants(r.boundary, req);
    const bucket = grants(bucketStatements, req);
    return [
      ...(identity.allowed ? [] : ["no identity allow"]),
      ...(boundary.allowed ? [] : ["no boundary allow"]),
      ...identity.blockedBy,
      ...boundary.blockedBy,
      ...bucket.blockedBy,
    ];
  };
  // The fold's two calls (src/run/authority.ts sdkSources; the gate's awsStore): the version listing and a record by
  // its version, in this generation and in an earlier one.
  const EARLIER = `arn:${P}:s3:::${NAME.replace(/-g[0-9]+$/, "-g00")}`;
  const FOLD: [string, string][] = [
    ["s3:ListBucketVersions", BUCKET],
    ["s3:GetObjectVersion", RECORD],
    ["s3:ListBucketVersions", EARLIER],
    ["s3:GetObjectVersion", `${EARLIER}/r/000000000001.json`],
  ];

  it("lets the scanner list the versions and read each record, in every generation of this install", () => {
    for (const [action, resource] of FOLD) expect(may(HUB, action, resource), `${action} ${resource}`).toEqual([]);
  });

  it("grants the scanner those reads on this install's authority buckets only, and no write", () => {
    const other = `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-zzzzzzzz-g01`;
    expect(may(HUB, "s3:GetObjectVersion", `${other}/r/000000000001.json`)).toContain("no identity allow");
    expect(may(HUB, "s3:PutObject", RECORD)).not.toEqual([]);
  });

  // the notary's genesis write, as its own role, its boundary and every Deny of the bucket judge it.
  it("lets the notary's own role write the genesis record at r/000000000000.json, from its own function only", () => {
    const own = ROLES[NOTARY]?.identity.find((st) => st.Sid === "OnlyOwnFunction")?.Condition as
      | Record<string, Record<string, string>>
      | undefined;
    const fn = own?.ArnNotEquals?.["lambda:SourceFunctionArn"] as string;
    expect(fn).toMatch(/:function:wardensec-authority-notary$/);
    const genesis = `${BUCKET}/r/000000000000.json`;
    const old = { "s3:if-none-match": "*", "lambda:SourceFunctionArn": fn };
    const sent = { ...old, "s3:x-amz-server-side-encryption": "AES256" };
    expect(may(NOTARY, "s3:PutObject", genesis, BUCKET_STATEMENTS, sent)).toEqual([]);
    const claim = `${BUCKET}/uninstall/genesis-claim.json`;
    expect(may(NOTARY, "s3:PutObject", claim, BUCKET_STATEMENTS, old)).toEqual([]);
    expect(may(RETIRE, "s3:PutObject", claim, BUCKET_STATEMENTS, { "s3:if-none-match": "*" })).toEqual([]);
    expect(may(RETIRE, "s3:PutObject", genesis, BUCKET_STATEMENTS, { "s3:if-none-match": "*" })).toContain(
      "RetireWritesOnlyUninstallRecords",
    );
    // The bucket's header Denies (WriteOnce, the lock keys S3 fills) are held above with the evaluator that models them.
    expect(
      may(NOTARY, "s3:PutObject", genesis, BUCKET_STATEMENTS, { ...sent, "lambda:SourceFunctionArn": `${fn}-other` }),
    ).toEqual(["OnlyOwnFunction"]);
  });

  it("admits only a conditional retire write to a decommission manifest", () => {
    const key = `${BUCKET}/uninstall/manifests/${"a".repeat(64)}`;
    const conditional = { "s3:if-none-match": "*" };
    expect(may(RETIRE, "s3:PutObject", key, BUCKET_STATEMENTS, conditional)).toEqual([]);
    expect(may(RETIRE, "s3:GetObject", key)).toEqual([]);
    const decision = (principal: string, headers: Readonly<Record<string, string>>) =>
      evaluate(
        BUCKET_POLICY,
        EVERYTHING,
        { principal, action: "s3:PutObject", resource: key, context: { "aws:SecureTransport": "true", ...headers } },
        LOCK,
      );
    expect(decision(RETIRE, conditional).verdict).toBe("allow");
    expect(decision(RETIRE, {}).deniedBy).toContain("RetireSnapshotWriteOnce");
    expect(decision(RETIRE, { "s3:if-none-match": "other" }).deniedBy).toContain("RetireSnapshotWriteOnce");
    for (const action of ["s3:DeleteObject", "s3:DeleteObjectVersion"])
      expect(may(RETIRE, action, key)).toContain("NoObjectMutation");
    expect(decision(NOTARY, conditional).deniedBy).toContain("OnlyRetireWritesSnapshot");
    expect(may(RETIRE, "s3:PutObject", `${BUCKET}/uninstall/other`, BUCKET_STATEMENTS, conditional)).toContain(
      "RetireWritesOnlyUninstallRecords",
    );
  });

  it("lets both retire roles fold the ledger, which the bucket once refused them (DenyEveryoneElse)", () => {
    for (const who of [RETIRE, RETIRE_KUBE])
      for (const [action, resource] of FOLD.slice(0, 2))
        expect(may(who, action, resource), `${who} ${action}`).toEqual([]);
    const before = BUCKET_STATEMENTS.map((st) =>
      st.Sid === "DenyEveryoneElse"
        ? {
            ...st,
            Condition: {
              ArnNotEquals: {
                "aws:PrincipalArn": (
                  (st.Condition as Record<string, Record<string, string[]>>).ArnNotEquals?.["aws:PrincipalArn"] ?? []
                ).filter((a) => !a.includes("Wardensec-Gate-Retire")),
              },
            },
          }
        : st,
    );
    expect(may(RETIRE, "s3:GetObjectVersion", RECORD, before)).toEqual(["DenyEveryoneElse"]);
  });
});
