import { describe, expect, it } from "vitest";
import type { AccountId } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { normalisePolicyDocument } from "../normalise/evidence.js";
import { type GlobRegistries, newGlobRegistries } from "../normalise/globs.js";
import {
  type EvalOptions,
  type EvalPrincipal,
  type EvalRequest,
  type EvalResource,
  evaluate,
  loadRcpServices,
  type PolicyDoc,
  parseRcpServices,
  patternFacts,
  type ResourcePolicyMechanism,
  trustExtras,
} from "./eval.js";
import { opCounter, resolveGlobs } from "./glob.js";

// The evaluator's rules, each against a reference case of AWS's published evaluation logic. Policies are built the way
// normalise leaves them, so the evaluator is tested on what it reads.

const keyed = keyedHasher();
const A: AccountId = "111111111111";
const B: AccountId = "222222222222";
const arn = {
  user: (acct: string, n: string) => `arn:aws:iam::${acct}:user/${n}`,
  role: (acct: string, n: string) => `arn:aws:iam::${acct}:role/${n}`,
  session: (acct: string, n: string, s: string) => `arn:aws:sts::${acct}:assumed-role/${n}/${s}`,
  root: (acct: string) => `arn:aws:iam::${acct}:root`,
};
const BUCKET = "arn:aws:s3:::data";
const OBJECT = "arn:aws:s3:::data/report.csv";

let g: GlobRegistries = newGlobRegistries();
const owner = keyed("owner");

function doc(...Statement: unknown[]): PolicyDoc {
  const out = normalisePolicyDocument({ Version: "2012-10-17", Statement }, "P", keyed, (seen) =>
    g.patterns.add(seen.entry, seen.raw, owner),
  );
  if (out === null) throw new Error("policy did not normalise");
  return out.policy as PolicyDoc;
}

const allow = (Action: unknown, Resource: unknown = "*", extra: object = {}) => ({
  Effect: "Allow",
  Action,
  Resource,
  ...extra,
});
const deny = (Action: unknown, Resource: unknown = "*", extra: object = {}) => ({
  Effect: "Deny",
  Action,
  Resource,
  ...extra,
});

function user(name: string, identity: PolicyDoc[] = [], over: Partial<EvalPrincipal> = {}): EvalPrincipal {
  return { kind: "user", arn_h: keyed(arn.user(A, name)), account: A, identity, vars: { username: name }, ...over };
}

function roleSession(name: string, identity: PolicyDoc[] = [], over: Partial<EvalPrincipal> = {}): EvalPrincipal {
  return {
    kind: "role_session",
    arn_h: keyed(arn.role(A, name)),
    session_h: keyed(arn.session(A, name, "s")),
    account: A,
    identity,
    ...over,
  };
}

function resource(
  a: string,
  account: AccountId = A,
  policy?: PolicyDoc,
  mechanism: ResourcePolicyMechanism = "s3_bucket_policy",
): EvalResource {
  g.arns.add(a, keyed(a));
  return { arn_h: keyed(a), account, ...(policy === undefined ? {} : { policy: { doc: policy, mechanism } }) };
}

function run(req: EvalRequest, opts: EvalOptions = {}) {
  const facts = patternFacts(g, resolveGlobs(g, opCounter(1_000_000)));
  return evaluate(req, { patterns: facts, ...opts });
}

function fresh(): void {
  g = newGlobRegistries();
}

describe("identity policies", () => {
  it("an identity allow grants in the same account; nothing grants nothing", () => {
    fresh();
    const r = resource(BUCKET);
    expect(
      run({ principal: user("alice", [doc(allow("s3:GetObject"))]), action: "s3:GetObject", resource: r }),
    ).toEqual({
      allowed: "yes",
      certainty: "proven",
      via: ["identity_policy"],
    });
    expect(run({ principal: user("alice"), action: "s3:GetObject", resource: r }).allowed).toBe("no");
  });

  it("an explicit Deny anywhere wins (rule 1)", () => {
    fresh();
    const p = user("alice", [doc(allow("s3:*")), doc(deny("s3:GetObject", BUCKET))]);
    const d = run({ principal: p, action: "s3:GetObject", resource: resource(BUCKET) });
    expect(d).toMatchObject({ allowed: "no", denied_by: "identity_policy", via: [] });
  });

  it("matches actions case-insensitively and resources case-sensitively", () => {
    fresh();
    const p = user("alice", [doc(allow("S3:get*", "arn:aws:s3:::Data*"))]);
    expect(run({ principal: p, action: "s3:GetObject", resource: resource("arn:aws:s3:::Data2") }).allowed).toBe("yes");
    expect(run({ principal: p, action: "s3:GetObject", resource: resource("arn:aws:s3:::data2") }).allowed).toBe("no");
  });

  it("evaluates NotAction and NotResource against the concrete action and resource (rule 9)", () => {
    fresh();
    const p = user("alice", [doc({ Effect: "Allow", NotAction: "iam:*", NotResource: "arn:aws:s3:::secret*" })]);
    expect(run({ principal: p, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("yes");
    expect(run({ principal: p, action: "iam:PassRole", resource: resource(BUCKET) }).allowed).toBe("no");
    expect(run({ principal: p, action: "s3:GetObject", resource: resource("arn:aws:s3:::secrets") }).allowed).toBe(
      "no",
    );
  });

  it("resolves a wildcard resource through the graph step's resolution", () => {
    fresh();
    const p = user("alice", [doc(allow("s3:GetObject", "arn:aws:s3:::da*/*"))]);
    const obj = resource(OBJECT);
    expect(run({ principal: p, action: "s3:GetObject", resource: obj }).allowed).toBe("yes");
    expect(run({ principal: p, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("no");
  });

  it("an unresolved wildcard is conditional, never absent", () => {
    fresh();
    const p = user("alice", [doc(allow("s3:GetObject", "arn:aws:s3:::da*/*"))]);
    const obj = resource(OBJECT);
    // No resolution and no raw ARN: the evaluator cannot decide.
    const d = evaluate({ principal: p, action: "s3:GetObject", resource: obj }, {});
    expect(d).toMatchObject({ allowed: "maybe", certainty: "conditional" });
  });

  it("an undecidable condition makes an allow conditional and a deny leave the allow conditional (rule 10)", () => {
    fresh();
    const cond = { Condition: { Bool: { "aws:SecureTransport": "true" } } };
    const p = user("alice", [doc(allow("s3:GetObject", "*", cond))]);
    expect(run({ principal: p, action: "s3:GetObject", resource: resource(BUCKET) })).toMatchObject({
      allowed: "maybe",
      certainty: "conditional",
    });
    const q = user("bob", [doc(allow("s3:GetObject")), doc(deny("s3:GetObject", "*", cond))]);
    expect(run({ principal: q, action: "s3:GetObject", resource: resource(BUCKET) })).toMatchObject({
      allowed: "maybe",
      denied_by: "identity_policy",
    });
  });
});

describe("policy variables", () => {
  it("resolves aws:username per principal from AWS-written facts", () => {
    fresh();
    const home = `arn:aws:s3:::data/home/${"$"}{aws:username}/*`;
    const p = doc(allow("s3:GetObject", home));
    const aliceFile = resource("arn:aws:s3:::data/home/alice/a.txt");
    expect(run({ principal: user("alice", [p]), action: "s3:GetObject", resource: aliceFile }).allowed).toBe("yes");
    expect(run({ principal: user("bob", [p]), action: "s3:GetObject", resource: aliceFile }).allowed).toBe("no");
  });

  it("resolves a variable resource without a wildcard (hashed as an exact entry by normalise)", () => {
    fresh();
    const self = `arn:aws:iam::${A}:user/${"$"}{aws:username}`;
    const p = doc(allow("iam:CreateAccessKey", self));
    const alice = resource(arn.user(A, "alice"));
    expect(run({ principal: user("alice", [p]), action: "iam:CreateAccessKey", resource: alice }).allowed).toBe("yes");
    expect(run({ principal: user("bob", [p]), action: "iam:CreateAccessKey", resource: alice }).allowed).toBe("no");
  });

  it("a variable that is not an AWS-written fact makes the statement conditional", () => {
    fresh();
    const tagged = `arn:aws:s3:::data/${"$"}{aws:PrincipalTag/team}/*`;
    const p = doc(allow("s3:GetObject", tagged));
    const d = run({ principal: user("alice", [p]), action: "s3:GetObject", resource: resource(OBJECT) });
    expect(d).toMatchObject({ allowed: "maybe", certainty: "conditional" });
    // aws:username is a user's fact only: a role session has none.
    const home = doc(allow("s3:GetObject", `arn:aws:s3:::data/${"$"}{aws:username}`));
    expect(
      run({ principal: roleSession("r", [home]), action: "s3:GetObject", resource: resource("arn:aws:s3:::data/r") })
        .allowed,
    ).toBe("maybe");
  });
});

describe("same-account resource grants and the boundary (rule 2)", () => {
  const grantTo = (principal: unknown) =>
    doc({ Effect: "Allow", Principal: { AWS: principal }, Action: "s3:GetObject" });

  it("a grant to a user ARN needs no identity allow, and a boundary does not cap it", () => {
    fresh();
    const pol = grantTo(arn.user(A, "alice"));
    const boundary = doc(allow("ec2:*"));
    const d = run({
      principal: user("alice", [], { boundary }),
      action: "s3:GetObject",
      resource: resource(BUCKET, A, pol),
    });
    expect(d).toEqual({ allowed: "yes", certainty: "proven", via: ["s3_bucket_policy"] });
  });

  it("a grant to a role ARN needs no identity allow", () => {
    fresh();
    const d = run({
      principal: roleSession("app"),
      action: "s3:GetObject",
      resource: resource(BUCKET, A, grantTo(arn.role(A, "app"))),
    });
    expect(d.allowed).toBe("yes");
  });

  it("a grant to a role session ARN needs the identity allow, inside the boundary", () => {
    fresh();
    const pol = grantTo(arn.session(A, "app", "s"));
    const r = resource(BUCKET, A, pol);
    expect(run({ principal: roleSession("app"), action: "s3:GetObject", resource: r }).allowed).toBe("no");
    const idAllow = doc(allow("s3:GetObject"));
    expect(run({ principal: roleSession("app", [idAllow]), action: "s3:GetObject", resource: r }).allowed).toBe("yes");
    const capped = roleSession("app", [idAllow], { boundary: doc(allow("ec2:*")) });
    expect(run({ principal: capped, action: "s3:GetObject", resource: r }).allowed).toBe("no");
  });

  it("a grant to the account root needs the identity allow", () => {
    fresh();
    const r = resource(BUCKET, A, grantTo(arn.root(A)));
    expect(run({ principal: user("alice"), action: "s3:GetObject", resource: r }).allowed).toBe("no");
    expect(
      run({ principal: user("alice", [doc(allow("s3:GetObject"))]), action: "s3:GetObject", resource: r }).allowed,
    ).toBe("yes");
  });

  it("a boundary caps an identity grant", () => {
    fresh();
    const p = user("alice", [doc(allow("s3:*"))], { boundary: doc(allow("s3:List*")) });
    expect(run({ principal: p, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("no");
    expect(run({ principal: p, action: "s3:ListBucket", resource: resource(BUCKET) })).toMatchObject({
      allowed: "yes",
      via: ["identity_policy", "boundary"],
    });
  });

  it("a resource-policy Deny wins over a direct grant; NotPrincipal exempts a session only by its session ARN", () => {
    fresh();
    const pol = doc(
      { Effect: "Allow", Principal: { AWS: arn.role(A, "app") }, Action: "s3:*" },
      { Effect: "Deny", NotPrincipal: { AWS: [arn.role(A, "app")] }, Action: "s3:*" },
    );
    const r = resource(BUCKET, A, pol);
    expect(run({ principal: roleSession("app"), action: "s3:GetObject", resource: r })).toMatchObject({
      allowed: "no",
      denied_by: "s3_bucket_policy",
    });
    const exempt = doc(
      { Effect: "Allow", Principal: { AWS: arn.role(A, "app") }, Action: "s3:*" },
      { Effect: "Deny", NotPrincipal: { AWS: [arn.role(A, "app"), arn.session(A, "app", "s")] }, Action: "s3:*" },
    );
    expect(
      run({ principal: roleSession("app"), action: "s3:GetObject", resource: resource(BUCKET, A, exempt) }).allowed,
    ).toBe("yes");
  });
});

describe("cross account (rule 3)", () => {
  it("needs both an identity allow and a resource allow", () => {
    fresh();
    const pol = doc({ Effect: "Allow", Principal: { AWS: arn.root(A) }, Action: "s3:GetObject" });
    const r = resource(BUCKET, B, pol);
    const idAllow = doc(allow("s3:GetObject"));
    expect(run({ principal: user("alice", [idAllow]), action: "s3:GetObject", resource: r })).toEqual({
      allowed: "yes",
      certainty: "proven",
      via: ["identity_policy", "s3_bucket_policy"],
    });
    expect(run({ principal: user("alice"), action: "s3:GetObject", resource: r }).allowed).toBe("no");
    expect(
      run({ principal: user("alice", [idAllow]), action: "s3:GetObject", resource: resource(BUCKET, B) }).allowed,
    ).toBe("no");
    // A grant naming the user directly still needs the identity allow across accounts.
    const named = doc({ Effect: "Allow", Principal: { AWS: arn.user(A, "alice") }, Action: "s3:GetObject" });
    expect(
      run({ principal: user("alice"), action: "s3:GetObject", resource: resource(BUCKET, B, named) }).allowed,
    ).toBe("no");
  });
});

describe("trust policies (rule 5)", () => {
  const trust = (principal: unknown, extra: object = {}) =>
    doc({ Effect: "Allow", Principal: { AWS: principal }, Action: "sts:AssumeRole", ...extra });
  const target = (t: PolicyDoc, account: AccountId = A) =>
    resource(arn.role(account, "target"), account, t, "trust_policy");

  it("a trust naming a principal ARN grants sts:AssumeRole without an identity allow in the same account", () => {
    fresh();
    const d = run({
      principal: user("alice"),
      action: "sts:AssumeRole",
      resource: target(trust(arn.user(A, "alice"))),
    });
    expect(d).toEqual({ allowed: "yes", certainty: "proven", via: ["trust_policy"] });
  });

  it("a trust naming the account root needs the identity allow; identity alone never assumes a role", () => {
    fresh();
    const t = target(trust(arn.root(A)));
    expect(run({ principal: user("alice"), action: "sts:AssumeRole", resource: t }).allowed).toBe("no");
    const idAllow = doc(allow("sts:AssumeRole", arn.role(A, "target")));
    expect(run({ principal: user("alice", [idAllow]), action: "sts:AssumeRole", resource: t })).toMatchObject({
      allowed: "yes",
      via: ["identity_policy", "trust_policy"],
    });
    const none = target(trust(arn.user(A, "someone-else")));
    expect(run({ principal: user("alice", [idAllow]), action: "sts:AssumeRole", resource: none }).allowed).toBe("no");
  });

  it("across accounts a trust needs the identity allow even when it names the principal", () => {
    fresh();
    const t = target(trust(arn.user(A, "alice")), B);
    expect(run({ principal: user("alice"), action: "sts:AssumeRole", resource: t }).allowed).toBe("no");
    const idAllow = doc(allow("sts:AssumeRole"));
    expect(run({ principal: user("alice", [idAllow]), action: "sts:AssumeRole", resource: t }).allowed).toBe("yes");
  });

  it("a trust with an undecidable condition is conditional", () => {
    fresh();
    const t = target(trust(arn.user(A, "alice"), { Condition: { StringEquals: { "sts:ExternalId": "x" } } }));
    expect(run({ principal: user("alice"), action: "sts:AssumeRole", resource: t }).allowed).toBe("maybe");
  });

  it("a service principal named in a trust may assume the role", () => {
    fresh();
    const t = target(
      doc({ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }),
    );
    const svc: EvalPrincipal = {
      kind: "service",
      arn_h: keyed("lambda.amazonaws.com"),
      account: A,
      service: "lambda.amazonaws.com",
      identity: [],
    };
    expect(run({ principal: svc, action: "sts:AssumeRole", resource: t }).allowed).toBe("yes");
  });
});

// ---- layer 2 -------------------------------------------------------------------------------------------

describe("SCP scope (rule 6)", () => {
  const full = () => [doc(allow("*"))];
  const levels = (...leaf: PolicyDoc[]) => [full(), leaf];

  it("every level must allow, and an SCP Deny wins over any allow", () => {
    fresh();
    const idAllow = doc(allow("s3:*"));
    const r = resource(BUCKET);
    const member = (scps: PolicyDoc[][]) => user("alice", [idAllow], { org: { scps, management: false } });
    expect(run({ principal: member(levels(doc(allow("s3:*")))), action: "s3:GetObject", resource: r }).allowed).toBe(
      "yes",
    );
    // The leaf OU allows only EC2: s3 is not allowed at that level.
    expect(run({ principal: member(levels(doc(allow("ec2:*")))), action: "s3:GetObject", resource: r })).toMatchObject({
      allowed: "no",
    });
    const denied = run({
      principal: member([full(), [doc(allow("*")), doc(deny("s3:GetObject"))]]),
      action: "s3:GetObject",
      resource: r,
    });
    expect(denied).toMatchObject({ allowed: "no", denied_by: "scp" });
    // An SCP narrows a resource-policy grant too.
    const pol = doc({ Effect: "Allow", Principal: { AWS: arn.user(A, "alice") }, Action: "s3:GetObject" });
    const viaBucket = user("alice", [], { org: { scps: levels(doc(allow("ec2:*"))), management: false } });
    expect(run({ principal: viaBucket, action: "s3:GetObject", resource: resource(BUCKET, A, pol) }).allowed).toBe(
      "no",
    );
  });

  it("does not apply to the management account's principals or to service-linked roles", () => {
    fresh();
    const idAllow = doc(allow("s3:*"));
    const denyAll = [[doc(allow("*")), doc(deny("*"))]];
    const r = resource(BUCKET);
    const mgmt = user("alice", [idAllow], { org: { scps: denyAll, management: true } });
    expect(run({ principal: mgmt, action: "s3:GetObject", resource: r }).allowed).toBe("yes");
    const slr = roleSession("AWSServiceRoleForX", [idAllow], {
      service_linked: true,
      org: { scps: denyAll, management: false },
    });
    expect(run({ principal: slr, action: "s3:GetObject", resource: r }).allowed).toBe("yes");
  });

  it("an organization whose SCPs were not read makes the answer conditional", () => {
    fresh();
    const p = user("alice", [doc(allow("s3:*"))], { org: { scps: "unread", management: false } });
    expect(run({ principal: p, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("maybe");
  });
});

describe("RCP scope (rule 6)", () => {
  const rcpDeny = [
    [doc({ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" })],
    [
      doc({ Effect: "Deny", Principal: "*", Action: "*", Resource: "*" }),
      doc({ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }),
    ],
  ];
  const services = parseRcpServices(
    JSON.stringify({ version: 1, services: ["s3", "sts", "kms", "sqs", "secretsmanager"] }),
  );

  it("applies only to the services AWS lists as supporting them, read from the baked list", () => {
    fresh();
    const idAllow = doc(allow("*"));
    const s3 = { ...resource(BUCKET), org: { rcps: rcpDeny, management: false } };
    expect(
      run({ principal: user("alice", [idAllow]), action: "s3:GetObject", resource: s3 }, { rcpServices: services }),
    ).toMatchObject({ allowed: "no", denied_by: "rcp" });
    const fn = `arn:aws:lambda:us-east-1:${A}:function:f`;
    const lambda = { ...resource(fn), org: { rcps: rcpDeny, management: false } };
    expect(
      run(
        { principal: user("alice", [idAllow]), action: "lambda:InvokeFunction", resource: lambda },
        { rcpServices: services },
      ).allowed,
    ).toBe("yes");
    // Not in a member account: no RCP applies.
    const mgmt = { ...resource(BUCKET), org: { rcps: rcpDeny, management: true } };
    expect(
      run({ principal: user("alice", [idAllow]), action: "s3:GetObject", resource: mgmt }, { rcpServices: services })
        .allowed,
    ).toBe("yes");
    // Without the list the evaluator cannot say whether the RCP applies.
    expect(run({ principal: user("alice", [idAllow]), action: "s3:GetObject", resource: s3 }).allowed).toBe("maybe");
  });

  it("the baked list parses, names lowercase service prefixes, and refuses anything else", () => {
    const baked = loadRcpServices();
    expect(baked.has("s3")).toBe(true);
    expect(baked.has("sts")).toBe(true);
    expect(baked.has("lambda")).toBe(false);
    expect(() => parseRcpServices("{}")).toThrow();
    expect(() => parseRcpServices(JSON.stringify({ version: 1, services: ["S3 bucket"] }))).toThrow();
  });
});

describe("KMS key policy and grants (rule 4)", () => {
  const KEY = `arn:aws:kms:us-east-1:${A}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
  const key = (policy: PolicyDoc, over: Partial<EvalResource> = {}) => ({
    ...resource(KEY, A, policy, "kms_key_policy"),
    ...over,
  });
  const idAllow = () => doc(allow("kms:Decrypt"));

  it("the key policy is required whatever the identity policy says", () => {
    fresh();
    const k = key(doc({ Effect: "Allow", Principal: { AWS: arn.user(A, "bob") }, Action: "kms:*", Resource: "*" }));
    expect(run({ principal: user("alice", [idAllow()]), action: "kms:Decrypt", resource: k }).allowed).toBe("no");
  });

  it("identity policies count only when the key policy delegates to the account root", () => {
    fresh();
    const k = key(doc({ Effect: "Allow", Principal: { AWS: arn.root(A) }, Action: "kms:*", Resource: "*" }));
    expect(run({ principal: user("alice", [idAllow()]), action: "kms:Decrypt", resource: k })).toMatchObject({
      allowed: "yes",
      via: ["identity_policy", "kms_key_policy"],
    });
    expect(run({ principal: user("alice"), action: "kms:Decrypt", resource: k }).allowed).toBe("no");
    const direct = key(
      doc({ Effect: "Allow", Principal: { AWS: arn.user(A, "alice") }, Action: "kms:Decrypt", Resource: "*" }),
    );
    expect(run({ principal: user("alice"), action: "kms:Decrypt", resource: direct })).toMatchObject({
      allowed: "yes",
      via: ["kms_key_policy"],
    });
  });

  it("a grant is a proven edge of its own; an encryption-context constraint makes it conditional; a Deny still wins", () => {
    fresh();
    const none = doc({ Effect: "Allow", Principal: { AWS: arn.root(A) }, Action: "kms:DescribeKey", Resource: "*" });
    const grant = {
      grant_h: keyed("grant-1"),
      grantee_h: keyed(arn.role(A, "app")),
      operations: ["Decrypt"],
      constrained: false,
    };
    const k = key(none, { kms_grants: [grant] });
    expect(run({ principal: roleSession("app"), action: "kms:Decrypt", resource: k })).toEqual({
      allowed: "yes",
      certainty: "proven",
      via: ["kms_grant"],
    });
    expect(run({ principal: roleSession("app"), action: "kms:Encrypt", resource: k }).allowed).toBe("no");
    expect(run({ principal: roleSession("other"), action: "kms:Decrypt", resource: k }).allowed).toBe("no");
    const constrained = key(none, { kms_grants: [{ ...grant, constrained: true }] });
    expect(run({ principal: roleSession("app"), action: "kms:Decrypt", resource: constrained }).allowed).toBe("maybe");
    const denying = key(
      doc(
        { Effect: "Allow", Principal: { AWS: arn.root(A) }, Action: "kms:*", Resource: "*" },
        { Effect: "Deny", Principal: "*", Action: "kms:Decrypt", Resource: "*" },
      ),
      { kms_grants: [grant] },
    );
    expect(run({ principal: roleSession("app"), action: "kms:Decrypt", resource: denying })).toMatchObject({
      allowed: "no",
      denied_by: "kms_key_policy",
    });
  });
});

describe("tag conditions (rule 8)", () => {
  const onTeam = (key: string, value: string, op = "StringEquals") =>
    doc(allow("s3:GetObject", "*", { Condition: { [op]: { [key]: value } } }));

  it("decides aws:PrincipalTag from tag evidence", () => {
    fresh();
    const pol = onTeam("aws:PrincipalTag/team", "red");
    const red = user("alice", [pol], { tags: { team: keyed("red") } });
    const blue = user("bob", [pol], { tags: { Team: keyed("blue") } });
    const none = user("carol", [pol], { tags: {} });
    expect(run({ principal: red, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("yes");
    expect(run({ principal: blue, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("no");
    expect(run({ principal: none, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("no");
    // No tag evidence at all: undecidable.
    expect(run({ principal: user("dan", [pol]), action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe(
      "maybe",
    );
  });

  it("is conditional whenever session tags or a set_tag edge can rewrite the tag", () => {
    fresh();
    const pol = onTeam("aws:PrincipalTag/team", "red");
    const blue = user("bob", [pol], { tags: { team: keyed("blue") }, tags_mutable: true });
    expect(run({ principal: blue, action: "s3:GetObject", resource: resource(BUCKET) }).allowed).toBe("maybe");
    const res = onTeam("aws:ResourceTag/env", "dev");
    const prod = { ...resource(BUCKET), tags: { env: keyed("prod") } };
    expect(run({ principal: user("alice", [res]), action: "s3:GetObject", resource: prod }).allowed).toBe("no");
    expect(
      run({ principal: user("alice", [res]), action: "s3:GetObject", resource: { ...prod, tags_mutable: true } })
        .allowed,
    ).toBe("maybe");
  });

  it("reads StringNotEquals, Null and IfExists the way AWS does for a missing tag", () => {
    fresh();
    const r = resource(BUCKET);
    const notRed = onTeam("aws:PrincipalTag/team", "red", "StringNotEquals");
    expect(run({ principal: user("a", [notRed], { tags: {} }), action: "s3:GetObject", resource: r }).allowed).toBe(
      "yes",
    );
    expect(
      run({ principal: user("a", [notRed], { tags: { team: keyed("red") } }), action: "s3:GetObject", resource: r })
        .allowed,
    ).toBe("no");
    const absent = onTeam("aws:PrincipalTag/team", "true", "Null");
    expect(run({ principal: user("a", [absent], { tags: {} }), action: "s3:GetObject", resource: r }).allowed).toBe(
      "yes",
    );
    const ifExists = onTeam("aws:PrincipalTag/team", "red", "StringEqualsIfExists");
    expect(run({ principal: user("a", [ifExists], { tags: {} }), action: "s3:GetObject", resource: r }).allowed).toBe(
      "yes",
    );
    // A wildcard value is decided only by an exact hit; otherwise conditional.
    const like = onTeam("aws:PrincipalTag/team", "re*", "StringLike");
    expect(
      run({ principal: user("a", [like], { tags: { team: keyed("red") } }), action: "s3:GetObject", resource: r })
        .allowed,
    ).toBe("maybe");
  });
});

describe("TagSession and SetSourceIdentity in a trust (rule 5)", () => {
  it("records whether the trust lets the principal tag the session or set its source identity", () => {
    fresh();
    const both = doc({
      Effect: "Allow",
      Principal: { AWS: arn.user(A, "alice") },
      Action: ["sts:AssumeRole", "sts:TagSession"],
    });
    const role = resource(arn.role(A, "target"), A, both, "trust_policy");
    const facts = patternFacts(g, resolveGlobs(g, opCounter(1000)));
    expect(trustExtras(user("alice"), role, { patterns: facts })).toEqual({
      tag_session: "yes",
      set_source_identity: "no",
    });
    const all = resource(
      arn.role(A, "target2"),
      A,
      doc({ Effect: "Allow", Principal: { AWS: arn.user(A, "alice") }, Action: "sts:*" }),
      "trust_policy",
    );
    expect(trustExtras(user("alice"), all, { patterns: facts })).toEqual({
      tag_session: "yes",
      set_source_identity: "yes",
    });
  });
});
