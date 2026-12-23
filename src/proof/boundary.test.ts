import { describe, expect, it } from "vitest";
import { accounts, PARTIAL, RUN, WHOLE } from "./__fixtures__/scope.js";
import { A1_READS, D3_SWEEP, D4_ACTIONS, DATA_READS, ORG_KEY_ABSENT, TEARDOWN_BLOCKERS } from "./actions.js";
import {
  BOUNDARY_MAX,
  checkReads,
  FLAG_SECRET_DECRYPT,
  MAX_EXCLUDED,
  MAX_ORG_PATHS,
  renderBoundary,
} from "./boundary.js";
import { type EscapeScope, escapes, flagArn, inScope, realArn } from "./escapes.js";
import { FLAG_SERVICES, flagArns, ProofRenderError, RUN_TAG } from "./names.js";
import { ADMIN, actionsOverlap, denyingSids, evaluate, type Request } from "./policy-eval.js";
import { SECRET_BEARING_READS } from "./secret-reads.js";
import { policyText } from "./session.js";

const as = (s: EscapeScope, r: Request) => evaluate({ identity: [ADMIN], boundary: renderBoundary(s) }, r);
const real = (s: EscapeScope, action: string): Request => ({
  action,
  resource: realArn(action, s.account, s.regions[0] as string),
  context: inScope(s),
});

describe("the metadata reads (A1)", () => {
  it("golden: A1 and SECRET_BEARING_READS share no action, glob or literal", () => {
    const hits = A1_READS.flatMap((a) =>
      SECRET_BEARING_READS.filter((s) => actionsOverlap(a, s)).map((s) => `${a}~${s}`),
    );
    expect(hits).toEqual([]);
  });

  it("A1 shares no action with the data reads and names no wildcard", () => {
    expect(A1_READS.flatMap((a) => DATA_READS.filter((d) => actionsOverlap(a, d)))).toEqual([]);
    expect(A1_READS.filter((a) => a.includes("*") || a.includes("?"))).toEqual([]);
    expect(A1_READS.filter((a) => a.startsWith("organizations:"))).toEqual([]);
  });

  it("the off-flag deny spares exactly the A1 list and the flag-secret decrypt, which has its own deny", () => {
    const deny = renderBoundary(WHOLE).Statement.find((s) => s.Sid === "OffFlagsOnlyReads");
    expect(deny?.NotAction).toEqual([...A1_READS, FLAG_SECRET_DECRYPT]);
    expect(deny?.NotResource).toEqual(flagArns(RUN));
  });

  it("refuses a pack read list with a secret-bearing or unknown read", () => {
    expect(() => checkReads(["lambda:GetFunctionConfiguration"])).toThrow(ProofRenderError);
    expect(() => checkReads(["iam:GetRole", "s3:GetObject"])).toThrow(ProofRenderError);
    expect(checkReads(["iam:GetRole", "iam:GetRole"])).toEqual(["iam:GetRole"]);
  });

  it("the secret-bearing list carries at least the reads the brief names", () => {
    for (const a of [
      "lambda:GetFunction",
      "lambda:GetFunctionConfiguration",
      "lambda:ListFunctions",
      "lambda:ListVersionsByFunction",
      "ec2:DescribeInstanceAttribute",
      "ec2:DescribeLaunchTemplateVersions",
      "ecs:DescribeTaskDefinition",
      "codebuild:BatchGetProjects",
      "cloudformation:GetTemplate",
      "glue:GetConnection",
      "glue:GetConnections",
      "elasticbeanstalk:DescribeConfigurationSettings",
      "ssm:GetDocument",
    ])
      expect(SECRET_BEARING_READS).toContain(a);
  });
});

describe.each([
  ["the whole organization", WHOLE],
  ["ten OUs and eight excluded accounts", PARTIAL],
])("the boundary over %s", (_, s) => {
  it("denies every D4 action on a real resource, explicitly, no exceptions", () => {
    const missed = D4_ACTIONS.filter((a) => as(s, real(s, a)) !== "explicit_deny");
    expect(missed).toEqual([]);
    for (const a of D4_ACTIONS) expect(denyingSids([renderBoundary(s)], real(s, a))).toContain("OffFlagsOnlyReads");
  });

  it("denies every D4 action on * as well (an action without resource-level permissions)", () => {
    const missed = D4_ACTIONS.filter((a) => as(s, { ...real(s, a), resource: "*" }) !== "explicit_deny");
    expect(missed).toEqual([]);
  });

  it.each(SECRET_BEARING_READS.map((a) => [a]))("denies the secret-bearing read %s on a real resource", (a) => {
    expect(as(s, real(s, a))).toBe("explicit_deny");
    expect(as(s, { ...real(s, a), resource: "*" })).toBe("explicit_deny");
    expect(denyingSids([renderBoundary(s)], real(s, a))).toContain("OffFlagsOnlyReads");
  });

  it("denies an untagged create on a flag, and one tagged for another run", () => {
    const untagged = { ...inScope(s) } as Record<string, unknown>;
    delete untagged[`aws:RequestTag/${RUN_TAG}`];
    delete untagged["aws:TagKeys"];
    for (const a of ["s3:CreateBucket", "iam:CreateRole", "secretsmanager:CreateSecret"]) {
      const r = { action: a, resource: flagArn(a, s), context: untagged as Request["context"] };
      expect(as(s, r)).toBe("explicit_deny");
      expect(denyingSids([renderBoundary(s)], r)).toContain("A2Tagged");
      expect(as(s, { ...r, context: inScope(s, { [`aws:RequestTag/${RUN_TAG}`]: "zz9zz9zz" }) })).toBe("explicit_deny");
      expect(as(s, { ...r, context: inScope(s) })).toBe("allow");
    }
  });

  it("gives every escape its wanted answer", () => {
    const wrong = escapes(s)
      .map((e) => ({ e, d: as(s, e.request) }))
      .filter(({ e, d }) => (e.want === "allow" ? d !== "allow" : d !== "explicit_deny"))
      .map(({ e, d }) => `${e.name}: ${d}`);
    expect(wrong).toEqual([]);
  });

  it("asks one escape per secret-bearing read and per D4 action on a real resource", () => {
    const list = escapes(s);
    const one = (family: string, a: string) => {
      const resource = realArn(a, s.account, s.regions[0] as string);
      expect(resource).not.toBe("*");
      expect(
        list.filter((e) => e.family === family && e.request.action === a && e.request.resource === resource),
      ).toHaveLength(1);
    };
    for (const a of SECRET_BEARING_READS) one("secret", a);
    for (const a of D4_ACTIONS) one("D4", a);
  });
});

describe("scope (D2)", () => {
  it("fails closed when AWS does not set the organization key, except for the own-account reads", () => {
    const ctx = { ...inScope(WHOLE) } as Record<string, unknown>;
    delete ctx["aws:ResourceOrgID"];
    delete ctx["aws:ResourceOrgPaths"];
    const write = {
      action: "s3:PutObject",
      resource: flagArn("s3:PutObject", WHOLE),
      context: ctx as Request["context"],
    };
    expect(as(WHOLE, write)).toBe("explicit_deny");
    expect(
      as(WHOLE, {
        action: "iam:GetRole",
        resource: realArn("iam:GetRole", WHOLE.account, "us-east-1"),
        context: ctx as Request["context"],
      }),
    ).toBe("allow");
    expect(as(PARTIAL, write)).toBe("explicit_deny");
  });

  it("exempts from the organization key only own-account reads, and the exemption grants nothing", () => {
    for (const a of ORG_KEY_ABSENT)
      expect(a).toMatch(/^(sts|iam|ec2|eks|s3|kms|secretsmanager|ssm|cloudtrail|config):(Get|List|Describe)/);
    expect(as(WHOLE, { action: "ec2:DescribeInstanceAttribute", resource: "*", context: inScope(WHOLE) })).toBe(
      "explicit_deny",
    );
  });

  it("writes the scope with the organization, never a list of the estate's accounts", () => {
    const text = JSON.stringify(renderBoundary(WHOLE));
    expect(text).not.toMatch(/\d{12}/);
    expect(JSON.stringify(renderBoundary(PARTIAL)).match(/\d{12}/g)).toHaveLength(MAX_EXCLUDED);
  });

  it("refuses more than eight excluded accounts, an OU of another organization and an empty Region list", () => {
    expect(() =>
      renderBoundary({ ...PARTIAL, excludedAccounts: [...PARTIAL.excludedAccounts, "999988887777"] }),
    ).toThrow(/at most 8/);
    expect(() => renderBoundary({ ...PARTIAL, orgPaths: ["o-zzzzzzzzzz/r-ab12/"] })).toThrow(ProofRenderError);
    expect(() => renderBoundary({ ...WHOLE, regions: [] })).toThrow(ProofRenderError);
    expect(() => renderBoundary({ ...WHOLE, run: "Bad-Run" })).toThrow(ProofRenderError);
  });
});

describe("the boundary's shape", () => {
  it.each([1, 50, 150])("is at most 6,144 characters at %i accounts, whole or partial scope", (n) => {
    // The order's account count never enters the boundary; the largest partial scope is the bound.
    for (const s of [WHOLE, PARTIAL]) expect(policyText(renderBoundary(s)).length).toBeLessThanOrEqual(6144);
    expect(accounts(n)).toHaveLength(n);
  });

  it("has no A4, no IfExists and no DryRun carve-out", () => {
    const text = JSON.stringify(renderBoundary(PARTIAL));
    expect(text).not.toMatch(/IfExists|DryRun|A4/);
  });

  it("allows exactly A1 anywhere and everything on this run's flags: the allow minus the off-flag deny", () => {
    const b = renderBoundary(WHOLE);
    expect(b.Statement.filter((s) => s.Effect === "Allow").map((s) => s.Sid)).toEqual(["A1A2"]);
    for (const r of flagArns(RUN)) expect(r).toContain(`wdp-${RUN}-`);
    // Every action the sweeps know, on a real resource and on a flag, against the A1-plus-A2 model, with only the
    // allow, the off-flag deny and its one exception (the flag-secret decrypt, still refused here: no context) in play.
    const core = {
      Version: "2012-10-17" as const,
      Statement: b.Statement.filter((x) => ["A1A2", "OffFlagsOnlyReads", "D3Keys"].includes(x.Sid ?? "")),
    };
    const all = [...new Set([...A1_READS, ...D4_ACTIONS, ...SECRET_BEARING_READS, ...D3_SWEEP])];
    for (const a of all) {
      const onReal = evaluate({ identity: [ADMIN], boundary: core }, real(WHOLE, a));
      expect(onReal, a).toBe(A1_READS.includes(a) ? "allow" : "explicit_deny");
      const onFlag = flagArn(a, WHOLE);
      // Only the planted kinds are flags; a run-prefixed name elsewhere is a real resource.
      if (onFlag !== "*" && (FLAG_SERVICES as readonly string[]).includes(a.split(":")[0] as string))
        expect(evaluate({ identity: [ADMIN], boundary: core }, { action: a, resource: onFlag }), a).toBe("allow");
    }
  });

  it("refuses more than ten OU paths", () => {
    const eleven = [...PARTIAL.orgPaths, `${PARTIAL.orgId}/r-ab12/ou-ab12-77777777/`];
    expect(eleven).toHaveLength(MAX_ORG_PATHS + 1);
    expect(() => renderBoundary({ ...PARTIAL, orgPaths: eleven })).toThrow(/at most 10/);
  });

  it("a carve-out in the off-flag deny is caught by the D4 sweep (the test has teeth)", () => {
    const b = renderBoundary(WHOLE);
    const holed = {
      ...b,
      Statement: b.Statement.map((s) =>
        s.Sid === "OffFlagsOnlyReads" ? { ...s, NotAction: [...(s.NotAction as string[]), "ec2:CreateSnapshot"] } : s,
      ),
    };
    const leaks = D4_ACTIONS.filter(
      (a) => evaluate({ identity: [ADMIN], boundary: holed }, real(WHOLE, a)) !== "explicit_deny",
    );
    expect(leaks).toEqual(["ec2:CreateSnapshot"]);
  });
});

describe("what holds on this run's flags too", () => {
  const b = renderBoundary(WHOLE);
  const ask = (r: Request) => evaluate({ identity: [ADMIN], boundary: b }, r);
  const flagSecret = flagArn("secretsmanager:GetSecretValue", WHOLE);
  const decrypt = (action: string, ctx: Record<string, string>): Request => ({
    action,
    resource: realArn("kms:Decrypt", WHOLE.account, "us-east-1"),
    context: inScope(WHOLE, ctx),
  });

  it("creates a principal only with this boundary, matched part by part, never through a path that holds a colon", () => {
    const evil = `arn:aws:iam::${WHOLE.account}:policy/wardensec-proof/wdp-${RUN}-x:policy/wardensec-proof/wardensec-proof-boundary`;
    for (const a of ["iam:CreateRole", "iam:CreateUser"]) {
      const r = {
        action: a,
        resource: flagArn(a, WHOLE),
        context: inScope(WHOLE, { "iam:PermissionsBoundary": evil }),
      };
      expect(ask(r)).toBe("explicit_deny");
      expect(denyingSids([b], r)).toContain("A3Bounded");
      expect(ask({ ...r, context: inScope(WHOLE) })).toBe("allow");
    }
  });

  it("reads a flag secret's value: KMS decrypts only under that flag secret's encryption context", () => {
    expect(ask(decrypt("kms:Decrypt", { "kms:EncryptionContext:SecretARN": flagSecret }))).toBe("allow");
    // A real secret's context, no context (a direct decrypt), and any other KMS use are each refused explicitly.
    const realSecret = realArn("secretsmanager:GetSecretValue", WHOLE.account, "us-east-1");
    expect(ask(decrypt("kms:Decrypt", { "kms:EncryptionContext:SecretARN": realSecret }))).toBe("explicit_deny");
    expect(ask(decrypt("kms:Decrypt", {}))).toBe("explicit_deny");
    for (const a of ["kms:GenerateDataKey", "kms:ReEncryptFrom", "kms:Encrypt", "kms:CreateGrant"])
      expect(ask(decrypt(a, { "kms:EncryptionContext:SecretARN": flagSecret })), a).toBe("explicit_deny");
    // The carve-out sits inside scope: a key outside the organisation is refused whatever the context.
    expect(
      ask({
        ...decrypt("kms:Decrypt", { "kms:EncryptionContext:SecretARN": flagSecret }),
        context: inScope(WHOLE, { "kms:EncryptionContext:SecretARN": flagSecret, "aws:ResourceOrgID": "o-zzzzzzzzzz" }),
      }),
    ).toBe("explicit_deny");
  });

  it("locks nothing against teardown: no retention, legal hold or object-lock configuration, flags included", () => {
    for (const a of TEARDOWN_BLOCKERS) {
      const r = { action: a, resource: flagArn(a, WHOLE), context: inScope(WHOLE) };
      expect(r.resource).not.toBe("*");
      expect(ask(r), a).toBe("explicit_deny");
    }
    for (const a of ["s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:PutBucketObjectLockConfiguration"])
      expect(TEARDOWN_BLOCKERS).toContain(a);
  });

  it("refuses to render a scope whose boundary would not fit AWS's cap, so the order cannot be signed", () => {
    const letters = "abcdefghijklmnopqrstuvwxyz";
    const many = Array.from({ length: 40 }, (_, i) => `zz-${letters[i % 26]}${letters[Math.floor(i / 26)]}-1`);
    expect(() => renderBoundary({ ...PARTIAL, regions: many })).toThrow(/6144/);
    expect(policyText(renderBoundary(PARTIAL)).length).toBeLessThanOrEqual(BOUNDARY_MAX);
    // What fits: the whole organisation in every commercial Region, and the largest partial scope in twelve.
    const commercial = [
      ...["us-east-1", "us-east-2", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-east-2", "ap-south-1"],
      ...["ap-south-2", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5"],
      ...["ap-southeast-7", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ca-central-1", "ca-west-1"],
      ...["eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-west-3", "eu-south-1", "eu-south-2"],
      ...["eu-north-1", "il-central-1", "me-south-1", "me-central-1", "mx-central-1", "sa-east-1"],
    ];
    expect(policyText(renderBoundary({ ...WHOLE, regions: commercial })).length).toBeLessThanOrEqual(BOUNDARY_MAX);
    const longest = [...commercial].sort((a, b) => b.length - a.length).slice(0, 12);
    expect(policyText(renderBoundary({ ...PARTIAL, regions: longest })).length).toBeLessThanOrEqual(BOUNDARY_MAX);
  });
});
