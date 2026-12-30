import { describe, expect, it } from "vitest";
import { type EvidenceKind, type EvidenceRecord, type JsonValue, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence, resourceEntry } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { ACCOUNT, baseInput, healthyReceipts, NOW, OTHER_ACCOUNT, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { V010 } from "../core/V-010.js";
import { V034 } from "../core/V-034.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { buildIamIndex, privilegeOf, signingApiRefs } from "./privilege.js";

// Records as release 0.1.0 stored them, judged by the rules of today. That release kept a policy's entries by the hash of
// what was written, short ARNs and variables included, and said nothing beside them: no kind an entry names every one of,
// no caller, no path of a user and no mark that the entries were read.

const keyed = keyedHasher();
const entry = (resource: string): string => resourceEntry(resource, keyed);
const iam = (resource: string, account = ACCOUNT) => `arn:aws:iam::${account}:${resource}`;
const CURRENT = "2012-10-17";
type Statement = { Effect: string; Action: string; Resource?: string; NotResource?: string };
const on = (Effect: string, Action: string, Resource: string): Statement => ({ Effect, Action, Resource });
const but = (Effect: string, Action: string, NotResource: string): Statement => ({ Effect, Action, NotResource });

function normalise(kind: EvidenceKind, raw: Record<string, unknown>, region = "global"): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, {
    run_id: RUN_ID,
    account: ACCOUNT,
    region,
    observed_at: NOW,
    source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex("page") },
    keyed,
    handles: new HandleTable({ rng: seededRng(11) }),
  });
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  return r.record;
}
const raw = (version: string | undefined, Statement: Statement[]) => ({ Version: version, Statement });

// The policy tree that release stored.
const stored = (version: string | undefined, statements: Statement[]): JsonValue => ({
  ...(version === undefined ? {} : { Version: version }),
  Statement: statements.map(({ Effect, Action, Resource, NotResource }) => ({
    Effect,
    Action: [Action],
    ...(Resource === undefined ? {} : { Resource: [entry(Resource)] }),
    ...(NotResource === undefined ? {} : { NotResource: [entry(NotResource)] }),
  })),
});
const LATER_MARKS = ["AtRootPath", "PolicyDocumentsComplete", "PolicyEntriesRead"];
const saved = (r: EvidenceRecord, material: Record<string, JsonValue>): EvidenceRecord => ({
  ...r,
  material: { ...r.material, ...material },
  volatile: Object.fromEntries(Object.entries(r.volatile).filter(([mark]) => !LATER_MARKS.includes(mark))),
});

const CAP = iam("policy/cap");
interface Held {
  version?: string | undefined;
  grants: Statement[];
  cap?: Statement[];
}
const bounded = (cap: Statement[] | undefined) =>
  cap === undefined ? {} : { PermissionsBoundary: { PermissionsBoundaryArn: CAP } };
const role = ({ grants, cap }: Held) => ({
  RoleName: "signer",
  RoleId: "AROAEXAMPLE0000000001",
  Arn: iam("role/signer"),
  Path: "/",
  AssumeRolePolicyDocument: {
    Version: CURRENT,
    Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
  },
  RolePolicyList: [{ PolicyName: "inline", PolicyDocument: raw(CURRENT, grants) }],
  AttachedManagedPolicies: [],
  InstanceProfileList: [],
  ...bounded(cap),
});
const user = ({ grants, cap, ...held }: Held, name = "worker") => ({
  UserName: name,
  UserId: `AIDA${sha256Hex(name).slice(0, 17).toUpperCase()}`,
  Arn: iam(`user/${name}`),
  Path: "/",
  CreateDate: "2025-01-02T03:04:05Z",
  UserPolicyList: [{ PolicyName: "inline", PolicyDocument: raw("version" in held ? held.version : CURRENT, grants) }],
  AttachedManagedPolicies: [],
  GroupList: [],
  MFADevices: [],
  ...bounded(cap),
});
// The class is told by a name alone, and is stored beside it: the rule on agents reads the class.
const agentRole = (fields: Record<string, unknown>): EvidenceRecord => {
  const r = normalise("iam.role", fields);
  return { ...r, material: { ...r.material, AgentClass: "coding_agent" } };
};
const capRecord = (cap: Statement[]) => {
  const version = { VersionId: "v1", IsDefaultVersion: true };
  const fields = { PolicyName: "cap", PolicyId: "ANPAEXAMPLE0000000001", Arn: CAP, DefaultVersionId: "v1" };
  const r = normalise("iam.policy", { ...fields, PolicyVersionList: [{ ...version, Document: raw(CURRENT, cap) }] });
  return saved(r, { PolicyVersionList: [{ ...version, Document: stored(CURRENT, cap) }] });
};
const savedRole = (held: Held) =>
  saved(agentRole(role(held)), { RolePolicyList: [{ PolicyDocument: stored(CURRENT, held.grants) }] });
const savedUser = (held: Held) =>
  saved(normalise("iam.user", user(held)), {
    UserPolicyList: [{ PolicyDocument: stored("version" in held ? held.version : CURRENT, held.grants) }],
  });

const SHORT = `arn:aws:kms:${REGION}:${ACCOUNT}`;
const key = (id: string, KeySpec: string, region = REGION) => {
  const Arn = `arn:aws:kms:${region}:${ACCOUNT}:key/${id}`;
  const usage = { KeyUsage: "SIGN_VERIFY", KeySpec, KeyState: "Enabled", Enabled: true };
  return normalise("kms.key", { KeyId: id, Arn, ...usage }, region);
};
const KEYS = [key("signer", "ECC_SECG_P256K1"), key("other", "RSA_2048")];
const other = normalise("iam.user", user({ grants: [] }, "other"));

function judge(r: EvidenceRecord, cap?: Statement[] | EvidenceRecord, over: Partial<Input> = {}, keys = KEYS) {
  const evidence = [r, other, ...keys, ...(cap ? [Array.isArray(cap) ? capRecord(cap) : cap] : [])];
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, receipts: healthyReceipts(), ...over })));
  const found = runEngine([V034, V010], ctx, "detect").findings.filter((f) => f.severity.assigned === "high");
  return { tier: privilegeOf(ctx, buildIamIndex(ctx), r).tier, codes: found.map((f) => f.facts.check ?? f.facts.code) };
}

// The record without a field at any depth, or with another value in its place.
const dropping = (r: EvidenceRecord, field: string, value?: JsonValue): EvidenceRecord => ({
  ...r,
  material: JSON.parse(JSON.stringify(r.material, (k, v) => (k === field ? value : v))),
});

describe("a grant of a record stored by release 0.1.0", () => {
  it("is stored without what the normaliser says today", () => {
    const grants = [on("Allow", "kms:Sign", SHORT)];
    const [then, now] = [savedRole({ grants }), agentRole(role({ grants }))];
    expect(JSON.stringify(then.material)).not.toMatch(/ResourceEvery|ResourceSelf|ResourceSome/);
    expect(JSON.stringify(then.material)).toContain(`"${keyed(SHORT)}"`);
    expect(JSON.stringify(now.material)).not.toContain(keyed(SHORT));
    const marks = { BoundaryAttachmentComplete: true, GroupMembershipComplete: true, PolicyInventoryComplete: true };
    expect(then.volatile).toEqual({ RoleIdentityPoliciesEmpty: false });
    expect(savedUser({ grants }).volatile).toEqual({ ...marks, OwnerTagged: false });
  });

  it.each([SHORT, `arn:aws:kms:${REGION}`, "arn:aws:kms"])("reaches the signing keys by the short %s", (short) => {
    for (const resource of [short, `${short}:*`]) {
      const grants = [on("Allow", "kms:Sign", resource)];
      const found = { tier: "funds", codes: ["AGENT_WRITE_ACCESS"] };
      expect(judge(savedRole({ grants })), resource).toEqual(found);
      const open = [on("Allow", "*", "*")];
      expect(judge(savedRole({ grants, cap: open }), open), resource).toEqual(found);
    }
  });

  it("reaches no signing key by the ARN of another key, or of a bucket", () => {
    for (const [action, resource] of [
      ["kms:Sign", `${SHORT}:key/other`],
      ["*", "arn:aws:s3:::site"],
    ] as const) {
      const r = savedRole({ grants: [on("Allow", action, resource)] });
      if (resource.includes("s3")) {
        const s3_entry = entry(resource);
        const [policy] = r.material.RolePolicyList as { PolicyDocument: { Statement: Record<string, JsonValue>[] } }[];
        const [statement] = policy?.PolicyDocument.Statement ?? [];
        if (statement) statement.ResourceShape = [{ s3_entry, s3_bucket_h: keyed("site"), s3_key: "bucket" }];
      }
      expect(judge(r), resource).toEqual({ tier: "scoped", codes: [] });
    }
  });

  it("reaches a listed signing API by a short ARN, and by its own beside another action", () => {
    const api = `arn:aws:execute-api:${REGION}:${ACCOUNT}:abcde12345`;
    const policy = { signing_apis_h: signingApiRefs([api], entry) };
    for (const resource of [`arn:aws:execute-api:${REGION}:${ACCOUNT}`, api]) {
      const r = savedRole({ grants: [on("Allow", "execute-api:Invoke", resource)] });
      expect(judge(r, undefined, { policy }).tier, resource).toBe("funds");
    }
  });

  it("may reach a signing key by any pattern, for it does not say what one names", () => {
    for (const resource of ["*:iam:*:*:role/app-*", `arn:aws:kms:eu-west-3:${ACCOUNT}:key/12*`]) {
      const grants = [on("Allow", "kms:Sign", resource)];
      const found = { tier: "funds", codes: ["AGENT_WRITE_ACCESS"] };
      expect(judge(savedRole({ grants })), resource).toEqual(found);
      for (const [held, cap] of [
        [grants, [on("Allow", "*", "*")]],
        [[on("Allow", "kms:Sign", "*")], grants],
      ] as const)
        expect(judge(savedRole({ grants: [...held], cap: [...cap] }), [...cap]), resource).toEqual(found);
    }
  });

  describe("on the user who calls, by the variable for their name", () => {
    const PUT = "iam:PutUserPolicy";
    const itself = on("Allow", PUT, iam("user/worker"));
    const raised = { tier: "privesc", codes: ["PRIVESC"] };
    const forms = [ACCOUNT, "*"].map((account) => iam(`user/\${aws:username}`, account));

    it.each(forms)("stands where the record cannot say who that is: %s", (named) => {
      for (const version of [CURRENT, undefined])
        expect(judge(savedUser({ version, grants: [on("Allow", PUT, named)] })), String(version)).toEqual(raised);
      // The older version reads no variable.
      const literal = savedUser({ version: "2008-10-17", grants: [on("Allow", PUT, named)] });
      expect(judge(literal)).toEqual({ tier: "scoped", codes: [] });
      const cap = [on("Allow", PUT, named), on("Allow", "s3:GetObject", "*")];
      expect(judge(savedUser({ grants: [itself], cap }), cap)).toEqual(raised);
    });

    it.each(forms)("is not taken back by a Deny, nor held to an exclusion, that may not be on them: %s", (named) => {
      expect(judge(savedUser({ grants: [but("Allow", PUT, named)] }))).toEqual(raised);
      for (const deny of [on("Deny", PUT, named), but("Deny", PUT, named)]) {
        expect(judge(savedUser({ grants: [itself, deny] })), JSON.stringify(deny)).toEqual(raised);
        const cap = [on("Allow", "*", "*"), deny];
        expect(judge(savedUser({ grants: [itself], cap }), cap), JSON.stringify(deny)).toEqual(raised);
      }
    });

    it("says nothing of a grant on another user, or of an action that raises nobody", () => {
      const none = { tier: "scoped", codes: [] };
      expect(judge(savedUser({ grants: [on("Allow", PUT, iam("user/other"))] }))).toEqual(none);
      expect(judge(savedUser({ grants: [on("Allow", "iam:CreateAccessKey", forms[0] as string)] }))).toEqual(none);
    });
  });

  describe("in a record of today", () => {
    const sign = on("Allow", "kms:Sign", "*");
    const none = { tier: "scoped", codes: [] };
    const found = { tier: "funds", codes: ["AGENT_WRITE_ACCESS"] };
    const today = (grants: Statement[], cap?: Statement[], keys = KEYS) => {
      if (cap === undefined) return judge(agentRole(role({ grants })), undefined, {}, keys);
      const document = { PolicyName: "cap", PolicyId: "ANPAEXAMPLE0000000001", Arn: CAP, DefaultVersionId: "v1" };
      const PolicyVersionList = [{ VersionId: "v1", IsDefaultVersion: true, Document: raw(CURRENT, cap) }];
      const boundary = normalise("iam.policy", { ...document, PolicyVersionList });
      return judge(agentRole(role({ grants, cap })), boundary, {}, keys);
    };
    // As a grant, as one a boundary of everything caps, and as the boundary of a grant on everything.
    const waysOn = (keys: EvidenceRecord[], ...statements: Statement[]) => [
      today(statements, undefined, keys),
      today(statements, [on("Allow", "*", "*")], keys),
      today([sign], statements, keys),
    ];
    const ways = (...statements: Statement[]) => waysOn(KEYS, ...statements);
    const list = (Action: string, ...Resource: string[]) =>
      ({ Effect: "Allow", Action, Resource }) as unknown as Statement;

    it.each([
      ["arn:aws:iam::*"],
      ["arn:aws:iam::*:*"],
      ["*:iam::*:role/app-*"],
      // A wildcard past a colon makes no Region of one service's name, and no key of a role's.
      ["*:iam:*:*:role/app-*"],
      ["*:iam:*:role/app-*"],
      ["*:s3:*:*:*app"],
    ])("is taken back by a Deny on all but %s", (left) => {
      for (const way of ways(sign, but("Deny", "kms:Sign", left))) expect(way).toEqual(none);
    });

    it("stands beside a Deny on all but a pattern that may name a key", () => {
      for (const left of ["*:kms:*:*:key/s*", "*:key/s*", `arn:aws:kms:*:${ACCOUNT}:key/s*`])
        for (const way of ways(sign, but("Deny", "kms:Sign", left))) expect(way, left).toEqual(found);
    });

    const away = `arn:aws:kms:eu-west-1:${ACCOUNT}`;
    it.each([
      ["another Region", away],
      ["every account of another Region", "arn:aws:kms:eu-west-1"],
      ["another account", `arn:aws:kms:${REGION}:${OTHER_ACCOUNT}`],
      ["another partition", `arn:aws-cn:kms:${REGION}:${ACCOUNT}`],
    ])("reaches no signing key by a short ARN of %s", (_, short) => {
      for (const resource of [short, `${short}${":*".repeat(6 - short.split(":").length)}`])
        for (const way of ways(on("Allow", "kms:Sign", resource))) expect(way, resource).toEqual(none);
    });

    it.each([SHORT, `arn:aws:kms:${REGION}`, "arn:aws:kms", `arn:aws:kms:us-*:${ACCOUNT}`])(
      "reaches the signing keys by the short %s",
      (short) => {
        for (const way of ways(on("Allow", "kms:Sign", short))) expect(way).toEqual(found);
        for (const beside of [on("Allow", "kms:Sign", away), on("Deny", "kms:Sign", away)])
          for (const way of ways(on("Allow", "kms:Sign", short), beside)) expect(way).toEqual(found);
      },
    );

    it("may reach one by a pattern beside a short ARN of another Region", () => {
      for (const way of ways(list("kms:Sign", away, `${SHORT}:key/s*`))) expect(way).toEqual(found);
    });

    it.each([
      ["a bucket", "arn:aws:s3:::sample-bucket/*"],
      ["a role", iam("role/app-*")],
      ["a role past a colon", "*:iam:*:*:role/app-*"],
      ["a queue", `arn:aws:sqs:${REGION}:${ACCOUNT}:app-*`],
      ["a key alias", `${SHORT}:alias/app-*`],
      ["a key of another Region", `${away}:key/s*`],
      ["a key of some other Regions", `arn:aws:kms:eu-*:${ACCOUNT}:key/s*`],
      ["a key of another partition", `arn:aws-cn:kms:*:${ACCOUNT}:key/s*`],
      ["a key of another account", `arn:aws:kms:${REGION}:${OTHER_ACCOUNT}:key/s*`],
      ["a key of another Region past a colon", "*:kms:eu-west-1:*"],
    ])("reaches no signing key by a pattern for %s, alone or beside a short ARN of another Region", (_, pattern) => {
      for (const action of ["kms:Sign", "kms:PutKeyPolicy", "kms:*"])
        for (const resources of [[pattern], [away, pattern], [pattern, `${SHORT}:key/other`]])
          for (const [i, way] of ways(list(action, ...resources)).entries()) {
            const name = `${action} ${resources.join()} ${i}`;
            expect(way.tier, name).not.toBe("funds");
            expect(way.codes, name).not.toContain("AGENT_WRITE_ACCESS");
          }
      // A pattern that may name the key still counts beside it.
      for (const way of ways(list("kms:Sign", pattern, `${SHORT}:key/s*`))) expect(way).toEqual(found);
    });

    it("may reach one by a pattern of its Region and partition, or of any", () => {
      for (const pattern of [`${SHORT}:key/s*`, "arn:aws:kms:us-*:*:key/s*", "arn:*:kms:*:*:key/s*", "*:kms:us-*:*"])
        for (const way of ways(list("kms:Sign", pattern))) expect(way, pattern).toEqual(found);
    });

    describe("a Deny on all but some keys of one Region", () => {
      const [here, there] = [REGION, "eu-west-3"].map((region) => [key("12ab", "ECC_SECG_P256K1", region)]);
      const some = (region: string, partition = "aws") => `arn:${partition}:kms:${region}:${ACCOUNT}:key/12*`;

      it.each([some("eu-west-3"), some("eu-*"), "*:kms:eu-west-3:*:key/12*", "*:kms:eu-*:*"])(
        "takes a key of another back, and proves nothing of one there: %s",
        (left) => {
          for (const way of waysOn(here ?? [], sign, but("Deny", "kms:Sign", left))) expect(way).toEqual(none);
          for (const way of waysOn(there ?? [], sign, but("Deny", "kms:Sign", left))) expect(way).toEqual(found);
        },
      );

      it("takes a key of another partition back", () => {
        for (const way of waysOn(here ?? [], sign, but("Deny", "kms:Sign", some("*", "aws-cn"))))
          expect(way).toEqual(none);
      });

      it("proves nothing where the record does not say which Region", () => {
        const r = agentRole(role({ grants: [sign, but("Deny", "kms:Sign", some("eu-west-3"))] }));
        const [before, after] = [r, dropping(r, "some_region")];
        expect(judge(before, undefined, {}, here)).toEqual(none);
        expect(judge(after, undefined, {}, here)).toEqual(found);
      });
    });

    it("may be on a key by a pattern where what the record says of it is missing or cannot be read", () => {
      const r = agentRole(role({ grants: [on("Allow", "kms:Sign", "arn:aws:s3:::sample-bucket/*")] }));
      expect(judge(r)).toEqual(none);
      expect(judge(dropping(r, "ResourceSome"))).toEqual(found);
      expect(judge(dropping(r, "ResourceSome", [{ some_kind: "later:kind" }]))).toEqual(found);
    });

    it("is held to the key a boundary names", () => {
      expect(today([sign], [on("Allow", "kms:Sign", `${SHORT}:key/signer`)])).toEqual(found);
      expect(today([sign], [on("Allow", "kms:Sign", `${SHORT}:key/other`)])).toEqual(none);
    });
  });

  it("is not guessed at in a record of today", () => {
    const grants = [on("Allow", "kms:Sign", `${SHORT}:key/gone`)];
    expect(judge(agentRole(role({ grants }))).tier).toBe("scoped");
    const gone = [on("Allow", "iam:PutUserPolicy", iam("user/gone"))];
    expect(judge(normalise("iam.user", user({ grants: gone }))).tier).toBe("scoped");
  });
});
