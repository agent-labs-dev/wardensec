import { describe, expect, it } from "vitest";
import { type EvidenceKind, type EvidenceRecord, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence, resourceEntry } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { ACCOUNT, baseInput, NOW, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { buildIamIndex, type Privilege, privilegeOf, signingApiRefs } from "./privilege.js";

// The producer → consumer join the funds tier stands on (D9): the kms.key material a key carries (KeySpec, KeyUsage,
// its key policy's principals) and the IAM grants that reach it, both as normaliseEvidence leaves them from raw API
// answers. privilege.test.ts builds both sides by hand; this holds the classifier to the normaliser's own shapes and
// keying, so a change on either side that breaks the join fails here instead of ranking a signer scoped.

const keyed = keyedHasher();
const KEY_ID = "e8995b1b-f549-4f2f-8564-4b16358b7276";
const KEY_ARN = `arn:aws:kms:${REGION}:${ACCOUNT}:key/${KEY_ID}`;
const API = `arn:aws:execute-api:${REGION}:${ACCOUNT}:abcde12345`;
// The default key policy: the account root holds kms:*, so IAM decides for the account.
const ROOT_STATEMENT = {
  Effect: "Allow",
  Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` },
  Action: "kms:*",
  Resource: "*",
};

function normalise(kind: EvidenceKind, raw: unknown, over: Partial<NormaliseContext> = {}): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "global",
    observed_at: NOW,
    source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex("page") },
    keyed,
    handles: new HandleTable({ rng: seededRng(11) }),
    ...over,
  });
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  return r.record;
}

// GetAccountAuthorizationDetails returns IAM documents URL-encoded.
const encoded = (document: unknown): string => encodeURIComponent(JSON.stringify(document));
const allow = (actions: string[], resource: string) => ({
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: actions, Resource: resource }],
});

// DescribeKey merged with GetKeyPolicy, the policy still the JSON string KMS returns.
function key(statements: unknown[], over: Record<string, unknown> = {}): EvidenceRecord {
  return normalise(
    "kms.key",
    {
      KeyId: KEY_ID,
      Arn: KEY_ARN,
      KeyUsage: "SIGN_VERIFY",
      KeySpec: "ECC_SECG_P256K1",
      KeyState: "Enabled",
      Enabled: true,
      KeyManager: "CUSTOMER",
      Policy: JSON.stringify({ Version: "2012-10-17", Statement: statements }),
      ...over,
    },
    { region: REGION, source: { api: "kms:DescribeKey", page: 1, response_sha256: sha256Hex("key") } },
  );
}

function role(name: string, inline: unknown[] = []): EvidenceRecord {
  return normalise("iam.role", {
    Path: "/",
    RoleName: name,
    RoleId: `AROA${sha256Hex(name).slice(0, 17).toUpperCase()}`,
    Arn: `arn:aws:iam::${ACCOUNT}:role/${name}`,
    CreateDate: "2025-01-02T03:04:05Z",
    AssumeRolePolicyDocument: encoded({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }],
    }),
    InstanceProfileList: [],
    RolePolicyList: inline.map((document, i) => ({ PolicyName: `inline-${i}`, PolicyDocument: encoded(document) })),
    AttachedManagedPolicies: [],
    RoleLastUsed: {},
  });
}

function user(name: string): EvidenceRecord {
  return normalise("iam.user", {
    UserName: name,
    UserId: `AIDA${sha256Hex(name).slice(0, 17).toUpperCase()}`,
    Arn: `arn:aws:iam::${ACCOUNT}:user/${name}`,
    Path: "/",
    CreateDate: "2025-01-02T03:04:05Z",
    AttachedManagedPolicies: [],
    UserPolicyList: [],
    GroupList: [],
  });
}

function classify(evidence: EvidenceRecord[], over: Partial<Input> = {}): (record: EvidenceRecord) => Privilege {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, ...over })));
  const index = buildIamIndex(ctx);
  return (record) => privilegeOf(ctx, index, record);
}

describe("privilegeOf on normaliser output: the funds tier", () => {
  it("an IAM grant naming the key's ARN joins the key record under a key policy that hands the account to IAM; a symmetric key ranks nothing", () => {
    const signing = key([ROOT_STATEMENT]);
    const signer = role("app-signer", [allow(["kms:Sign", "kms:GetPublicKey"], KEY_ARN)]);
    const p = classify([signing, signer])(signer);
    expect(p).toMatchObject({ tier: "funds", unresolved: 0 });
    expect(p.docs[0]?.joins?.map((j) => [j.record.eid, j.fields])).toEqual([
      [signing.eid, ["material.KeySpec", "material.KeyUsage"]],
    ]);
    const symmetric = key([ROOT_STATEMENT], { KeyUsage: "ENCRYPT_DECRYPT", KeySpec: "SYMMETRIC_DEFAULT" });
    expect(classify([symmetric, signer])(signer).tier).toBe("scoped");
  });

  it("a key-policy statement naming a user grants Sign with no IAM grant, joined by the user's Arn_h", () => {
    const holder = user("payments-api");
    const signing = key([
      ROOT_STATEMENT,
      {
        Effect: "Allow",
        Principal: { AWS: `arn:aws:iam::${ACCOUNT}:user/payments-api` },
        Action: ["kms:Sign", "kms:GetPublicKey"],
        Resource: "*",
      },
    ]);
    const p = classify([signing, holder])(holder);
    expect(p).toMatchObject({ tier: "funds", unresolved: 0 });
    expect(p.docs.map((d) => [d.origin, d.record.eid])).toEqual([["key_policy", signing.eid]]);
    expect(classify([key([ROOT_STATEMENT]), holder])(holder).tier).toBe("scoped");
  });

  it("execute-api:Invoke on a listed signing API, keyed as run/analyse.ts keys policy.assets.signing_apis; a pattern in its account reaches it", () => {
    const policy = { signing_apis_h: signingApiRefs([API], (resource) => resourceEntry(resource, keyed)) };
    const caller = role("api-local", [allow(["execute-api:Invoke"], `${API}/*/*/*`)]);
    // A pattern keys to a hash the rule cannot read: every API of the account, or another API in it, reaches the listed
    // one as Resource * does. An exact entry naming an unlisted API does not.
    const accountWide = role("api-account", [allow(["execute-api:Invoke"], `arn:aws:execute-api:*:${ACCOUNT}:*`)]);
    const unlisted = role("api-other", [
      allow(["execute-api:Invoke"], `arn:aws:execute-api:${REGION}:${ACCOUNT}:zzzzz99999/*`),
    ]);
    const exact = role("api-exact", [
      allow(["execute-api:Invoke"], `arn:aws:execute-api:${REGION}:${ACCOUNT}:zzzzz99999`),
    ]);
    const all = [caller, accountWide, unlisted, exact];
    const of = classify(all, { policy });
    expect(all.map((r) => of(r).tier)).toEqual(["funds", "funds", "funds", "scoped"]);
  });
});
