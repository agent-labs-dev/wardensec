import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { EvidenceRecord } from "../../model/index.js";
import { normalisePolicyDocument, resourceEntry } from "../../normalise/evidence.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt } from "../__fixtures__/estate.js";
import { keyArn, keyPolicyGrant, principalRef, rootStatement, signingKeyRecord } from "../__fixtures__/privilege.js";
import {
  ADMIN_ARN,
  customerPolicyArn,
  doc,
  EC2_TRUST,
  groupRecord,
  HUMAN_TRUST,
  h,
  IAM_FULL_ARN,
  IAM_FULL_DOC,
  LAMBDA_TRUST,
  MFA_CONDITION,
  managedPolicyRecord,
  READ_ONLY_ARN,
  READ_ONLY_DOC,
  RECENT_USED,
  roleArn,
  roleRecord,
  statement,
  userRecord,
  WILDCARD_ADMIN_DOC,
} from "../__fixtures__/V-010.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import {
  buildIamIndex,
  grantsAdmin,
  grantsFullAdmin,
  PRIVILEGE_TIERS,
  type Privilege,
  policyVersionPrivilege,
  principalOf,
  privilegeOf,
  profileOf,
  signingApiRefs,
  statementsOf,
} from "./privilege.js";

const API = `arn:aws:execute-api:us-west-2:${ACCOUNT}:abcde12345`;
// The normaliser's own resource keying over the fixtures' stand-in hash: what run/analyse.ts passes.
const entry = (resource: string): string => resourceEntry(resource, h);

function classify(evidence: EvidenceRecord[], over: Partial<Input> = {}): (record: EvidenceRecord) => Privilege {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, ...over })));
  const index = buildIamIndex(ctx);
  return (record) => privilegeOf(ctx, index, record);
}

describe("privilegeOf", () => {
  it("names the tiers strongest first", () => {
    expect(PRIVILEGE_TIERS).toEqual(["admin", "funds", "privesc", "data", "scoped", "unresolved", "unobserved_groups"]);
  });

  it("admin: a hand-written *:*, AdministratorAccess decided by its AWS-owned ARN, and an AWS-managed admin document on an active human", () => {
    const inline = roleRecord("deployer", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
    const byArn = userRecord("svc", { attached: [ADMIN_ARN] });
    const of = classify([inline, byArn]);
    expect(of(inline)).toMatchObject({ tier: "admin", unresolved: 0 });
    expect(of(inline).docs.map((d) => [d.origin, d.fields])).toEqual([
      ["inline", ["material.RolePolicyList[0].PolicyDocument"]],
    ]);
    expect(of(byArn).tier).toBe("admin");
    expect(of(byArn).docs[0]).toMatchObject({
      origin: "aws",
      by_arn: true,
      fields: ["material.AttachedManagedPolicies"],
    });
    // V-010 stays quiet on an active human's AdministratorAccess; the tier ranks reach, not use.
    const human = roleRecord("ops", { trust: HUMAN_TRUST, attached: [ADMIN_ARN], lastUsed: RECENT_USED });
    const admin = managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC);
    const withDocument = classify([human, admin]);
    expect(withDocument(human).tier).toBe("admin");
    expect(withDocument(human).docs.map((d) => d.record.eid)).toEqual([admin.eid]);
  });

  it("funds: kms:Sign on a secp256k1 SIGN_VERIFY key named by ARN, joined to the key record, on a role or a user in a group", () => {
    const key = signingKeyRecord("app");
    const sign = doc(statement(["kms:GetPublicKey", "kms:Sign"], { resources: [h(keyArn("app"))] }));
    const role = roleRecord("app-signer", { trust: HUMAN_TRUST, inline: [sign] });
    const member = userRecord("checkout", { groups: ["kms-signers"], inline: [sign] });
    const of = classify([key, role, member]);
    const p = of(role);
    expect(p).toMatchObject({ tier: "funds", unresolved: 0 });
    expect(p.docs).toHaveLength(1);
    expect(p.docs[0]).toMatchObject({ origin: "inline", fields: ["material.RolePolicyList[0].PolicyDocument"] });
    expect(p.docs[0]?.joins?.map((j) => [j.record.eid, j.fields])).toEqual([
      [key.eid, ["material.KeySpec", "material.KeyUsage"]],
    ]);
    // An observed grant is a floor the unread group grants can only raise.
    expect(of(member).tier).toBe("funds");
  });

  it("funds: kms:PutKeyPolicy on * reaches every secp256k1 key in the account; kms:Sign on * where the account holds none does not", () => {
    const a = signingKeyRecord("key-a");
    const b = signingKeyRecord("key-b", { region: "us-west-2" });
    const putPolicy = userRecord("pay-signer", { inline: [doc(statement(["kms:PutKeyPolicy"]))] });
    const p = classify([b, a, putPolicy])(putPolicy);
    expect(p.tier).toBe("funds");
    expect(p.docs[0]?.joins?.map((j) => j.record.eid)).toEqual([a.eid, b.eid].sort());
    const elsewhere = userRecord("other-signer", { account: OTHER_ACCOUNT, inline: [doc(statement(["kms:Sign"]))] });
    expect(classify([a, b, elsewhere])(elsewhere).tier).toBe("scoped");
  });

  it("funds: a key policy naming the principal grants Sign with no IAM grant; a conditioned grant or a symmetric key does not", () => {
    const role = roleRecord("signer-fn", { trust: LAMBDA_TRUST });
    const key = signingKeyRecord("minter", {
      policy: doc(rootStatement(), keyPolicyGrant(["kms:Sign", "kms:Verify"], [roleArn("signer-fn")])),
    });
    const p = classify([role, key])(role);
    expect(p).toMatchObject({ tier: "funds", unresolved: 0 });
    expect(p.docs.map((d) => [d.origin, d.record.eid, d.fields])).toEqual([
      ["key_policy", key.eid, ["material.KeySpec", "material.KeyUsage", "material.Policy"]],
    ]);
    const conditioned = signingKeyRecord("mfa-minter", {
      policy: doc(rootStatement(), keyPolicyGrant(["kms:Sign"], [roleArn("signer-fn")], MFA_CONDITION)),
    });
    const symmetric = signingKeyRecord("data-key", {
      usage: "ENCRYPT_DECRYPT",
      spec: "SYMMETRIC_DEFAULT",
      policy: doc(keyPolicyGrant(["kms:*"], [roleArn("signer-fn")])),
    });
    expect(classify([role, conditioned, symmetric])(role)).toEqual({ tier: "scoped", docs: [], unresolved: 0 });
  });

  it("funds: execute-api:Invoke on a listed signing API, exactly, or by * or a pattern in its account; an account hosting none ranks nothing", () => {
    const policy = { signing_apis_h: signingApiRefs([API], entry) };
    const invoke = (resources: string[]) => doc(statement(["execute-api:Invoke"], { resources }));
    const local = roleRecord("api-local", { inline: [invoke([entry(`${API}/*/*/*`)])] });
    const star = roleRecord("api-star", { inline: [doc(statement(["execute-api:*"]))] });
    // Wider than the listed entry, and covering it: any region, every API of the account, every account.
    const wider = [
      `arn:aws:execute-api:*:${ACCOUNT}:abcde12345/*`,
      `arn:aws:execute-api:us-west-2:${ACCOUNT}:*`,
      "arn:aws:execute-api:*:*:*",
    ].map((resource, i) => roleRecord(`api-wider-${i}`, { inline: [invoke([entry(resource)])] }));
    // A pattern is a hash the rule cannot read: aimed at another API in the account hosting a listed one, it ranks too.
    const other = roleRecord("api-other", {
      inline: [invoke([entry(`arn:aws:execute-api:us-west-2:${ACCOUNT}:zzzzz99999/*`)])],
    });
    const foreign = roleRecord("api-foreign", { account: OTHER_ACCOUNT, inline: [invoke(["*"])] });
    const foreignPattern = roleRecord("api-foreign-pattern", {
      account: OTHER_ACCOUNT,
      inline: [invoke([entry(`arn:aws:execute-api:*:${OTHER_ACCOUNT}:*`)])],
    });
    const all = [local, star, ...wider, other, foreign, foreignPattern];
    const of = classify(all, { policy });
    expect(all.map((r) => of(r).tier)).toEqual([
      "funds",
      "funds",
      "funds",
      "funds",
      "funds",
      "funds",
      "scoped",
      "scoped",
    ]);
    expect(of(local).docs.map((d) => d.joins)).toEqual([undefined]);
    expect(classify([local, star])(local).tier).toBe("scoped");
  });

  it("funds: a pattern reaches a listed API only where the statement grants nothing outside execute-api", () => {
    const policy = { signing_apis_h: signingApiRefs([API], entry) };
    const bucket = entry("arn:aws:s3:::example-assets/*");
    const fn = entry(`arn:aws:lambda:us-west-2:${ACCOUNT}:function:*`);
    // Written for another service: the pattern names a bucket or a function, and reaches no API.
    const mixedS3 = roleRecord("mixed-s3", {
      inline: [doc(statement(["s3:PutObject", "execute-api:Invoke"], { resources: [bucket] }))],
    });
    const mixedLambda = roleRecord("mixed-lambda", {
      inline: [doc(statement(["lambda:InvokeFunction", "execute-api:Invoke"], { resources: [fn] }))],
    });
    // Aimed at APIs: every action is execute-api, or the statement grants every action there is.
    const apiOnly = roleRecord("api-only", {
      inline: [doc(statement(["execute-api:Invoke", "execute-api:ManageConnections"], { resources: [fn] }))],
    });
    const anyAction = roleRecord("any-action", { inline: [doc(statement(["*"], { resources: [fn] }))] });
    const all = [mixedS3, mixedLambda, apiOnly, anyAction];
    const of = classify(all, { policy });
    expect(all.map((r) => of(r).tier)).toEqual(["scoped", "scoped", "funds", "funds"]);
    // Resource * still reaches every listed API of the account whatever else the statement grants.
    const everything = roleRecord("star-resource", {
      inline: [doc(statement(["s3:PutObject", "execute-api:Invoke"]))],
    });
    expect(classify([everything], { policy })(everything).tier).toBe("funds");
  });

  it("not funds: an ENCRYPT_DECRYPT or RSA key, a restricting condition, a boundary that permits no Sign, a key policy that keeps IAM out", () => {
    const signAll = doc(statement(["kms:Sign"]));
    const plain = roleRecord("plain", { inline: [signAll] });
    const symmetric = signingKeyRecord("data-key", { usage: "ENCRYPT_DECRYPT", spec: "SYMMETRIC_DEFAULT" });
    const rsa = signingKeyRecord("rsa-key", { spec: "RSA_2048" });
    expect(classify([symmetric, rsa, plain])(plain).tier).toBe("scoped");
    const key = signingKeyRecord("key");
    const conditioned = roleRecord("mfa-signer", {
      inline: [doc(statement(["kms:Sign"], { condition: MFA_CONDITION }))],
    });
    const bounded = roleRecord("bounded", { inline: [signAll], boundary: READ_ONLY_ARN });
    const of = classify([key, conditioned, bounded, managedPolicyRecord(READ_ONLY_ARN, READ_ONLY_DOC)]);
    expect([conditioned, bounded].map((r) => of(r).tier)).toEqual(["scoped", "scoped"]);
    // The key policy gates IAM: read and silent on the account, the grant is inert; unread, the default applies.
    const closed = signingKeyRecord("closed", {
      policy: doc(
        statement(["kms:DescribeKey"], { principal: { AWS: [principalRef(`arn:aws:iam::${ACCOUNT}:root`)] } }),
      ),
    });
    expect(classify([closed, plain])(plain).tier).toBe("scoped");
    expect(classify([signingKeyRecord("unread", { policy: null }), plain])(plain).tier).toBe("funds");
  });

  it("funds: an IAM grant reaches another account's key only when that key's policy hands the grant's account a funds action", () => {
    const shared = signingKeyRecord("shared", {
      account: OTHER_ACCOUNT,
      policy: doc(rootStatement(OTHER_ACCOUNT), keyPolicyGrant(["kms:Sign"], [`arn:aws:iam::${ACCOUNT}:root`])),
    });
    const theirs = signingKeyRecord("theirs", { account: OTHER_ACCOUNT });
    const unreadTheirs = signingKeyRecord("unread-theirs", { account: OTHER_ACCOUNT, policy: null });
    const signer = roleRecord("cross-signer", { inline: [doc(statement(["kms:Sign"]))] });
    expect(classify([shared, signer])(signer).tier).toBe("funds");
    expect(classify([theirs, unreadTheirs, signer])(signer).tier).toBe("scoped");
  });

  it("ranks admin over funds, funds over privesc, privesc over data", () => {
    const sign = statement(["kms:Sign"]);
    const passRole = statement(["iam:PassRole"]);
    const secrets = statement(["secretsmanager:GetSecretValue"]);
    const all = roleRecord("all", { inline: [WILDCARD_ADMIN_DOC, doc(sign, passRole, secrets)] });
    const fundsAndPrivesc = roleRecord("funds-privesc", { inline: [doc(passRole), doc(sign), doc(secrets)] });
    const privescAndData = roleRecord("privesc-data", { inline: [doc(secrets, passRole)] });
    const dataOnly = roleRecord("data-only", { inline: [doc(secrets)] });
    const of = classify([signingKeyRecord("key"), all, fundsAndPrivesc, privescAndData, dataOnly]);
    expect([all, fundsAndPrivesc, privescAndData, dataOnly].map((r) => of(r).tier)).toEqual([
      "admin",
      "funds",
      "privesc",
      "data",
    ]);
    expect(of(fundsAndPrivesc).docs.map((d) => d.fields)).toEqual([["material.RolePolicyList[1].PolicyDocument"]]);
  });

  it("privesc and data: iam:* on a user; kms:*, s3:GetObject and sts:AssumeRole on *, whatever the shape or last use", () => {
    const iamAll = userRecord("iam-admin", { inline: [doc(statement(["iam:*"]))] });
    const kmsStar = roleRecord("kms-star", { inline: [doc(statement(["kms:*"]))] });
    const reader = roleRecord("reader", {
      trust: HUMAN_TRUST,
      inline: [doc(statement(["s3:GetObject"]))],
      lastUsed: RECENT_USED,
    });
    const hopper = roleRecord("hopper", { inline: [doc(statement(["sts:AssumeRole"]))] });
    const of = classify([iamAll, kmsStar, reader, hopper]);
    expect([iamAll, kmsStar, reader, hopper].map((r) => of(r).tier)).toEqual(["privesc", "data", "data", "data"]);
    // kms:* on * reaches a secp256k1 key in the account.
    expect(classify([kmsStar, signingKeyRecord("key")])(kmsStar).tier).toBe("funds");
  });

  it("scoped only when nothing is unobserved: a user in a group nobody read is unobserved_groups unless an observed grant already ranks it", () => {
    const scoped = roleRecord("scoped", {
      inline: [
        doc(
          statement(["secretsmanager:GetSecretValue"], {
            resources: [h(`arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:app`)],
          }),
        ),
      ],
    });
    const member = userRecord("alice", {
      console: true,
      groups: ["developers"],
      inline: [doc(statement(["s3:ListBucket"], { resources: [h("arn:aws:s3:::logs")] }))],
    });
    const memberAdmin = userRecord("lead", { groups: ["ops"], attached: [ADMIN_ARN] });
    const memberData = userRecord("analyst", { groups: ["ops"], inline: [doc(statement(["s3:GetObject"]))] });
    const of = classify([scoped, member, memberAdmin, memberData]);
    expect(of(scoped)).toMatchObject({ tier: "scoped", unresolved: 0 });
    expect(of(scoped).docs).toHaveLength(1);
    expect(of(member)).toMatchObject({ tier: "unobserved_groups", unresolved: 0 });
    expect(of(member).docs).toHaveLength(1);
    expect([memberAdmin, memberData].map((r) => of(r).tier)).toEqual(["admin", "data"]);
  });

  it("a user holds what its groups hold: the tier reads the group's documents, and scoped needs every group read", () => {
    const admins = groupRecord("admins", { attached: [ADMIN_ARN] });
    const readers = groupRecord("readers", { inline: [doc(statement(["s3:GetObject"]))] });
    const listing = customerPolicyArn("listing");
    const lists = groupRecord("lists", { attached: [listing] });
    const gone = groupRecord("gone", { attached: [customerPolicyArn("gone")] });
    const listPolicy = managedPolicyRecord(listing, doc(statement(["s3:ListAllMyBuckets"])));
    const lead = userRecord("lead", { console: true, groups: ["admins"] });
    const analyst = userRecord("analyst", { groups: ["readers"] });
    const clerk = userRecord("clerk", { groups: ["lists"] });
    const half = userRecord("half", { groups: ["lists", "unread"] });
    const dangling = userRecord("dangling", { groups: ["gone"] });
    const evidence = [admins, readers, lists, gone, listPolicy, lead, analyst, clerk, half, dangling];
    const of = classify(evidence);
    // An active human holding AdministratorAccess through a group ranks admin: the tier counts AWS-managed documents.
    expect(of(lead)).toMatchObject({ tier: "admin", unresolved: 0 });
    expect(of(lead).docs.map((d) => [d.record.eid, d.via?.record.eid, d.by_arn])).toEqual([
      [admins.eid, admins.eid, true],
    ]);
    expect(of(analyst).tier).toBe("data");
    expect(of(analyst).docs.map((d) => [d.origin, d.via?.fields])).toEqual([["inline", ["material.GroupName_h"]]]);
    expect(of(clerk)).toMatchObject({ tier: "scoped", unresolved: 0 });
    expect(of(clerk).docs.map((d) => d.record.eid)).toEqual([listPolicy.eid]);
    expect(of(half).tier).toBe("unobserved_groups");
    // A group's attachment with no document in the snapshot is the member's unresolved attachment.
    expect(of(dangling)).toEqual({ tier: "unresolved", docs: [], unresolved: 1 });
    // The same group name in another account is another group, and a group record from a scope no usable receipt
    // vouches for is a group nobody read (I9).
    const foreign = classify([groupRecord("lists", { account: OTHER_ACCOUNT, attached: [listing] }), clerk]);
    expect(foreign(clerk).tier).toBe("unobserved_groups");
    const failed = classify(evidence, {
      receipts: [...healthyReceipts().filter((r) => r.collector !== "iam"), receipt("iam", { status: "FAILED" })],
    });
    expect([lead, analyst, clerk].map((r) => failed(r).tier)).toEqual([
      "unobserved_groups",
      "unobserved_groups",
      "unobserved_groups",
    ]);
  });

  it("unresolved: an attachment whose document is not in the snapshot, unless an observed grant ranks the principal; a record that is no IAM principal", () => {
    const gone = customerPolicyArn("gone");
    const lone = roleRecord("lone", { attached: [gone] });
    const mixed = roleRecord("mixed", { attached: [gone], inline: [WILDCARD_ADMIN_DOC] });
    const both = userRecord("both", { groups: ["ops"], attached: [gone] });
    const key = signingKeyRecord("key");
    const of = classify([lone, mixed, both, key]);
    expect(of(lone)).toEqual({ tier: "unresolved", docs: [], unresolved: 1 });
    expect(of(mixed)).toMatchObject({ tier: "admin", unresolved: 1 });
    expect(of(both)).toEqual({ tier: "unobserved_groups", docs: [], unresolved: 1 });
    expect(of(key)).toEqual({ tier: "unresolved", docs: [], unresolved: 0 });
  });

  it("a saved list or boundary that is not one leaves the rest readable, and is never read as empty", () => {
    const boundary = customerPolicyArn("cap");
    const role = roleRecord("app", {
      trust: EC2_TRUST,
      inline: [doc(statement(["ec2:DescribeInstances"]))],
      attached: [ADMIN_ARN],
    });
    const user = userRecord("dev", { inline: [WILDCARD_ADMIN_DOC], groups: ["ops"] });
    const group = groupRecord("ops", {});
    const edited = (r: EvidenceRecord, over: Record<string, unknown>) =>
      ({ ...r, material: { ...r.material, ...over } }) as EvidenceRecord;
    const read = (record: EvidenceRecord, ...others: EvidenceRecord[]) => {
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [record, ...others] })));
      const index = buildIamIndex(ctx);
      const p = principalOf(ctx, index, record);
      if (p === null) throw new Error("the record was refused");
      return { p, tier: privilegeOf(ctx, index, record).tier };
    };
    for (const value of [null, {}, false, "unknown"]) {
      const name = JSON.stringify(value);
      // A grant that can be read still ranks; without one the tier says what was not read.
      expect(read(edited(role, { RolePolicyList: value })), name).toMatchObject({
        tier: "admin",
        p: { unresolved: 1 },
      });
      expect(read(edited(role, { AttachedManagedPolicies: value })), name).toMatchObject({
        tier: "unresolved",
        p: { unresolved: 1 },
      });
      expect(read(edited(role, { InstanceProfileList: value })), name).toMatchObject({
        tier: "admin",
        p: { facts: { instance_profile: false } },
      });
      expect(read(edited(role, { PermissionsBoundary: value })).p.boundary, name).toBe("unresolved");
      expect(
        read(edited(role, { PermissionsBoundary: { PermissionsBoundaryArn: boundary, x: value } })).p.boundary,
      ).toBe("unresolved");
      expect(read(edited(user, { UserPolicyList: value }), group), name).toMatchObject({
        tier: "unresolved",
        p: { unresolved: 1 },
      });
      expect(read(edited(user, { AttachedManagedPolicies: value }), group).tier, name).toBe("admin");
      expect(read(edited(user, { UserPolicyList: [], GroupList_h: value }), group), name).toMatchObject({
        tier: "unobserved_groups",
        p: { groupsUnobserved: 1 },
      });
      expect(read(edited(user, { MFADevices: value }), group), name).toMatchObject({
        tier: "admin",
        p: { facts: { mfa: false } },
      });
      for (const field of ["GroupPolicyList", "AttachedManagedPolicies"])
        expect(
          read(edited(user, { UserPolicyList: [] }), edited(group, { [field]: value })),
          `${field} ${name}`,
        ).toMatchObject({ tier: "unresolved", p: { unresolved: 1, groupsUnobserved: 0 } });
    }
    expect(read(edited(user, { UserPolicyList: [] }), group).tier).toBe("scoped");
  });

  it("an entry nothing was kept of is no device, profile or group, and an inline one leaves the role unread", () => {
    const edited = (r: EvidenceRecord, material: Record<string, unknown>) =>
      ({ ...r, material: { ...r.material, ...material } }) as EvidenceRecord;
    const lists = doc(statement(["ec2:DescribeInstances"]));
    const user = userRecord("svc", { inline: [lists] });
    const role = roleRecord("app", { trust: HUMAN_TRUST, inline: [lists] });
    const read = (record: EvidenceRecord, ...others: EvidenceRecord[]) => {
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [record, ...others] })));
      const index = buildIamIndex(ctx);
      return { p: principalOf(ctx, index, record), tier: privilegeOf(ctx, index, record).tier };
    };
    const device = { SerialNumber_h: h("mfa/svc") };
    const profile = { Arn_h: h("instance-profile/app") };
    for (const entry of [null, {}, "unknown", { SerialNumber_h: 7, Arn_h: 7 }]) {
      const name = JSON.stringify(entry);
      expect(read(edited(user, { MFADevices: [entry] })), name).toMatchObject({
        tier: "unresolved",
        p: { shape: "service", facts: { mfa: false } },
      });
      expect(read(edited(user, { MFADevices: [entry, device] })).p, name).toMatchObject({
        shape: "human",
        facts: { mfa: true },
      });
      expect(read(edited(role, { InstanceProfileList: [entry] })).p, name).toMatchObject({
        shape: "human",
        facts: { instance_profile: false },
      });
      expect(read(edited(role, { InstanceProfileList: [entry, profile] })).p, name).toMatchObject({
        shape: "service",
        facts: { instance_profile: true },
      });
      expect(read(edited(user, { GroupList_h: [entry] })), name).toMatchObject({
        tier: "unobserved_groups",
        p: { facts: { groups: 0, groups_unobserved: 1 } },
      });
      expect(read(edited(role, { RolePolicyList: [entry] })), name).toMatchObject({
        tier: "unresolved",
        p: { unread: true },
      });
      expect(read(edited(role, { PermissionsBoundary: entry })).tier, name).toBe("unresolved");
    }
    expect(read(role)).toMatchObject({ tier: "scoped", p: { unread: false } });
  });

  it("scoped needs every attached and boundary policy marked whole, on a user, a role and a group", () => {
    const arn = customerPolicyArn("lists");
    const policy = managedPolicyRecord(arn, doc(statement(["ec2:DescribeInstances"])));
    const group = groupRecord("ops", { attached: [arn] });
    const holders: [string, EvidenceRecord][] = [
      ["user", userRecord("u", { attached: [arn] })],
      ["user boundary", userRecord("ub", { boundary: arn })],
      ["group", userRecord("m", { groups: ["ops"] })],
      ["role", roleRecord("r", { attached: [arn] })],
      ["role boundary", roleRecord("rb", { boundary: arn })],
    ];
    const versions = policy.material.PolicyVersionList as Record<string, unknown>[];
    const unread: [string, EvidenceRecord][] = [
      ["no mark", { ...policy, volatile: {} }],
      ["a false mark", { ...policy, volatile: { PolicyDocumentsComplete: false } }],
      [
        "an older version with no document",
        {
          ...policy,
          material: { ...policy.material, PolicyVersionList: [...versions, { VersionId: "v0" }] },
        } as EvidenceRecord,
      ],
      [
        "two versions in force",
        {
          ...policy,
          material: { ...policy.material, PolicyVersionList: [...versions, { ...versions[0], VersionId: "v2" }] },
        } as EvidenceRecord,
      ],
    ];
    for (const [name, holder] of holders) {
      expect(classify([holder, group, policy])(holder).tier, name).toBe("scoped");
      for (const [why, record] of unread)
        expect(classify([holder, group, record])(holder).tier, `${name}, ${why}`).toBe("unresolved");
    }
  });

  it("a managed policy known by its ARN alone still grants, and is never read whole", () => {
    const cap = customerPolicyArn("cap");
    const evidence = [
      userRecord("free", { attached: [ADMIN_ARN] }),
      userRecord("capped", { attached: [ADMIN_ARN], boundary: cap }),
      userRecord("member", { groups: ["admins"], boundary: cap }),
      roleRecord("app", { attached: [ADMIN_ARN], boundary: cap }),
      groupRecord("admins", { attached: [ADMIN_ARN] }),
      managedPolicyRecord(cap, doc(statement(["ec2:DescribeInstances"]))),
    ];
    const read = (...more: EvidenceRecord[]) => {
      const all = [...evidence, ...more];
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: all })));
      const index = buildIamIndex(ctx);
      return evidence.slice(0, 4).map((r) => {
        const p = principalOf(ctx, index, r);
        return [privilegeOf(ctx, index, r).tier, p?.docs.some((d) => d.by_arn), p?.unread];
      });
    };
    expect(read()).toEqual([
      ["admin", true, true],
      ["unresolved", true, true],
      ["unresolved", true, true],
      ["unresolved", true, true],
    ]);
    expect(read(managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC))).toEqual([
      ["admin", false, false],
      ["scoped", false, false],
      ["scoped", false, false],
      ["scoped", false, false],
    ]);
  });

  it("a Deny that names a principal takes nothing from an identity, wherever it holds the policy", () => {
    const named = [{ Principal: { Any: true } }, { NotPrincipal: { Any: true } }, { Principal: null }];
    const deny = (over: object) => ({ ...statement(["*"]), Effect: "Deny", ...over }) as ReturnType<typeof statement>;
    const guard = customerPolicyArn("guard");
    const admin = managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC);
    const tiers = (over: object) => {
      const document = doc(deny(over));
      const holders = [
        roleRecord("inline-role", { attached: [ADMIN_ARN], inline: [document] }),
        roleRecord("attached-role", { attached: [ADMIN_ARN, guard] }),
        userRecord("inline-user", { attached: [ADMIN_ARN], inline: [document] }),
        userRecord("member", { attached: [ADMIN_ARN], groups: ["guarded"] }),
        roleRecord("bounded-role", { attached: [ADMIN_ARN], boundary: customerPolicyArn("cap") }),
      ];
      const cap = doc(statement(["*"]), deny(over));
      const of = classify([
        ...holders,
        admin,
        managedPolicyRecord(guard, document),
        managedPolicyRecord(customerPolicyArn("cap"), cap),
        groupRecord("guarded", { inline: [document] }),
      ]);
      return holders.map((r) => of(r).tier);
    };
    expect(tiers({})).toEqual(Array(5).fill("scoped"));
    for (const over of named) expect(tiers(over), JSON.stringify(over)).toEqual(Array(5).fill("admin"));
    // The grant such a statement may be is still counted, and the document is still not one that was read.
    const r = roleRecord("granted", { inline: [doc({ ...statement(["*"]), Principal: { Any: true } })] });
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [r] })));
    const index = buildIamIndex(ctx);
    expect(privilegeOf(ctx, index, r).tier).toBe("admin");
    expect(principalOf(ctx, index, r)?.unread).toBe(true);
  });

  it("policyVersionPrivilege: one policy version read as the only grant, so a broad non-default version ranks while the default does not", () => {
    const deploy = customerPolicyArn("deploy-scripts");
    const policy = managedPolicyRecord(
      deploy,
      doc(statement(["s3:ListBucket"], { resources: [h("arn:aws:s3:::assets")] })),
      { olderVersions: [WILDCARD_ADMIN_DOC, doc(statement(["kms:Sign"]))] },
    );
    const iamFull = managedPolicyRecord(IAM_FULL_ARN, IAM_FULL_DOC);
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [policy, iamFull, signingKeyRecord("key")] })));
    const index = buildIamIndex(ctx);
    const v1 = policyVersionPrivilege(index, policy, 0);
    expect(v1).toMatchObject({ tier: "admin", unresolved: 0 });
    expect(v1.docs.map((d) => [d.origin, d.record.eid, d.fields])).toEqual([
      ["customer", policy.eid, ["material.PolicyVersionList[0].Document"]],
    ]);
    expect([1, 2].map((v) => policyVersionPrivilege(index, policy, v).tier)).toEqual(["funds", "scoped"]);
    expect(policyVersionPrivilege(index, policy, 3)).toEqual({ tier: "unresolved", docs: [], unresolved: 0 });
    // AWS-managed iam:* is admin, as V-010's ADMIN_MANAGED reads it; a record that is no policy is unresolved.
    expect(policyVersionPrivilege(index, iamFull, 0).tier).toBe("admin");
    expect(policyVersionPrivilege(index, signingKeyRecord("other"), 0).tier).toBe("unresolved");
  });

  it("ranks what a NotResource leaves of a grant on everything, down to the signing keys", () => {
    const read = (...Statement: Record<string, unknown>[]) => {
      const parsed = normalisePolicyDocument({ Statement }, "Policy", h);
      if (parsed === null) throw new Error("policy expected");
      return parsed.policy;
    };
    const everything = { Effect: "Allow", Action: "*", Resource: "*" };
    const but = (Effect: string, NotResource: string | string[]) => ({ Effect, Action: "*", NotResource });
    const key = signingKeyRecord("app", { region: "us-west-2" });
    const keys = (region: string) => `arn:aws:kms:${region}:${ACCOUNT}:key/*`;
    const exact = keyArn("app", ACCOUNT, "us-west-2");
    const cap = customerPolicyArn("cap");
    const role = (grant: Record<string, unknown>[], boundary?: Record<string, unknown>[]) => {
      const r = roleRecord("worker", { inline: [read(...grant)], ...(boundary && { boundary: cap }) });
      return classify([key, r, ...(boundary ? [managedPolicyRecord(cap, read(...boundary))] : [])])(r).tier;
    };
    for (const [left, tier] of [
      [`arn:aws:iam::${ACCOUNT}:*`, "admin"],
      [keys("us-west-2"), "funds"],
      [exact, "funds"],
      [`arn:aws:kms:us-west-2:${ACCOUNT}:key/a*`, "funds"],
      [keys("us-east-1"), "data"],
      ["arn:aws:s3:::site/*", "scoped"],
    ] as const) {
      expect(role([everything, but("Deny", left)]), left).toBe(tier);
      expect(role([everything], [everything, but("Deny", left)]), left).toBe(tier);
    }
    const sign = { ...everything, Action: "kms:Sign" };
    expect(role([sign])).toBe("funds");
    expect(role([{ ...sign, Resource: undefined, NotResource: exact }])).toBe("scoped");
    expect(role([sign], [{ ...sign, Resource: undefined, NotResource: keys("us-*") }])).toBe("scoped");
    // A Deny on the keys of another Region takes nothing from this one.
    expect(role([sign, { ...sign, Effect: "Deny", Resource: keys("us-east-1") }])).toBe("funds");
    expect(role([sign, { ...sign, Effect: "Deny", Resource: keys("us-west-2") }])).toBe("scoped");
  });

  it("reaches a signing key by an ARN that stops short, as by the one AWS completes it to", () => {
    const key = signingKeyRecord("app", { region: "us-east-1" });
    const tier = (Resource: string) => {
      const Statement = { Effect: "Allow", Action: "kms:Sign", Resource };
      const r = roleRecord("worker", { inline: [normalisePolicyDocument({ Statement }, "Policy", h)?.policy ?? {}] });
      return classify([key, r])(r).tier;
    };
    for (const short of [`arn:aws:kms:us-east-1:${ACCOUNT}`, "arn:aws:kms:us-east-1", "arn:aws:kms"]) {
      expect(tier(short), short).toBe("funds");
      expect(tier(`${short}:*`), short).toBe("funds");
    }
    expect(tier(keyArn("other", ACCOUNT, "us-east-1"))).toBe("scoped");
  });

  it("ranks a short pattern a NotResource leaves out as the ARN AWS completes it to", () => {
    const read = (...Statement: Record<string, unknown>[]) =>
      normalisePolicyDocument({ Version: "2012-10-17", Statement }, "Policy", h)?.policy ?? {};
    const cap = customerPolicyArn("cap");
    const sign = { Effect: "Allow", Action: "kms:Sign", Resource: "*" };
    const key = signingKeyRecord("app");
    for (const left of ["arn:aws:iam::*", "arn:aws:iam::*:*"]) {
      const deny = { Effect: "Deny", Action: "kms:Sign", NotResource: left };
      const inline = roleRecord("worker", { inline: [read(sign, deny)] });
      const under = roleRecord("worker", { inline: [read(sign)], boundary: cap });
      expect(classify([key, inline])(inline).tier, left).toBe("scoped");
      expect(classify([key, under, managedPolicyRecord(cap, read(sign, deny))])(under).tier, left).toBe("scoped");
    }
  });

  it("reads an administrator policy by what a NotResource leaves out", () => {
    const iam = (resource: string) => `arn:aws:iam::${ACCOUNT}:${resource}`;
    const judge = (...Statement: Record<string, unknown>[]) => {
      const stmts = statementsOf(normalisePolicyDocument({ Statement }, "Policy", h)?.policy);
      return [grantsFullAdmin(stmts, ACCOUNT), grantsAdmin(stmts, ACCOUNT)];
    };
    const everything = { Effect: "Allow", Action: "*", Resource: "*" };
    const but = (Effect: string, NotResource: string) => ({ Effect, Action: "*", NotResource });
    expect(judge(everything)).toEqual([true, true]);
    expect(judge(everything, but("Deny", iam("*")))).toEqual([true, true]);
    expect(judge(everything, but("Deny", iam("role/*")))).toEqual([false, true]);
    expect(judge(everything, but("Deny", "arn:aws:s3:::site/*"))).toEqual([false, false]);
    expect(judge(but("Allow", iam("*")))).toEqual([false, false]);
    expect(judge(but("Allow", iam("role/*")))).toEqual([false, true]);
    expect(judge(but("Allow", iam("role/app")))).toEqual([true, true]);
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./privilege.ts", import.meta.url), "utf8");
    // The name of one KMS action ends in the word for a field nobody here may read.
    expect(source).not.toMatch(
      /\.untrusted|STR#|\.handle\b(?!,)|ua_class|PolicyName|RoleName|UserName|(?<!"UpdateKey)Description/,
    );
  });
});

describe("explicit Deny, expanded combos and conditioned escalation", () => {
  const deny = (actions: string[], over = {}) => statement(actions, { effect: "Deny" as const, ...over });

  it("subtracts an unconditioned Deny of the IAM service from a wildcard grant, in the same or another document", () => {
    const sameDoc = roleRecord("deny-same", { inline: [doc(statement(["*"]), deny(["iam:*"]))] });
    const crossDoc = roleRecord("deny-cross", {
      inline: [doc(statement(["iam:*"])), doc(deny(["iam:*"]))],
    });
    const of = classify([sameDoc, crossDoc]);
    expect(of(sameDoc).tier).not.toBe("admin");
    expect(of(crossDoc).tier).not.toBe("privesc");
  });

  it("subtracts only the denied escalation action and never subtracts a conditioned Deny", () => {
    const denied = roleRecord("deny-one", {
      inline: [doc(statement(["iam:PassRole", "s3:GetObject"]), deny(["iam:PassRole"]))],
    });
    const conditionedDeny = roleRecord("deny-conditioned", {
      inline: [doc(statement(["iam:PassRole"]), deny(["iam:PassRole"], { condition: MFA_CONDITION }))],
    });
    const of = classify([denied, conditionedDeny]);
    expect(of(denied).tier).toBe("data");
    expect(of(conditionedDeny).tier).toBe("privesc");
  });

  it("keeps scoped and conditional denies out of the all-resource subtraction", () => {
    const denies = [
      deny(["iam:*"], { condition: [] }),
      deny(["iam:*"], { resources: [h("one")] }),
      deny(["iam:*"], { notResources: [h("except")] }),
      deny(["iam:*"], { condition: [{ op: "StringNotEquals", key: "aws:PrincipalOrgID", values: [h("org")] }] }),
      { Action: ["iam:*"], Resource: ["*"] },
    ];
    const roles = denies.map((d, i) => roleRecord(`limited-${i}`, { inline: [doc(statement(["iam:PassRole"]), d)] }));
    const of = classify(roles);
    expect(roles.map((r) => of(r).tier)).toEqual(roles.map(() => "privesc"));
  });

  it("matches mixed-case globs and NotAction exceptions across documents", () => {
    const cases = [
      [statement(["*:*"]), deny(["s3:*"]), "admin"],
      [statement(["IAM:**"]), deny(["s3:*"]), "privesc"],
      [statement(["iam:?*"]), deny(["s3:*"]), "privesc"],
      [statement(["*:PassRole"]), deny(["s3:*"]), "privesc"],
      [statement(["*:*"]), deny(["IaM:*"]), "data"],
      [statement(["*"]), deny(["*:*"]), "scoped"],
      [statement(["*"]), deny(["iAm:*"], { not: true }), "admin"],
      [statement(["*"]), deny(["iAm:PassRole"], { not: true }), "privesc"],
      [statement(["IAM:pAsSrOle"]), deny(["IaM:p?ss*"]), "scoped"],
      [statement(["*:*"], { not: true }), deny(["s3:*"]), "scoped"],
      [statement(["s3:*"], { not: true }), deny(["iam:*"]), "data"],
      [statement(["iam:PassRole"]), deny(["S3:*"], { not: true }), "scoped"],
    ] as const;
    const roles = cases.map(([grant, block], i) => roleRecord(`pattern-${i}`, { inline: [doc(grant), doc(block)] }));
    const of = classify(roles);
    expect(roles.map((r) => of(r).tier)).toEqual(cases.map(([, , expected]) => expected));
  });

  it("nets explicit denies from a group, an attachment and a resolved boundary", () => {
    const group = groupRecord("guard", { inline: [doc(deny(["IAM:*"]))] });
    const member = userRecord("member-deny", { groups: ["guard"], attached: [ADMIN_ARN] });
    const arn = customerPolicyArn("guard");
    const guard = managedPolicyRecord(arn, doc(statement(["s3:GetObject", "iam:PassRole"]), deny(["iam:Pass*"])));
    const bounded = roleRecord("bounded-deny", { boundary: arn, inline: [doc(statement(["iam:PassRole"]))] });
    const attached = roleRecord("attached-deny", { attached: [arn], inline: [doc(statement(["iam:PassRole"]))] });
    const of = classify([group, member, guard, bounded, attached]);
    expect([member, bounded, attached].map((r) => of(r).tier)).toEqual(["data", "scoped", "data"]);
  });

  it("ranks each added self-escalation action as privesc on Resource *", () => {
    const actions = [
      "iam:PutRolePolicy",
      "iam:AttachRolePolicy",
      "iam:PutGroupPolicy",
      "iam:CreateRole",
      "iam:CreateLoginProfile",
    ];
    const roles = actions.map((a, i) => roleRecord(`combo-${i}`, { inline: [doc(statement([a]))] }));
    const of = classify(roles);
    expect(roles.map((r) => of(r).tier)).toEqual(actions.map(() => "privesc"));
  });

  it("keeps a conditioned PassRole out of the unconditioned clauses but reports it as conditioned privesc", () => {
    const wideIp = [{ op: "IpAddress", key: "aws:SourceIp", values: [h("198.51.100.0/24")] }];
    const role = roleRecord("conditioned-pass", {
      inline: [doc(statement(["iam:PassRole"], { condition: wideIp }))],
    });
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [role] })));
    const index = buildIamIndex(ctx);
    const principal = principalOf(ctx, index, role);
    if (principal === null) throw new Error("principal expected");
    const profile = profileOf(principal);
    expect(profile.pass_role).toEqual([]);
    expect(profile.conditioned_privesc).toHaveLength(1);
    expect(privilegeOf(ctx, index, role).tier).toBe("scoped");
  });
});

describe("signingApiRefs", () => {
  it("expands an API root to the whole-API forms IAM policies write, keeps a narrower entry as written, carries the account", () => {
    const narrow = `arn:aws:execute-api:*:${OTHER_ACCOUNT}:fedcba9876/prod/POST/sign`;
    expect(signingApiRefs([API, narrow], entry)).toEqual([
      { h: h(API), account: ACCOUNT },
      { h: `wild:${h(`${API}/*`)}`, account: ACCOUNT },
      { h: `wild:${h(`${API}/*/*`)}`, account: ACCOUNT },
      { h: `wild:${h(`${API}/*/*/*`)}`, account: ACCOUNT },
      { h: `wild:${h(narrow)}`, account: OTHER_ACCOUNT },
    ]);
  });
});
