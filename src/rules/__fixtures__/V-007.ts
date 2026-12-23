import type { z } from "zod";
import type { EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../crypto/V-007.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import { keyArn, rootStatement, SECP256K1, signingKeyRecord } from "./privilege.js";
import { doc, h, MFA_CONDITION, roleArn, roleRecord, statement, WILDCARD_ADMIN_DOC } from "./V-010.js";

// V-007 scenarios for src/rules/crypto/V-007.test.ts and the generated fixtures/rules/V-007/* files: keys, grants and
// identities shaped as the collectors and the normaliser leave them. Nothing here names a real estate.
export const RULE_ID = "V-007";
export const FUNDS_KEY = "7a7a7a7a-0000-4000-8000-000000000001";
export const OPEN_KEY = "7b7b7b7b-0000-4000-8000-000000000002";
export const LOCKED_KEY = "7c7c7c7c-0000-4000-8000-000000000003";

export const fundsKey = () => signingKeyRecord(FUNDS_KEY, { spec: SECP256K1 });
export const openKey = () =>
  signingKeyRecord(OPEN_KEY, {
    spec: "RSA_2048",
    policy: doc(rootStatement(), statement(["kms:Sign"], { principal: { Any: true } })),
  });
// A key whose policy names one role and delegates nothing to IAM: no identity policy reaches it.
export const lockedKey = () =>
  signingKeyRecord(LOCKED_KEY, {
    spec: "RSA_2048",
    policy: doc(
      statement(["kms:Sign"], {
        principal: { AWS: [{ h: h(roleArn("the-signer")), account: ACCOUNT, kind: "role" }] },
      }),
    ),
  });

export function grantRecord(id: string, keyRecord: EvidenceRecord, grantee: KeyedHash, ops: string[]): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    KeyId_h: keyRecord.resource.stable_id_h,
    GranteePrincipal_h: grantee,
    IssuingAccount_h: h(`arn:aws:iam::${ACCOUNT}:root`),
    Operations: ops,
    CreationDate: "2026-08-01T00:00:00Z",
  };
  return {
    eid: eidFor("kms.grant", ACCOUNT, REGION, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|grant|${id}`),
    kind: "kms.grant",
    source: {
      api: "kms:ListGrants",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|grant|${id}`),
      request: {},
    },
    resource: { type: "AWS::KMS::Grant", stable_id_h: h(`grant|${id}`), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.Name": "STR#4002" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function wildcardEstate() {
  return {
    evidence: [
      fundsKey(),
      openKey(),
      // The CI role signs with any key: it reaches the funds key through the default policy.
      roleRecord("ci-deploy", { inline: [doc(statement(["kms:Sign"]))] }),
      // Scoped to one key, MFA-gated, an administrator (V-010's), or not signing at all: silent.
      roleRecord("scoped-signer", { inline: [doc(statement(["kms:Sign"], { resources: [h(keyArn(FUNDS_KEY))] }))] }),
      roleRecord("mfa-signer", { inline: [doc(statement(["kms:Sign"], { condition: MFA_CONDITION }))] }),
      roleRecord("breakglass", { inline: [WILDCARD_ADMIN_DOC] }),
      roleRecord("reader", { inline: [doc(statement(["kms:Decrypt", "kms:DescribeKey"]))] }),
    ],
  };
}

export function strangerEstate() {
  const funds = fundsKey();
  const lister = roleRecord("alias-ops", { inline: [doc(statement(["kms:UpdateAlias", "kms:CreateAlias"]))] });
  const known = roleRecord("the-signer", { inline: [] });
  return {
    evidence: [
      funds,
      lister,
      known,
      grantRecord("g-stranger", funds, h("arn:aws:iam::999988887777:role/outside"), ["Sign", "Decrypt"]),
      // A grant to a role of the inventory, and one that cannot sign: silent.
      grantRecord("g-known", funds, h(roleArn("the-signer")), ["Sign"]),
      grantRecord("g-decrypt", funds, h("arn:aws:iam::999988887777:role/outside"), ["Decrypt"]),
    ],
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v007Fixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-007/pos/wildcard-sign-and-open-key-policy.json",
      fixture: {
        name: "a role that may sign with any key, and a signing key whose policy lets anyone sign",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(wildcardEstate()),
        expect: {
          findings: 2,
          severities: { "check=SIGN_ANY_KEY": "critical", "check=KEY_POLICY_ANYONE": "critical" },
          titles: [TITLES.SIGN_ANY_KEY, TITLES.KEY_POLICY_ANYONE],
          facts: [
            { check: "SIGN_ANY_KEY", principal_kind: "role", keys_reached: 2, funds_key: true, via_inline: true },
            { check: "KEY_POLICY_ANYONE", funds_key: false, statements: 1 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-007/pos/grant-to-stranger-and-alias-writer.json",
      fixture: {
        name: "a signing grant to a principal outside the inventory, and a role that may move any alias",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(strangerEstate()),
        expect: {
          findings: 2,
          severities: { "check=SIGN_GRANT_UNEXPECTED": "critical", "check=ALIAS_WRITE_ANY": "high" },
          titles: [TITLES.SIGN_GRANT_UNEXPECTED, TITLES.ALIAS_WRITE_ANY],
          facts: [
            { check: "SIGN_GRANT_UNEXPECTED", funds_key: true, grantee_known: false },
            { check: "ALIAS_WRITE_ANY", keys_reached: 1 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-007/neg/scoped-conditioned-admin-and-known-grantee.json",
      fixture: {
        name: "scoped, conditioned and administrator grants, a key that delegates nothing and a known grantee are silent",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          evidence: [
            lockedKey(),
            roleRecord("ci-deploy", { inline: [doc(statement(["kms:Sign"]))] }),
            roleRecord("the-signer", { inline: [] }),
            roleRecord("mfa-signer", { inline: [doc(statement(["kms:Sign"], { condition: MFA_CONDITION }))] }),
            roleRecord("breakglass", { inline: [WILDCARD_ADMIN_DOC] }),
            grantRecord("g-known", lockedKey(), h(roleArn("the-signer")), ["Sign"]),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-007/empty/iam-and-kms-receipts-failed.json",
      fixture: {
        name: "the IAM and KMS collectors FAILED: every check is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          ...wildcardEstate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "iam" && r.collector !== "kms"),
            receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
            receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
