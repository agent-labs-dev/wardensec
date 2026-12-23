// V-100 scenarios for src/rules/core/V-100.test.ts and the generated fixtures/rules/V-100/* files. Records are shaped as
// the normaliser leaves them (collectors through normalise/kinds.ts): closed enums and booleans, names only as untrusted
// handles. Nothing here names a real estate.
import type { z } from "zod";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import { h } from "./V-010.js";
import { secretRecord } from "./V-040.js";

interface RecOpts {
  kind: EvidenceRecord["kind"];
  type: string;
  api: string;
  id: string;
  material: Record<string, JsonValue>;
  region?: string;
  untrusted?: Record<string, string>;
}

function rec(o: RecOpts): EvidenceRecord {
  const region = o.region ?? REGION;
  return {
    eid: eidFor(o.kind, ACCOUNT, region, o.id),
    ahash: ahashOf(o.material, {}),
    vhash: sha256Hex(`v|${o.id}`),
    kind: o.kind,
    source: {
      api: o.api,
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${o.id}`),
      request: {},
    },
    resource: { type: o.type, stable_id_h: h(o.id), handle: nextHandle() },
    observed_at: NOW,
    material: o.material,
    volatile: {},
    untrusted: o.untrusted ?? {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export const passwordPolicy = (m: Record<string, JsonValue>): EvidenceRecord =>
  rec({
    kind: "iam.password_policy",
    type: "AWS::IAM::PasswordPolicy",
    api: "iam:GetAccountPasswordPolicy",
    id: "password-policy",
    region: "global",
    material: m,
  });

export const database = (
  name: string,
  o: { encrypted?: boolean; multiAz?: boolean; cluster?: boolean; status?: string } = {},
): EvidenceRecord =>
  rec({
    kind: "rds.instance",
    type: "AWS::RDS::DBInstance",
    api: "rds:DescribeDBInstances",
    id: `db|${name}`,
    material: {
      DBInstanceStatus: o.status ?? "available",
      StorageEncrypted: o.encrypted ?? true,
      MultiAZ: o.multiAz ?? true,
      Engine: "postgres",
    },
    untrusted: {
      "material.DBInstanceIdentifier": "STR#0501",
      ...(o.cluster === true ? { "material.DBClusterIdentifier": "STR#0502" } : {}),
    },
  });

export const bucket = (name: string, o: { status?: "Enabled" | "Suspended"; read?: boolean } = {}): EvidenceRecord =>
  rec({
    kind: "s3.bucket",
    type: "AWS::S3::Bucket",
    api: "s3:ListBuckets",
    id: `bucket|${name}`,
    material: {
      Location: REGION,
      ...(o.status === undefined ? {} : { Versioning: { Status: o.status } }),
      Reads: { versioning: o.read ?? true },
    },
    untrusted: { "material.Name": "STR#0601" },
  });

export const principal = (kind: "iam.user" | "iam.role" | "iam.group", name: string, arns: string[]): EvidenceRecord =>
  rec({
    kind,
    type: kind === "iam.user" ? "AWS::IAM::User" : kind === "iam.role" ? "AWS::IAM::Role" : "AWS::IAM::Group",
    api: "iam:GetAccountAuthorizationDetails",
    id: `${kind}|${name}`,
    region: "global",
    material: { AttachedManagedPolicies: arns.map((PolicyArn) => ({ PolicyArn })) },
  });

// The account contacts collector's record: whether the account's security contact is registered.
export const securityContact = (state: "set" | "unset"): EvidenceRecord =>
  rec({
    kind: "account.contact",
    type: "AWS::Account::AlternateContact",
    api: "account:GetAlternateContact",
    id: "SECURITY",
    region: "global",
    material: { contactType: "SECURITY", state },
  });

// The receipts of a run that read every V-100 source, the account-contacts collector's included.
export const v100Receipts = (): ReturnType<typeof healthyReceipts> => [
  ...healthyReceipts(),
  receipt("account-contacts", { region: "global" }),
  receipt("secretsmanager"),
];

export const CLOUDSHELL = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess";
export const READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess";

export const STRONG_POLICY = { MinimumPasswordLength: 16, PasswordReusePrevention: 24 };

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V100_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-100/pos/password-and-cloudshell.json",
    fixture: {
      name: "a short password policy and CloudShell access on a user, a role and a group",
      rule_id: "V-100",
      kind: "positive",
      input: baseInput({
        evidence: [
          passwordPolicy({ MinimumPasswordLength: 8, PasswordReusePrevention: 5 }),
          principal("iam.user", "u1", [CLOUDSHELL]),
          principal("iam.role", "r1", [CLOUDSHELL, READ_ONLY]),
          principal("iam.group", "g1", [CLOUDSHELL]),
        ],
        receipts: v100Receipts(),
      }),
      expect: {
        findings: 4,
        codes: ["WEAK_PASSWORD_POLICY", "CLOUDSHELL_ACCESS"],
        severities: { WEAK_PASSWORD_POLICY: "low", CLOUDSHELL_ACCESS: "low" },
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-100/pos/databases-and-buckets.json",
    fixture: {
      name: "an account with no policy, an unencrypted and a single-zone database, and two buckets that keep no versions",
      rule_id: "V-100",
      kind: "positive",
      input: baseInput({
        evidence: [
          passwordPolicy({}),
          database("a", { encrypted: false }),
          database("b", { multiAz: false }),
          bucket("x"),
          bucket("y", { status: "Suspended" }),
        ],
        receipts: v100Receipts(),
      }),
      expect: {
        findings: 5,
        codes: ["NO_PASSWORD_POLICY", "DB_NOT_ENCRYPTED", "DB_SINGLE_ZONE", "BUCKET_UNVERSIONED"],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-100/pos/no-security-contact.json",
    fixture: {
      name: "an account whose security contact read answered that none is registered",
      rule_id: "V-100",
      kind: "positive",
      input: baseInput({
        evidence: [securityContact("unset")],
        receipts: v100Receipts(),
      }),
      expect: {
        findings: 1,
        codes: ["NO_SECURITY_CONTACT"],
        severities: { NO_SECURITY_CONTACT: "low" },
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-100/pos/secrets-unrotated.json",
    fixture: {
      name: "two secrets not named as tokens, rotation off and unchanged for over a year, and a token-named one",
      rule_id: "V-100",
      kind: "positive",
      input: baseInput({
        evidence: [
          secretRecord("prod/db-password", { changedDaysAgo: 400 }),
          secretRecord("prod/signing-key", { changedDaysAgo: 800 }),
          secretRecord("prod/api-token", { tokenNamed: true, changedDaysAgo: 400 }),
          secretRecord("prod/recent", { changedDaysAgo: 30 }),
        ],
        receipts: v100Receipts(),
      }),
      expect: {
        findings: 1,
        codes: ["SECRETS_UNROTATED"],
        severities: { SECRETS_UNROTATED: "low" },
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-100/neg/hardened-estate.json",
    fixture: {
      name: "a strong policy, sound databases, a versioned bucket, a read-only role and a registered security contact",
      rule_id: "V-100",
      kind: "negative",
      input: baseInput({
        evidence: [
          passwordPolicy(STRONG_POLICY),
          database("a"),
          database("member", { multiAz: false, cluster: true }),
          database("going", { encrypted: false, status: "deleting" }),
          bucket("v", { status: "Enabled" }),
          bucket("unread", { read: false }),
          principal("iam.role", "r1", [READ_ONLY]),
          securityContact("set"),
        ],
        receipts: v100Receipts(),
      }),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-100/empty/rds-and-s3-receipts-failed.json",
    fixture: {
      name: "the iam, rds, s3 and account-contacts receipts failed",
      rule_id: "V-100",
      kind: "empty",
      input: baseInput({
        evidence: [passwordPolicy({}), database("a", { encrypted: false }), bucket("x"), securityContact("unset")],
        receipts: [
          ...healthyReceipts().filter((r) => !["iam", "rds", "s3"].includes(r.collector)),
          receipt("account-contacts", { region: "global", status: "FAILED", reason: "AccessDenied" }),
          receipt("iam", { region: "global", status: "FAILED", reason: "AccessDenied" }),
          receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
          receipt("s3", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
