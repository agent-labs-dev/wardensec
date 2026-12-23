import type { z } from "zod";
import type { EvidenceKind, EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-011.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";
import { h } from "./V-010.js";

// V-011 scenario builders and the fixtures/rules/V-011/* files they generate (tools/gen-rule-fixtures.ts). A resource
// is shaped as the normaliser leaves it (normalise/kinds.ts, the five kinds, secret, and the bucket and key the s3 and
// kms collectors read): its policy a normalised document, principals with a literal account, condition values keyed.
// Nothing here names a real estate.
export const RULE_ID = "V-011";
export const THIRD_ACCOUNT = "333344445555";

export interface ServiceShape {
  kind: EvidenceKind;
  collector: "lambda" | "sqs" | "sns" | "ecr" | "backup" | "secretsmanager" | "kms" | "s3";
  type: string;
  arn: (name: string) => string;
  read: string;
}

export const SHAPES = {
  lambda: {
    kind: "lambda.function",
    collector: "lambda",
    type: "AWS::Lambda::Function",
    arn: (n) => `arn:aws:lambda:${REGION}:${ACCOUNT}:function:${n}`,
    read: "lambda:GetPolicy",
  },
  sqs: {
    kind: "sqs.queue",
    collector: "sqs",
    type: "AWS::SQS::Queue",
    arn: (n) => `arn:aws:sqs:${REGION}:${ACCOUNT}:${n}`,
    read: "sqs:GetQueueAttributes",
  },
  sns: {
    kind: "sns.topic",
    collector: "sns",
    type: "AWS::SNS::Topic",
    arn: (n) => `arn:aws:sns:${REGION}:${ACCOUNT}:${n}`,
    read: "sns:GetTopicAttributes",
  },
  ecr: {
    kind: "ecr.repository",
    collector: "ecr",
    type: "AWS::ECR::Repository",
    arn: (n) => `arn:aws:ecr:${REGION}:${ACCOUNT}:repository/${n}`,
    read: "ecr:GetRepositoryPolicy",
  },
  backup: {
    kind: "backup.vault",
    collector: "backup",
    type: "AWS::Backup::BackupVault",
    arn: (n) => `arn:aws:backup:${REGION}:${ACCOUNT}:backup-vault:${n}`,
    read: "backup:GetBackupVaultAccessPolicy",
  },
  secret: {
    kind: "secretsmanager.secret",
    collector: "secretsmanager",
    type: "AWS::SecretsManager::Secret",
    arn: (n) => `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:${n}-AbCdEf`,
    read: "secretsmanager:GetResourcePolicy",
  },
  key: {
    kind: "kms.key",
    collector: "kms",
    type: "AWS::KMS::Key",
    arn: (n) => `arn:aws:kms:${REGION}:${ACCOUNT}:key/${n}`,
    read: "kms:GetKeyPolicy",
  },
  bucket: {
    kind: "s3.bucket",
    collector: "s3",
    type: "AWS::S3::Bucket",
    arn: (n) => `arn:aws:s3:::${n}`,
    read: "s3:GetBucketPolicy",
  },
} as const satisfies Record<string, ServiceShape>;
export type ShapeName = keyof typeof SHAPES;

export type Cond = { op: string; key: string; values: JsonValue[] };
export interface StatementOpts {
  effect?: "Allow" | "Deny";
  actions?: string[];
  // undefined: everyone ({ Any: true }); accounts name a literal-account principal each.
  accounts?: string[];
  notPrincipal?: boolean;
  conditions?: Cond[];
}

// One statement as normalisePolicyDocument emits it.
export function statement(o: StatementOpts = {}): Record<string, JsonValue> {
  const principal: Record<string, JsonValue> =
    o.accounts === undefined
      ? { Any: true }
      : {
          AWS: o.accounts.map((a) => ({ h: h(`arn:aws:iam::${a}:root`), account: a, kind: "root" })),
        };
  return {
    Effect: o.effect ?? "Allow",
    Action: [...(o.actions ?? ["*"])].sort(),
    Resource: ["*"],
    ...(o.notPrincipal === true ? { NotPrincipal: principal } : { Principal: principal }),
    ...(o.conditions !== undefined ? { Condition: o.conditions } : {}),
  };
}

export const ORG_ID: Cond = { op: "StringEquals", key: "aws:PrincipalOrgID", values: [h("o-exampleorg1")] };
export const NOT_ORG: Cond = { op: "StringNotEqualsIfExists", key: "aws:PrincipalOrgID", values: [h("o-exampleorg1")] };

export function resource(
  shape: ShapeName,
  name: string,
  statements: Record<string, JsonValue>[] | "absent" | "unread",
): EvidenceRecord {
  const s = SHAPES[shape];
  const arn = s.arn(name);
  const material: Record<string, JsonValue> = { Arn: arn };
  const withRead = shape !== "key" && shape !== "bucket";
  if (statements === "absent") {
    if (withRead) material.PolicyRead = "absent";
  } else if (statements !== "unread") {
    material.Policy = { Version: "2012-10-17", Statement: statements };
    if (withRead) material.PolicyRead = "present";
  }
  return {
    eid: eidFor(s.kind, ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: s.kind,
    source: {
      api: s.read,
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: {},
    },
    resource: { type: s.type, stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.Name": "STR#3301" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function v011Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({
    evidence,
    receipts: [
      ...healthyReceipts(),
      receipt("lambda"),
      receipt("sqs"),
      receipt("sns"),
      receipt("ecr"),
      receipt("backup"),
      receipt("secretsmanager"),
    ],
    ...over,
  });
}

const SEND = ["sqs:SendMessage"];
const PULL = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"];

export function exposedEstate(): EvidenceRecord[] {
  return [
    resource("sqs", "intake", [statement({ actions: SEND })]),
    resource("lambda", "export", [statement({ accounts: [OTHER_ACCOUNT], actions: ["lambda:InvokeFunction"] })]),
    resource("ecr", "base-images", [statement({ actions: PULL })]),
  ];
}

export function crossAccountEstate(): EvidenceRecord[] {
  return [
    resource("bucket", "exports", [statement({ accounts: [OTHER_ACCOUNT], actions: ["s3:GetObject"] })]),
    // Open to anyone is V-007's finding, not this rule's.
    resource("key", "signing", [statement({ actions: ["kms:Decrypt"] })]),
    resource("key", "shared", [statement({ accounts: [THIRD_ACCOUNT], actions: ["kms:Decrypt"] })]),
    resource("secret", "db", [statement({ accounts: [OTHER_ACCOUNT], actions: ["secretsmanager:GetSecretValue"] })]),
    resource("backup", "vault", [statement({ accounts: [OTHER_ACCOUNT], actions: ["backup:CopyIntoBackupVault"] })]),
  ];
}

export function scopedEstate(): EvidenceRecord[] {
  return [
    // Anyone, but only inside the organization.
    resource("sqs", "org-only", [statement({ actions: SEND, conditions: [ORG_ID] })]),
    // The data-perimeter idiom: an Allow to everyone, and a Deny to everyone outside the organization.
    resource("sns", "perimeter", [
      statement({ actions: ["sns:Publish"] }),
      statement({ effect: "Deny", actions: ["sns:*"], conditions: [NOT_ORG] }),
    ]),
    // An account of the estate, and an outside account held to the organization.
    resource("lambda", "internal", [statement({ accounts: [ACCOUNT], actions: ["lambda:InvokeFunction"] })]),
    resource("lambda", "scoped", [
      statement({ accounts: [OTHER_ACCOUNT], actions: ["lambda:InvokeFunction"], conditions: [ORG_ID] }),
    ]),
    resource("ecr", "no-policy", "absent"),
    resource("backup", "unread", "unread"),
    // Reads of a bucket owned by V-015, and an Allow that is not one.
    resource("bucket", "site", [statement({ actions: ["s3:GetObject"] })]),
    resource("secret", "denied", [
      statement({ effect: "Deny", accounts: [OTHER_ACCOUNT], actions: ["secretsmanager:*"] }),
    ]),
  ];
}

// Denies that look like the perimeter and refuse less: each queue stays open to the outside account.
export function bypassEstate(): EvidenceRecord[] {
  const allow = statement({ accounts: [OTHER_ACCOUNT], actions: ["sqs:*"] });
  const deny = statement({ effect: "Deny", actions: ["sqs:*"], conditions: [NOT_ORG] });
  const region: Cond = { op: "StringEquals", key: "aws:RequestedRegion", values: [h("none")] };
  return [
    // A NotPrincipal Deny spares the account it names.
    resource("sqs", "spared", [
      allow,
      {
        ...statement({
          effect: "Deny",
          actions: ["sqs:*"],
          conditions: [NOT_ORG],
          notPrincipal: true,
          accounts: [OTHER_ACCOUNT],
        }),
      },
    ]),
    // A second condition narrows the Deny to requests nobody makes.
    resource("sqs", "narrowed", [allow, { ...deny, Condition: [NOT_ORG, region] }]),
    // The Deny names another queue.
    resource("sqs", "elsewhere", [allow, { ...deny, Resource: [h(SHAPES.sqs.arn("other"))] }]),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V011_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-011/pos/public-queue-and-external-function.json",
    fixture: {
      name: "a queue anyone can send to, a function another account can invoke, and a repository anyone can pull from",
      rule_id: RULE_ID,
      kind: "positive",
      input: v011Input(exposedEstate()),
      expect: {
        findings: 3,
        severities: { "check=sqs_policy": "critical", "check=lambda_policy": "high", "check=ecr_policy": "critical" },
        titles: [TITLES.sqs_policy, TITLES.lambda_policy, TITLES.ecr_policy],
        facts: [
          { check: "sqs_policy", shape: "public", write: true },
          { check: "lambda_policy", shape: "external", external_accounts: 1 },
          { check: "ecr_policy", shape: "public", write: false },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-011/pos/external-bucket-key-and-secret.json",
    fixture: {
      name: "a bucket, a key, a secret and a backup vault that name an account outside the organization",
      rule_id: RULE_ID,
      kind: "positive",
      input: v011Input(crossAccountEstate()),
      expect: {
        findings: 4,
        severities: { "*": "high" },
        titles: [TITLES.bucket_policy, TITLES.key_policy, TITLES.secret_policy, TITLES.backup_policy],
        facts: [
          { check: "bucket_policy", shape: "external" },
          { check: "key_policy", shape: "external", external_accounts: 1 },
          { check: "secret_policy", shape: "external" },
          { check: "backup_policy", shape: "external" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-011/neg/scoped-in-org-and-perimeter.json",
    fixture: {
      name: "grants held to the organization, a perimeter Deny, an account of the environment, no policy, an unread policy and a Deny",
      rule_id: RULE_ID,
      kind: "negative",
      input: v011Input(scopedEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-011/empty/queue-receipt-failed.json",
    fixture: {
      name: "the SQS receipt FAILED: the queue check is UNOBSERVED, never clean, with an open queue in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: exposedEstate(),
        receipts: [...healthyReceipts(), receipt("sqs", { status: "FAILED", reason: "AccessDenied" })],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-011/pos/perimeter-deny-bypasses.json",
    fixture: {
      name: "queues open to an outside account behind Denies that spare it, narrow themselves or name another queue",
      rule_id: RULE_ID,
      kind: "positive",
      input: v011Input(bypassEstate()),
      expect: {
        findings: 3,
        severities: { "*": "high" },
        titles: [TITLES.sqs_policy, TITLES.sqs_policy, TITLES.sqs_policy],
        facts: [
          { check: "sqs_policy", shape: "external", external_accounts: 1 },
          { check: "sqs_policy", shape: "external", external_accounts: 1 },
          { check: "sqs_policy", shape: "external", external_accounts: 1 },
        ],
      },
    },
  },
];
