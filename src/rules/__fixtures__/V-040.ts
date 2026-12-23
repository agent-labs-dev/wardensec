import type { z } from "zod";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-040.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import { h } from "./V-010.js";

// V-040 scenario builders and the fixtures/rules/V-040/* files they generate (tools/gen-rule-fixtures.ts). A parameter
// and a secret are shaped as the normaliser leaves them (collectors/aws/secrets.ts through normalise/kinds.ts): closed
// enums and booleans, the name only as an untrusted handle, dates in volatile. Nothing here names a real estate.
export const RULE_ID = "V-040";
const DAY_MS = 86_400_000;
export const daysAgo = (days: number): string => new Date(Date.parse(NOW) - days * DAY_MS).toISOString();

export interface ParameterOpts {
  type?: "String" | "StringList" | "SecureString";
  tier?: "Standard" | "Advanced";
  secretNamed?: boolean;
  tokenNamed?: boolean;
  recoveryNamed?: boolean;
  expiration?: boolean;
  // Days since the parameter last changed; undefined: the answer carried no date.
  changedDaysAgo?: number;
}

export function parameterRecord(name: string, o: ParameterOpts = {}): EvidenceRecord {
  const arn = `arn:aws:ssm:${REGION}:${ACCOUNT}:parameter/${name}`;
  const material: Record<string, JsonValue> = {
    Arn_h: h(arn),
    Type: o.type ?? "SecureString",
    Tier: o.tier ?? "Standard",
    DataType: "text",
    SecretNamed: o.secretNamed ?? o.tokenNamed ?? o.recoveryNamed ?? false,
    TokenNamed: o.tokenNamed ?? false,
    RecoveryNamed: o.recoveryNamed ?? false,
    CustomKey: false,
    HasExpiration: o.expiration ?? false,
  };
  return {
    eid: eidFor("ssm.parameter", ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "ssm.parameter",
    source: {
      api: "ssm:DescribeParameters",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: { MaxResults: 50 },
    },
    resource: { type: "AWS::SSM::Parameter", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: o.changedDaysAgo === undefined ? {} : { LastModifiedDate: daysAgo(o.changedDaysAgo) },
    untrusted: { "material.Name": "STR#4001" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface SecretOpts {
  tokenNamed?: boolean;
  rotation?: boolean;
  serviceManaged?: boolean;
  replica?: boolean;
  changedDaysAgo?: number;
}

export function secretRecord(name: string, o: SecretOpts = {}): EvidenceRecord {
  const arn = `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:${name}-AbCdEf`;
  const material: Record<string, JsonValue> = {
    Arn_h: h(arn),
    CustomKey: false,
    RotationEnabled: o.rotation ?? false,
    TokenNamed: o.tokenNamed ?? false,
    RecoveryNamed: false,
    SecretNamed: true,
    CreatedDate: daysAgo(900),
    PolicyRead: "absent",
    ...(o.serviceManaged === true ? { ServiceManaged: true } : {}),
    ...(o.replica === true ? { Replica: true } : {}),
  };
  return {
    eid: eidFor("secretsmanager.secret", ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "secretsmanager.secret",
    source: {
      api: "secretsmanager:ListSecrets",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: { MaxResults: 100 },
    },
    resource: { type: "AWS::SecretsManager::Secret", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: o.changedDaysAgo === undefined ? {} : { LastChangedDate: daysAgo(o.changedDaysAgo) },
    untrusted: { "material.Name": "STR#4002" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function v040Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({
    evidence,
    receipts: [...healthyReceipts(), receipt("ssm-parameters"), receipt("secretsmanager")],
    ...over,
  });
}

export function plaintextEstate(): EvidenceRecord[] {
  return [
    parameterRecord("wallet-seed", { type: "String", recoveryNamed: true, changedDaysAgo: 30 }),
    parameterRecord("db-password", { type: "StringList", secretNamed: true, changedDaysAgo: 10 }),
  ];
}

export function staleEstate(): EvidenceRecord[] {
  return [
    parameterRecord("deploy-token", { tokenNamed: true, changedDaysAgo: 500 }),
    secretRecord("partner-api-token", { tokenNamed: true, changedDaysAgo: 800 }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V040_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-040/pos/plaintext-recovery-and-secret-parameters.json",
    fixture: {
      name: "a recovery phrase and a password held as plain-text parameters",
      rule_id: RULE_ID,
      kind: "positive",
      input: v040Input(plaintextEstate()),
      expect: {
        findings: 2,
        severities: { "check=plaintext_recovery": "critical", "check=plaintext_secret": "high" },
        titles: [TITLES.PLAINTEXT_RECOVERY, TITLES.PLAINTEXT_SECRET],
        facts: [
          { check: "plaintext_recovery", type: "String" },
          { check: "plaintext_secret", type: "StringList" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-040/pos/stale-token-parameter-and-secret.json",
    fixture: {
      name: "an application token with no expiry and a token secret never rotated, both unchanged for over a year",
      rule_id: RULE_ID,
      kind: "positive",
      input: v040Input(staleEstate()),
      expect: {
        findings: 2,
        severities: { "check=token_no_expiry": "high", "check=secret_token_unrotated": "high" },
        titles: [TITLES.TOKEN_NO_EXPIRY, TITLES.SECRET_TOKEN_UNROTATED],
        facts: [
          { check: "token_no_expiry", age_days: 500 },
          { check: "secret_token_unrotated", age_days: 800 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-040/neg/secure-rotated-recent-and-managed.json",
    fixture: {
      name: "encrypted, expiring, recent, rotated, service-managed and replica stores, and a plain parameter named nothing",
      rule_id: RULE_ID,
      kind: "negative",
      input: v040Input([
        parameterRecord("seed-phrase-vault", { type: "SecureString", recoveryNamed: true, changedDaysAgo: 900 }),
        parameterRecord("log-level", { type: "String", changedDaysAgo: 900 }),
        parameterRecord("expiring-token", {
          tokenNamed: true,
          tier: "Advanced",
          expiration: true,
          changedDaysAgo: 900,
        }),
        parameterRecord("recent-token", { tokenNamed: true, changedDaysAgo: 20 }),
        parameterRecord("undated-token", { tokenNamed: true }),
        secretRecord("rotated-token", { tokenNamed: true, rotation: true, changedDaysAgo: 900 }),
        secretRecord("rds-managed", { tokenNamed: true, serviceManaged: true, changedDaysAgo: 900 }),
        secretRecord("replica-token", { tokenNamed: true, replica: true, changedDaysAgo: 900 }),
        secretRecord("recent-secret-token", { tokenNamed: true, changedDaysAgo: 100 }),
        secretRecord("not-a-token", { changedDaysAgo: 900 }),
      ]),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-040/empty/secret-stores-receipts-failed.json",
    fixture: {
      name: "both receipts FAILED: the rule is UNOBSERVED, never clean, even with offending records in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...plaintextEstate(), ...staleEstate()],
        receipts: [
          ...healthyReceipts(),
          receipt("ssm-parameters", { status: "FAILED", reason: "AccessDenied" }),
          receipt("secretsmanager", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
