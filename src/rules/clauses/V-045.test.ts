import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildMatchSet } from "../../embers/match.js";
import { emberHash, reconcileEmbers } from "../../embers/registry.js";
import { EMBER_TYPE_LABELS } from "../../model/config.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, RUN_ID } from "../__fixtures__/estate.js";
import { CHECKS, TITLES, V045 } from "../core/V-045.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { clauseHash, EMBER_TITLES, type EmberClauseSet, emberClause, ORDER_ELIGIBLE_CHECKS } from "./V-045.js";

// V-045's order clause (defend clause table): what the verifier re-proves from the AWS-delivered record alone. Pure
// (node:crypto only), the registry's hash, never_used required, and held equal to the rule over a corpus of raw
// CloudTrail records: the clause holds for a record exactly when the rule emits an order-eligible check for it, and
// names one of those checks.

const SALT = "c3".repeat(32);
const KEY = "AKIACLAUSEEMBER00045";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/legacy-admin`;
const SECRET = `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/root-Ab12Cd`;
const KMS_ID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const KMS = `arn:aws:kms:us-east-1:${ACCOUNT}:key/${KMS_ID}`;
const SET = [
  { kind: "access_key", id: KEY },
  { kind: "role", id: ROLE },
  { kind: "secret", id: SECRET },
  { kind: "kms_key", id: KMS },
] as const;
const REGISTRY = {
  salt: SALT,
  embers: SET.map((e) => ({ kind: e.kind, h: emberHash(SALT, e.kind, e.id), type_label: EMBER_TYPE_LABELS[e.kind] })),
  count: SET.length,
};
const ALL_NEVER_USED: EmberClauseSet = {
  salt: SALT,
  embers: REGISTRY.embers,
  never_used: new Set(REGISTRY.embers.map((e) => e.h)),
};

let seq = 0x45c0;
function raw(
  source: string,
  name: string,
  params: Record<string, unknown> | null,
  identity: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  seq += 1;
  return {
    eventVersion: "1.08",
    eventID: `${seq.toString(16).padStart(8, "0")}-1234-4abc-8def-0123456789ab`,
    eventTime: "2026-09-08T05:10:00Z",
    eventName: name,
    eventSource: source,
    awsRegion: "us-east-1",
    readOnly: true,
    sourceIPAddress: "203.0.113.9",
    userAgent: "aws-cli/2.15.0",
    recipientAccountId: ACCOUNT,
    userIdentity: identity,
    requestParameters: params,
    responseElements: null,
    ...extra,
  };
}

const WITH_KEY = {
  type: "IAMUser",
  principalId: "AIDACLAUSE0000000045",
  arn: `arn:aws:iam::${ACCOUNT}:user/svc`,
  accountId: ACCOUNT,
  accessKeyId: KEY,
};
const OUTSIDER = {
  type: "AssumedRole",
  principalId: "AROAOUT0000000000045:x",
  arn: "arn:aws:sts::999999999999:assumed-role/x/y",
  accountId: "999999999999",
  accessKeyId: "ASIAOUT0000000000045",
};

// A long-term key that is not an ember: the most common way an AssumeRole or a KMS call is made.
const PLAIN_KEY = {
  type: "IAMUser",
  principalId: "AIDAPLAIN000000000045",
  arn: `arn:aws:iam::${ACCOUNT}:user/ops`,
  accountId: ACCOUNT,
  accessKeyId: "AKIAPLAINKEY00000045",
};

const PLAIN_ROWS: Record<string, unknown>[] = [
  raw("sts.amazonaws.com", "AssumeRole", { roleArn: ROLE, roleSessionName: "s" }, PLAIN_KEY),
  raw("kms.amazonaws.com", "Decrypt", { keyId: KMS }, PLAIN_KEY),
  raw("s3.amazonaws.com", "ListBuckets", null, PLAIN_KEY),
];

const BASE_CORPUS: Record<string, unknown>[] = [
  raw("s3.amazonaws.com", "ListBuckets", null, WITH_KEY),
  raw("sts.amazonaws.com", "GetCallerIdentity", null, WITH_KEY, { errorCode: "AccessDenied" }),
  raw("sts.amazonaws.com", "AssumeRole", { roleArn: ROLE, roleSessionName: "s" }, OUTSIDER),
  raw("sts.amazonaws.com", "AssumeRole", { roleArn: ROLE, roleSessionName: "s" }, WITH_KEY),
  raw("kms.amazonaws.com", "Decrypt", { keyId: KMS }, OUTSIDER),
  raw("kms.amazonaws.com", "GenerateDataKey", { keyId: KMS_ID }, OUTSIDER),
  raw("kms.amazonaws.com", "Decrypt", { keyId: "alias/legacy" }, OUTSIDER),
  raw("kms.amazonaws.com", "DescribeKey", { keyId: KMS }, OUTSIDER),
  raw("secretsmanager.amazonaws.com", "GetSecretValue", { secretId: SECRET }, OUTSIDER),
  raw("iam.amazonaws.com", "GetRole", { roleName: "legacy-admin" }, OUTSIDER),
  raw("iam.amazonaws.com", "DeleteAccessKey", { accessKeyId: KEY }, OUTSIDER, { readOnly: false }),
  raw(
    "sts.amazonaws.com",
    "AssumeRole",
    { roleArn: `arn:aws:iam::${ACCOUNT}:role/other`, roleSessionName: "s" },
    OUTSIDER,
  ),
  raw("s3.amazonaws.com", "ListBuckets", null, OUTSIDER),
];
const CORPUS: Record<string, unknown>[] = [...BASE_CORPUS, ...PLAIN_ROWS];

const keyed = keyedHasher();
function ruleChecks(record: Record<string, unknown>): string[] {
  const r = reconcileEmbers(REGISTRY, SET);
  const n = normaliseCloudTrailRecord(record, {
    keyed,
    handles: new HandleTable({ rng: seededRng(45) }),
    ipClass: new IpClassifier([]),
    orgAccounts: new Set([ACCOUNT]),
    embers: buildMatchSet(SALT, r.watch, SET),
  });
  if (!n.ok) throw new Error(`${n.reason}: ${n.detail}`);
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      baseInput({
        run: { run_id: RUN_ID, hub_account: ACCOUNT },
        events: [n.record],
        embers: { key_coverage: [], state: [] },
      }),
    ),
  );
  const out = runEngine([V045], ctx, "detect");
  expect(out.errors).toEqual([]);
  return out.findings.map((f) => String(f.facts.check));
}

describe("V-045 clause", () => {
  it("imports nothing but node:crypto, so the verifier can carry it", () => {
    const src = readFileSync(new URL("./V-045.ts", import.meta.url), "utf8");
    const imports = [...src.matchAll(/^import[^"]*"([^"]+)";$/gm)].map((m) => m[1]);
    expect(imports).toEqual(["node:crypto"]);
  });

  it("hashes exactly as the registry does", () => {
    for (const e of SET) expect(clauseHash(SALT, e.kind, e.id)).toBe(emberHash(SALT, e.kind, e.id));
    expect(clauseHash(SALT, "role", "xé")).toBe(emberHash(SALT, "role", "xé"));
  });

  it("the rule's titles are the clause's, and the eligible checks are declared checks of the rule", () => {
    expect(TITLES).toBe(EMBER_TITLES);
    const declared = new Set(CHECKS.map((c) => c.id));
    for (const c of ORDER_ELIGIBLE_CHECKS) expect(declared.has(c)).toBe(true);
  });

  it("holds for a decoy key's use, a decoy role's assumption and a decoy KMS key's use, by id or ARN", () => {
    const verdicts = CORPUS.slice(0, 6).map((r) => emberClause(r, ALL_NEVER_USED));
    expect(verdicts.map((v) => (v.holds ? v.check : v.why))).toEqual([
      "EMBER_KEY_USED",
      "EMBER_KEY_USED",
      "EMBER_ROLE_ASSUMED",
      "EMBER_KEY_USED",
      "EMBER_KMS_USED",
      "EMBER_KMS_USED",
    ]);
  });

  it("holds for an ember role assumed, or an ember KMS key used, with an ordinary long-term key", () => {
    expect(PLAIN_ROWS.map((r) => emberClause(r, ALL_NEVER_USED)).map((v) => (v.holds ? v.check : v.why))).toEqual([
      "EMBER_ROLE_ASSUMED",
      "EMBER_KMS_USED",
      "no_ember",
    ]);
  });

  it("never holds for a hash whose registration says it was used before", () => {
    const set: EmberClauseSet = { ...ALL_NEVER_USED, never_used: new Set() };
    expect(emberClause(CORPUS[0], set)).toEqual({ holds: false, why: "used_before" });
  });

  it("never holds for a read, a lookup, a change, an alias, another role, or anything malformed", () => {
    for (const r of BASE_CORPUS.slice(6)) expect(emberClause(r, ALL_NEVER_USED).holds).toBe(false);
    for (const bad of [null, [], "x", 7, {}, { userIdentity: { accessKeyId: 5 } }]) {
      expect(emberClause(bad, ALL_NEVER_USED).holds).toBe(false);
    }
    expect(emberClause(CORPUS[0], { ...ALL_NEVER_USED, salt: "nope" })).toEqual({ holds: false, why: "malformed" });
  });

  it("agrees with the rule over the corpus: holds exactly when the rule emits an eligible check, and names one", () => {
    for (const record of CORPUS) {
      const eligible = ruleChecks(record).filter((c) => (ORDER_ELIGIBLE_CHECKS as readonly string[]).includes(c));
      const v = emberClause(record, ALL_NEVER_USED);
      expect(v.holds, String(record.eventName)).toBe(eligible.length > 0);
      if (v.holds) expect(eligible).toContain(v.check);
    }
  });
});
