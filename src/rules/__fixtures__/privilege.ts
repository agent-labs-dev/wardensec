// Privilege-tier builders (src/rules/iam/privilege.test.ts; rules that rank by the tier reuse them): kms.key records
// shaped as normalise/kinds.ts emits DescribeKey merged with its key policy, and key-policy statements as
// normalisePolicyDocument leaves them (AWS principals {h, account, kind}, Resource "*"). Hashes use V-010's stand-in
// `h`, so a role or user built by V-010's builders joins a key-policy principal by Arn_h. Nothing here names a real
// estate.
import type { EvidenceRecord } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { ACCOUNT, ahashOf, NOW, nextHandle, REGION, RUN_ID } from "./estate.js";
import { type ConditionEntry, CREATED, doc, h, statement, type Tree } from "./V-010.js";

export const SECP256K1 = "ECC_SECG_P256K1";

export function keyArn(keyId: string, account = ACCOUNT, region = REGION): string {
  return `arn:aws:kms:${region}:${account}:key/${keyId}`;
}

// An AWS principal entry as normalise/evidence.principalEntry emits it.
export function principalRef(arn: string): Tree {
  const account = /(?:^|:)([0-9]{12})(?::|$)/.exec(arn)?.[1] ?? null;
  const kind = /:root$/.test(arn)
    ? "root"
    : arn.includes(":role/")
      ? "role"
      : arn.includes(":user/")
        ? "user"
        : "other";
  return { h: h(arn), account, kind };
}

// The default key policy's statement: the account root holds kms:*, so IAM decides for that account.
export function rootStatement(account = ACCOUNT): Tree {
  return statement(["kms:*"], { principal: { AWS: [principalRef(`arn:aws:iam::${account}:root`)] } });
}

// A key-policy statement granting `actions` to the named principals.
export function keyPolicyGrant(actions: string[], principals: string[], condition?: ConditionEntry[]): Tree {
  return statement(actions, {
    principal: { AWS: principals.map(principalRef) },
    ...(condition !== undefined ? { condition } : {}),
  });
}

export interface SigningKeyOpts {
  account?: string;
  region?: string;
  usage?: string;
  spec?: string;
  // The normalised key policy; null = GetKeyPolicy was refused, so no Policy material. Default: the root statement.
  policy?: Tree | null;
}

export function signingKeyRecord(keyId: string, opts: SigningKeyOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const usage = opts.usage ?? "SIGN_VERIFY";
  const material: Tree = {
    Arn_h: h(keyArn(keyId, account, region)),
    KeyUsage: usage,
    KeySpec: opts.spec ?? SECP256K1,
    KeyState: "Enabled",
    Enabled: true,
    KeyManager: "CUSTOMER",
    Origin: "AWS_KMS",
    MultiRegion: false,
    CreationDate: CREATED,
    AWSAccountId: account,
  };
  const policy = opts.policy === undefined ? doc(rootStatement(account)) : opts.policy;
  if (policy !== null) material.Policy = policy;
  return {
    eid: eidFor("kms.key", account, region, keyId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${keyId}|{}`),
    kind: "kms.key",
    source: {
      api: "kms:DescribeKey",
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|kms.key|${account}|${region}|${keyId}`),
      request: {},
    },
    resource: { type: "AWS::KMS::Key", stable_id_h: h(`${account}|${region}|${keyId}`), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: usage === "SIGN_VERIFY" ? "signing_key" : "none",
    collector_run_id: RUN_ID,
  };
}
