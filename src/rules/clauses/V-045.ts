// V-045's order clause (defend 3.x clause table): the part of "Decoy touched" a standing order may fire on, re-provable
// from the AWS-delivered record alone.

import { createHash } from "node:crypto";

export const V045_RULE_ID = "V-045";

export const EMBER_CHECKS = {
  key_used: "EMBER_KEY_USED",
  role_assumed: "EMBER_ROLE_ASSUMED",
  parameter_read: "EMBER_PARAMETER_READ",
  secret_read: "EMBER_SECRET_READ",
  kms_used: "EMBER_KMS_USED",
  inspected: "EMBER_INSPECTED",
  last_used: "EMBER_LAST_USED_CHANGED",
  altered: "EMBER_ALTERED",
  state: "EMBER_STATE",
} as const;
export type EmberCheck = (typeof EMBER_CHECKS)[keyof typeof EMBER_CHECKS];

export const EMBER_TITLES: Readonly<Record<EmberCheck, string>> = {
  EMBER_KEY_USED: "Decoy access key used",
  EMBER_ROLE_ASSUMED: "Decoy role assumed",
  EMBER_PARAMETER_READ: "Decoy parameter read",
  EMBER_SECRET_READ: "Decoy secret read",
  EMBER_KMS_USED: "Decoy KMS key used",
  EMBER_INSPECTED: "Decoy looked up by name",
  EMBER_LAST_USED_CHANGED: "Decoy shows a use the trail did not",
  EMBER_ALTERED: "Decoy changed or removed",
  EMBER_STATE: "Decoy no longer as registered",
};

/** The checks a standing order may name, and the only binders it may use with them. */
export const ORDER_ELIGIBLE_CHECKS: readonly EmberCheck[] = Object.freeze([
  "EMBER_KEY_USED",
  "EMBER_ROLE_ASSUMED",
  "EMBER_KMS_USED",
]);
export const ORDER_BINDERS = Object.freeze(["caller.access_key", "caller.user", "caller.role"] as const);

/** The kms calls that use a key (the `sign` family, src/model/event.ts). */
export const KMS_USE_NAMES: ReadonlySet<string> = new Set([
  "Sign",
  "GetPublicKey",
  "Decrypt",
  "GenerateDataKey",
  "GenerateDataKeyWithoutPlaintext",
  "Encrypt",
]);

type Kind = "access_key" | "role" | "kms_key";

export interface EmberClauseSet {
  /** The signed registry's salt: 32 bytes of lower-case hex. */
  readonly salt: string;
  /** The active `assets.embers` set: `kind` and hash. */
  readonly embers: readonly { readonly kind: string; readonly h: string }[];
  /** Hashes whose signed registration statement says `never_used: true`. */
  readonly never_used: ReadonlySet<string>;
}

export type EmberClauseVerdict =
  | { readonly holds: true; readonly check: EmberCheck; readonly kind: Kind; readonly h: string }
  | { readonly holds: false; readonly why: "malformed" | "no_ember" | "used_before" };

const SALT = /^[0-9a-f]{64}$/;
const LONG_TERM_KEY = /^AKIA[A-Z0-9]{16}$/;
const ROLE_ARN = /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:role\/[\x21-\x7e]{1,600}$/;
const KMS_KEY_ARN = /^arn:aws(?:-[a-z]+)*:kms:[a-z0-9-]{1,32}:[0-9]{12}:key\/(?:mrk-)?[0-9a-f-]{32,36}$/;
const KMS_KEY_ID = /^(?:mrk-)?[0-9a-f-]{32,36}$/;
const REGION = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const ACCOUNT = /^[0-9]{12}$/;

/** The registry's hash, `sha256(salt ‖ kind ‖ NUL ‖ id)`; equal to src/embers/registry.ts emberHash. */
export function clauseHash(saltHex: string, kind: string, id: string): string {
  return createHash("sha256")
    .update(Buffer.from(saltHex, "hex"))
    .update(`${kind}\0`, "utf8")
    .update(id, "utf8")
    .digest("hex");
}

function own(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null || Array.isArray(o)) return undefined;
  return Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
}

function str(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 && v.length <= 2048 ? v : null;
}

function partitionOf(region: string): string {
  if (region.startsWith("cn-")) return "aws-cn";
  if (region.startsWith("us-gov-")) return "aws-us-gov";
  return "aws";
}

type Candidate = { check: EmberCheck; kind: Kind; id: string };

// What the record says was used, in the registry's canonical form, every one of them in a fixed order: the key that
// signed the call first, since a call made with a decoy key is that key's use whatever it asked for, then what the call
// used.
function candidates(raw: unknown): Candidate[] {
  const out: Candidate[] = [];
  const key = str(own(own(raw, "userIdentity"), "accessKeyId"));
  if (key !== null && LONG_TERM_KEY.test(key)) out.push({ check: "EMBER_KEY_USED", kind: "access_key", id: key });
  const used = usedBy(raw);
  if (used !== null) out.push(used);
  return out;
}

function usedBy(raw: unknown): Candidate | null {
  const source = own(raw, "eventSource");
  const name = own(raw, "eventName");
  const params = own(raw, "requestParameters");
  if (source === "sts.amazonaws.com" && name === "AssumeRole") {
    const arn = str(own(params, "roleArn"));
    if (arn !== null && ROLE_ARN.test(arn)) return { check: "EMBER_ROLE_ASSUMED", kind: "role", id: arn };
    return null;
  }
  if (source === "kms.amazonaws.com" && typeof name === "string" && KMS_USE_NAMES.has(name)) {
    const keyId = str(own(params, "keyId"));
    if (keyId === null) return null;
    if (KMS_KEY_ARN.test(keyId)) return { check: "EMBER_KMS_USED", kind: "kms_key", id: keyId };
    const region = str(own(raw, "awsRegion"));
    const account = str(own(raw, "recipientAccountId"));
    if (
      !KMS_KEY_ID.test(keyId) ||
      region === null ||
      !REGION.test(region) ||
      account === null ||
      !ACCOUNT.test(account)
    )
      return null;
    return {
      check: "EMBER_KMS_USED",
      kind: "kms_key",
      id: `arn:${partitionOf(region)}:kms:${region}:${account}:key/${keyId}`,
    };
  }
  return null;
}

/**
 * Whether this AWS-delivered record re-proves an order-eligible V-045 check against the signed set. Never throws on any
 * record; a malformed salt holds nothing.
 */
export function emberClause(raw: unknown, set: EmberClauseSet): EmberClauseVerdict {
  if (!SALT.test(set.salt) || typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { holds: false, why: "malformed" };
  }
  let usedBefore = false;
  for (const c of candidates(raw)) {
    const h = clauseHash(set.salt, c.kind, c.id);
    if (!set.embers.some((e) => e.kind === c.kind && e.h === h)) continue;
    if (!set.never_used.has(h)) {
      usedBefore = true;
      continue;
    }
    return { holds: true, check: c.check, kind: c.kind, h };
  }
  return { holds: false, why: usedBefore ? "used_before" : "no_ember" };
}
