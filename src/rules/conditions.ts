import { z } from "zod";

// One reading of "without Condition" for every rule (V-010 `Action:*` + `Resource:*`, V-003's `PutUserPolicy(*:*)`,
// V-004's admin owner, V-009's trust conditions, V-011a's exemptions, V-002's trail-bucket grant). A Condition entry
// is the {op, key, values} normalise/evidence.normaliseCondition leaves in material: op and key literal tokens, every
// value a keyed hash, "*", "wild:<h>" or a boolean word. It RESTRICTS the statement only when all three hold:
//   1. the operator is positive and not `…IfExists` (an absent key satisfies IfExists) and not `ForAllValues:` (an
//      absent key satisfies that too);
//   2. the key is in the restrictive vocabulary — a principal, source, MFA, resource-tag, STS/KMS or web-identity
//      key; `aws:SecureTransport`, `aws:CurrentTime`, `aws:RequestedRegion` and an unknown key narrow nothing a
//      grant's holder cares about;
//   3. no value is a wildcard, and a yes-or-no key asks for "yes": `aws:MultiFactorAuthPresent` = false admits the
//      callers it was meant to keep out.
// Anything else is VACUOUS: the statement counts as unconditioned, and the rule says so in a fact. Nothing here reads
// a value's content; a hostile operator or key is a token that fails the vocabulary, never text.

export const ConditionEntry = z.looseObject({
  op: z.string(),
  key: z.string(),
  values: z.array(z.union([z.string(), z.number(), z.boolean()])).default([]),
  // keyed(<host>) for a host-prefixed key ("<issuer>:sub"): joins the Federated entry's host_h (normaliser-owned).
  key_prefix_h: z.string().optional(),
});
export type ConditionEntry = z.infer<typeof ConditionEntry>;

const POSITIVE_OP =
  /^(ForAnyValue:)?(String(Equals|EqualsIgnoreCase|Like)|Arn(Equals|Like)|Numeric(Equals|LessThan|LessThanEquals|GreaterThan|GreaterThanEquals)|Date(Equals|LessThan|LessThanEquals|GreaterThan|GreaterThanEquals)|Bool|IpAddress|BinaryEquals)$/;

// Exact keys (lower-case), prefixes ("aws:principaltag/…") and the web-identity suffixes ("<host>:sub").
const RESTRICTIVE_KEYS: ReadonlySet<string> = new Set([
  "aws:multifactorauthpresent",
  "aws:multifactorauthage",
  "aws:principalorgid",
  "aws:principalorgpaths",
  "aws:principalarn",
  "aws:principalaccount",
  "aws:principalservicename",
  "aws:principalisawsservice",
  "aws:userid",
  "aws:username",
  "aws:sourceidentity",
  "aws:federatedprovider",
  "aws:sourceip",
  "aws:vpcsourceip",
  "aws:sourcevpc",
  "aws:sourcevpce",
  "aws:ec2instancesourcevpc",
  "aws:ec2instancesourceprivateipv4",
  "aws:sourceaccount",
  "aws:sourcearn",
  "aws:sourceorgid",
  "aws:sourceorgpaths",
  "aws:calledvia",
  "aws:calledvialast",
  "aws:viaawsservice",
  "aws:resourceaccount",
  "aws:resourceorgid",
  "aws:resourceorgpaths",
  "aws:tagkeys",
  "sts:externalid",
  "sts:rolesessionname",
  "sts:sourceidentity",
  "kms:viaservice",
  "kms:calleraccount",
  "iam:passedtoservice",
  "iam:permissionsboundary",
  "iam:policyarn",
]);
const RESTRICTIVE_PREFIXES = [
  "aws:principaltag/",
  "aws:resourcetag/",
  "aws:requesttag/",
  "kms:encryptioncontext:",
  "iam:resourcetag/",
  "ec2:resourcetag/",
];
export const WEB_IDENTITY_SUFFIXES = [":sub", ":aud", ":app_id", ":amr", ":oaud"] as const;

export function conditionKey(c: Pick<ConditionEntry, "key">): string {
  return c.key.toLowerCase();
}

// "*" survives literally; a pattern with a wildcard survives as "wild:<h>" (normalise/evidence.ts resourceEntry).
export function wildcardValue(v: string | number | boolean): boolean {
  return v === "*" || (typeof v === "string" && v.startsWith("wild:"));
}

// A host-prefixed key: "<host>[/path]:<suffix>" where the host carries a dot (OIDC issuers, Cognito, the social
// providers); "aws:…", "sts:…", "kms:EncryptionContext:…" have no dot before their first colon.
export function hostOfKey(key: string): string | undefined {
  const i = key.lastIndexOf(":");
  if (i <= 0) return undefined;
  const prefix = key.slice(0, i);
  return prefix.includes(".") ? prefix : undefined;
}

export function restrictiveKey(key: string): boolean {
  const k = key.toLowerCase();
  if (RESTRICTIVE_KEYS.has(k)) return true;
  if (RESTRICTIVE_PREFIXES.some((p) => k.startsWith(p))) return true;
  return hostOfKey(k) !== undefined && WEB_IDENTITY_SUFFIXES.some((s) => k.endsWith(s));
}

// Keys that say something about the caller only when true.
const TRUE_ONLY: ReadonlySet<string> = new Set([
  "aws:viaawsservice",
  "aws:principalisawsservice",
  "aws:multifactorauthpresent",
]);

export function positiveOperator(op: string): boolean {
  return POSITIVE_OP.test(op);
}

// Presence alone does not constrain the value of a principal or source key.
export function restrictingCondition(c: ConditionEntry): boolean {
  if (!restrictiveKey(c.key)) return false;
  if (c.values.length === 0) return false;
  if (!positiveOperator(c.op)) return false;
  if (TRUE_ONLY.has(conditionKey(c))) return c.values.every((v) => v === true || v === "true");
  return !c.values.some(wildcardValue);
}

export function parseConditions(raw: unknown): ConditionEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: ConditionEntry[] = [];
  for (const item of raw) {
    const parsed = ConditionEntry.safeParse(item);
    if (parsed.success) out.push(parsed.data);
  }
  return out;
}

export interface ConditionSummary {
  total: number;
  restricting: number;
  vacuous: number;
}

export function summariseConditions(raw: unknown): ConditionSummary {
  const entries = parseConditions(raw);
  const restricting = entries.filter(restrictingCondition).length;
  return { total: entries.length, restricting, vacuous: entries.length - restricting };
}

// The statement is restricted: at least one condition restricts it.
export function restricted(raw: unknown): boolean {
  return summariseConditions(raw).restricting > 0;
}
