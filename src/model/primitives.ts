import { createHash } from "node:crypto";
import { z } from "zod";

// Formats shared by every schema. Keyed hash = HMAC-SHA256(fingerprint_hmac_key, value)[0:32]: stable across runs,
// non-reversible, never rendered.
export const Sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, "expected 64 lowercase hex characters (sha256)");
export type Sha256Hex = z.infer<typeof Sha256Hex>;

export const KeyedHash = z.string().regex(/^[0-9a-f]{32}$/, "expected 32 lowercase hex characters (keyed hash)");
export type KeyedHash = z.infer<typeof KeyedHash>;

// sha256(fingerprint_hmac_key)[0:16]; identifies which key produced a keyed hash.
export const FingerprintKeyId = z.string().regex(/^[0-9a-f]{16}$/, "expected 16 lowercase hex characters");
export type FingerprintKeyId = z.infer<typeof FingerprintKeyId>;

export const GitSha = z.string().regex(/^[0-9a-f]{7,40}$/, "expected a git sha");
export type GitSha = z.infer<typeof GitSha>;

export const ImageDigest = z.string().regex(/^sha256:[0-9a-f]{64}$/, "expected sha256:<64 hex>");
export type ImageDigest = z.infer<typeof ImageDigest>;

export const AccountId = z.string().regex(/^[0-9]{12}$/, "expected a 12-digit account id");
export type AccountId = z.infer<typeof AccountId>;

export const Region = z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/, "expected an AWS region");
export type Region = z.infer<typeof Region>;

// Partition `aws`: IAM/STS/global events are read here and nowhere else (I4).
export const GLOBAL_REGION = "us-east-1";

export const RegionOrGlobal = z.union([Region, z.literal("global")]);
export type RegionOrGlobal = z.infer<typeof RegionOrGlobal>;

export const ClusterName = z.string().regex(/^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/, "expected an EKS cluster name");
export type ClusterName = z.infer<typeof ClusterName>;

export const InstanceId = z.string().regex(/^[a-z0-9-]{1,32}$/, "expected ^[a-z0-9-]{1,32}$");
export type InstanceId = z.infer<typeof InstanceId>;

// One ULID per run; also the RoleSessionName/SourceIdentity suffix and the ledger stream name.
export const RunId = z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/, "expected a ULID");
export type RunId = z.infer<typeof RunId>;

export const IsoDateTime = z.iso.datetime({ message: "expected an ISO 8601 UTC timestamp" });
export type IsoDateTime = z.infer<typeof IsoDateTime>;

export const IsoDate = z.iso.date({ message: "expected YYYY-MM-DD" });
export type IsoDate = z.infer<typeof IsoDate>;

export const TimeBucket = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}$/, "expected YYYY-MM-DDTHH");
export type TimeBucket = z.infer<typeof TimeBucket>;

// Identifiers. eid/finding_id are base58 prefixes of sha256 digests; tid is the CloudTrail eventID.
const BASE58 = "[1-9A-HJ-NP-Za-km-z]";
export const Eid = z.string().regex(new RegExp(`^e/${BASE58}{12}$`), "expected e/<12 base58>");
export type Eid = z.infer<typeof Eid>;

export const Tid = z
  .string()
  .regex(/^t\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, "expected t/<CloudTrail eventID>");
export type Tid = z.infer<typeof Tid>;

export const FindingId = z.string().regex(new RegExp(`^f/${BASE58}{10}$`), "expected f/<10 base58>");
export type FindingId = z.infer<typeof FindingId>;

export const Gid = z.string().regex(/^g-[0-9]{2,}$/, "expected g-<nn>");
export type Gid = z.infer<typeof Gid>;

// S-nnnn for a git entry; D-<ulid> for a console decision, whose suppression carries the decision's
// own id so the board, the lifecycle and the ledger name one thing.
export const SuppressionId = z
  .string()
  .regex(/^(?:S-[0-9]{4,}|D-[0-9A-HJKMNP-TV-Z]{26}|K-[1-9][0-9]{0,15})$/, "expected S-<nnnn>, D-<ulid> or K-<seq>");
export type SuppressionId = z.infer<typeof SuppressionId>;

export const DecisionId = z.string().regex(/^D-[0-9A-HJKMNP-TV-Z]{26}$/, "expected D-<ulid>");
export type DecisionId = z.infer<typeof DecisionId>;

// One record in the console's credential ledger (src/model/enrolment.ts), named as a decision record is. It lives here
// rather than beside its schema because the state keys name it too, and model/manifest.ts must not import a module that
// imports model/config.ts back.
export const EnrolmentId = z.string().regex(/^E-[0-9A-HJKMNP-TV-Z]{26}$/, "expected E-<ulid>");
export type EnrolmentId = z.infer<typeof EnrolmentId>;

// A person's e-mail as Cloudflare Access and the roster carry it: lower case, one @, a dotted domain.
export const Email = z
  .string()
  .max(254)
  .regex(
    /^[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,63}$/,
    "expected a lower-case e-mail address",
  );
export type Email = z.infer<typeof Email>;

// Display handles: per-run random, side table only.
export const ResHandle = z.string().regex(/^res-[0-9]+$/, "expected res-<n>");
export const UserHandle = z.string().regex(/^user-[0-9]+$/, "expected user-<n>");
export const StrHandle = z.string().regex(/^STR#[0-9]+$/, "expected STR#<n>");
export const AcctHandle = z.string().regex(/^acct-[A-Z]+$/, "expected acct-<A>");
// Intelligence 3.4: an out-of-vocabulary word (tok-), a credential (cred-), a session (sess-), a network endpoint
// (net-).
export const TokHandle = z.string().regex(/^tok-[0-9]+$/, "expected tok-<n>");
export const CredHandle = z.string().regex(/^cred-[0-9]+$/, "expected cred-<n>");
export const SessHandle = z.string().regex(/^sess-[0-9]+$/, "expected sess-<n>");
export const NetHandle = z.string().regex(/^net-[0-9]+$/, "expected net-<n>");
// a case-local workload label (src/intel/actor.ts), like cred-<n> and sess-<n>; never issued to a model.
export const WorkHandle = z.string().regex(/^work-[0-9]+$/, "expected work-<n>");
export const Handle = z.union([
  ResHandle,
  UserHandle,
  StrHandle,
  AcctHandle,
  TokHandle,
  CredHandle,
  SessHandle,
  NetHandle,
  WorkHandle,
]);
export type Handle = z.infer<typeof Handle>;
// The only string prefixes a model payload may carry.
export const MODEL_HANDLE_PREFIX = /^(STR#|res-|user-|acct-|tok-|cred-|sess-|net-|e\/|t\/|f\/|g-)/;

// A schema-marked trusted scalar: enum-like, never free text.
export const Token = z.string().regex(/^[A-Za-z0-9_.:/*+=-]{1,128}$/, "expected an enum-like token");
export type Token = z.infer<typeof Token>;

// An observed string as a Token, or the static fallback: a served API group, an error code or a scope detail never
// reaches a subject unvalidated (a 200-character CRD group would otherwise fail the run at the rule boundary).
export function tokenOr(raw: string | undefined, fallback: Token): Token {
  return raw !== undefined && Token.safeParse(raw).success ? raw : fallback;
}

// "material.MetadataOptions.HttpTokens", "spec.containers[0].env"
export const FieldPath = z.string().regex(/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_[\]-]+)*$/, "expected a dotted field path");
export type FieldPath = z.infer<typeof FieldPath>;

// "iam:GetAccountAuthorizationDetails", "k8s:core/v1/pods"
export const ApiName = z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9/._-]+$/, "expected <service>:<Api>");
export type ApiName = z.infer<typeof ApiName>;

export const IamAction = z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9*]+$/, "expected an IAM action");
export type IamAction = z.infer<typeof IamAction>;

// Alphanumerics plus `_`, `.` and `-`: the Cognito hosted UI logs `Token_POST`, `OAuth2Response_GET` and its other
// route names, and an alphanumeric-only rule drops those events entirely — tens of real write events per run on any
// estate that fronts a Cognito hosted UI.
export const EventName = z.string().regex(/^[A-Za-z0-9._-]{1,128}$/, "expected a CloudTrail eventName");
export type EventName = z.infer<typeof EventName>;

export const NonNegInt = z.number().int().min(0);
export const PosInt = z.number().int().min(1);

// Severity band. Order is load-bearing for band checks and the tiebreak.
export const Sev = z.enum(["info", "low", "medium", "high", "critical"]);
export type Sev = z.infer<typeof Sev>;
export const SEV_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const satisfies Record<Sev, number>;
export function sevRank(s: Sev): number {
  return SEV_ORDER[s];
}

// Rule packs (D17, rules.packs).
export const Pack = z.enum(["core", "crypto-signing", "cognito", "edge"]);
export type Pack = z.infer<typeof Pack>;

export const JsonScalar = z.union([z.string(), z.number(), z.boolean(), z.null()]);
export type JsonScalar = z.infer<typeof JsonScalar>;

export type JsonValue = JsonScalar | JsonValue[] | { [key: string]: JsonValue };
export const JsonValue: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([JsonScalar, z.array(JsonValue), z.record(z.string(), JsonValue)]),
);

export function sha256Hex(data: string | Uint8Array): Sha256Hex {
  return createHash("sha256").update(data).digest("hex");
}

export function sha256Bytes(data: string | Uint8Array): Uint8Array {
  return createHash("sha256").update(data).digest();
}

export function fingerprintKeyIdOf(key: Uint8Array): FingerprintKeyId {
  return sha256Hex(key).slice(0, 16);
}

// Pushes a custom issue from inside a `.check()` callback.
export function addIssue(ctx: z.core.ParsePayload<unknown>, path: PropertyKey[], message: string): void {
  ctx.issues.push({ code: "custom", input: ctx.value, message, path });
}
