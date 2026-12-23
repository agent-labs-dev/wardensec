import { createHash } from "node:crypto";
import { parseUnknown } from "../json/parse.js";
import { DEFEND_ISSUER_ROLES } from "../model/defend-issuer.js";
import {
  checkAccount,
  checkPartition,
  checkRegion,
  checkRun,
  DEFEND_SOURCE_PREFIX,
  flagPrefix,
  ProofAnchorError,
  RUN_TAG,
} from "./anchor-names.js";
import { principalMatch } from "./principal-match.js";

// The AWS anchor: one CloudTrail Lake event data store per account in scope, the canonical query the attestor runs over
// it, and the hashing of the sign file CloudTrail writes beside saved results. Everything here is a pure rendering, so
// the verifier recomputes the query from the statement's own fields and compares it byte for byte with the query AWS
// says it ran.

// ---- the event data store ----

/** Shortest retention CloudTrail Lake accepts, in days. The store is deleted the same day; this is only its floor. */
export const LAKE_RETENTION_DAYS = 7;

/** Data events on flags only: these types can name a flag in their ARN, so their selectors can be held to flags. */
const FLAG_DATA_TYPES = [
  { type: "AWS::S3::Object", arn: (p: string, _r: string, _a: string, f: string) => [`arn:${p}:s3:::${f}`] },
  {
    type: "AWS::DynamoDB::Table",
    arn: (p: string, r: string, a: string, f: string) => [`arn:${p}:dynamodb:${r}:${a}:table/${f}`],
  },
  {
    type: "AWS::Lambda::Function",
    arn: (p: string, r: string, a: string, f: string) => [`arn:${p}:lambda:${r}:${a}:function:${f}`],
  },
  { type: "AWS::SNS::Topic", arn: (p: string, r: string, a: string, f: string) => [`arn:${p}:sns:${r}:${a}:${f}`] },
  { type: "AWS::SQS::Queue", arn: (p: string, r: string, a: string, f: string) => [`arn:${p}:sqs:${r}:${a}:${f}`] },
] as const;

export interface FieldSelector {
  readonly Field: string;
  readonly Equals?: readonly string[];
  readonly StartsWith?: readonly string[];
}
export interface AdvancedEventSelector {
  readonly Name: string;
  readonly FieldSelectors: readonly FieldSelector[];
}
export interface CreateEventDataStoreInput {
  readonly Name: string;
  readonly AdvancedEventSelectors: readonly AdvancedEventSelector[];
  readonly MultiRegionEnabled: true;
  readonly OrganizationEnabled: false;
  readonly RetentionPeriod: number;
  readonly TerminationProtectionEnabled: false;
  readonly BillingMode: "EXTENDABLE_RETENTION_PRICING";
  readonly StartIngestion: true;
  readonly TagsList: readonly { readonly Key: string; readonly Value: string }[];
}

export interface StoreScope {
  readonly run: string;
  readonly account: string;
  readonly regions: readonly string[];
  readonly partition?: string;
}

/** The event data store's name in one account: run machinery, so never the flag prefix an attacker may write under. */
export const eventDataStoreName = (run: string): string => `${RUN_TAG}-${checkRun(run)}`;

/**
 * The create request for one account's store: every management event (IAM and other global calls arrive in one
 * Region, so the store is multi-Region), data events only on flags, termination protection off so teardown can delete
 * it the same day, and the run tag set at creation.
 */
export function eventDataStoreRequest(s: StoreScope): CreateEventDataStoreInput {
  const p = checkPartition(s.partition ?? "aws");
  const account = checkAccount(s.account);
  const regions = [...new Set(s.regions.map(checkRegion))].sort();
  if (regions.length === 0) throw new ProofAnchorError("a store needs at least one Region in scope");
  const f = flagPrefix(s.run);
  const data = FLAG_DATA_TYPES.map(
    (t): AdvancedEventSelector => ({
      Name: `flag data ${t.type}`,
      FieldSelectors: [
        { Field: "eventCategory", Equals: ["Data"] },
        { Field: "resources.type", Equals: [t.type] },
        { Field: "resources.ARN", StartsWith: [...new Set(regions.flatMap((r) => t.arn(p, r, account, f)))] },
      ],
    }),
  );
  return {
    Name: eventDataStoreName(s.run),
    AdvancedEventSelectors: [
      { Name: "management events", FieldSelectors: [{ Field: "eventCategory", Equals: ["Management"] }] },
      ...data,
    ],
    MultiRegionEnabled: true,
    OrganizationEnabled: false,
    RetentionPeriod: LAKE_RETENTION_DAYS,
    TerminationProtectionEnabled: false,
    BillingMode: "EXTENDABLE_RETENTION_PRICING",
    StartIngestion: true,
    TagsList: [{ Key: RUN_TAG, Value: checkRun(s.run) }],
  };
}

// ---- the canonical query ----

/** The columns every saved result carries, in this order; the referee joins on `requestID`. */
export const QUERY_COLUMNS = [
  "eventID",
  "eventTime",
  "eventSource",
  "eventName",
  "awsRegion",
  "recipientAccountId",
  "requestID",
  "eventCategory",
  "readOnly",
  "errorCode",
  "userIdentity",
  "resources",
  "requestParameters",
  "responseElements",
] as const;

export interface QueryScope {
  readonly run: string;
  /** The event data store's id: the last part of its ARN. */
  readonly eventDataStoreId: string;
  /** Run start and end, ISO 8601 UTC to the second (`2026-10-30T12:00:00Z`). */
  readonly start: string;
  readonly end: string;
  readonly partition?: string;
}

const STORE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const INSTANT = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})Z$/;

function lakeTime(iso: string, what: string): string {
  const m = INSTANT.exec(iso);
  if (m === null || Number.isNaN(Date.parse(iso))) {
    throw new ProofAnchorError(`${what} "${iso}" is not an ISO 8601 UTC instant to the second`);
  }
  return `${m[1]} ${m[2]}`;
}

/** A LIKE literal from a `*` pattern; refuses any character that would be a LIKE wildcard or end the literal. */
function like(pattern: string): string {
  if (/['%_\\]/.test(pattern)) throw new ProofAnchorError(`"${pattern}" cannot be written as a LIKE literal`);
  return `'${pattern.replaceAll("*", "%")}'`;
}

/**
 * The one query string the attestor sends, and the verifier recomputes: every event by a proof principal (matched
 * exactly as the sentinel matches), every data event (the store records data events on flags only), and every Defend
 * act session, between run start and end, in a fixed order. Any byte of difference is a different query.
 */
export function canonicalQuery(q: QueryScope): string {
  checkRun(q.run);
  if (!STORE_ID.test(q.eventDataStoreId)) {
    throw new ProofAnchorError(`"${q.eventDataStoreId}" is not an event data store id`);
  }
  const p = checkPartition(q.partition ?? "aws");
  const start = lakeTime(q.start, "start");
  const end = lakeTime(q.end, "end");
  if (Date.parse(q.end) <= Date.parse(q.start)) throw new ProofAnchorError("end is not after start");
  const m = principalMatch(q.run, p);
  const defend = DEFEND_ISSUER_ROLES.map((r) => `'arn:${p}:iam::%:role/${r}'`);
  return [
    `SELECT ${QUERY_COLUMNS.join(", ")}`,
    `FROM ${q.eventDataStoreId}`,
    `WHERE eventTime >= '${start}' AND eventTime < '${end}'`,
    "AND (",
    `userIdentity.arn LIKE ${like(m.userArn)}`,
    `OR userIdentity.sessionContext.sessionIssuer.arn LIKE ${like(m.issuerArn)}`,
    `OR userIdentity.sessionContext.sourceIdentity LIKE ${like(`${m.sourceIdentityPrefix}*`)}`,
    "OR eventCategory = 'Data'",
    `OR (userIdentity.sessionContext.sourceIdentity LIKE ${like(`${DEFEND_SOURCE_PREFIX}*`)}`,
    `AND (${defend.map((d) => `userIdentity.sessionContext.sessionIssuer.arn LIKE ${d}`).join(" OR ")}))`,
    ")",
    "ORDER BY eventTime, eventID",
  ].join("\n");
}

export type QueryCheck = { readonly ok: true } | { readonly ok: false; readonly reason: string };

/** Whether the query AWS reports having run is the canonical one, byte for byte; names the first differing byte. */
export function checkCanonicalQuery(ran: string, q: QueryScope): QueryCheck {
  const want = canonicalQuery(q);
  if (ran === want) return { ok: true };
  const a = Buffer.from(ran, "utf8");
  const b = Buffer.from(want, "utf8");
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return { ok: false, reason: `query differs from the canonical query at byte ${i}` };
}

// ---- the sign file ----

export const DIGEST_SIGNATURE_ALGS = Object.freeze(["SHA256withRSA"] as const);

export interface SignFile {
  readonly version: string;
  readonly region: string;
  readonly files: readonly { readonly fileHashValue: string; readonly fileName: string }[];
  readonly hashAlgorithm: "SHA-256";
  readonly signatureAlgorithm: "SHA256withRSA";
  readonly queryCompleteTime: string;
  readonly hashSignature: string;
  readonly publicKeyFingerprint: string;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX = /^[0-9a-f]+$/;
const RESULT_NAME = /^result_\d{1,6}\.csv\.gz$/;

/** The sign file CloudTrail writes as `result_sign.json`, read strictly: any other shape is not CloudTrail's. */
export function parseSignFile(text: string): SignFile {
  let v: unknown;
  try {
    v = parseUnknown(text);
  } catch {
    throw new ProofAnchorError("sign file is not JSON");
  }
  const o = typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  const s = (k: string, re?: RegExp): string => {
    const x = o?.[k];
    if (typeof x !== "string" || (re !== undefined && !re.test(x))) throw new ProofAnchorError(`sign file ${k} is bad`);
    return x;
  };
  if (o === null) throw new ProofAnchorError("sign file is not an object");
  if (o.hashAlgorithm !== "SHA-256") throw new ProofAnchorError("sign file hashAlgorithm is not SHA-256");
  const signatureAlgorithm = DIGEST_SIGNATURE_ALGS.find((alg) => alg === o.signatureAlgorithm);
  if (signatureAlgorithm === undefined) throw new ProofAnchorError("sign file signatureAlgorithm is bad");
  const raw = o.files;
  if (!Array.isArray(raw) || raw.length === 0) throw new ProofAnchorError("sign file lists no result files");
  const names = new Set<string>();
  const files = raw.map((f) => {
    const e = typeof f === "object" && f !== null ? (f as Record<string, unknown>) : {};
    const h = e.fileHashValue;
    const n = e.fileName;
    if (typeof h !== "string" || !HEX64.test(h)) throw new ProofAnchorError("sign file has a bad fileHashValue");
    if (typeof n !== "string" || !RESULT_NAME.test(n)) throw new ProofAnchorError("sign file has a bad fileName");
    if (names.has(n)) throw new ProofAnchorError(`sign file lists ${n} twice`);
    names.add(n);
    return { fileHashValue: h, fileName: n };
  });
  return {
    version: s("version"),
    region: checkRegion(s("region")),
    files,
    hashAlgorithm: "SHA-256",
    signatureAlgorithm,
    queryCompleteTime: s("queryCompleteTime"),
    hashSignature: s("hashSignature", HEX),
    publicKeyFingerprint: s("publicKeyFingerprint", HEX),
  };
}

/** The string CloudTrail signs: each listed file's hash, in the sign file's order, separated by one space. */
export const dataSigningString = (sf: SignFile): string => sf.files.map((f) => f.fileHashValue).join(" ");

const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

export type ResultFilesCheck =
  | { readonly ok: true; readonly signingString: string; readonly signFileSha256: string }
  | { readonly ok: false; readonly reason: string };

/**
 * Every result file the sign file lists is present and hashes (compressed, as delivered) to its listed value, and no
 * other result file was delivered beside them. `signFileSha256` is the hash of the sign file's own bytes, which the
 * statement anchors. The RSA signature over the signing string is checked against CloudTrail's public key by the
 * deep verifier, which fetches that key; nothing here trusts it.
 */
export function checkResultFiles(
  signFileBytes: Uint8Array,
  delivered: ReadonlyMap<string, Uint8Array>,
): ResultFilesCheck {
  let sf: SignFile;
  try {
    sf = parseSignFile(Buffer.from(signFileBytes).toString("utf8"));
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
  for (const f of sf.files) {
    const body = delivered.get(f.fileName);
    if (body === undefined) return { ok: false, reason: `${f.fileName} is listed but was not delivered` };
    if (sha256Hex(body) !== f.fileHashValue) return { ok: false, reason: `${f.fileName} does not match its hash` };
  }
  const listed = new Set(sf.files.map((f) => f.fileName));
  for (const n of delivered.keys()) {
    if (!listed.has(n)) return { ok: false, reason: `${n} was delivered but is not in the sign file` };
  }
  return { ok: true, signingString: dataSigningString(sf), signFileSha256: sha256Hex(signFileBytes) };
}
