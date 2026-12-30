// DEF 3.14 step 3 for the verifier's intake.
//
// Every message on the verifier's intake queue (wardensec-defend-intake, written only by the Defend stack's rule from
// the hub trail bus) is held to this before anything reads it. The rule already matches only `aws.` sources, and only
// AWS can put such an event (V-B9 proves it in the first cloud run); this is the same test again on the bytes the
// verifier itself received, so a forged or reshaped event never enters the verifier's event index:
//
//   - the body is at most 100 KiB and parses strictly (the authority kernel's parser: no duplicate key, no trailing
//     data, no byte order mark, bounded depth);
//   - `source` starts with `aws.`; `detail-type` is exactly one of the two names the forwarders send;
//   - the envelope's `account` (set by EventBridge from the true source account, which the hub bus policy holds equal
//     to the forwarding role's account) is inside Defend scope, and the record's own `recipientAccountId` is that same
//     account; the envelope's `region` has a region's shape;
//   - the record's `eventCategory` is neither `Data` nor `NetworkActivity`: the lane drain never stores those, so one
//     indexed here would read as an event the lane was made to lose. The rule leaves them out too, but a queue filled
//     before the rule did still holds them. The two names are model/lane-forward.ts's, restated because the verifier
//     does not import it; a test holds them equal;
//   - the record's `eventID`, `eventName`, `eventSource` and `eventTime` each have their closed shape.
//
// Anything else is a reject with a closed reason. Nothing from a rejected body is ever returned or logged.
//
// The hash an index entry carries is SHA-256 over the exact UTF-8 bytes the queue delivered: the one form both the
// intake and any later reader of the same delivery can recompute without a canonical form CloudTrail's floats break.

import { createHash } from "node:crypto";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { own } from "../../rules/clauses/event-fields.js";

export const INTAKE_DETAIL_TYPES = Object.freeze([
  "AWS API Call via CloudTrail",
  "AWS Console Sign In via CloudTrail",
] as const);
export type IntakeDetailType = (typeof INTAKE_DETAIL_TYPES)[number];

export const INTAKE_MAX_EVENT_BYTES = 100 * 1024;

export const INTAKE_REJECTS = Object.freeze([
  "oversize",
  "strict_json",
  "not_object",
  "source",
  "detail_type",
  "account_scope",
  "region",
  "detail",
  "account_mismatch",
  "event_category",
  "event_id",
  "event_name",
  "event_source",
  "event_time",
] as const);
export type IntakeReject = (typeof INTAKE_REJECTS)[number];

export const ACCOUNT = /^[0-9]{12}$/;
export const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;
export const EVENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SOURCE = /^aws\.[a-z0-9][a-z0-9.-]{0,63}$/;
const EVENT_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
const EVENT_SOURCE = /^[a-z0-9][a-z0-9.-]{0,120}\.amazonaws\.com$/;
const EVENT_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

export type JsonObject = { readonly [key: string]: Json };

/** An event the intake admitted: closed fields only, plus the record for the follow clause's own strict reads. */
export interface AuthenticEvent {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
  readonly event_name: string;
  readonly event_source: string;
  /** CloudTrail's `eventTime`, ISO 8601 UTC. */
  readonly event_time: string;
  readonly detail_type: IntakeDetailType;
  /** SHA-256, lowercase hex, of the delivered body's UTF-8 bytes. */
  readonly sha256: string;
  /** The record (`detail`) as AWS wrote it. Read only by closed-shape accessors; never logged. */
  readonly detail: JsonObject;
}

export type Authentic =
  | { readonly ok: true; readonly event: AuthenticEvent }
  | { readonly ok: false; readonly reason: IntakeReject };

/** Defend scope (the kernel's defendConfig scope): the accounts whose events the verifier may index. */
export interface IntakeScope {
  readonly accounts: ReadonlySet<string>;
}

function isObj(v: Json | undefined): v is JsonObject {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function shaped(v: Json | undefined, re: RegExp): v is string {
  return typeof v === "string" && re.test(v);
}

/** The body's SHA-256, as the index keeps it. */
export function bodySha256(body: string): string {
  return createHash("sha256").update(body, "utf8").digest("hex");
}

/** Only these service/name pairs may supply repair evidence or explain a rise in class. */
const REPAIRS: ReadonlyMap<string, string> = new Map([
  ["ModifySnapshotAttribute", "ec2.amazonaws.com"],
  ["ModifyImageAttribute", "ec2.amazonaws.com"],
  ["PutBucketPublicAccessBlock", "s3.amazonaws.com"],
  ["DeleteBucketPublicAccessBlock", "s3.amazonaws.com"],
  ["PutBucketPolicy", "s3.amazonaws.com"],
  ["PutBucketAcl", "s3.amazonaws.com"],
  ["CreateAccessEntry", "eks.amazonaws.com"],
  ["UpdateAccessEntry", "eks.amazonaws.com"],
  ["AssociateAccessPolicy", "eks.amazonaws.com"],
]);
const CHANGES: ReadonlyMap<string, string> = new Map([
  ["AddRoleToInstanceProfile", "iam.amazonaws.com"],
  ["UpdateAssumeRolePolicy", "iam.amazonaws.com"],
  ["CreateLoginProfile", "iam.amazonaws.com"],
  ["CreateTags", "ec2.amazonaws.com"],
  ["AttachInstances", "autoscaling.amazonaws.com"],
]);
export const repairEvent = (name: string) => REPAIRS.has(name);
export const mutationEvent = (name: string) => repairEvent(name) || CHANGES.has(name);
export function successfulMutation(e: AuthenticEvent) {
  const d = e.detail;
  return (
    (REPAIRS.get(e.event_name) ?? CHANGES.get(e.event_name)) === e.event_source &&
    (d.errorCode === undefined || d.errorCode === null) &&
    (d.errorMessage === undefined || d.errorMessage === null) &&
    (d.readOnly === undefined || d.readOnly === false) &&
    own(d.responseElements, "_return") !== false &&
    (d.awsRegion === undefined || d.awsRegion === e.region)
  );
}

/** DEF 3.14 step 3 on one delivered body. */
export function authenticEvent(body: unknown, scope: IntakeScope): Authentic {
  const no = (reason: IntakeReject): Authentic => ({ ok: false, reason });
  if (typeof body !== "string" || Buffer.byteLength(body, "utf8") > INTAKE_MAX_EVENT_BYTES) return no("oversize");
  const parsed = parseStrict(body);
  if (!parsed.ok) return no("strict_json");
  const env = parsed.value;
  if (!isObj(env)) return no("not_object");
  if (!shaped(own(env, "source"), SOURCE)) return no("source");
  const detailType = INTAKE_DETAIL_TYPES.find((t) => t === own(env, "detail-type"));
  if (detailType === undefined) return no("detail_type");
  const account = own(env, "account");
  if (!shaped(account, ACCOUNT) || !scope.accounts.has(account)) return no("account_scope");
  const region = own(env, "region");
  if (!shaped(region, REGION)) return no("region");
  const d = own(env, "detail");
  if (!isObj(d)) return no("detail");
  // The forwarding account and the record's own account are one account: a record about another account, re-sent from
  // this one, is not this account's event.
  if (own(d, "recipientAccountId") !== account) return no("account_mismatch");
  const category = own(d, "eventCategory");
  if (category === "Data" || category === "NetworkActivity") return no("event_category");
  const eventId = own(d, "eventID");
  if (!shaped(eventId, EVENT_ID)) return no("event_id");
  const eventName = own(d, "eventName");
  if (!shaped(eventName, EVENT_NAME)) return no("event_name");
  const eventSource = own(d, "eventSource");
  if (!shaped(eventSource, EVENT_SOURCE)) return no("event_source");
  const eventTime = own(d, "eventTime");
  if (!shaped(eventTime, EVENT_TIME) || Number.isNaN(Date.parse(eventTime))) return no("event_time");
  return {
    ok: true,
    event: Object.freeze({
      account,
      region,
      event_id: eventId,
      event_name: eventName,
      event_source: eventSource,
      event_time: eventTime,
      detail_type: detailType,
      sha256: bodySha256(body),
      detail: d,
    }),
  };
}
