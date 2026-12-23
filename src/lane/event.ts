// A lane message → TrailEvent (5.). A field outside the core that is present but off its shape is left null and named
// in `omitted`, never guessed. Quarantine: what an attacker can write is never handed on raw.

import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { parseUnknown } from "../json/parse.js";
import { RECON_NAMES, selectedReadKey } from "../model/lane-forward.js";
import { identityCenterKey } from "../normalise/identity-center.js";
import { quarantineString } from "../normalise/untrusted.js";
import type { Tainted } from "../quarantine/types.js";

export const LANE_DETAIL_TYPES = Object.freeze([
  "AWS API Call via CloudTrail",
  "AWS Console Sign In via CloudTrail",
] as const);
export type LaneDetailType = (typeof LANE_DETAIL_TYPES)[number];

export const MAX_EVENT_BYTES = 100 * 1024;

// LR-01 to LR-05's names and the follow triggers (5.): the closed list the priority queue carries (renders it into the
// hub rule) and on which a reject or an omitted field is a high finding.
export const HIGH_SIGNAL_NAMES: ReadonlySet<string> = new Set([
  // LR-01: trail, detector, recorder and flow-log tamper.
  "StopLogging",
  "DeleteTrail",
  "UpdateTrail",
  "PutEventSelectors",
  "DeleteDetector",
  "UpdateDetector",
  "DisableSecurityHub",
  "DeleteFlowLogs",
  "DeleteConfigurationRecorder",
  "StopConfigurationRecorder",
  // LR-03 and LR-04: identity mints and mint fan-out.
  "CreateAccessKey",
  "CreateLoginProfile",
  "UpdateLoginProfile",
  "CreateUser",
  "CreateRole",
  // LR-05: privilege grants and trust opened.
  "AttachUserPolicy",
  "AttachRolePolicy",
  "AttachGroupPolicy",
  "PutUserPolicy",
  "PutRolePolicy",
  "PutGroupPolicy",
  "CreatePolicyVersion",
  "SetDefaultPolicyVersion",
  "UpdateAssumeRolePolicy",
  // Follow triggers (5.).
  "AssumeRole",
  "AssumeRoleWithWebIdentity",
  "GetSessionToken",
  "GetFederationToken",
]);

export interface LaneScope {
  readonly accounts: ReadonlySet<string>;
  readonly regions: ReadonlySet<string>;
}

export const REJECT_REASONS = Object.freeze([
  "oversize",
  "strict_json",
  "not_object",
  "source",
  "detail_type",
  "account_scope",
  "region_scope",
  "account_mismatch",
  "core",
  "output_write_exhausted",
] as const);
export type RejectReason = (typeof REJECT_REASONS)[number];

export const OMITTABLE_FIELDS = Object.freeze([
  "additionalEventData",
  "awsRegion",
  "eventTime",
  "readOnly",
  "requestParameters",
  "resources",
  "responseElements",
  "sourceIPAddress",
  "userAgent",
  "userIdentity.accessKeyId",
  "userIdentity.accountId",
  "userIdentity.arn",
  "userIdentity.ec2RoleDelivery",
  "userIdentity.invokedBy",
  "userIdentity.mfaAuthenticated",
  "userIdentity.principalId",
  "userIdentity.sessionIssuer",
  "vpcEndpointId",
] as const);
export type OmittableField = (typeof OMITTABLE_FIELDS)[number];

export interface SessionIssuer {
  readonly type: string;
  readonly principalId: string | null;
  readonly arn: string | null;
  readonly accountId: string | null;
}

export interface Identity {
  readonly type: string;
  /** AWS's own principal id, only in its own shape (PRINCIPAL_ID). */
  readonly principalId: string | null;
  /** A principal id outside AWS's shape (a web-identity or SAML subject, chosen by whoever holds a token): never a
   *  plain string. */
  readonly foreignPrincipalId: Tainted | null;
  readonly identityCenterKey?: string;
  readonly arn: string | null;
  readonly accountId: string | null;
  readonly accessKeyId: string | null;
  readonly invokedBy: string | null;
  readonly sessionIssuer: SessionIssuer | null;
  readonly mfaAuthenticated: boolean | null;
  readonly ec2RoleDelivery: string | null;
}

export interface TrailEvent {
  // The minimal core.
  readonly eventId: string;
  readonly eventName: string;
  readonly eventSource: string;
  readonly account: string;
  readonly region: string;
  readonly errorCode: string | null;
  readonly userIdentity: Identity;
  // The rest; null when absent or omitted.
  readonly detailType: LaneDetailType;
  readonly eventTime: string | null;
  readonly awsRegion: string | null;
  readonly readOnly: boolean | null;
  readonly sourceIPAddress: string | null;
  readonly vpcEndpointId: string | null;
  readonly userAgent: Tainted | null;
  readonly requestParameters: QuarantinedJson | null;
  readonly responseElements: QuarantinedJson | null;
  readonly resources: QuarantinedJson | null;
  readonly additionalEventData: QuarantinedJson | null;
  // Fields present but off their shape, in OMITTABLE_FIELDS order.
  readonly omitted: readonly OmittableField[];
  readonly highSignal: boolean;
  // The whole envelope, behind the quarantine.
  readonly record: QuarantinedJson;
}

// What a reject still tells: each field only when it fits its closed shape, else null.
export interface RejectHint {
  readonly eventName: string | null;
  readonly eventId: string | null;
  readonly account: string | null;
  readonly region: string | null;
  readonly eventTime: string | null;
}

export type LaneParse =
  | { readonly ok: true; readonly event: TrailEvent }
  | { readonly ok: false; readonly reason: RejectReason; readonly hint: RejectHint };

// Shapes. Core first.
const EVENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EVENT_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
const EVENT_SOURCE = /^[a-z0-9][a-z0-9.-]{0,120}\.amazonaws\.com$/;
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const SOURCE = /^aws\.[a-z0-9][a-z0-9.-]{0,63}$/;
const ERROR_CODE = /^[A-Za-z0-9_.:-]{1,128}$/;
const IDENTITY_TYPE = /^[A-Za-z]{1,64}$/;
// The rest.
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const ARN = /^arn:aws(-[a-z]+)*:(iam|sts)::\d{12}:[\x21-\x7e]{1,2000}$/;
// AWS's own principal ids: an account id, a unique id (AIDA..., AROA...), either with `:` and a session or federated
// name in IAM's own name grammar.
const PRINCIPAL_ID = /^[A-Z0-9]{12,128}(:[A-Za-z0-9_+=,.@-]{1,128})?$/;
const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
const INVOKED_BY = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$/;
const SOURCE_IP = /^[A-Za-z0-9][A-Za-z0-9 .:_-]{0,127}$/;
const VPC_ENDPOINT = /^vpce-[0-9a-z]{1,64}$/;
const ROLE_DELIVERY = /^\d\.\d$/;

// A strictly parsed JSON value behind the quarantine. Strings leave only through quarantineString; the value prints as
// a fixed placeholder, so it can never become a log line, a label or a format string by accident.
const RAW = new WeakMap<QuarantinedJson, Json>();

export class QuarantinedJson {
  constructor(value: Json) {
    RAW.set(this, value);
    Object.freeze(this);
  }

  private at(path: readonly string[]): Json | undefined {
    let v: Json | undefined = RAW.get(this);
    for (const key of path) {
      if (v === null || typeof v !== "object" || Array.isArray(v)) return undefined;
      v = Object.hasOwn(v, key) ? (v as { readonly [k: string]: Json })[key] : undefined;
    }
    return v;
  }

  has(...path: string[]): boolean {
    return this.at(path) !== undefined;
  }

  text(...path: string[]): Tainted | null {
    const v = this.at(path);
    return typeof v === "string" ? quarantineString(v) : null;
  }

  number(...path: string[]): number | null {
    const v = this.at(path);
    return typeof v === "number" ? v : null;
  }

  bool(...path: string[]): boolean | null {
    const v = this.at(path);
    return typeof v === "boolean" ? v : null;
  }

  /** The raw string at `path` only when the whole of it fits `shape` (an anchored, closed pattern), else null. */
  shaped(shape: RegExp, ...path: string[]): string | null {
    const v = this.at(path);
    return typeof v === "string" && shape.test(v) ? v : null;
  }

  /**
   * The raw value at `path`, for the lane's closed structural evaluators only (rules/lr-policy.ts): every string in it
   * is attacker text that may be compared or matched, never emitted.
   */
  structure(...path: string[]): Json | undefined {
    return this.at(path);
  }

  toString(): string {
    return "[quarantined]";
  }

  toJSON(): string {
    return "[quarantined]";
  }
}

type Obj = { readonly [k: string]: Json };

function isObj(v: Json | undefined): v is Obj {
  return v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);
}

function get(o: Obj, key: string): Json | undefined {
  return Object.hasOwn(o, key) ? o[key] : undefined;
}

function shaped(v: unknown, re: RegExp): string | null {
  return typeof v === "string" && re.test(v) ? v : null;
}

// The hint of a message that was not admitted: read leniently (the strict parse may be what failed), every field held
// to its closed shape.
function hintOf(body: string): RejectHint {
  let v: unknown;
  try {
    v = parseUnknown(body);
  } catch {
    v = null;
  }
  const env = v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  const d = env.detail;
  const det = d !== null && typeof d === "object" && !Array.isArray(d) ? (d as Record<string, unknown>) : {};
  return {
    eventName: shaped(det.eventName, EVENT_NAME),
    eventId: shaped(det.eventID, EVENT_ID),
    account: shaped(env.account, ACCOUNT),
    region: shaped(env.region, REGION),
    eventTime: shaped(det.eventTime, TIME),
  };
}

// Reads one optional field: absent (or JSON null) is null; present and off its shape is omitted.
class Reader {
  readonly omitted = new Set<OmittableField>();

  str(o: Obj, key: string, re: RegExp, field: OmittableField): string | null {
    const v = get(o, key);
    if (v === undefined || v === null) return null;
    if (typeof v === "string" && re.test(v)) return v;
    this.omitted.add(field);
    return null;
  }

  flag(v: Json | undefined, field: OmittableField): boolean | null {
    if (v === undefined || v === null) return null;
    if (typeof v === "boolean") return v;
    if (v === "true" || v === "false") return v === "true";
    this.omitted.add(field);
    return null;
  }

  quarantined(o: Obj, key: string, field: OmittableField, array = false): QuarantinedJson | null {
    const v = get(o, key);
    if (v === undefined || v === null) return null;
    if (array ? Array.isArray(v) : isObj(v)) return new QuarantinedJson(v);
    this.omitted.add(field);
    return null;
  }
}

function identity(u: Obj, r: Reader): Identity | null {
  const type = get(u, "type");
  if (typeof type !== "string" || !IDENTITY_TYPE.test(type)) return null;
  const ctx = get(u, "sessionContext");
  let sessionIssuer: SessionIssuer | null = null;
  let mfaAuthenticated: boolean | null = null;
  let ec2RoleDelivery: string | null = null;
  if (isObj(ctx)) {
    const iss = get(ctx, "sessionIssuer");
    if (isObj(iss)) {
      const it = get(iss, "type");
      const pid = get(iss, "principalId");
      const arn = get(iss, "arn");
      const acct = get(iss, "accountId");
      const ok =
        typeof it === "string" &&
        IDENTITY_TYPE.test(it) &&
        (pid === undefined || shaped(pid, PRINCIPAL_ID) !== null) &&
        (arn === undefined || shaped(arn, ARN) !== null) &&
        (acct === undefined || shaped(acct, ACCOUNT) !== null);
      if (ok) {
        sessionIssuer = {
          type: it,
          principalId: shaped(pid, PRINCIPAL_ID),
          arn: shaped(arn, ARN),
          accountId: shaped(acct, ACCOUNT),
        };
      } else {
        r.omitted.add("userIdentity.sessionIssuer");
      }
    } else if (iss !== undefined && iss !== null) {
      r.omitted.add("userIdentity.sessionIssuer");
    }
    const attrs = get(ctx, "attributes");
    if (isObj(attrs)) mfaAuthenticated = r.flag(get(attrs, "mfaAuthenticated"), "userIdentity.mfaAuthenticated");
    ec2RoleDelivery = r.str(ctx, "ec2RoleDelivery", ROLE_DELIVERY, "userIdentity.ec2RoleDelivery");
  }
  const pid = get(u, "principalId");
  const awsPid = shaped(pid, PRINCIPAL_ID);
  const center = identityCenterKey(get(u, "onBehalfOf"));
  if (pid !== undefined && pid !== null && typeof pid !== "string") r.omitted.add("userIdentity.principalId");
  return {
    type,
    principalId: awsPid,
    ...(center === undefined ? {} : { identityCenterKey: center }),
    foreignPrincipalId: typeof pid === "string" && awsPid === null ? quarantineString(pid) : null,
    arn: r.str(u, "arn", ARN, "userIdentity.arn"),
    accountId: r.str(u, "accountId", ACCOUNT, "userIdentity.accountId"),
    accessKeyId: r.str(u, "accessKeyId", ACCESS_KEY_ID, "userIdentity.accessKeyId"),
    invokedBy: r.str(u, "invokedBy", INVOKED_BY, "userIdentity.invokedBy"),
    sessionIssuer,
    mfaAuthenticated,
    ec2RoleDelivery,
  };
}

export function parseLaneMessage(body: string, scope: LaneScope): LaneParse {
  const reject = (reason: RejectReason): LaneParse => ({ ok: false, reason, hint: hintOf(body) });
  if (typeof body !== "string" || Buffer.byteLength(body, "utf8") > MAX_EVENT_BYTES) return reject("oversize");
  const parsed = parseStrict(body);
  if (!parsed.ok) return reject("strict_json");
  const env = parsed.value;
  if (!isObj(env)) return reject("not_object");

  // DEF 3.14 step 3.
  const source = get(env, "source");
  if (typeof source !== "string" || !SOURCE.test(source)) return reject("source");
  const detailType = get(env, "detail-type");
  const dt = LANE_DETAIL_TYPES.find((t) => t === detailType);
  if (dt === undefined) return reject("detail_type");
  const account = get(env, "account");
  if (typeof account !== "string" || !ACCOUNT.test(account) || !scope.accounts.has(account)) {
    return reject("account_scope");
  }
  const region = get(env, "region");
  if (typeof region !== "string" || !REGION.test(region) || !scope.regions.has(region)) return reject("region_scope");
  const d = get(env, "detail");
  if (!isObj(d)) return reject("core");
  const recipient = get(d, "recipientAccountId");
  if (recipient !== undefined && recipient !== account) return reject("account_mismatch");

  // The minimal core.
  const eventId = get(d, "eventID");
  const eventName = get(d, "eventName");
  const eventSource = get(d, "eventSource");
  const errorCode = get(d, "errorCode");
  const u = get(d, "userIdentity");
  if (
    typeof eventId !== "string" ||
    !EVENT_ID.test(eventId) ||
    typeof eventName !== "string" ||
    !EVENT_NAME.test(eventName) ||
    typeof eventSource !== "string" ||
    !EVENT_SOURCE.test(eventSource) ||
    (errorCode !== undefined && errorCode !== null && (typeof errorCode !== "string" || !ERROR_CODE.test(errorCode))) ||
    !isObj(u)
  ) {
    return reject("core");
  }
  if (
    get(d, "readOnly") === true &&
    RECON_NAMES.includes(eventName) &&
    selectedReadKey(source, detailType, eventSource, eventName, get(d, "eventCategory")) === null
  )
    return reject("core");
  const r = new Reader();
  const userIdentity = identity(u, r);
  if (userIdentity === null) return reject("core");

  // The rest.
  const ua = get(d, "userAgent");
  let userAgent: Tainted | null = null;
  if (typeof ua === "string") userAgent = quarantineString(ua);
  else if (ua !== undefined && ua !== null) r.omitted.add("userAgent");
  const event: TrailEvent = {
    eventId,
    eventName,
    eventSource,
    account,
    region,
    errorCode: typeof errorCode === "string" ? errorCode : null,
    userIdentity,
    detailType: dt,
    eventTime: r.str(d, "eventTime", TIME, "eventTime"),
    awsRegion: r.str(d, "awsRegion", REGION, "awsRegion"),
    readOnly: r.flag(get(d, "readOnly"), "readOnly"),
    sourceIPAddress: r.str(d, "sourceIPAddress", SOURCE_IP, "sourceIPAddress"),
    vpcEndpointId: r.str(d, "vpcEndpointId", VPC_ENDPOINT, "vpcEndpointId"),
    userAgent,
    requestParameters: r.quarantined(d, "requestParameters", "requestParameters"),
    responseElements: r.quarantined(d, "responseElements", "responseElements"),
    resources: r.quarantined(d, "resources", "resources", true),
    additionalEventData: r.quarantined(d, "additionalEventData", "additionalEventData"),
    omitted: OMITTABLE_FIELDS.filter((f) => r.omitted.has(f)),
    highSignal: HIGH_SIGNAL_NAMES.has(eventName),
    record: new QuarantinedJson(env),
  };
  return { ok: true, event: Object.freeze(event) };
}

export type LaneQueueName = "priority" | "lane";

// One line of an events/ object. Keep the original body as a JSON string only when re-serialising the
// envelope would change its intake hash (for example an EKS timestamp in exponent notation).
// `sent_ms` is the message's SQS SentTimestamp, when it reached the hub queue, or null when SQS gave none.
export function objectLine(
  e: TrailEvent,
  at: {
    readonly queue: LaneQueueName;
    readonly messageId: string;
    readonly sentMs?: number | null;
    readonly body?: string;
  },
): string {
  const event = RAW.get(e.record) ?? null;
  return JSON.stringify({
    v: 1,
    queue: at.queue,
    message_id: at.messageId,
    sent_ms: sentTimestamp(at.sentMs),
    omitted: e.omitted,
    event,
    ...(at.body === undefined || JSON.stringify(event) === at.body ? {} : { raw: at.body }),
  });
}

/** An SQS SentTimestamp held to its shape: whole epoch milliseconds, else null. */
export function sentTimestamp(v: unknown): number | null {
  const n = typeof v === "string" && /^\d{1,16}$/.test(v) ? Number(v) : v;
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : null;
}
