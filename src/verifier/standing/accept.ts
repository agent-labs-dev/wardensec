// Standing orders' fast path, step 3's acceptance and the decision digest (delivery.ts holds the rest). One message is
// judged only if it is strict JSON of at most 100 KiB, `source` starts `aws.`, `detail-type` is exactly "AWS API Call
// via CloudTrail", `account` is a Defend account and agrees with the record's `recipientAccountId`, `region` is in
// scope and agrees with the record's `awsRegion`, and the record projects to a `TrailView`. The digest is SHA-256 over
// the canonical projection of every field a clause, binder or predicate reads. The record is attacker-influenced JSON:
// parsed strictly, projected, compared and hashed, never formatted.

import { createHash } from "node:crypto";
import { tryCanon } from "../../authority/kernel/canon.js";
import { utf8 } from "../../authority/kernel/intrinsics.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { own } from "../../rules/clauses/event-fields.js";
import { trailViewOfRaw } from "../../rules/clauses/trail-view.js";
import type { Delivered } from "./firing.js";

export const MAX_MESSAGES_PER_SWEEP = 200;
export const MAX_RECORD_BYTES = 100 * 1024;
/** The envelope EventBridge wraps around the record; a body larger than the record bound plus this is refused unread. */
const ENVELOPE_ALLOWANCE = 2048;
export const API_CALL = "AWS API Call via CloudTrail";

export const DELIVERY_REFUSALS = Object.freeze([
  "oversize",
  "unparseable",
  "source",
  "detail_type",
  "account",
  "account_mismatch",
  "region",
  "region_mismatch",
  "record",
] as const);
export type DeliveryRefusal = (typeof DELIVERY_REFUSALS)[number];

export interface DeliveryScope {
  /** The accounts Defend acts in (the fold's enablement). */
  readonly defend_accounts: readonly string[];
  /** The regions in scope (the estate's enabled regions and the IAM region). */
  readonly regions: readonly string[];
}

export interface DeliveredEvent {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
}

export type Acceptance =
  | { readonly ok: true; readonly delivered: Delivered; readonly event: DeliveredEvent }
  | { readonly ok: false; readonly refusal: DeliveryRefusal };

const ACCOUNT = /^[0-9]{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const IDENTITY = { id: (v: string) => v, name: (v: string) => v };

export type Obj = { readonly [key: string]: Json };
export const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

// ---- the decision digest ------------------------------------------------------------------------------------------

/**
 * The fields a clause (trail-view.ts, standing/clauses.ts), a binder (derive.ts) or a predicate (predicate.ts) reads,
 * as paths into the raw record. User agent, request parameters no clause or binder reads, and every other free field
 * are out: they decide nothing and differ between serialisations.
 */
const DIGEST_PATHS: readonly (readonly string[])[] = Object.freeze(
  [
    "eventID",
    "eventTime",
    "eventSource",
    "eventName",
    "eventType",
    "awsRegion",
    "recipientAccountId",
    "sourceIPAddress",
    "vpcEndpointId",
    "errorCode",
    "readOnly",
    "sessionCredentialFromConsole",
    "userIdentity.type",
    "userIdentity.principalId",
    "userIdentity.arn",
    "userIdentity.accountId",
    "userIdentity.accessKeyId",
    "userIdentity.userName",
    "userIdentity.invokedBy",
    "userIdentity.sessionContext.sourceIdentity",
    "userIdentity.sessionContext.ec2RoleDelivery",
    "userIdentity.sessionContext.attributes.mfaAuthenticated",
    "userIdentity.sessionContext.sessionIssuer.type",
    "userIdentity.sessionContext.sessionIssuer.principalId",
    "userIdentity.sessionContext.sessionIssuer.arn",
    "userIdentity.sessionContext.sessionIssuer.accountId",
    "additionalEventData.MFAUsed",
    "responseElements.ConsoleLogin",
    "requestParameters.userName",
    // The managed templates' clauses and named binders (clauses.ts, derive.ts `deriveNamed`).
    "requestParameters.roleName",
    "requestParameters.policyArn",
    "requestParameters.policyDocument",
    "requestParameters.setAsDefault",
    "requestParameters.name",
    "requestParameters.trailName",
    "requestParameters.rule",
    "requestParameters.eventBusName",
    "responseElements.accessKey.accessKeyId",
    "responseElements.accessKey.userName",
    "responseElements.role.arn",
    "responseElements.role.roleId",
    "responseElements.role.roleName",
    "responseElements.user.arn",
    "responseElements.loginProfile.userName",
    "responseElements.user.userName",
    "responseElements.user.userId",
  ].map((p) => Object.freeze(p.split("."))),
);

/** SHA-256 (hex) of the canonical projection of the decision fields; a field that is absent is absent from it. */
export function decisionDigest(raw: unknown): string {
  const out: Record<string, Json> = {};
  for (const path of DIGEST_PATHS) {
    let v: Json | undefined = raw as Json;
    for (const k of path) v = own(v, k);
    // Only scalars are projected: an object where a scalar belongs is recorded as such, never expanded.
    if (v === undefined) continue;
    out[path.join(".")] = typeof v === "object" && v !== null ? "<object>" : v;
  }
  const c = tryCanon(out);
  const text = c.ok ? c.text : `<${c.fault}>`;
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// ---- step 3: accept ------------------------------------------------------------------------------------------------

/** Whether one queue message is an event the verifier may judge, by the design's checks in order. */
export function acceptMessage(body: string, scope: DeliveryScope): Acceptance {
  const refuse = (refusal: DeliveryRefusal): Acceptance => ({ ok: false, refusal });
  if (body.length > MAX_RECORD_BYTES + ENVELOPE_ALLOWANCE) return refuse("oversize");
  const parsed = parseStrict(body);
  if (!parsed.ok || !isObj(parsed.value)) return refuse("unparseable");
  const env = parsed.value;
  const source = own(env, "source");
  if (typeof source !== "string" || !source.startsWith("aws.")) return refuse("source");
  if (own(env, "detail-type") !== API_CALL) return refuse("detail_type");
  const account = own(env, "account");
  if (typeof account !== "string" || !ACCOUNT.test(account) || !scope.defend_accounts.includes(account)) {
    return refuse("account");
  }
  const region = own(env, "region");
  if (typeof region !== "string" || !REGION.test(region) || !scope.regions.includes(region)) return refuse("region");
  const detail = own(env, "detail");
  if (!isObj(detail)) return refuse("record");
  const t = tryCanon(detail);
  if (!t.ok) return refuse("record");
  if (utf8(t.text).length > MAX_RECORD_BYTES) return refuse("oversize");
  if (own(detail, "recipientAccountId") !== account) return refuse("account_mismatch");
  if (own(detail, "awsRegion") !== region) return refuse("region_mismatch");
  const id = own(detail, "eventID");
  const time = own(detail, "eventTime");
  if (typeof id !== "string" || !UUID.test(id) || typeof time !== "string" || !ISO.test(time)) return refuse("record");
  if (trailViewOfRaw(detail, IDENTITY) === null) return refuse("record");
  return {
    ok: true,
    delivered: { raw: detail, sha256: decisionDigest(detail), delivery: "eventbridge" },
    event: { account, region, event_id: id },
  };
}
