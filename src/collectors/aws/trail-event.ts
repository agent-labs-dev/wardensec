import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import type { AccountId, IsoDateTime, Region } from "../../model/primitives.js";
import type { DenialCause } from "./errors.js";
import type { StopReason } from "./paginate.js";

// The CloudTrailEvent JSON carried by LookupEvents (cloudtrail-events).
const SessionIssuer = z.looseObject({
  type: z.string().optional(),
  arn: z.string().optional(),
  accountId: z.string().optional(),
  userName: z.string().optional(),
});

const SessionContext = z.looseObject({
  sessionIssuer: SessionIssuer.optional(),
  attributes: z
    .looseObject({ mfaAuthenticated: z.string().optional(), creationDate: z.string().optional() })
    .optional(),
  sourceIdentity: z.string().optional(),
  ec2RoleDelivery: z.string().optional(),
});

export const TrailUserIdentity = z.looseObject({
  type: z.string().optional(),
  principalId: z.string().optional(),
  arn: z.string().optional(),
  accountId: z.string().optional(),
  accessKeyId: z.string().optional(),
  invokedBy: z.string().optional(),
  sessionContext: SessionContext.optional(),
});

const Params = z.record(z.string(), z.unknown()).nullable().optional();

export const TrailEvent = z.looseObject({
  eventVersion: z.string().optional(),
  eventID: z.string(),
  eventTime: z.string(),
  eventName: z.string(),
  eventSource: z.string(),
  awsRegion: z.string().optional(),
  readOnly: z.boolean().optional(),
  errorCode: z.string().optional(),
  errorMessage: z.string().optional(),
  sourceIPAddress: z.string().optional(),
  userAgent: z.string().optional(),
  recipientAccountId: z.string().optional(),
  userIdentity: TrailUserIdentity.optional(),
  requestParameters: Params,
  responseElements: Params,
  resources: z
    .array(z.looseObject({ ARN: z.string().optional(), accountId: z.string().optional(), type: z.string().optional() }))
    .optional(),
});
export type TrailEvent = z.infer<typeof TrailEvent>;

// Credential-bearing response fields CloudTrail includes for AssumeRole/GetSessionToken/CreateAccessKey; only the
// access key id survives (the response_ref join).
const SCRUBBED_KEYS = new Set(["secretaccesskey", "sessiontoken", "password", "privatekey", "clientsecret"]);

function scrubObject(value: unknown, path: string, removed: string[]): unknown {
  if (Array.isArray(value)) return value.map((v, i) => scrubObject(v, `${path}[${i}]`, removed));
  if (value === null || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SCRUBBED_KEYS.has(k.toLowerCase())) {
      removed.push(`${path}.${k}`);
      continue;
    }
    out[k] = scrubObject(v, `${path}.${k}`, removed);
  }
  return out;
}

export interface ScrubbedTrailEvent {
  event: TrailEvent;
  scrubbed: string[];
}

export function scrubTrailEvent(e: TrailEvent): ScrubbedTrailEvent {
  const removed: string[] = [];
  const event = TrailEvent.parse(scrubObject(e, "$", removed));
  return { event, scrubbed: removed };
}

export function parseTrailEvent(raw: string | undefined): TrailEvent | null {
  if (raw === undefined) return null;
  let parsed: unknown;
  try {
    parsed = parseUnknown(raw);
  } catch {
    return null;
  }
  const r = TrailEvent.safeParse(parsed);
  return r.success ? r.data : null;
}

// One LookupEvents row after the boundary: top-level fields plus the parsed, scrubbed detail.
export interface LookedUpEvent {
  EventId: string;
  EventName: string;
  EventTime: IsoDateTime;
  EventSource?: string;
  ReadOnly?: boolean;
  Username?: string;
  AccessKeyId?: string;
  Resources: { ResourceType?: string; ResourceName?: string }[];
  CloudTrailEvent: TrailEvent | null;
  scrubbed: string[];
}

// AccessKeyId: the uniform key sweep only (src/embers/sweep.ts), every Active key alike.
export type LookupAttributeName = "EventName" | "ResourceName" | "Username" | "ReadOnly" | "AccessKeyId";

export interface LookupQuery {
  account: AccountId;
  region: Region;
  key: LookupAttributeName;
  value: string;
  start: Date;
  end: Date;
  maxPages?: number;
  exemptFromDeadline?: boolean;
  // Stop paging once a row satisfies the caller (controls need one witness, not the stream).
  stopWhen?: (e: LookedUpEvent) => boolean;
}

export interface LookupResult {
  events: LookedUpEvent[];
  pages: number;
  exhausted: boolean;
  stop?: StopReason;
  code?: string;
  // AccessDenied only: the policy layer AWS named (paginate.ts PaginateOutcome).
  cause?: DenialCause;
}

// The controls' only dependency on CloudTrail: a query, a bounded number of pages, a named stop.
export type LookupFn = (q: LookupQuery) => Promise<LookupResult>;

export function requestParamsOf(e: TrailEvent): Record<string, unknown> {
  return e.requestParameters ?? {};
}

export function stringParam(e: TrailEvent, key: string): string | undefined {
  const v = requestParamsOf(e)[key] ?? e.responseElements?.[key];
  return typeof v === "string" ? v : undefined;
}
