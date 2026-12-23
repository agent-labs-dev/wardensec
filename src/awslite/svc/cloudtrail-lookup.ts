import { AwsError } from "../http.js";
import { jsonClient, parseJson, readJson } from "../json.js";
import { collectPages, type Page, type PageBounds, ProtocolInputError } from "../protocol.js";
import { doc, list, opt, req, str, struct, time } from "../shape.js";
import {
  checkDate,
  checkText,
  checkToken,
  checkWhole,
  clientOptions,
  isRefusal,
  type ServiceOptions,
} from "./service.js";

const TARGET = "CloudTrail_20131101";
const SERVICE = "cloudtrail";

// A full event record is up to 256 KiB; a page holds up to 50 of them.
const EVENT_CHARS = 262_144;
const LOOKUP_PAGE_BYTES = 16 * 1024 * 1024;

export type LookupAttributeKey =
  | "EventId"
  | "EventName"
  | "ReadOnly"
  | "Username"
  | "ResourceType"
  | "ResourceName"
  | "EventSource"
  | "AccessKeyId";
const ATTRIBUTE_KEYS: ReadonlySet<string> = new Set<LookupAttributeKey>([
  "EventId",
  "EventName",
  "ReadOnly",
  "Username",
  "ResourceType",
  "ResourceName",
  "EventSource",
  "AccessKeyId",
]);

export interface LookupInput {
  // CloudTrail takes at most one attribute.
  readonly attribute?: { readonly key: LookupAttributeKey; readonly value: string } | undefined;
  readonly startTime?: Date | undefined;
  readonly endTime?: Date | undefined;
  // 1 to 50 a page.
  readonly maxResults?: number | undefined;
}

export interface TrailEvent {
  readonly eventId: string;
  readonly eventName: string;
  readonly eventSource: string;
  readonly eventTime: Date;
  // "true" or "false" as CloudTrail says it; null when it does not.
  readonly readOnly: string | null;
  readonly username: string | null;
  readonly accessKeyId: string | null;
  readonly resources: readonly { readonly resourceType: string | null; readonly resourceName: string | null }[];
  // The whole record, as JSON text.
  readonly cloudTrailEvent: string;
}

// What a whole lookup came to. "read" means every page in the window was read; its events may be none.
export type LookupRead =
  | { readonly outcome: "read"; readonly events: readonly TrailEvent[] }
  | { readonly outcome: "throttled" }
  | { readonly outcome: "refused"; readonly code: string };

export interface CloudTrailLookupClient {
  lookupEvents(
    input: LookupInput,
    token: string | null,
    requireEvents?: boolean,
  ): Promise<Page<TrailEvent> & { readonly gaps?: number; readonly date?: Date | null }>;
  // Every page of one lookup, as a typed outcome. Any page's throttle makes the whole read "throttled".
  lookupAll(input: LookupInput, bounds: PageBounds): Promise<LookupRead>;
}

const Short = str({ maxLength: 2048 });
const EVENT = struct({
  EventId: req(str({ pattern: /^[\x21-\x7e]{1,128}$/ })),
  EventName: req(str({ maxLength: 256 })),
  ReadOnly: opt(str({ pattern: /^(true|false)$/ })),
  AccessKeyId: opt(str({ maxLength: 128 })),
  EventTime: req(time()),
  EventSource: req(str({ maxLength: 256 })),
  Username: opt(str({ maxLength: 2048 })),
  Resources: opt(list(struct({ ResourceType: opt(Short), ResourceName: opt(Short) }), { maxItems: 1000 })),
  CloudTrailEvent: req(str({ maxLength: EVENT_CHARS })),
});

const HISTORY_LOOKUP = struct({ Events: req(list(doc(), { maxItems: 50 })), NextToken: opt(str({ maxLength: 8192 })) });

const LOOKUP = struct({
  Events: opt(list(EVENT, { maxItems: 50 })),
  NextToken: opt(str({ maxLength: 8192 })),
});

function lookupInput(i: LookupInput, token: string | null) {
  let attributes: { AttributeKey: string; AttributeValue: string }[] | undefined;
  if (i.attribute !== undefined) {
    if (!ATTRIBUTE_KEYS.has(i.attribute.key))
      throw new ProtocolInputError("lookup attribute is not one CloudTrail has");
    attributes = [
      { AttributeKey: i.attribute.key, AttributeValue: checkText(i.attribute.value, "lookup value", { max: 2000 }) },
    ];
  }
  const start = i.startTime === undefined ? undefined : checkDate(i.startTime, "start time");
  const end = i.endTime === undefined ? undefined : checkDate(i.endTime, "end time");
  if (start !== undefined && end !== undefined && start.getTime() > end.getTime()) {
    throw new ProtocolInputError("start time is after end time");
  }
  return {
    LookupAttributes: attributes,
    StartTime: start,
    EndTime: end,
    MaxResults: i.maxResults === undefined ? undefined : checkWhole(i.maxResults, 1, 50, "page size"),
    NextToken: checkToken(token),
  };
}

export function cloudTrailLookupClient(opts: ServiceOptions): CloudTrailLookupClient {
  const client = jsonClient({ ...clientOptions(SERVICE, opts), version: "1.1", targetPrefix: TARGET });

  // A function declaration, not a constant: tools/handler-actions.ts reads which operations a client method reaches
  // through the local functions it calls, and follows declarations only.
  async function lookupEvents(
    input: LookupInput,
    token: string | null,
    requireEvents = false,
  ): Promise<Page<TrailEvent> & { readonly gaps?: number; readonly date?: Date | null }> {
    const event = (e: ReturnType<typeof readJson<typeof EVENT>>): TrailEvent => ({
      eventId: e.EventId,
      eventName: e.EventName,
      eventSource: e.EventSource,
      eventTime: e.EventTime,
      readOnly: e.ReadOnly,
      username: e.Username,
      accessKeyId: e.AccessKeyId,
      resources: (e.Resources ?? []).map((x) => ({ resourceType: x.ResourceType, resourceName: x.ResourceName })),
      cloudTrailEvent: e.CloudTrailEvent,
    });
    const options = { maxResponseBytes: LOOKUP_PAGE_BYTES };
    if (requireEvents) {
      const { value, date } = await client.call("LookupEvents", lookupInput(input, token), HISTORY_LOOKUP, options);
      const items: TrailEvent[] = [];
      for (const row of value.Events) {
        try {
          items.push(event(readJson(row, EVENT)));
        } catch {
          // Other envelopes in this page can still prove a creation.
        }
      }
      return { items, next: value.NextToken, date, gaps: value.Events.length - items.length };
    }
    const { value } = await client.call("LookupEvents", lookupInput(input, token), LOOKUP, options);
    return { items: (value.Events ?? []).map(event), next: value.NextToken };
  }

  return {
    lookupEvents,

    async lookupAll(input, bounds) {
      // Checked before the first request, so a bad input is an input error and never an outcome.
      lookupInput(input, null);
      try {
        return { outcome: "read", events: await collectPages((t) => lookupEvents(input, t), bounds) };
      } catch (e) {
        if (e instanceof AwsError && e.kind === "throttled") return { outcome: "throttled" };
        if (isRefusal(e)) return { outcome: "refused", code: e.code };
        // Anything else (a server error, a malformed page, a transport failure, a listing past its bounds) is not an
        // answer about the events at all.
        throw e;
      }
    },
  };
}

export const CREATION_HISTORY_REGION = "us-east-1";
const HISTORY_LAG_MS = 1_800_000;
const CREATION_EVENTS = ["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"] as const;

export interface HistoryQuery {
  readonly account: string;
  readonly name: (typeof CREATION_EVENTS)[number];
  readonly start: number;
  readonly end: number;
}

export type HistoryPage =
  | {
      readonly ok: true;
      readonly events: readonly { id: string; principal: string; at: number }[];
      readonly next: string | null;
      readonly gaps?: number;
    }
  | { readonly ok: false; readonly reason: "throttled" | "denied" | "cursor expired" | "unreadable page" };

function object(value: unknown): Readonly<Record<string, unknown>> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Readonly<Record<string, unknown>>)
    : undefined;
}

const SERVICE_HOST = /^[a-z][a-z0-9-]{0,61}[a-z0-9]\.amazonaws\.com$/;

function eventOf(event: TrailEvent, query: HistoryQuery) {
  const raw = object(parseJson(event.cloudTrailEvent));
  const at = event.eventTime.getTime();
  const time = raw?.eventTime;
  if (
    raw === undefined ||
    !Number.isFinite(at) ||
    at < query.start ||
    at > query.end ||
    typeof time !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(time) ||
    new Date(at).toISOString() !==
      time.replace(/(?:\.(\d{1,3}))?Z$/, (_, fraction: string | undefined) => `.${(fraction ?? "").padEnd(3, "0")}Z`) ||
    raw.recipientAccountId !== query.account ||
    raw.awsRegion !== CREATION_HISTORY_REGION ||
    raw.eventID !== event.eventId ||
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(event.eventId) ||
    raw.eventName !== query.name ||
    event.eventName !== query.name ||
    event.eventSource !== raw.eventSource ||
    (raw.eventType !== "AwsApiCall" && raw.eventType !== "AwsServiceEvent") ||
    raw.eventCategory !== "Management" ||
    raw.managementEvent !== true ||
    raw.readOnly !== false ||
    (event.readOnly !== null && event.readOnly !== "false")
  )
    return undefined;

  // LookupEvents filters by name alone. Both event layers must agree before dismissing another service.
  const createsPrincipal = query.name === "CreateUser" || query.name === "CreateRole";
  if (event.eventSource !== "iam.amazonaws.com")
    return createsPrincipal && SERVICE_HOST.test(event.eventSource) ? null : undefined;
  const identity = object(raw.userIdentity);
  const serviceActor = identity?.type === "AWSService" && createsPrincipal;
  if (raw.eventType === "AwsServiceEvent" && !serviceActor) return undefined;
  if (event.accessKeyId !== null && event.accessKeyId !== identity?.accessKeyId) return undefined;
  if (raw.errorCode != null) {
    return typeof raw.errorCode === "string" && /^[A-Za-z][A-Za-z0-9._:#-]{0,127}$/.test(raw.errorCode)
      ? null
      : undefined;
  }
  if (raw.errorMessage != null) return undefined;
  if (typeof identity?.type !== "string" || identity.type === "") return undefined;
  // An AWS service has no IAM creator ARN. An unidentifiable caller still leaves a gap.
  if (serviceActor)
    return identity.arn === undefined && typeof identity.invokedBy === "string" && SERVICE_HOST.test(identity.invokedBy)
      ? null
      : undefined;
  const issuer = object(object(identity?.sessionContext)?.sessionIssuer);
  const principal = identity?.type === "AssumedRole" ? issuer?.arn : identity?.arn;
  if (typeof principal !== "string" || !/^arn:aws:(?:iam|sts)::\d{12}:[\x21-\x7e]{1,2000}$/.test(principal))
    return undefined;
  if (
    identity?.type === "AssumedRole" &&
    (typeof identity.arn !== "string" ||
      !/^arn:aws:sts::\d{12}:assumed-role\//.test(identity.arn) ||
      !/^arn:aws:iam::\d{12}:role\//.test(principal) ||
      identity.arn.split(":")[4] !== principal.split(":")[4] ||
      identity.arn.split("/")[1] !== principal.split("/").at(-1))
  )
    return undefined;
  // LookupEvents includes EndTime. The following query owns that instant.
  return at === query.end ? null : { id: event.eventId, principal, at };
}

export async function readCreationPage(
  trail: Pick<CloudTrailLookupClient, "lookupEvents">,
  query: HistoryQuery,
  token: string | null,
  now = Date.now,
): Promise<HistoryPage> {
  try {
    const page = await trail.lookupEvents(
      {
        attribute: { key: "EventName", value: query.name },
        startTime: new Date(query.start),
        endTime: new Date(query.end),
        maxResults: 50,
      },
      token,
      true,
    );
    const date = page.date?.getTime() ?? NaN;
    if (!(date >= query.end + HISTORY_LAG_MS) || Math.abs(date - now()) > 60_000)
      return { ok: false, reason: "unreadable page" };
    const events = [];
    let gaps = page.gaps ?? 0;
    for (const row of page.items) {
      try {
        const event = eventOf(row, query);
        if (event === undefined) gaps++;
        else if (event !== null) events.push(event);
      } catch {
        gaps++;
      }
    }
    if (page.next !== null && !/^[\x21-\x7e]{1,8192}$/.test(page.next)) return { ok: false, reason: "unreadable page" };
    return { ok: true, events, next: page.next, ...(gaps === 0 ? {} : { gaps }) };
  } catch (e) {
    if (isRefusal(e)) return { ok: false, reason: "denied" };
    if (e instanceof AwsError) {
      if (e.kind === "throttled") return { ok: false, reason: "throttled" };
      if (e.code === "InvalidNextTokenException") return { ok: false, reason: "cursor expired" };
    }
    return { ok: false, reason: "unreadable page" };
  }
}
