import { AwsError } from "../http.js";
import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { int, list, map, opt, req, str, struct } from "../shape.js";
import {
  checkDate,
  checkPattern,
  checkText,
  checkToken,
  clientOptions,
  type ServiceOptions,
  utf8Bytes,
} from "./service.js";

// EventBridge (JSON 1.1): the relay event the Witness puts on the hub's bus for every alarm transition (3.8 step 18),
// and the plane reads of the hub's rules (3.8 step 9: DEADMAN_ANCHOR, WITNESS_BEAT, RELAY, WATCHERS, FORWARDERS).
// PutEvents can accept some entries and refuse others in one answer.

const TARGET = "AWSEvents";

const RULE_NAME = /^[.\-_A-Za-z0-9]{1,64}$/;
const BUS = /^(arn:aws(-[a-z]+)*:events:[a-z0-9-]+:\d{12}:event-bus\/)?[/.\-_A-Za-z0-9]{1,256}$/;
const SOURCE = /^[\x21-\x7e]{1,256}$/;
const STATE = /^(ENABLED|DISABLED|ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS)$/;
// AWS's limits: 10 entries a call, 256 KiB in all by its own count.
const MAX_ENTRIES = 10;
const MAX_PUT_BYTES = 262_144;

export interface PutEventsEntry {
  readonly source: string;
  readonly detailType: string;
  // A JSON object, as text.
  readonly detail: string;
  readonly eventBusName?: string | undefined;
  readonly resources?: readonly string[] | undefined;
  readonly time?: Date | undefined;
}

export type PutEventsOutcome =
  | { readonly ok: true; readonly eventId: string }
  | { readonly ok: false; readonly errorCode: string };

export interface Rule {
  readonly name: string;
  readonly arn: string;
  readonly state: string;
  readonly eventPattern: string | null;
  readonly scheduleExpression: string | null;
  readonly description: string | null;
  readonly roleArn: string | null;
  readonly managedBy: string | null;
  readonly eventBusName: string | null;
}

export interface Target {
  readonly id: string;
  readonly arn: string;
  readonly roleArn: string | null;
  readonly input: string | null;
  readonly inputPath: string | null;
  readonly inputTransformer: {
    readonly inputPathsMap: Readonly<Record<string, string>> | null;
    readonly inputTemplate: string;
  } | null;
}

export interface EventsClient {
  // One outcome per entry, in the order sent.
  putEvents(entries: readonly PutEventsEntry[]): Promise<readonly PutEventsOutcome[]>;
  describeRule(name: string, eventBusName?: string): Promise<Rule>;
  listRules(namePrefix: string | null, eventBusName: string | null, token: string | null): Promise<Page<Rule>>;
  listTargetsByRule(rule: string, eventBusName: string | null, token: string | null): Promise<Page<Target>>;
}

const Text = str({ maxLength: 2048 });
const Pattern = str({ maxLength: 4096 });

const RULE_FIELDS = {
  Name: req(str({ pattern: RULE_NAME })),
  Arn: req(Text),
  State: req(str({ pattern: STATE })),
  EventPattern: opt(Pattern),
  ScheduleExpression: opt(str({ maxLength: 256 })),
  Description: opt(str({ maxLength: 512 })),
  RoleArn: opt(Text),
  ManagedBy: opt(str({ maxLength: 128 })),
  EventBusName: opt(Text),
};
const RULE = struct(RULE_FIELDS);

const TARGET_SHAPE = struct({
  Id: req(str({ pattern: /^[.\-_A-Za-z0-9]{1,64}$/ })),
  Arn: req(Text),
  RoleArn: opt(Text),
  Input: opt(str({ maxLength: 8192 })),
  InputPath: opt(str({ maxLength: 256 })),
  InputTransformer: opt(
    struct({
      InputPathsMap: opt(map(str({ maxLength: 256 }), { maxEntries: 100 })),
      InputTemplate: req(str({ maxLength: 8192 })),
    }),
  ),
});

function ruleOf(r: {
  readonly Name: string;
  readonly Arn: string;
  readonly State: string;
  readonly EventPattern: string | null;
  readonly ScheduleExpression: string | null;
  readonly Description: string | null;
  readonly RoleArn: string | null;
  readonly ManagedBy: string | null;
  readonly EventBusName: string | null;
}): Rule {
  return {
    name: r.Name,
    arn: r.Arn,
    state: r.State,
    eventPattern: r.EventPattern,
    scheduleExpression: r.ScheduleExpression,
    description: r.Description,
    roleArn: r.RoleArn,
    managedBy: r.ManagedBy,
    eventBusName: r.EventBusName,
  };
}

function bus(v: string): string {
  return checkPattern(v, BUS, "event bus name");
}

function putEntries(entries: readonly PutEventsEntry[]) {
  if (entries.length < 1 || entries.length > MAX_ENTRIES) throw new ProtocolInputError("1 to 10 entries a call");
  let bytes = 0;
  const out = entries.map((e) => {
    checkPattern(e.source, SOURCE, "event source");
    checkText(e.detailType, "detail type", { max: 128 });
    checkText(e.detail, "detail", { max: MAX_PUT_BYTES });
    const resources = e.resources ?? [];
    for (const r of resources) checkText(r, "resource", { max: 2048 });
    // AWS's own count: the UTF-8 bytes of these fields, and 14 for a time.
    bytes += utf8Bytes(e.source) + utf8Bytes(e.detailType) + utf8Bytes(e.detail);
    for (const r of resources) bytes += utf8Bytes(r);
    if (e.time !== undefined) {
      checkDate(e.time, "event time");
      bytes += 14;
    }
    return {
      Time: e.time,
      Source: e.source,
      Resources: e.resources === undefined ? undefined : [...resources],
      DetailType: e.detailType,
      Detail: e.detail,
      EventBusName: e.eventBusName === undefined ? undefined : bus(e.eventBusName),
    };
  });
  if (bytes > MAX_PUT_BYTES) throw new ProtocolInputError("entries are over 256 KiB");
  return out;
}

export function eventsClient(opts: ServiceOptions): EventsClient {
  const client = jsonClient({ ...clientOptions("events", opts), version: "1.1", targetPrefix: TARGET });
  return {
    async putEvents(entries) {
      const r = await client.call(
        "PutEvents",
        { Entries: putEntries(entries) },
        struct({
          FailedEntryCount: req(int()),
          Entries: req(
            list(
              struct({
                EventId: opt(str({ pattern: /^[\x21-\x7e]{1,128}$/ })),
                ErrorCode: opt(str({ maxLength: 128 })),
              }),
              { maxItems: MAX_ENTRIES },
            ),
          ),
        }),
      );
      const got = r.value.Entries;
      const outcomes = got.map((e): PutEventsOutcome | null => {
        // Exactly one of the two: an id for an accepted entry, a code for a refused one.
        if (e.EventId !== null && e.ErrorCode === null) return { ok: true, eventId: e.EventId };
        if (e.EventId === null && e.ErrorCode !== null) return { ok: false, errorCode: e.ErrorCode };
        return null;
      });
      const failed = outcomes.filter((o) => o !== null && !o.ok).length;
      if (got.length !== entries.length || outcomes.includes(null) || failed !== r.value.FailedEntryCount) {
        throw new AwsError("events", "PutEvents", "malformed", r.status, "MalformedResponse", r.requestId);
      }
      return outcomes as PutEventsOutcome[];
    },

    async describeRule(name, eventBusName) {
      const r = await client.call(
        "DescribeRule",
        {
          Name: checkPattern(name, RULE_NAME, "rule name"),
          EventBusName: eventBusName === undefined ? undefined : bus(eventBusName),
        },
        RULE,
      );
      return ruleOf(r.value);
    },

    async listRules(namePrefix, eventBusName, token) {
      const r = await client.call(
        "ListRules",
        {
          NamePrefix: namePrefix === null ? undefined : checkPattern(namePrefix, RULE_NAME, "rule name prefix"),
          EventBusName: eventBusName === null ? undefined : bus(eventBusName),
          NextToken: checkToken(token, 2048),
        },
        struct({ Rules: opt(list(RULE, { maxItems: 100 })), NextToken: opt(str({ maxLength: 2048 })) }),
      );
      return { items: (r.value.Rules ?? []).map(ruleOf), next: r.value.NextToken };
    },

    async listTargetsByRule(rule, eventBusName, token) {
      const r = await client.call(
        "ListTargetsByRule",
        {
          Rule: checkPattern(rule, RULE_NAME, "rule name"),
          EventBusName: eventBusName === null ? undefined : bus(eventBusName),
          NextToken: checkToken(token, 2048),
        },
        struct({ Targets: opt(list(TARGET_SHAPE, { maxItems: 100 })), NextToken: opt(str({ maxLength: 2048 })) }),
      );
      return {
        items: (r.value.Targets ?? []).map((t) => ({
          id: t.Id,
          arn: t.Arn,
          roleArn: t.RoleArn,
          input: t.Input,
          inputPath: t.InputPath,
          inputTransformer:
            t.InputTransformer === null
              ? null
              : { inputPathsMap: t.InputTransformer.InputPathsMap, inputTemplate: t.InputTransformer.InputTemplate },
        })),
        next: r.value.NextToken,
      };
    },
  };
}
