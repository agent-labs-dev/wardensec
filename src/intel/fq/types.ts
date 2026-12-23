import { z } from "zod";
import { EventFamily, IpClass } from "../../model/event.js";
import { FindingState, RuleId } from "../../model/finding.js";
import { Eid, FindingId, Handle, Tid } from "../../model/primitives.js";
import { BASES, CONFIDENCES, MATCH_STATUSES, TARGETS } from "../../vulns/match/confidence.js";
import { BANDS } from "../../vulns/rank.js";

// FQ, the query language. A query is a JSON syntax tree: a zod discriminated union with a strict object for every
// member.

// The closed refusal codes (step 1). FQ_BUDGET is the cost estimate's; the validator produces the rest.
export const FQ_REFUSAL_CODES = [
  "FQ_SCHEMA",
  "FQ_UNKNOWN_REF",
  "FQ_KIND_MISMATCH",
  "FQ_VOCAB",
  "FQ_WINDOW",
  "FQ_LIMIT",
  "FQ_DUPLICATE",
  "FQ_BUDGET",
  "FQ_GRAPH_UNAVAILABLE",
] as const;
export type FqRefusalCode = (typeof FQ_REFUSAL_CODES)[number];

// The bounds the validator holds a query to.
export const FQ_LIMITS = Object.freeze({
  rows_min: 1,
  rows_max: 50,
  event_names_max: 8,
  history_days_min: 1,
  history_days_max: 30,
  // A window starts no earlier than this many days before the store's horizon.
  window_days: 30,
});

// The aggregate dimensions keyed by a principal (model/aggregates.ts DailyAggregate).
export const BASELINE_DIMENSIONS = [
  "principal_event",
  "principal_regions",
  "principal_secret_pairs",
  "principal_net",
  "denied",
  "first_seen",
  "instance_types",
  "ecr_puller",
  "bedrock_principals",
] as const;
export const BaselineDimension = z.enum(BASELINE_DIMENSIONS);
export type BaselineDimension = z.infer<typeof BaselineDimension>;

// A schema cap on lists, far above any validator bound: it only stops a payload from being large.
const LIST_CAP = 64;
// A word a query names (an event name, a region): a short code-like string. Membership is the validator's.
const Word = z.string().regex(/^[A-Za-z0-9._-]{1,128}$/);

export const Ref = z.union([Handle, Eid, Tid]);
export type Ref = z.infer<typeof Ref>;

// HourBucket: an hour, UTC, as the projector writes it (llm/project.ts).
export const HourBucketSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}$/);
export const Window = z.strictObject({ from: HourBucketSchema.optional(), to: HourBucketSchema.optional() });
export type Window = z.infer<typeof Window>;

const Count = z.number().int().safe();

export const EventsQ = z.strictObject({
  op: z.literal("events"),
  where: z.strictObject({
    actor: Ref.optional(),
    credential: Ref.optional(),
    resource: Ref.optional(),
    network: Ref.optional(),
    family: EventFamily.optional(),
    event_name: z.array(Word).max(LIST_CAP).optional(),
    failed: z.boolean().optional(),
    read_only: z.boolean().optional(),
    ip_class: z.array(IpClass).max(LIST_CAP).optional(),
  }),
  window: Window.optional(),
  limit: Count,
});
export type EventsQ = z.infer<typeof EventsQ>;

const Hops = z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4), z.literal(5), z.literal(6)]);

export const Query = z.discriminatedUnion("op", [
  EventsQ,
  z.strictObject({
    op: z.literal("count"),
    of: EventsQ,
    by: z.enum(["event_name", "actor", "region", "hour", "ip_class"]),
  }),
  z.strictObject({ op: z.literal("entity"), ref: Ref }),
  z.strictObject({
    op: z.literal("lineage"),
    from: Ref,
    kind: z.enum(["credential", "session"]),
    depth: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  }),
  z.strictObject({ op: z.literal("reach"), from: Ref, to: z.union([Ref, z.literal("jewels")]), max_hops: Hops }),
  z.strictObject({ op: z.literal("reached_by"), to: Ref, max_hops: Hops }),
  z.strictObject({ op: z.literal("baseline"), actor: Ref, dimension: BaselineDimension }),
  z.strictObject({
    op: z.literal("findings"),
    where: z.strictObject({
      subject: Ref.optional(),
      rule: RuleId.optional(),
      state: z.array(FindingState).max(LIST_CAP).optional(),
    }),
  }),
  z.strictObject({ op: z.literal("history"), finding: FindingId, days: Count }),
  z.strictObject({
    op: z.literal("coverage"),
    scope: z.strictObject({ account: Handle.optional(), region: Word.optional() }),
    family: EventFamily.optional(),
    event_name: Word.optional(),
  }),
]);
export type Query = z.infer<typeof Query>;
export type QueryOp = Query["op"];

// Where a reference sits in a query, and the reference kinds each place admits. A word handle (STR#, tok-) names text,
// never an entity, and is admitted nowhere.
export const REF_SLOTS = [
  "actor",
  "credential",
  "resource",
  "network",
  "entity",
  "lineage_from",
  "reach_from",
  "reach_to",
  "subject",
  "account",
] as const;
export type RefSlot = (typeof REF_SLOTS)[number];

export type RefKind = "user" | "res" | "acct" | "cred" | "sess" | "net" | "eid" | "tid" | "word";

export const SLOT_KINDS: Readonly<Record<RefSlot, readonly RefKind[]>> = Object.freeze({
  actor: ["user"],
  credential: ["cred"],
  resource: ["res", "eid"],
  network: ["net"],
  entity: ["user", "res", "acct", "cred", "sess", "net", "eid"],
  lineage_from: ["user", "cred", "sess", "tid"],
  reach_from: ["user", "res", "eid"],
  reach_to: ["user", "res", "eid"],
  subject: ["user", "res", "eid"],
  account: ["acct"],
});

export function refKind(ref: string): RefKind {
  if (ref.startsWith("e/")) return "eid";
  if (ref.startsWith("t/")) return "tid";
  if (ref.startsWith("user-")) return "user";
  if (ref.startsWith("res-")) return "res";
  if (ref.startsWith("acct-")) return "acct";
  if (ref.startsWith("cred-")) return "cred";
  if (ref.startsWith("sess-")) return "sess";
  if (ref.startsWith("net-")) return "net";
  return "word";
}

// A refusal: the code and, when a reference decided it, the place it sat. Never the offending text.
export interface FqRefusal {
  readonly ok: false;
  readonly code: FqRefusalCode;
  readonly slot?: RefSlot;
}

// The relations a query may name beside events and findings, with the fields each carries.
export type FqRelationField =
  | { readonly name: string; readonly type: "enum"; readonly values: readonly string[] }
  | { readonly name: string; readonly type: "handle"; readonly kinds: readonly RefKind[] };

export const FQ_RELATIONS: Readonly<Record<"vuln.match", readonly FqRelationField[]>> = Object.freeze({
  "vuln.match": Object.freeze([
    { name: "band", type: "enum", values: BANDS },
    { name: "confidence", type: "enum", values: CONFIDENCES },
    { name: "basis", type: "enum", values: BASES },
    { name: "status", type: "enum", values: MATCH_STATUSES },
    { name: "target", type: "enum", values: TARGETS },
    { name: "resource", type: "handle", kinds: ["res", "eid"] },
    { name: "package", type: "handle", kinds: ["word"] },
    { name: "advisory", type: "handle", kinds: ["word"] },
  ] as const satisfies readonly FqRelationField[]),
});
