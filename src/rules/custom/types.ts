import { z } from "zod";
import { EvidenceKind } from "../../model/evidence.js";
import { AttckId, TemplateId } from "../../model/finding.js";

// WDC1, the customer rule language.

export const WDC1_LIMITS = Object.freeze({
  depth: 4,
  nodes: 64,
  children: 16,
  in_list: 64,
  cidr_list: 32,
  account_list: 64,
  ref_list: 64,
  calls: 16,
  body_bytes: 8192,
  literal_bytes: 128,
  title: 80,
  what: 280,
  techniques: 8,
  fixtures: 20,
  fixture_values: 64,
});

// A schema cap far above every validator bound.
const WIDE = 256;

export const FieldName = z
  .string()
  .regex(/^[A-Za-z0-9_.]+(\[\])?(\.[A-Za-z0-9_]+(\[\])?)*$/)
  .max(160);
export type FieldName = z.infer<typeof FieldName>;

// A literal: the keeper's own word (printable ASCII), a finite number or a boolean. Text is never interpreted: it is
// compared, as a keyed hash where the field is attacker text, and rendered escaped.
const PrintableAscii = /^[\x20-\x7e]*$/;
export const LitText = z
  .string()
  .min(1)
  .max(WIDE * 4)
  .regex(PrintableAscii);
export const Lit = z.union([LitText, z.number().refine(Number.isFinite), z.boolean()]);
export type Lit = z.infer<typeof Lit>;

// A record picked from the inventory: its keyed identity (resource.stable_id_h), never a run-scoped handle.
export const RefH = z.string().regex(/^[0-9a-f]{32}$/);

export type P =
  | { all: P[] }
  | { any: P[] }
  | { not: P }
  | { eq: [FieldName, Lit] }
  | { ne: [FieldName, Lit] }
  | { in: [FieldName, Lit[]] }
  | { exists: FieldName }
  | { lt: [FieldName, number] }
  | { le: [FieldName, number] }
  | { gt: [FieldName, number] }
  | { ge: [FieldName, number] }
  | { cidr_in: [FieldName, string[]] }
  | { account_in: [FieldName, string[]] }
  | { is: [FieldName, string[]] }
  | { has_tag: { key: string; value?: string } };

const Num = z.number().refine(Number.isFinite);

export const P: z.ZodType<P> = z.lazy(() =>
  z.union([
    z.strictObject({ all: z.array(P).min(1).max(WIDE) }),
    z.strictObject({ any: z.array(P).min(1).max(WIDE) }),
    z.strictObject({ not: P }),
    z.strictObject({ eq: z.tuple([FieldName, Lit]) }),
    z.strictObject({ ne: z.tuple([FieldName, Lit]) }),
    z.strictObject({ in: z.tuple([FieldName, z.array(Lit).min(1).max(WIDE)]) }),
    z.strictObject({ exists: FieldName }),
    z.strictObject({ lt: z.tuple([FieldName, Num]) }),
    z.strictObject({ le: z.tuple([FieldName, Num]) }),
    z.strictObject({ gt: z.tuple([FieldName, Num]) }),
    z.strictObject({ ge: z.tuple([FieldName, Num]) }),
    z.strictObject({ cidr_in: z.tuple([FieldName, z.array(z.string().max(64)).min(1).max(WIDE)]) }),
    z.strictObject({ account_in: z.tuple([FieldName, z.array(z.string().max(64)).min(1).max(WIDE)]) }),
    z.strictObject({ is: z.tuple([FieldName, z.array(RefH).min(1).max(WIDE)]) }),
    z.strictObject({
      has_tag: z.strictObject({ key: LitText, value: LitText.optional() }),
    }),
  ]),
) as z.ZodType<P>;

// The declared relations (relations.ts); membership is the validator's.
export const RelationId = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);

export const AssetMatch = z.strictObject({
  over: z.literal("asset"),
  kind: EvidenceKind,
  where: P,
  join: z.strictObject({ via: RelationId, where: P, mode: z.enum(["any", "none"]) }).optional(),
});
export type AssetMatch = z.infer<typeof AssetMatch>;

// `<service>.amazonaws.com|<EventName>`, as model/event.ts keys a family member.
export const CallKey = z.string().regex(/^[a-z0-9.-]{1,64}\.amazonaws\.com\|[A-Za-z0-9]{1,128}$/);

export const EventMatch = z.strictObject({
  over: z.literal("event"),
  calls: z.array(CallKey).min(1).max(WIDE),
  where: P,
  count: z
    .strictObject({
      at_least: z.number().int().min(2).max(1000),
      within_minutes: z.number().int().min(1).max(60),
      per: z.enum(["principal", "session", "source_net", "account"]),
    })
    .optional(),
  first_time: z
    .strictObject({ dimension: z.enum(["principal_event", "principal_regions", "principal_net"]) })
    .optional(),
  principal: z.strictObject({ where: P }).optional(),
});
export type EventMatch = z.infer<typeof EventMatch>;

// A typed fixture value as the interpreter reads it: a plain typed value, or a keyed hash. Never text.
export const FixtureValue = z.union([
  z.boolean(),
  z.number().refine(Number.isFinite),
  z.string().regex(/^[A-Za-z0-9_.:/*+=|-]{1,160}$/),
  z.strictObject({ h: z.string().regex(/^[0-9a-f]{32}$/) }),
]);
export type FixtureValue = z.infer<typeof FixtureValue>;

// One captured record: each field the rule reads, as the list of values it held (a scalar is a list of one); a field
// the record did not carry is absent.
export const FixtureRow = z.strictObject({
  fields: z.record(FieldName, z.array(FixtureValue).max(WIDE)),
  // The joined records' rows, for a rule with a join: what the relation reached from this record.
  joined: z
    .array(z.strictObject({ fields: z.record(FieldName, z.array(FixtureValue).max(WIDE)) }))
    .max(WIDE)
    .optional(),
});
export type FixtureRow = z.infer<typeof FixtureRow>;

export const Wdc1Severity = z.enum(["info", "low", "medium", "high"]);

export const Wdc1Rule = z.strictObject({
  lang: z.literal("wdc1"),
  id: z.string().regex(/^CR-[0-9]{3}$/),
  version: z.number().int().min(1).max(1_000_000),
  title: z.string().min(1).max(WIDE).regex(PrintableAscii),
  what: z
    .string()
    .min(1)
    .max(WIDE * 4)
    .regex(PrintableAscii),
  // critical is reserved for Warden's own rules.
  severity: Wdc1Severity,
  fields_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  match: z.discriminatedUnion("over", [AssetMatch, EventMatch]),
  fix: TemplateId.optional(),
  techniques: z.array(AttckId).max(WIDE).optional(),
  tests: z.strictObject({
    matched: z.array(FixtureRow).max(WIDE),
    unmatched: z.array(FixtureRow).max(WIDE),
  }),
});
export type Wdc1Rule = z.infer<typeof Wdc1Rule>;

// A vendor pack rule: WDC1 under a `P-` id, and it may be critical.
export const PackRule = Wdc1Rule.extend({
  id: z.string().regex(/^P-[0-9]{3}$/),
  severity: z.enum(["info", "low", "medium", "high", "critical"]),
});
export type PackRule = z.infer<typeof PackRule>;
