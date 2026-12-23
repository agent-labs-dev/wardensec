import { createHash } from "node:crypto";
import { EVENT_FAMILY_KEYS, EventFamily, IpClass, PrincipalType, UaClass } from "../../model/event.js";
import { EVIDENCE_KINDS, type EvidenceKind } from "../../model/evidence.js";
import { KIND_SPECS, type KindSpec, type TrustedSpec } from "../../normalise/kinds.js";
import { canonicalJson, type Json } from "../../release/canon.js";

// The WDC1 field table: for every asset kind and for the event record, the closed, typed list of fields a customer rule
// may read.

export const FIELD_TYPES = ["bool", "enum", "int", "age_days", "cidr", "account", "ref", "tags", "keyed_text"] as const;
export type FieldType = (typeof FIELD_TYPES)[number];

// How a value is stored on the record: - plain: the typed value at `path`; - keyed: a keyed hash at `<path>_h` (the
// normaliser's `id`, `named` specs); - keyed_or_plain: a fixed-vocabulary literal at `path`, or a keyed hash at
// `<path>_h` (`arn`, `cidr`, `reserved`); - hash: `path` itself holds a keyed hash (the event record's `arn_h` fields,
// a resource's `stable_id_h`).
export type FieldStore = "plain" | "keyed" | "keyed_or_plain" | "hash";

export interface FieldRead {
  readonly from: "material" | "volatile" | "source" | "resource" | "event";
  // Dotted path; a segment ending in `[]` is a list whose every element is read.
  readonly path: string;
  readonly store: FieldStore;
}

export interface FieldDef {
  readonly name: string;
  readonly type: FieldType;
  // enum: the closed list of values; `vocab: "region"` admits the AWS region names (and "global" on asset kinds).
  readonly values?: readonly string[];
  readonly vocab?: "region";
  // A list on the record: an atom holds when some element satisfies it.
  readonly many: boolean;
  // Names, paths, tags, namespaces, registries: compared only as keyed hashes, only by eq, ne, in and has_tag.
  readonly attacker_text: boolean;
  // The evidence kind the field is read from; "event" for the event record (its needs come from the rule's calls).
  readonly need: EvidenceKind | "event";
  readonly read: FieldRead;
}

export interface FieldTable {
  readonly v: 1;
  readonly kinds: Readonly<Partial<Record<EvidenceKind, readonly FieldDef[]>>>;
  readonly event: readonly FieldDef[];
}

// Kinds whose live records are not built from KIND_SPECS (see above).
export function kindInTable(kind: EvidenceKind): boolean {
  return !kind.startsWith("k8s.");
}

// Where the normaliser puts a suffixed leaf (normalise/evidence.ts suffixLast): on the last segment's name, before a
// list marker, so `a.b[]` keys to `a.b_h[]` and `a[].b` to `a[].b_h`.
export function suffixLast(path: string, suffix: string): string {
  const dot = path.lastIndexOf(".");
  const head = dot === -1 ? "" : path.slice(0, dot + 1);
  const last = path.slice(dot + 1);
  return last.endsWith("[]") ? `${head}${last.slice(0, -2)}${suffix}[]` : `${head}${last}${suffix}`;
}

// The field one normaliser spec yields, or null when the spec carries nothing a rule may compare.
function fromSpec(kind: EvidenceKind, cls: "material" | "volatile", path: string, spec: TrustedSpec): FieldDef | null {
  const many = path.includes("[]");
  const base = { name: path, many, need: kind } as const;
  const read = (store: FieldStore, p = path): FieldRead => ({ from: cls, path: p, store });
  switch (spec.t) {
    case "bool":
      return { ...base, type: "bool", attacker_text: false, read: read("plain") };
    case "int":
    case "number":
      return { ...base, type: "int", attacker_text: false, read: read("plain") };
    case "timestamp":
      return { ...base, type: "age_days", attacker_text: false, read: read("plain") };
    case "enum":
      return { ...base, type: "enum", values: [...spec.values], attacker_text: false, read: read("plain") };
    case "account":
      return { ...base, type: "account", attacker_text: false, read: read("plain") };
    case "id":
      return { ...base, type: "ref", attacker_text: false, read: read("keyed") };
    case "arn":
      return { ...base, type: "ref", attacker_text: false, read: read("keyed_or_plain") };
    case "cidr":
      return { ...base, type: "cidr", attacker_text: false, read: read("keyed_or_plain") };
    case "reserved":
      return { ...base, type: "keyed_text", attacker_text: true, read: read("keyed_or_plain") };
    case "named":
      return { ...base, type: "keyed_text", attacker_text: true, read: read("keyed") };
    case "shape":
      return {
        ...base,
        type: "enum",
        values: ["credential", "plain"],
        attacker_text: false,
        read: read("plain", suffixLast(path, "_shape")),
      };
    case "token":
    case "policy":
    case "digest":
      return null;
  }
}

// Fields every asset kind carries: where the record was read, and its own keyed identity (what `is` picks).
function commonFields(kind: EvidenceKind): FieldDef[] {
  return [
    {
      name: "account",
      type: "account",
      many: false,
      attacker_text: false,
      need: kind,
      read: { from: "source", path: "account", store: "plain" },
    },
    {
      name: "region",
      type: "enum",
      vocab: "region",
      many: false,
      attacker_text: false,
      need: kind,
      read: { from: "source", path: "region", store: "plain" },
    },
    {
      name: "id",
      type: "ref",
      many: false,
      attacker_text: false,
      need: kind,
      read: { from: "resource", path: "stable_id_h", store: "hash" },
    },
  ];
}

export function kindFields(kind: EvidenceKind, spec: KindSpec): FieldDef[] {
  const out = commonFields(kind);
  const seen = new Set(out.map((f) => f.name));
  for (const f of spec.fields) {
    if (f.cls !== "material" && f.cls !== "volatile") continue;
    const def = fromSpec(kind, f.cls, f.path, f.spec);
    // A path listed twice (a derived marker over a raw field) keeps its first reading.
    if (def === null || seen.has(def.name)) continue;
    seen.add(def.name);
    out.push(def);
  }
  return out;
}

const ev = (
  name: string,
  type: FieldType,
  path: string,
  store: FieldStore,
  extra: Partial<Pick<FieldDef, "values" | "vocab" | "many">> = {},
): FieldDef => ({
  name,
  type,
  many: extra.many ?? false,
  attacker_text: false,
  need: "event",
  read: { from: "event", path, store },
  ...(extra.values === undefined ? {} : { values: extra.values }),
  ...(extra.vocab === undefined ? {} : { vocab: extra.vocab }),
});

// Every call Warden can receive, as `<source>|<name>` (model/event.ts EVENT_FAMILY_KEYS).
export const RECEIVABLE_CALLS: readonly string[] = [
  ...new Set(EventFamily.options.flatMap((f) => EVENT_FAMILY_KEYS[f])),
].sort();

// The event record's typed fields (model/event.ts EventRecord).
export const EVENT_FIELDS: readonly FieldDef[] = [
  ev("call", "enum", "call", "plain", { values: RECEIVABLE_CALLS }),
  ev("failed", "bool", "failed", "plain"),
  ev("read_only", "bool", "read_only", "plain"),
  ev("principal.type", "enum", "principal.type", "plain", { values: PrincipalType.options }),
  ev("principal", "ref", "principal.arn_h", "hash"),
  ev("principal.account", "account", "principal.account", "plain"),
  ev("principal.in_org", "bool", "principal.in_org", "plain"),
  ev("principal.is_deployer", "bool", "principal.is_deployer", "plain"),
  ev("mfa", "bool", "principal.mfa", "plain"),
  ev("via_service", "bool", "via_service", "plain"),
  ev("source.ip_class", "enum", "src.ip_class", "plain", { values: IpClass.options }),
  ev("region", "enum", "region", "plain", { vocab: "region" }),
  ev("account", "account", "account", "plain"),
  ev("ua_class", "enum", "ua_class", "plain", { values: UaClass.options }),
  ev("resource", "ref", "resources[].arn_h", "hash", { many: true }),
];

export function buildFieldTable(specs: Readonly<Partial<Record<EvidenceKind, KindSpec>>> = KIND_SPECS): FieldTable {
  const kinds: Partial<Record<EvidenceKind, readonly FieldDef[]>> = {};
  for (const kind of EVIDENCE_KINDS) {
    const spec = specs[kind];
    if (spec === undefined || !kindInTable(kind)) continue;
    kinds[kind] = kindFields(kind, spec);
  }
  return { v: 1, kinds, event: EVENT_FIELDS };
}

/** The exact bytes of `rule-fields.json` for a table: canonical JSON and a newline. */
export function ruleFieldsJson(table: FieldTable): Buffer {
  return Buffer.from(`${canonicalJson(table as unknown as Json)}\n`, "utf8");
}

export function fieldsSha256(table: FieldTable): string {
  return createHash("sha256").update(ruleFieldsJson(table)).digest("hex");
}

export const FIELD_TABLE: FieldTable = buildFieldTable();
export const FIELDS_SHA256: string = fieldsSha256(FIELD_TABLE);

export function fieldsOf(table: FieldTable, over: EvidenceKind | "event"): readonly FieldDef[] | undefined {
  return over === "event" ? table.event : table.kinds[over];
}

export function fieldOf(table: FieldTable, over: EvidenceKind | "event", name: string): FieldDef | undefined {
  return fieldsOf(table, over)?.find((f) => f.name === name);
}
