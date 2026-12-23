// The rule wizard: /rules/new and /rules/<id>/edit.

import { createHash } from "node:crypto";
import { z } from "zod";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { EvidenceKind } from "../../model/evidence.js";
import { AttckId, TemplateId } from "../../model/finding.js";
import { AccountId } from "../../model/primitives.js";
import { callAvailable, type ReadCalls } from "../../model/read-calls.js";
import type { RuleDraftStructure } from "../../model/rule-draft.js";
import { displayNameOf } from "../../normalise/handles.js";
import { escHtml } from "../../render/dashboard.js";
import { displayNameHtml } from "../../render/escape.js";
import { type FieldDef, type FieldTable, fieldOf, fieldsOf, RECEIVABLE_CALLS } from "../../rules/custom/fields.js";
import { PreviewFile, previewKey } from "../../rules/custom/preview.js";
import {
  CallKey,
  type FixtureRow,
  type P,
  RelationId,
  WDC1_LIMITS,
  type Wdc1Rule,
  Wdc1Severity,
} from "../../rules/custom/types.js";
import { admits, isWdcRefusal, validateRule } from "../../rules/custom/validate.js";
import { renderPolicyEntryForm } from "../authority/policy-form.js";
import {
  assetKindParts,
  FIELD_TYPE_WORDS,
  FIRST_TIME_WORDS,
  OP_WORDS,
  PER_WORDS,
  PREVIEW_REFUSAL_WORDS,
  type PreviewRefusal,
  RULE_WORDS,
  SEVERITY_WORDS,
  WIZARD_STEPS,
} from "../words/rules.js";
import { WAIT_WORDS } from "../words/settings.js";

// ---------------------------------------------------------------------------------------------------------------
//
// The draft

const PrintableText = (max: number) =>
  z
    .string()
    .max(max)
    .regex(/^[\x20-\x7e]*$/);
const Literal = z.union([PrintableText(WDC1_LIMITS.literal_bytes), z.number().refine(Number.isFinite), z.boolean()]);

/** One condition as the wizard holds it: a field, an operator, and the keeper's value or values. */
export const WizardCondition = z.strictObject({
  field: z.string().min(1).max(160),
  op: z.enum(["eq", "ne", "in", "exists", "lt", "le", "gt", "ge", "cidr_in", "account_in", "is", "has_tag"]),
  value: Literal.optional(),
  values: z.array(Literal).max(WDC1_LIMITS.in_list).optional(),
  tag_key: PrintableText(WDC1_LIMITS.literal_bytes).optional(),
  tag_value: PrintableText(WDC1_LIMITS.literal_bytes).optional(),
});
export type WizardCondition = z.infer<typeof WizardCondition>;

export const WizardDraft = z.strictObject({
  id: z.string().regex(/^CR-[0-9]{3}$/),
  version: z.number().int().min(1).max(1_000_000),
  over: z.enum(["asset", "event"]).nullable(),
  kind: EvidenceKind.nullable(),
  calls: z.array(CallKey).max(WDC1_LIMITS.calls),
  combine: z.enum(["all", "any"]),
  conds: z.array(WizardCondition).max(WDC1_LIMITS.children),
  join: z
    .strictObject({ via: RelationId, mode: z.enum(["any", "none"]), conds: z.array(WizardCondition).max(16) })
    .nullable(),
  count: z
    .strictObject({
      at_least: z.number().int().min(2).max(1000),
      within_minutes: z.number().int().min(1).max(60),
      per: z.enum(["principal", "session", "source_net", "account"]),
    })
    .nullable(),
  first_time: z.enum(["principal_event", "principal_regions", "principal_net"]).nullable(),
  title: PrintableText(WDC1_LIMITS.title).nullable(),
  what: PrintableText(WDC1_LIMITS.what).nullable(),
  severity: Wdc1Severity.nullable(),
  fix: TemplateId.nullable(),
  techniques: z.array(AttckId).max(WDC1_LIMITS.techniques),
  /** Drafted by an agent: only the structure came from it; the page says so on every step. */
  agent: z.boolean(),
});
export type WizardDraft = z.infer<typeof WizardDraft>;

export function emptyDraft(id: string, version = 1): WizardDraft {
  return {
    id,
    version,
    over: null,
    kind: null,
    calls: [],
    combine: "all",
    conds: [],
    join: null,
    count: null,
    first_time: null,
    title: null,
    what: null,
    severity: null,
    fix: null,
    techniques: [],
    agent: false,
  };
}

/** The draft a posted `d` field carries, or null when it is not one. */
export function readDraft(raw: string | null): WizardDraft | null {
  if (raw === null || raw.length > 16 * 1024) return null;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  const r = WizardDraft.safeParse(v);
  return r.success ? r.data : null;
}

export function draftText(d: WizardDraft): string {
  return canon(d as unknown as Json);
}

// ---------------------------------------------------------------------------------------------------------------
//
// From the draft to WDC1

function atomOf(c: WizardCondition): P | null {
  const f = c.field;
  switch (c.op) {
    case "exists":
      return { exists: f };
    case "eq":
    case "ne":
      return c.value === undefined ? null : ({ [c.op]: [f, c.value] } as P);
    case "lt":
    case "le":
    case "gt":
    case "ge":
      return typeof c.value === "number" ? ({ [c.op]: [f, c.value] } as P) : null;
    case "in":
      return c.values !== undefined && c.values.length > 0 ? { in: [f, c.values] } : null;
    case "cidr_in":
    case "account_in":
    case "is": {
      const xs = (c.values ?? []).filter((x): x is string => typeof x === "string");
      return xs.length > 0 && xs.length === (c.values ?? []).length ? ({ [c.op]: [f, xs] } as P) : null;
    }
    case "has_tag":
      return c.tag_key === undefined || c.tag_key === ""
        ? null
        : {
            has_tag: {
              key: c.tag_key,
              ...(c.tag_value === undefined || c.tag_value === "" ? {} : { value: c.tag_value }),
            },
          };
  }
}

function predicateOf(conds: readonly WizardCondition[], combine: "all" | "any"): P | null {
  const atoms: P[] = [];
  for (const c of conds) {
    const a = atomOf(c);
    if (a === null) return null;
    atoms.push(a);
  }
  if (atoms.length === 0) return null;
  return atoms.length === 1 ? (atoms[0] as P) : combine === "all" ? { all: atoms } : { any: atoms };
}

/** The rule's match, or null while the draft does not yet say one completely. */
export function matchOf(d: WizardDraft): Wdc1Rule["match"] | null {
  const where = predicateOf(d.conds, d.combine);
  if (where === null) return null;
  if (d.over === "asset" && d.kind !== null) {
    if (d.join === null) return { over: "asset", kind: d.kind, where };
    const jw = predicateOf(d.join.conds, "all");
    return jw === null
      ? null
      : { over: "asset", kind: d.kind, where, join: { via: d.join.via, where: jw, mode: d.join.mode } };
  }
  if (d.over === "event" && d.calls.length > 0) {
    return {
      over: "event",
      calls: [...d.calls],
      where,
      ...(d.count === null ? {} : { count: d.count }),
      ...(d.first_time === null ? {} : { first_time: { dimension: d.first_time } }),
    };
  }
  return null;
}

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

/** The preview fixtures a signed body carries as `tests`. */
export interface Fixtures {
  readonly matched: readonly FixtureRow[];
  readonly unmatched: readonly FixtureRow[];
}

/** The WDC1 body the keeper signs, or null while the draft is not complete. */
export function ruleBody(d: WizardDraft, fields_sha256: string, tests: Fixtures): Wdc1Rule | null {
  const match = matchOf(d);
  if (match === null || d.title === null || d.what === null || d.severity === null) return null;
  return {
    lang: "wdc1",
    id: d.id,
    version: d.version,
    title: d.title,
    what: d.what,
    severity: d.severity,
    fields_sha256,
    match,
    ...(d.fix === null ? {} : { fix: d.fix }),
    ...(d.techniques.length === 0 ? {} : { techniques: [...d.techniques] }),
    tests: { matched: [...tests.matched], unmatched: [...tests.unmatched] },
  };
}

/** The `rules.custom` entry for a body: severity in the entry, beside the body's hash. */
export function entryOf(
  body: Wdc1Rule,
  status: "shadow" | "live",
  preview_sha256: string,
): { readonly text: string; readonly entry: Record<string, Json> } {
  const text = canon(body as unknown as Json);
  return {
    text,
    entry: {
      version: body.version,
      status,
      severity: body.severity,
      body_sha256: sha(text),
      body: text,
      preview_sha256,
    },
  };
}

/**
 * The wizard's draft of an agent's `rule.draft`: the structure only, marked drafted by an agent, under the id the
 * install gives.
 */
export function draftFromAgent(id: string, s: RuleDraftStructure): WizardDraft | null {
  const conds = s.conds.map((c) => ({ field: c.field, op: c.op }));
  const r = WizardDraft.safeParse({
    ...emptyDraft(id),
    over: s.over,
    kind: s.over === "asset" ? (s.asset_kind ?? null) : null,
    calls: s.over === "event" ? [...(s.calls ?? [])] : [],
    combine: s.combine,
    conds,
    join:
      s.join === undefined
        ? null
        : { via: s.join.via, mode: s.join.mode, conds: s.join.conds.map((c) => ({ field: c.field, op: c.op })) },
    agent: true,
  });
  return r.success ? r.data : null;
}

/** The wizard's draft of a signed body, for /rules/<id>/edit: the structure only, at the next version. */
export function draftFromBody(body: Wdc1Rule): WizardDraft | null {
  const d = emptyDraft(body.id, body.version + 1);
  const conds = condsOf(body.match.where);
  if (conds === null) return null;
  const base: WizardDraft = { ...d, combine: conds.combine, conds: conds.conds };
  if (body.match.over === "asset") {
    const m = body.match;
    let join: WizardDraft["join"] = null;
    if (m.join !== undefined) {
      const jc = condsOf(m.join.where);
      if (jc === null || jc.combine === "any") return null;
      join = { via: m.join.via, mode: m.join.mode, conds: jc.conds };
    }
    return { ...base, over: "asset", kind: m.kind, join };
  }
  const m = body.match;
  if (m.principal !== undefined) return null;
  return {
    ...base,
    over: "event",
    calls: [...m.calls],
    count: m.count ?? null,
    first_time: m.first_time?.dimension ?? null,
  };
}

function condOf(p: P): WizardCondition | null {
  const op = Object.keys(p)[0] as WizardCondition["op"] | "all" | "any" | "not";
  const v = (p as Record<string, unknown>)[op];
  switch (op) {
    case "exists":
      return { field: v as string, op };
    case "eq":
    case "ne":
    case "lt":
    case "le":
    case "gt":
    case "ge": {
      const [field, value] = v as [string, string | number | boolean];
      return { field, op, value };
    }
    case "in":
    case "cidr_in":
    case "account_in":
    case "is": {
      const [field, values] = v as [string, (string | number | boolean)[]];
      return { field, op, values: [...values] };
    }
    case "has_tag": {
      const t = v as { key: string; value?: string };
      return { field: "tags", op, tag_key: t.key, ...(t.value === undefined ? {} : { tag_value: t.value }) };
    }
    default:
      return null;
  }
}

function condsOf(p: P): { combine: "all" | "any"; conds: WizardCondition[] } | null {
  const op = Object.keys(p)[0];
  const kids = op === "all" || op === "any" ? ((p as Record<string, P[]>)[op] as P[]) : [p];
  const conds: WizardCondition[] = [];
  for (const k of kids) {
    const c = condOf(k);
    if (c === null) return null;
    conds.push(c);
  }
  return { combine: op === "any" ? "any" : "all", conds };
}

/** The rule's conditions checked against the field table, as a body with placeholder words would be. */
export function checkConditions(
  d: WizardDraft,
  table: FieldTable,
  fields_sha256: string,
  read_calls_on: ReadCalls = false,
): string | null {
  const match = matchOf(d);
  if (match === null) return RULE_WORDS.bad_form;
  const probe = {
    lang: "wdc1",
    id: d.id,
    version: d.version,
    title: "probe",
    what: "probe",
    severity: "low",
    fields_sha256,
    match,
    tests: { matched: [], unmatched: [] },
  };
  const r = validateRule(probe, { table, fields_sha256, read_calls_on });
  return isWdcRefusal(r) ? r.sentence : null;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Reading each step's form

export type StepRead =
  | { readonly ok: true; readonly draft: WizardDraft }
  | { readonly ok: false; readonly error: string };

const MAX_FIELD = 16 * 1024;
const get = (form: URLSearchParams, name: string): string | null => {
  const v = form.get(name);
  return v === null || v.length > MAX_FIELD ? null : v;
};
const lines = (raw: string | null): string[] =>
  (raw ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

/** Step 1: asset kind or calls. Changing what is watched clears the conditions, which were for the other fields. */
export function readWatch(d: WizardDraft, form: URLSearchParams, table: FieldTable): StepRead {
  const over = get(form, "over");
  if (over === "asset") {
    const kind = EvidenceKind.safeParse(get(form, "kind"));
    if (!kind.success || fieldsOf(table, kind.data) === undefined) return { ok: false, error: RULE_WORDS.bad_form };
    const same = d.over === "asset" && d.kind === kind.data;
    return {
      ok: true,
      draft: {
        ...d,
        over,
        kind: kind.data,
        calls: [],
        count: null,
        first_time: null,
        ...(same ? {} : { conds: [], join: null }),
      },
    };
  }
  if (over === "event") {
    const calls = form.getAll("calls").filter((c) => RECEIVABLE_CALLS.includes(c));
    if (calls.length === 0 || calls.length > WDC1_LIMITS.calls || calls.length !== form.getAll("calls").length) {
      return { ok: false, error: RULE_WORDS.bad_form };
    }
    const same = d.over === "event";
    return {
      ok: true,
      draft: { ...d, over, kind: null, join: null, calls: [...new Set(calls)], ...(same ? {} : { conds: [] }) },
    };
  }
  return { ok: false, error: RULE_WORDS.bad_form };
}

/** The fields the draft's conditions may name. */
export function fieldsFor(d: WizardDraft, table: FieldTable): readonly FieldDef[] {
  if (d.over === "asset" && d.kind !== null) return fieldsOf(table, d.kind) ?? [];
  if (d.over === "event") return table.event;
  return [];
}

function fieldFor(d: WizardDraft, table: FieldTable, name: string): FieldDef | undefined {
  if (d.over === "asset" && d.kind !== null) return fieldOf(table, d.kind, name);
  if (d.over === "event") return fieldOf(table, "event", name);
  return undefined;
}

/** The operators a field's type admits, in the order a reader meets them. */
export function opsFor(field: FieldDef): WizardCondition["op"][] {
  const all: WizardCondition["op"][] = [
    "eq",
    "ne",
    "in",
    "is",
    "has_tag",
    "lt",
    "le",
    "gt",
    "ge",
    "cidr_in",
    "account_in",
    "exists",
  ];
  return all.filter((op) => admits(field, op));
}

function scalarOf(field: FieldDef, raw: string): string | number | boolean | undefined {
  const t = raw.trim();
  if (t === "") return undefined;
  switch (field.type) {
    case "bool":
      return t === "true" ? true : t === "false" ? false : undefined;
    case "int":
    case "age_days": {
      if (!/^-?[0-9]{1,12}$/.test(t)) return undefined;
      const n = Number(t);
      return field.type === "age_days" && n < 0 ? undefined : n;
    }
    case "enum":
      return field.values === undefined || field.values.includes(t) || field.vocab === "region" ? t : undefined;
    case "account":
      return AccountId.safeParse(t).success ? t : undefined;
    default:
      return /^[\x20-\x7e]+$/.test(t) && Buffer.byteLength(t, "utf8") <= WDC1_LIMITS.literal_bytes ? t : undefined;
  }
}

function readCond(field: FieldDef, form: URLSearchParams, at: string): WizardCondition | null {
  const op = get(form, `${at}.op`) as WizardCondition["op"] | null;
  if (op === null || !opsFor(field).includes(op)) return null;
  const base = { field: field.name, op };
  if (op === "exists") return base;
  if (op === "has_tag") {
    const k = (get(form, `${at}.tag_key`) ?? "").trim();
    const v = (get(form, `${at}.tag_value`) ?? "").trim();
    const ok = (s: string) => /^[\x20-\x7e]*$/.test(s) && Buffer.byteLength(s, "utf8") <= WDC1_LIMITS.literal_bytes;
    if (!ok(k) || !ok(v)) return null;
    return { ...base, ...(k === "" ? {} : { tag_key: k }), ...(v === "" ? {} : { tag_value: v }) };
  }
  if (op === "is") {
    const picked = form.getAll(`${at}.v`).filter((h) => /^[0-9a-f]{32}$/.test(h));
    return picked.length === 0 ? base : { ...base, values: [...new Set(picked)].slice(0, WDC1_LIMITS.ref_list) };
  }
  if (op === "in" || op === "cidr_in" || op === "account_in") {
    const raw =
      field.type === "bool" || (field.type === "enum" && field.values !== undefined)
        ? form.getAll(`${at}.v`)
        : lines(get(form, `${at}.v`));
    const values: (string | number | boolean)[] = [];
    for (const r of raw) {
      const v = scalarOf(field, r);
      if (v === undefined) return null;
      values.push(v);
    }
    return values.length === 0 ? base : { ...base, values };
  }
  const raw = get(form, `${at}.v`) ?? "";
  if (raw.trim() === "") return base;
  const value = scalarOf(field, raw);
  return value === undefined ? null : { ...base, value };
}

/** Step 2: each condition's operator and value, the combine choice, and for calls the count and first-time choices. */
export function readConditions(d: WizardDraft, form: URLSearchParams, table: FieldTable): StepRead {
  const conds: WizardCondition[] = [];
  for (let i = 0; i < d.conds.length; i += 1) {
    const at = `c.${i}`;
    const prev = d.conds[i] as WizardCondition;
    const field = fieldFor(d, table, prev.field);
    if (field === undefined || get(form, `${at}.field`) !== prev.field)
      return { ok: false, error: RULE_WORDS.bad_form };
    const c = readCond(field, form, at);
    if (c === null) return { ok: false, error: RULE_WORDS.bad_form };
    conds.push(c);
  }
  const combine = get(form, "combine") === "any" ? "any" : "all";
  let next: WizardDraft = { ...d, conds, combine };
  if (d.over === "event") {
    const least = (get(form, "count.at_least") ?? "").trim();
    const within = (get(form, "count.within_minutes") ?? "").trim();
    const per = get(form, "count.per") ?? "";
    if (least === "" && within === "") next = { ...next, count: null };
    else {
      const c = WizardDraft.shape.count.safeParse({
        at_least: Number(least),
        within_minutes: Number(within),
        per,
      });
      if (!c.success || c.data === null) return { ok: false, error: RULE_WORDS.bad_form };
      next = { ...next, count: c.data };
    }
    const ft = get(form, "first_time") ?? "";
    const parsed = WizardDraft.shape.first_time.safeParse(ft === "" ? null : ft);
    if (!parsed.success) return { ok: false, error: RULE_WORDS.bad_form };
    next = { ...next, first_time: parsed.data };
  }
  const go = get(form, "go") ?? "";
  if (go === "add") {
    const name = get(form, "new.field") ?? "";
    const field = fieldFor(d, table, name);
    if (field === undefined || next.conds.length >= WDC1_LIMITS.children)
      return { ok: false, error: RULE_WORDS.bad_form };
    const op = opsFor(field)[0];
    if (op === undefined) return { ok: false, error: RULE_WORDS.bad_form };
    next = { ...next, conds: [...next.conds, { field: field.name, op }] };
  }
  const del = /^del:([0-9]{1,2})$/.exec(go);
  if (del !== null) next = { ...next, conds: next.conds.filter((_, i) => i !== Number(del[1])) };
  return { ok: true, draft: next };
}

/** Step 4: the keeper's own words and severity. Nothing here was ever filled in for them. */
export function readDescribe(d: WizardDraft, form: URLSearchParams): StepRead {
  const title = (get(form, "title") ?? "").trim();
  const what = (get(form, "what") ?? "").trim();
  const sev = Wdc1Severity.safeParse(get(form, "severity"));
  const fixRaw = (get(form, "fix") ?? "").trim();
  const fix = fixRaw === "" ? null : TemplateId.safeParse(fixRaw);
  const techniques = lines(get(form, "techniques"));
  const printable = /^[\x20-\x7e]+$/;
  if (title === "" || title.length > WDC1_LIMITS.title || !printable.test(title))
    return { ok: false, error: RULE_WORDS.describe_plain(RULE_WORDS.describe_title, WDC1_LIMITS.title) };
  if (what === "" || what.length > WDC1_LIMITS.what || !printable.test(what))
    return { ok: false, error: RULE_WORDS.describe_plain(RULE_WORDS.describe_what, WDC1_LIMITS.what) };
  if (!sev.success) return { ok: false, error: RULE_WORDS.describe_need_severity };
  if (fix !== null && !fix.success) return { ok: false, error: RULE_WORDS.describe_bad_fix };
  if (techniques.length > WDC1_LIMITS.techniques || techniques.some((t) => !AttckId.safeParse(t).success))
    return { ok: false, error: RULE_WORDS.describe_bad_id(WDC1_LIMITS.techniques) };
  return {
    ok: true,
    draft: {
      ...d,
      title,
      what,
      severity: sev.data,
      fix: fix === null ? null : fix.data,
      techniques: [...new Set(techniques)],
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// The rule in plain words

const esc = escHtml;

function valueWords(c: WizardCondition): string {
  if (c.op === "exists") return "";
  if (c.op === "has_tag") {
    const k = c.tag_key === undefined ? "…" : `“${esc(c.tag_key)}”`;
    return c.tag_value === undefined ? ` ${k}` : ` ${k} set to “${esc(c.tag_value)}”`;
  }
  if (c.op === "is") {
    const n = c.values?.length ?? 0;
    return n === 0 ? " …" : ` one of ${n} picked ${n === 1 ? "record" : "records"}`;
  }
  if (c.values !== undefined) return ` ${c.values.map((v) => `“${esc(String(v))}”`).join(", ")}`;
  if (c.value !== undefined) return ` “${esc(String(c.value))}”`;
  return " …";
}

/** The rule so far, as HTML-safe words: every literal is the keeper's own and is escaped here. */
export function ruleWordsHtml(d: WizardDraft): string {
  if (d.over === null) return esc(RULE_WORDS.nothing_yet);
  const watch =
    d.over === "asset"
      ? `Watch <code>${esc(d.kind ?? "…")}</code> records`
      : `When someone calls ${d.calls.map((c) => `<code>${esc(c.split("|")[1] ?? c)}</code>`).join(", ") || "…"}`;
  const conds = d.conds.map((c) => `<code>${esc(c.field)}</code> ${esc(OP_WORDS[c.op] ?? c.op)}${valueWords(c)}`);
  const joined =
    conds.length === 0
      ? ""
      : `, where ${conds.length > 1 ? (d.combine === "all" ? "all of these hold " : "any of these holds ") : ""}${conds.join(d.combine === "all" ? " and " : " or ")}`;
  const count =
    d.count === null
      ? ""
      : `, at least ${d.count.at_least} times in ${d.count.within_minutes} minutes by the same ${esc(PER_WORDS[d.count.per])}`;
  const first = d.first_time === null ? "" : `, the first time a principal ${esc(FIRST_TIME_WORDS[d.first_time])}`;
  const join = d.join === null ? "" : `, with a related record through <code>${esc(d.join.via)}</code>`;
  const sev = d.severity === null ? "" : ` Severity ${esc(SEVERITY_WORDS[d.severity])}.`;
  const title = d.title === null ? "" : ` Titled “${esc(d.title)}”.`;
  return `${watch}${joined}${count}${first}${join}.${title}${sev}`;
}

// ---------------------------------------------------------------------------------------------------------------
//
// The preview, as the worker wrote it

export { PreviewFile, previewKey };

export interface PreviewRead {
  readonly file: PreviewFile;
  /** sha256 of the file's exact bytes: what the entry's `preview_sha256` must name. */
  readonly sha256: string;
}

/** A preview file's bytes for `key`, read strictly; null when absent or not exactly the shape for that key. */
export function readPreview(bytes: Uint8Array | null, key: string): PreviewRead | null {
  if (bytes === null || bytes.length > 1_048_576) return null;
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  const r = PreviewFile.safeParse(v);
  if (!r.success || r.data.key !== key) return null;
  return { file: r.data, sha256: createHash("sha256").update(bytes).digest("hex") };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Rendering

/** One record a picker offers: its keyed identity and the raw name, shown only through the quarantine path. */
export interface PickerItem {
  readonly ref_h: string;
  readonly name: string;
}

export interface WizardView {
  readonly read_calls_on?: ReadCalls;
  readonly mode: "new" | "edit";
  readonly step: 1 | 2 | 3 | 4 | 5;
  readonly draft: WizardDraft;
  readonly error: string | null;
  readonly table: FieldTable;
  readonly fields_sha256: string;
  /** The wizard form's intent. */
  readonly intent: string;
  /** The authority draft form's intent (step 5). */
  readonly draft_intent: string;
  /** Picker records by field name, or null when the inventory could not be read. */
  readonly pickers: Readonly<Record<string, readonly PickerItem[] | null>>;
  readonly preview: PreviewRead | null;
  readonly preview_refused: PreviewRefusal | null;
  readonly preview_queued: boolean;
  readonly live_arriving?: boolean;
  readonly quietWait?: string;
  readonly nonce?: string;
}

const action = (v: WizardView) => (v.mode === "new" ? "/rules/new" : `/rules/${v.draft.id}/edit`);

function steps(v: WizardView): string {
  return `<ol class="wizard-steps" aria-label="Rule progress">${WIZARD_STEPS.map((s, i) => {
    const num = i + 1;
    const done = num < v.step;
    const mark = done ? "✓" : String(num);
    const attrs = num === v.step ? ' aria-current="step"' : done ? ' data-step-done="true"' : "";
    return `<li${attrs}><span class="step-num">${mark}</span> ${esc(s)}</li>`;
  }).join("")}</ol>`;
}

function hidden(v: WizardView, step: number): string {
  return `<input type="hidden" name="intent" value="${esc(v.intent)}"><input type="hidden" name="step" value="${step}"><input type="hidden" name="d" value="${esc(draftText(v.draft))}">`;
}

function nav(step: number, nextLabel: string = RULE_WORDS.next): string {
  const back =
    step > 1
      ? `<button type="submit" name="go" value="back" class="secondary" formnovalidate>${esc(RULE_WORDS.back)}</button>`
      : "";
  return `<p class="actions">${back}<button type="submit" name="go" value="next" class="primary">${esc(nextLabel)}</button></p>`;
}

function groupedKindOptions(kinds: readonly string[], chosen: string | null): string {
  const groups = new Map<string, { readonly kind: string; readonly label: string }[]>();
  for (const k of kinds) {
    const parts = assetKindParts(k);
    const list = groups.get(parts.group) ?? [];
    list.push({ kind: k, label: parts.label });
    groups.set(parts.group, list);
  }
  const placeholder = `<option value=""${chosen === null ? " selected" : ""}>${esc(RULE_WORDS.choose_kind)}</option>`;
  const body = [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([group, items]) => {
      const opts = items
        .sort((a, b) => a.label.localeCompare(b.label))
        .map(
          (item) =>
            `<option value="${esc(item.kind)}"${chosen === item.kind ? " selected" : ""}>${esc(item.label)}</option>`,
        )
        .join("");
      return `<optgroup label="${esc(group)}">${opts}</optgroup>`;
    })
    .join("");
  return `${placeholder}${body}`;
}

function stepWatch(v: WizardView): string {
  const d = v.draft;
  const kinds = Object.keys(v.table.kinds).sort();
  const kindSearch = `<label for="rw-kind-search">${esc(RULE_WORDS.kind_search_label)}</label><input type="text" id="rw-kind-search" placeholder="${esc(RULE_WORDS.kind_search_placeholder)}" data-filter-select="rw-kind">`;
  const kindSel = `<select id="rw-kind" name="kind">${groupedKindOptions(kinds, d.kind)}</select>`;
  const callsSearch = `<label for="rw-calls-search">${esc(RULE_WORDS.calls_search_label)}</label><input type="text" id="rw-calls-search" placeholder="${esc(RULE_WORDS.calls_search_placeholder)}" data-filter-select="rw-calls">`;
  const calls = `<fieldset id="rw-calls" class="wizard-options"><legend>${esc(RULE_WORDS.watch_which_calls)}</legend>${RECEIVABLE_CALLS.filter(
    (c) => callAvailable(c, v.read_calls_on),
  )
    .map((c) => {
      const [service, call] = c.split("|");
      return `<label><input type="checkbox" name="calls" value="${esc(c)}"${d.calls.includes(c) ? " checked" : ""}> <span>${esc(call ?? c)} <span class="muted">${esc(service ?? "")}</span></span></label>`;
    })
    .join("")}</fieldset><p class="hint" id="rw-count" role="status"></p>`;
  const liveWarn =
    v.live_arriving === false
      ? `<p class="warn" data-live-arriving="false">${esc(RULE_WORDS.live_not_arriving)}</p>`
      : "";
  return `<section class="card wizard-watch"><h2>${esc(WIZARD_STEPS[0])}</h2>${liveWarn}
<div class="button-row"><label><input type="radio" name="over" value="asset"${d.over !== "event" ? " checked" : ""}> ${esc(RULE_WORDS.watch_assets)}</label>
<label><input type="radio" name="over" value="event"${d.over === "event" ? " checked" : ""}> ${esc(RULE_WORDS.watch_calls)}</label></div>
<div data-watch="asset">${kindSearch}<label for="rw-kind">${esc(RULE_WORDS.watch_kind)}</label>${kindSel}</div>
<div data-watch="event">${callsSearch}<p class="hint">${esc(RULE_WORDS.calls_hint)}</p>${calls}</div></section>`;
}

/** The control for one condition's value, by its field's type and operator. Exported for the tests. */
export function valueControl(
  field: FieldDef,
  c: WizardCondition,
  at: string,
  picker: readonly PickerItem[] | null | undefined,
): string {
  const id = `rw-${at.replace(".", "-")}`;
  const name = `${at}.v`;
  const label = `<span class="hint">${esc(FIELD_TYPE_WORDS[field.type])}</span>`;
  if (c.op === "exists") return `<span class="hint">${esc(OP_WORDS.exists)}</span>`;
  if (c.op === "has_tag") {
    return `<label for="${id}-k">Tag</label><input type="text" id="${id}-k" name="${at}.tag_key" maxlength="${WDC1_LIMITS.literal_bytes}" value="${esc(c.tag_key ?? "")}"><label for="${id}-tv">Set to (optional)</label><input type="text" id="${id}-tv" name="${at}.tag_value" maxlength="${WDC1_LIMITS.literal_bytes}" value="${esc(c.tag_value ?? "")}">${label}`;
  }
  if (field.type === "ref") {
    if (picker === null || picker === undefined) return `<p class="hint">${esc(RULE_WORDS.picker_unread)}</p>`;
    if (picker.length === 0) return `<p class="hint">${esc(RULE_WORDS.picker_empty)}</p>`;
    const chosen = new Set((c.values ?? []).map(String));
    return `<fieldset class="picker" id="${id}">${picker
      .slice(0, 200)
      .map(
        (p) =>
          `<label><input type="checkbox" name="${esc(name)}" value="${esc(p.ref_h)}"${chosen.has(p.ref_h) ? " checked" : ""}> ${displayNameHtml(displayNameOf(p.name))}</label>`,
      )
      .join("")}</fieldset>${label}`;
  }
  const many = c.op === "in" || c.op === "cidr_in" || c.op === "account_in";
  const valueLabel = `<label for="${id}">Value</label>`;
  if (field.type === "bool" || (field.type === "enum" && field.values !== undefined)) {
    const options = field.type === "bool" ? ["true", "false"] : [...(field.values ?? [])];
    const chosen = new Set((many ? (c.values ?? []) : c.value === undefined ? [] : [c.value]).map(String));
    const words = (o: string) => (field.type === "bool" ? (o === "true" ? "yes" : "no") : o);
    if (many)
      return `<fieldset class="wizard-options" id="${id}"><legend>Value</legend>${options
        .map(
          (o) =>
            `<label><input type="checkbox" name="${esc(name)}" value="${esc(o)}"${chosen.has(o) ? " checked" : ""}> ${esc(words(o))}</label>`,
        )
        .join("")}</fieldset>${label}`;
    return `${valueLabel}<select id="${id}" name="${esc(name)}"><option value="">…</option>${options
      .map((o) => `<option value="${esc(o)}"${chosen.has(o) ? " selected" : ""}>${esc(words(o))}</option>`)
      .join("")}</select>${label}`;
  }
  if (many) {
    const text = (c.values ?? []).map(String).join("\n");
    return `${valueLabel}<textarea id="${id}" name="${esc(name)}" rows="3">${esc(text)}</textarea><span class="hint">One per line, ${esc(FIELD_TYPE_WORDS[field.type])}.</span>`;
  }
  const numeric = field.type === "int" || field.type === "age_days";
  const v = c.value === undefined ? "" : String(c.value);
  return numeric
    ? `${valueLabel}<input type="number" id="${id}" name="${esc(name)}" step="1"${field.type === "age_days" ? ' min="0"' : ""} value="${esc(v)}">${label}`
    : `${valueLabel}<input type="text" id="${id}" name="${esc(name)}" maxlength="${WDC1_LIMITS.literal_bytes}" value="${esc(v)}">${label}`;
}

function stepConditions(v: WizardView): string {
  const d = v.draft;
  const rows = d.conds
    .map((c, i) => {
      const at = `c.${i}`;
      const field = fieldFor(d, v.table, c.field);
      if (field === undefined) return "";
      const ops = opsFor(field)
        .map((op) => `<option value="${op}"${op === c.op ? " selected" : ""}>${esc(OP_WORDS[op] ?? op)}</option>`)
        .join("");
      return `<div class="wizard-condition" data-type="${field.type}"><input type="hidden" name="${at}.field" value="${esc(c.field)}"><code>${esc(c.field)}</code><label for="rw-${at.replace(".", "-")}-op">${esc(RULE_WORDS.operator)}</label><select id="rw-${at.replace(".", "-")}-op" name="${at}.op">${ops}</select>${valueControl(field, c, at, v.pickers[c.field])}<button type="submit" name="go" value="del:${i}" class="secondary" formnovalidate>${esc(RULE_WORDS.remove_condition)}</button></div>`;
    })
    .join("");
  const fields = fieldsFor(d, v.table);
  const add =
    d.conds.length >= WDC1_LIMITS.children
      ? ""
      : `<p><label for="rw-new">${esc(RULE_WORDS.field)}</label><select id="rw-new" name="new.field">${fields
          .map((f) => `<option value="${esc(f.name)}">${esc(f.name)} (${esc(FIELD_TYPE_WORDS[f.type])})</option>`)
          .join(
            "",
          )}</select><button type="submit" name="go" value="add" class="secondary">${esc(RULE_WORDS.add_condition)}</button></p>`;
  const combine = `<p><label for="rw-combine">${esc(RULE_WORDS.combine)}</label><select id="rw-combine" name="combine"><option value="all"${d.combine === "all" ? " selected" : ""}>${esc(RULE_WORDS.combine_all)}</option><option value="any"${d.combine === "any" ? " selected" : ""}>${esc(RULE_WORDS.combine_any)}</option></select></p>`;
  const events =
    d.over !== "event"
      ? ""
      : `<div class="card"><label for="rw-least">${esc(RULE_WORDS.count_label)}</label><input type="number" id="rw-least" name="count.at_least" min="2" max="1000" value="${d.count?.at_least ?? ""}"><label for="rw-within">${esc(RULE_WORDS.count_within)}</label><input type="number" id="rw-within" name="count.within_minutes" min="1" max="60" value="${d.count?.within_minutes ?? ""}"><label for="rw-per">${esc(RULE_WORDS.count_per)}</label><select id="rw-per" name="count.per">${Object.entries(
          PER_WORDS,
        )
          .map(([k, w]) => `<option value="${k}"${d.count?.per === k ? " selected" : ""}>${esc(w)}</option>`)
          .join(
            "",
          )}</select><label for="rw-first">${esc(RULE_WORDS.first_time)}</label><select id="rw-first" name="first_time"><option value="">…</option>${Object.entries(
          FIRST_TIME_WORDS,
        )
          .map(([k, w]) => `<option value="${k}"${d.first_time === k ? " selected" : ""}>${esc(w)}</option>`)
          .join("")}</select></div>`;
  return `<section class="card"><h2>${esc(WIZARD_STEPS[1])}</h2>${combine}${rows}${add}${events}</section>`;
}

function stepPreview(v: WizardView): string {
  const p = v.preview;
  const run = `<button type="submit" name="go" value="preview" class="secondary">${esc(p === null ? RULE_WORDS.preview_run : RULE_WORDS.preview_again)}</button>`;

  const refused =
    v.preview_refused === null
      ? ""
      : v.preview_refused === "under_attack"
        ? `<p class="warn" data-attack="active_attack">${esc(PREVIEW_REFUSAL_WORDS.under_attack)}</p>`
        : `<p class="warn">${esc(PREVIEW_REFUSAL_WORDS[v.preview_refused])}</p>`;
  const queued = v.preview_queued ? `<p class="hint">${esc(RULE_WORDS.preview_queued)}</p>` : "";
  if (p === null)
    return `<section class="card"><h2>${esc(WIZARD_STEPS[2])}</h2><p>${esc(RULE_WORDS.preview_none)}</p>${refused}${queued}<p>${run}</p></section>`;
  const f = p.file;
  const total = f.now + f.days.reduce((a, b) => a + b, 0);
  const nothing = total === 0 ? `<p class="bad">${esc(RULE_WORDS.matched_nothing(f.window_days))}</p>` : "";
  const days =
    f.days.length === 0 ? "" : `<p>${esc(RULE_WORDS.preview_window(f.window_days))}, per day ${f.days.join(", ")}.</p>`;
  const first =
    f.first.length === 0
      ? ""
      : `<ul class="list">${f.first.map((x) => `<li>${displayNameHtml(displayNameOf(x.name))}</li>`).join("")}</ul>`;
  return `<section class="card"><h2>${esc(WIZARD_STEPS[2])}</h2><p>${esc(RULE_WORDS.preview_now(f.now))}</p>${nothing}${days}${f.estimated ? `<p class="hint">${esc(RULE_WORDS.preview_estimated)}</p>` : ""}${first}${f.unread > 0 ? `<p>${esc(RULE_WORDS.preview_unread(f.unread))}</p>` : ""}<p>${esc(RULE_WORDS.preview_cost(f.cost_per_run))}</p>${refused}${queued}<p>${run}</p></section>`;
}

function stepDescribe(v: WizardView): string {
  const d = v.draft;
  const sev = `<select id="rw-sev" name="severity" required><option value="">${esc(RULE_WORDS.describe_severity_none)}</option>${(
    Object.keys(SEVERITY_WORDS) as (keyof typeof SEVERITY_WORDS)[]
  )
    .map((s) => `<option value="${s}"${d.severity === s ? " selected" : ""}>${esc(SEVERITY_WORDS[s])}</option>`)
    .join("")}</select>`;
  return `<section class="card"><h2>${esc(WIZARD_STEPS[3])}</h2><label for="rw-title">${esc(RULE_WORDS.describe_title)}</label><input type="text" id="rw-title" name="title" maxlength="${WDC1_LIMITS.title}" value="${esc(d.title ?? "")}" required><label for="rw-what">${esc(RULE_WORDS.describe_what)}</label><input type="text" id="rw-what" name="what" maxlength="${WDC1_LIMITS.what}" value="${esc(d.what ?? "")}" required><label for="rw-sev">${esc(RULE_WORDS.describe_severity)}</label>${sev}<label for="rw-fix">${esc(RULE_WORDS.describe_fix)}</label><input type="text" id="rw-fix" name="fix" maxlength="8" value="${esc(d.fix ?? "")}"><label for="rw-tech">${esc(RULE_WORDS.describe_techniques)}</label><textarea id="rw-tech" name="techniques" rows="2">${esc(d.techniques.join("\n"))}</textarea></section>`;
}

function stepReview(v: WizardView): string {
  const body = v.preview === null ? null : ruleBody(v.draft, v.fields_sha256, v.preview.file.fixtures);
  const effect = `<p class="hint" data-review-effect>${esc(WAIT_WORDS.rule_review(v.quietWait ?? WAIT_WORDS.wait_unknown))}</p>`;
  const edit = `<p class="hint">${esc(RULE_WORDS.edit_waits)}</p>`;
  if (body === null || v.preview === null) {
    return `<section class="card"><h2>${esc(RULE_WORDS.review_warrant)}</h2>${effect}<p class="warn">${esc(RULE_WORDS.sign_off)}</p>${edit}<p><button type="button" class="primary" disabled>${esc(RULE_WORDS.sign)}</button></p></section>`;
  }
  const { entry } = entryOf(body, "shadow", v.preview.sha256);
  const form = renderPolicyEntryForm({
    key: "rules.custom",
    subject: v.draft.id,
    value: entry,
    intent: v.draft_intent,
    id: "rw-sign",
    choose: {
      field: "status",
      options: [
        { value: "shadow", label: RULE_WORDS.turn_on_shadow, hint: RULE_WORDS.turn_on_shadow_hint },
        { value: "live", label: RULE_WORDS.turn_on_now, hint: RULE_WORDS.turn_on_now_hint },
      ],
    },
    button: RULE_WORDS.sign,
  });
  return `<section class="card"><h2>${esc(RULE_WORDS.review_warrant)}</h2>${effect}${edit}${form}</section>`;
}

function wizardStyle(nonce: string): string {
  return `<style nonce="${esc(nonce)}">
main ol.wizard-steps{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:var(--s-1);max-width:none;padding:0;list-style:none}
.wizard-steps li{border-top:2px solid var(--line-2);padding-top:var(--s-2);font-size:var(--t-13);color:var(--fg-3)}
.wizard-steps li[aria-current]{border-color:var(--focus);font-weight:var(--w-semibold);color:var(--fg-1)}
.wizard-steps .step-num{display:block;font-variant-numeric:tabular-nums}
@media(max-width:640px){.wizard-steps li{font-size:0}.wizard-steps .step-num{font-size:var(--t-13);text-align:center}}
.wizard-watch:has([value=asset][name=over]:checked) [data-watch=event],
.wizard-watch:has([value=event][name=over]:checked) [data-watch=asset]{display:none}
.wizard-watch select,.wizard-watch input[type=text]{min-width:0;width:100%}
.wizard-options{max-height:20rem;overflow:auto;min-width:0;margin:0;padding:var(--s-2)}
.wizard-options label:not([hidden]){display:flex;align-items:flex-start;gap:var(--s-2);overflow-wrap:anywhere;padding:var(--s-1);margin:0}
.wizard-options label[hidden]{display:none}
.wizard-options .muted{display:block;font-size:var(--t-13)}
</style>`;
}

function wizardFilterScript(nonce: string): string {
  return `<script nonce="${esc(nonce)}">(function(){
    const root=document.querySelector('.wizard-watch');
    if(!root)return;
    const update=function(){
      const mode=root.querySelector('[name=over]:checked').value;
      root.querySelectorAll('[data-watch]').forEach(function(group){
        group.hidden=group.dataset.watch!==mode;
        group.querySelectorAll('input,select').forEach(function(input){input.disabled=group.hidden;});
      });
      const search=root.querySelector('#rw-calls-search').value.trim().toLowerCase();
      const choices=root.querySelectorAll('#rw-calls label');
      let visible=0, selected=0;
      choices.forEach(function(choice){
        choice.hidden=!choice.textContent.toLowerCase().includes(search);
        if(!choice.hidden)visible++;
        if(choice.querySelector('input').checked)selected++;
      });
      root.querySelector('#rw-count').textContent=(visible ? visible+' shown' : 'No calls match')+' · '+selected+' selected';
    };
    root.addEventListener('change',update);
    root.querySelector('#rw-calls-search').addEventListener('input',update);
    root.querySelector('#rw-kind-search').addEventListener('input',function(){
      const q=this.value.toLowerCase().trim();
      root.querySelectorAll('optgroup').forEach(function(group){
        group.querySelectorAll('option').forEach(function(opt){
          opt.hidden=!(group.label+' '+opt.textContent+' '+opt.value).toLowerCase().includes(q);
        });
        group.hidden=!group.querySelector('option:not([hidden])');
      });
    });
    update();
  })();</script>`;
}

/** The wizard page's main content for one step. */
export function renderWizard(v: WizardView): string {
  const title = v.mode === "new" ? RULE_WORDS.title_new : RULE_WORDS.title_edit;
  const agent = v.draft.agent ? `<p class="banner" role="note">${esc(RULE_WORDS.drafted_by_agent)}</p>` : "";
  const error = v.error === null ? "" : `<p class="bad" role="alert">${esc(v.error)}</p>`;
  const sofar = `<section class="card"><h2>${esc(RULE_WORDS.so_far)}</h2><p>${ruleWordsHtml(v.draft)}</p></section>`;
  const inner =
    v.step === 1
      ? stepWatch(v)
      : v.step === 2
        ? stepConditions(v)
        : v.step === 3
          ? stepPreview(v)
          : v.step === 4
            ? stepDescribe(v)
            : "";
  const wizardForm =
    v.step === 5
      ? `<form method="post" action="${action(v)}">${hidden(v, 5)}<p class="actions"><button type="submit" name="go" value="back" class="secondary" formnovalidate>${esc(RULE_WORDS.back)}</button></p></form>${stepReview(v)}`
      : `<form method="post" action="${action(v)}">${hidden(v, v.step)}${inner}${nav(v.step)}</form>`;
  const script = v.step === 1 && v.nonce !== undefined ? wizardFilterScript(v.nonce) : "";
  return `${v.nonce === undefined ? "" : wizardStyle(v.nonce)}<h1>${esc(title)}</h1><p class="lede">${esc(RULE_WORDS.lede)}</p><p class="hint">${esc(RULE_WORDS.step_of(v.step, WIZARD_STEPS.length))}, ${esc(WIZARD_STEPS[v.step - 1] ?? "")}</p>${steps(v)}${agent}${error}${sofar}${wizardForm}${script}`;
}
