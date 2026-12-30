import { canon, tryCanon } from "../../authority/kernel/canon.js";
import {
  FLOORS,
  type LockRowId,
  lockRow,
  type UnlockedCapKind,
  unlockedCapMin,
} from "../../authority/kernel/classes.js";
import { durationWords, SETTING_WORDS, settingItemText, settingValueText } from "../../authority/kernel/describe.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { AGENT_ROLES, type AgentRole, agentModelChoices, MODEL_OFF } from "../../authority/kernel/policykeys/intel.js";
import { LANES } from "../../authority/kernel/policykeys/model-target.js";
import { type CheckSpec, checkSpec, SHAPE_OPS } from "../../authority/kernel/policykeys/row.js";
import {
  type PolicyChange,
  type PolicyOp,
  type PolicyRow,
  policyRow,
  type RowShape,
} from "../../authority/kernel/policykeys.js";
import { soloLockSeconds } from "../../authority/kernel/solo.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import type { EmberScan } from "../../embers/scan.js";
import { escHtml } from "../../render/html-escape.js";
import { OPERATOR_SESSION, terminalCommand } from "../terminal-command.js";
import { WITNESS_WORD } from "../words/plain.js";
import {
  EFFECT_REFUSAL_WORDS,
  FIELD_WORDS,
  FORM_WORDS,
  optionWords,
  SCOPE_FORM_WORDS,
  SUBJECT_WORDS,
  settingHeadline,
  settingScreenValueWords,
  subjectWords,
  WAIT_WORDS,
  WATCHING_WORDS,
} from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import { authorityDraftForm, authorityDraftPath } from "./draft-form.js";
import { readTargetFields, targetFields } from "./model-target-form.js";

/** how a select names each choice; plain words, never the raw value. */
type ChoiceWords = (c: Json) => string;

// One form for every policy row, generated from the row spec. The shape picks the editor (one value, a list's items, a
// map's subjects), and the check's own spec picks each field: a number with its bounds, a choice, yes or no, text with
// its length, a list one per line, an object field by field. A check that carries no spec is edited as JSON. A new row
// therefore needs no page code.
//
// The form never decides. Whatever it reads back is judged by the row's check and the kernel's `evaluateChange`
// (effect-draft.ts), and the warrant a keeper reads is recomputed from the drafted body.

/** A field the form shows: a check's spec, or JSON for a check that carries none. */
export type FieldSpec = CheckSpec | { readonly kind: "json" };

export interface PolicyFormSpec {
  readonly key: string;
  readonly shape: RowShape;
  readonly ops: readonly PolicyOp[];
  /** `value`: the whole value. `list`: one item. `map`: one subject's value. */
  readonly field: FieldSpec;
  /** `map`: the subject's field. */
  readonly subject: FieldSpec | null;
  readonly max_items: number | null;
  /** An allowlist or asset row: a quieting change carries a ceiling the form chooses. */
  readonly ceiling: boolean;
}

// ---------------------------------------------------------------------------------------------------------------
// Units: a number held in a base unit (cents, thousandths, seconds) is shown and typed in its row's unit.

export interface FieldUnit {
  /** Base units in one shown unit: 100 cents a dollar, 10 thousandths a percent, 60 seconds a minute. */
  readonly per: number;
  /** The step a person types in, in the shown unit. */
  readonly step: string;
  readonly prefix: string;
  readonly suffix: string;
  /** The suffix for exactly one, where it differs: "1 hour", never "1 hours". */
  readonly one?: string;
  readonly decimals: number;
}

const DOLLARS: FieldUnit = { per: 100, step: "0.01", prefix: "$", suffix: "", decimals: 2 };
const PERCENT: FieldUnit = { per: 10, step: "0.1", prefix: "", suffix: "%", decimals: 1 };
const MINUTES: FieldUnit = {
  per: 60,
  step: "1",
  prefix: "",
  suffix: FORM_WORDS.minutes,
  one: FORM_WORDS.minute,
  decimals: 0,
};
const HOURS: FieldUnit = {
  per: 3600,
  step: "any",
  prefix: "",
  suffix: FORM_WORDS.hours,
  one: FORM_WORDS.hour,
  decimals: 2,
};
const MICRO_DOLLARS: FieldUnit = { per: 1_000_000, step: "0.000001", prefix: "$", suffix: "", decimals: 6 };

/** A whole-number setting's unit, from the format its row is read in; null where the number is shown as it is. */
export function rowUnit(key: string): FieldUnit | null {
  const formats = SETTING_WORDS.formats as Readonly<Record<string, { readonly f: string }>>;
  const f = Object.hasOwn(formats, key) ? formats[key]?.f : undefined;
  if (key === "assurance.solo_locks") return MINUTES;
  switch (f) {
    case "cents":
      return DOLLARS;
    case "percent":
      return PERCENT;
    case "duration":
      return MINUTES;
    case "interval":
      return HOURS;
    default:
      return null;
  }
}

/** An object field's unit, by the field's name. */
export function fieldUnit(name: string): FieldUnit | null {
  return name === "usd_micros" ? MICRO_DOLLARS : null;
}

/** A base-unit number as the person types it in its unit: 1500 cents is "15", 595 seconds is "10" minutes. */
export const shown = (u: FieldUnit, base: number): string => {
  const x = base / u.per;
  if (Number.isInteger(x)) return String(x);
  const s = x.toFixed(u.decimals);
  return s.includes(".") ? s.replace(/\.?0+$/, "") : s;
};

// A value the unit cannot show exactly (5000 seconds is "1.39" hours) carries its base value beside the field, so a
// form posted with the shown text untouched drafts the value it showed, never the rounded one.
const exactName = (name: string): string => `${name}~base`;
const BASE_INT = /^-?[0-9]{1,16}$/;
const DECIMAL = /^-?[0-9]{1,16}(?:\.[0-9]{1,6})?$/;

/** The form id policy forms post under, as every authority draft does. */
export const POLICY_DRAFT_ACTION = authorityDraftPath("policy.change");

function fieldOf(spec: CheckSpec | null): FieldSpec {
  return spec ?? { kind: "json" };
}

/** The form for one row of POLICY_KEY_TABLE. */
export function policyForm(row: PolicyRow): PolicyFormSpec {
  return Object.freeze({
    key: row.key,
    shape: row.shape,
    ops: SHAPE_OPS[row.shape],
    field: fieldOf(checkSpec(row.check)),
    subject: row.shape === "map" ? fieldOf(checkSpec(row.subject)) : null,
    max_items: row.max_items ?? null,
    ceiling: row.ceiling === true,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Reading a posted form back into a change.

export interface PolicyFormRead {
  readonly change: PolicyChange;
  readonly expires: string | null;
  readonly ceiling: number | null;
}

const MAX_FIELD = 16 * 1024;

function get(form: URLSearchParams, name: string): string | null {
  const v = form.get(name);
  return v === null || v.length > MAX_FIELD ? null : v;
}

// A scalar from its text, by its field. Undefined means the text is not a value of that kind.
function scalar(spec: FieldSpec, raw: string, unit: FieldUnit | null = null): Json | undefined {
  switch (spec.kind) {
    case "int": {
      const t = raw.trim();
      if (unit !== null) {
        if (!DECIMAL.test(t)) return undefined;
        const n = Math.round(Number(t) * unit.per);
        return Number.isSafeInteger(n) ? n : undefined;
      }
      if (!/^-?[0-9]{1,16}$/.test(t)) return undefined;
      const n = Number(t);
      return Number.isSafeInteger(n) ? n : undefined;
    }
    case "bool":
      return raw === "true" ? true : raw === "false" ? false : undefined;
    case "enum": {
      // Choices are posted as their JSON text, so a boolean choice comes back a boolean.
      const p = parseStrict(raw);
      return p.ok && (typeof p.value === "string" || typeof p.value === "boolean") ? p.value : undefined;
    }
    case "text":
    case "date":
      return raw.trim() === "" ? undefined : raw.trim();
    case "datetime": {
      // A date-time field posts the minute it shows, in UTC; the kernel holds the second.
      const t = raw.trim();
      if (t === "") return undefined;
      return LOCAL_MINUTE.test(t) ? `${t}:00Z` : t;
    }
    case "array":
      return list(spec, raw);
    case "object":
    case "json": {
      const p = parseStrict(raw);
      return p.ok ? p.value : undefined;
    }
  }
}

function list(spec: Extract<FieldSpec, { kind: "array" }>, raw: string): Json | undefined {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
  const item = fieldOf(spec.item);
  const out: Json[] = [];
  for (const l of lines) {
    const v = item.kind === "enum" && item.values.includes(l) ? l : scalar(item, l);
    if (v === undefined) return undefined;
    out.push(v);
  }
  return out;
}

const LOCAL_MINUTE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$/;

// The value of a field named `name`: an object field by field, anything else from its one input.
function readField(
  spec: FieldSpec,
  form: URLSearchParams,
  name: string,
  unit: FieldUnit | null = null,
): Json | undefined {
  if (spec.kind !== "object") {
    // Ticked boxes post one value each under the field's name; the list reads them in the form's order.
    const ticked = isTicked(spec) ? form.getAll(name).join("\n") : null;
    if (ticked !== null && ticked.length > MAX_FIELD) return undefined;
    const raw = ticked !== null && ticked !== "" ? ticked : get(form, name);
    if (raw === null) return undefined;
    if (spec.kind === "int" && unit !== null) {
      const base = get(form, exactName(name));
      if (base !== null && BASE_INT.test(base) && raw.trim() === shown(unit, Number(base))) {
        const n = Number(base);
        if (Number.isSafeInteger(n)) return n;
      }
    }
    return scalar(spec, raw, unit);
  }
  const out: Record<string, Json> = {};
  for (const [k, s] of Object.entries(spec.required)) {
    const v = readField(fieldOf(s), form, `${name}.${k}`, fieldUnit(k));
    if (v === undefined) return undefined;
    out[k] = v;
  }
  for (const [k, s] of Object.entries(spec.optional)) {
    const raw = get(form, `${name}.${k}`);
    if (raw === null || raw.trim() === "") continue;
    const v = readField(fieldOf(s), form, `${name}.${k}`, fieldUnit(k));
    if (v === undefined) return undefined;
    out[k] = v;
  }
  return out;
}

const DAY = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

/** A posted policy form, read back into one change, or null when it is not one this row's form could post. */
export function readPolicyForm(
  form: URLSearchParams | null,
  state?: FoldState,
  context: {
    readonly refused?: (why: string) => void;
    readonly homeRegion?: string | undefined;
    readonly scan?: EmberScan | null;
  } = {},
): PolicyFormRead | null {
  if (form === null) return null;
  const { refused, homeRegion, scan } = context;
  const row = policyRow(get(form, "key"));
  if (row === null) return null;
  const spec = policyForm(row);
  const op = get(form, "op") as PolicyOp | null;
  if (op === null || !spec.ops.includes(op) || (spec.key === "agents.model_target" && op !== "set")) return null;
  let subject: string | undefined;
  if (spec.subject !== null) {
    const s = get(form, "subject")?.trim() ?? "";
    if (s === "") return null;
    subject = s;
  }
  let value: Json | undefined;
  if (op === "remove") {
    // A list's remove names the item as the canonical JSON the page rendered it from.
    const p = parseStrict(get(form, "item") ?? "");
    if (!p.ok) return null;
    value = p.value;
  } else if (row.key === "assets.embers") {
    const action = get(form, "ember_action");
    if (action === "retire") value = null;
    else if (
      action === "activate" &&
      scan?.result === "ready" &&
      scan.proposal !== null &&
      get(form, "ember_scan") === scan.run_id
    ) {
      value = scan.proposal;
    } else return null;
  } else if (op !== "unset") {
    const widget = WIDGETS[row.key];
    value =
      widget === undefined
        ? readField(spec.field, form, "v", rowUnit(row.key))
        : widget.read(form, state, refused, homeRegion);
    if (row.key === "intel.advisories.sbom_admin_account" && get(form, "v") === "") value = "";
    if (value === undefined) return null;
    if (row.key === "digest.timezone") {
      try {
        new Intl.DateTimeFormat("en", { timeZone: String(value) });
      } catch {
        return null;
      }
    }
  }
  const endRaw = get(form, "expires")?.trim() ?? "";
  if (endRaw !== "" && !DAY.test(endRaw) && !LOCAL_MINUTE.test(endRaw)) return null;
  const ceilRaw = get(form, "ceiling")?.trim() ?? "";
  if (ceilRaw !== "" && !/^[0-9]{1,9}$/.test(ceilRaw)) return null;
  const expires = endRaw === "" ? null : LOCAL_MINUTE.test(endRaw) ? `${endRaw}:00Z` : `${endRaw}T00:00:00Z`;
  return {
    change: {
      key: row.key,
      op,
      ...(subject === undefined ? {} : { subject }),
      ...(value === undefined ? {} : { value }),
    },
    expires,
    ceiling: ceilRaw === "" ? null : Number(ceilRaw),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Rendering

export interface PolicyFormPrecheck {
  readonly notes: readonly string[];
  readonly disabled: boolean;
}

export interface RenderOpts {
  /** The intent issued for this person and the authority draft form. */
  readonly intent: string;
  /** A prefix for element ids, unique on the page. */
  readonly id: string;
  /** What a scope row's picker offers: the regions or clusters Warden has found, and the one it never drops. */
  readonly choices?: FormChoices;
  readonly addValue?: string;
  readonly subject?: string;
  /** Pre-draft checks shown before Review (e.g., assurance key-floor requirements). */
  readonly precheck?: PolicyFormPrecheck;
  /** Suppress the form's own "Now:" line when the surrounding single-setting page already displays it. */
  readonly omitNow?: boolean;
  /** Whether any value on this form can make Warden quieter; false omits the Ends on field entirely. */
  readonly canQuiet?: boolean;
  /** Computed change-effect markup rendered inside the form (direction, wait, undo, AWS changes). */
  readonly effectHtml?: string;
  /** JSON metadata for live client-side preview on the single-setting page. */
  readonly effectMeta?: string;
}

/** One thing a scope picker can tick: its value, the words it shows, and whether it is always watched. */
export interface FormChoice {
  readonly value: string;
  readonly label: string;
  readonly fixed?: boolean;
}

/** The kernel's verdict on one scope change signed now (console/authority/scope-effect.ts). */
export type ScopeEffect =
  | {
      readonly cls: string;
      readonly quorum: number;
      readonly lock_s: number;
      readonly capped: boolean;
      readonly solo_notice: boolean;
      readonly away_hold_until_ms: number | null;
    }
  | { readonly refused: string; readonly until_ms?: number | null };

export interface FormChoices {
  readonly modelRegion?: string;
  readonly items: readonly FormChoice[];
  /** What signing each choice alone would do; absent, the picker makes no claim about it. */
  readonly effect?: (key: string, before: Json, after: Json) => ScopeEffect | null;
}

const attr = (s: string): string => escHtml(s);

function textOf(v: Json | undefined): string {
  if (v === undefined || v === null) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  const c = tryCanon(v);
  return c.ok ? c.text : "";
}

/** A text row that holds a time of day, typed with the browser's time field. */
const TIME_OF_DAY: ReadonlySet<string> = new Set(["scan.anchor_utc"]);
/** A range past this is no range a person reads: the hint is left out. */
const SANE_MAX = 1_000_000_000;

function intInput(
  spec: Extract<FieldSpec, { kind: "int" }>,
  n: string,
  id: string,
  value: Json | undefined,
  unit: FieldUnit | null,
): string {
  if (unit === null) {
    const sane = spec.max <= SANE_MAX;
    const hint = sane ? `<span class="hint">${escHtml(FORM_WORDS.range(spec.min, spec.max))}</span>` : "";
    return `<input type="number" id="${id}" name="${n}" min="${spec.min}"${sane ? ` max="${spec.max}"` : ""} step="1" value="${attr(textOf(value))}" required>${hint}`;
  }
  const v = typeof value === "number" ? shown(unit, value) : "";
  const exact =
    typeof value === "number" && Math.round(Number(v) * unit.per) !== value
      ? `<input type="hidden" name="${exactName(n)}" value="${value}">`
      : "";
  const words = (base: number) => {
    const t = shown(unit, base);
    const suffix = t === "1" && unit.one !== undefined ? unit.one : unit.suffix;
    return `${unit.prefix}${t}${suffix === "" ? "" : ` ${suffix}`}`;
  };
  const hint =
    spec.max / unit.per > SANE_MAX
      ? ""
      : `<span class="hint">${escHtml(FORM_WORDS.range_in(words(spec.min), words(spec.max)))}</span>`;
  const before = unit.prefix === "" ? "" : `<span class="unit" aria-hidden="true">${escHtml(unit.prefix)}</span>`;
  const after = unit.suffix === "" ? "" : `<span class="unit" aria-hidden="true">${escHtml(unit.suffix)}</span>`;
  return `<span class="with-unit">${before}<input type="number" id="${id}" name="${n}" min="${shown(unit, spec.min)}" max="${shown(unit, spec.max)}" step="${unit.step}" inputmode="decimal" value="${attr(v)}" required>${after}</span>${exact}${hint}`;
}

function input(
  spec: Exclude<FieldSpec, { kind: "object" }>,
  name: string,
  id: string,
  value: Json | undefined,
  choice: ChoiceWords = (c) => optionWords(c),
  unit: FieldUnit | null = null,
  time = false,
  select: { optional?: boolean; rawSubject?: boolean; otlp?: boolean } = {},
): string {
  const n = attr(name);
  const empty = select.optional
    ? `<option value=""${value === undefined ? " selected" : ""}>${escHtml(FORM_WORDS.unspecified)}</option>`
    : "";
  switch (spec.kind) {
    case "int":
      return intInput(spec, n, id, value, unit);
    case "bool":
      return `<select id="${id}" name="${n}">${empty}<option value="true"${value === true ? " selected" : ""}>${escHtml(choice(true))}</option><option value="false"${value === false ? " selected" : ""}>${escHtml(choice(false))}</option></select>`;
    case "enum":
      // an observe.slo subject this release does not run is never a choice: it would watch nothing.
      return `<select id="${id}" name="${n}">${empty}${spec.values
        .filter((c) => c === value || !WITNESS_WORD.test(choice(c)))
        .map((c) => {
          const j = select.rawSubject ? String(c) : JSON.stringify(c);
          return `<option value="${attr(j)}"${c === value ? " selected" : ""}>${escHtml(choice(c))}</option>`;
        })
        .join("")}</select>`;
    case "text":
      return time
        ? `<input type="time" id="${id}" name="${n}" step="60" pattern="([01][0-9]|2[0-3]):[0-5][0-9]" value="${attr(textOf(value))}" required><span class="hint">${escHtml(FORM_WORDS.utc)}</span>`
        : `<input type="text" id="${id}" name="${n}" maxlength="${spec.max}" value="${attr(textOf(value))}">`;
    case "date":
      return `<input type="date" id="${id}" name="${n}" value="${attr(textOf(value))}">`;
    case "datetime": {
      const t = textOf(value);
      const local = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}/.exec(t)?.[0] ?? "";
      return `<input type="datetime-local" id="${id}" name="${n}" value="${attr(local)}"><span class="hint">${escHtml(FORM_WORDS.utc)}</span>`;
    }
    case "array": {
      const boxes = checkboxes(spec, n, id, value, choice);
      if (boxes !== null) return boxes;
      const items = Array.isArray(value) ? value.map((x) => textOf(x)).join("\n") : "";
      return `<textarea id="${id}" name="${n}" rows="4">${escHtml(items)}</textarea><span class="hint">${FORM_WORDS.one_per_line}</span>`;
    }
    case "json":
      if (select.otlp && isUnsetJsonSetting(value)) {
        return `<span class="muted">Not set</span><textarea id="${id}" name="${n}" rows="4" placeholder="{&quot;endpoint_sha256&quot;:&quot;...&quot;,&quot;signals&quot;:[&quot;metrics&quot;]}"></textarea><span class="hint">${FORM_WORDS.as_json}</span>`;
      }
      return `<textarea id="${id}" name="${n}" rows="4">${escHtml(textOf(value))}</textarea><span class="hint">${FORM_WORDS.as_json}</span>`;
  }
}

/** A list whose items come from a closed set is ticked, never typed. Each box posts its own value under one name. */
function checkboxes(
  spec: Extract<FieldSpec, { kind: "array" }>,
  n: string,
  id: string,
  value: Json | undefined,
  choice: ChoiceWords,
): string | null {
  const item = fieldOf(spec.item);
  if (item.kind !== "enum") return null;
  const on = new Set(Array.isArray(value) ? value.map((x) => textOf(x)) : []);
  return item.values
    .map((c, i) => {
      const v = String(c);
      return `<label class="choice" for="${id}-${i}"><input type="checkbox" id="${id}-${i}" name="${n}" value="${attr(v)}"${on.has(v) ? " checked" : ""}> ${escHtml(choice(c))}</label>`;
    })
    .join("");
}

const isTicked = (spec: FieldSpec): boolean => spec.kind === "array" && fieldOf(spec.item).kind === "enum";

function isUnsetJsonSetting(value: Json | undefined): boolean {
  if (value === undefined || value === null) return true;
  if (typeof value !== "object" || Array.isArray(value)) return false;
  const keys = Object.keys(value);
  return (
    keys.length === 2 &&
    "endpoint_sha256" in value &&
    "signals" in value &&
    value.endpoint_sha256 === null &&
    Array.isArray(value.signals) &&
    value.signals.length === 0
  );
}

/** An object field's label: its words from the field table, first letter capital. */
export function fieldLabel(k: string): string | null {
  const w = FIELD_WORDS[k];
  return w === undefined ? null : `${w.charAt(0).toUpperCase()}${w.slice(1)}`;
}

function objectFields(
  spec: Extract<FieldSpec, { kind: "object" }>,
  name: string,
  id: string,
  value: Json | undefined,
  fixed: Readonly<Record<string, Json>>,
  legend: string,
  showLegend = false,
): string {
  const obj = typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
  const all = [...Object.entries(spec.required), ...Object.entries(spec.optional)];
  return `<fieldset><legend${showLegend ? "" : ' class="sr-only"'}>${escHtml(legend)}</legend>${all
    .map(([k, s], i) => {
      const fid = `${id}-${i}`;
      // A field the form fills itself (the next free export slot) posts as it is and asks nothing.
      if (Object.hasOwn(fixed, k)) {
        const f = fieldOf(s);
        const v = fixed[k] as Json;
        return `<input type="hidden" name="${attr(`${name}.${k}`)}" value="${attr(f.kind === "enum" ? JSON.stringify(v) : textOf(v))}">`;
      }
      const field = fieldOf(s);
      const label = fieldLabel(k) ?? k.replaceAll("_", " ");
      const item = (obj as Record<string, Json>)[k];
      if (field.kind === "object") return objectFields(field, `${name}.${k}`, fid, item, {}, label, true);
      if (isTicked(field)) {
        return `<fieldset><legend>${escHtml(label)}</legend>${input(field, `${name}.${k}`, fid, item, (c) => optionWords(c, k))}</fieldset>`;
      }
      return `<label for="${fid}">${escHtml(label)}</label>${input(field, `${name}.${k}`, fid, item, (c) => optionWords(c, k), fieldUnit(k), false, { optional: Object.hasOwn(spec.optional, k) })}`;
    })
    .join("")}</fieldset>`;
}

function opCanQuiet(spec: PolicyFormSpec, op: PolicyOp, explicit?: boolean): boolean {
  if (explicit === false) return false;
  if (op === "unset" && spec.shape !== "map") return false;
  if (spec.key === "rules.packs" || spec.key === "detectors.packs") return op === "remove";
  const row = policyRow(spec.key);
  if (row === null) return explicit ?? true;
  if (explicit === true) return true;
  const isQuiet = (v: ReturnType<PolicyRow["classify"]>) => v.ok && v.class === "quiet";
  if (spec.shape === "value") {
    const f = spec.field;
    if (f.kind === "bool") {
      return (
        isQuiet(row.classify({ op: "set", before: true, after: false })) ||
        isQuiet(row.classify({ op: "set", before: false, after: true }))
      );
    }
    if (f.kind === "enum") {
      const vals = f.values;
      return vals.some((a) => vals.some((b) => a !== b && isQuiet(row.classify({ op: "set", before: a, after: b }))));
    }
    if (f.kind === "int") {
      return (
        isQuiet(row.classify({ op: "set", before: f.min, after: f.max })) ||
        isQuiet(row.classify({ op: "set", before: f.max, after: f.min }))
      );
    }
    if (
      spec.key === "digest.timezone" ||
      spec.key === "scan.anchor_utc" ||
      spec.key === "observe.endpoint" ||
      spec.key === "observe.labels" ||
      spec.key === "observe.otlp"
    ) {
      return false;
    }
    return true;
  }
  if (spec.shape === "list") {
    if (spec.key === "dns.providers") return false;
    const sample =
      op === "add"
        ? row.classify({ op: "add", before: [], after: ["x"], item: "x" })
        : row.classify({ op: "remove", before: ["x"], after: [], item: "x" });
    return isQuiet(sample);
  }
  if (
    spec.key === "agents.models" ||
    spec.key === "assurance.solo_locks" ||
    spec.key === "assurance.unlocked_caps" ||
    spec.key === "observe.slo"
  ) {
    return false;
  }
  return true;
}

// `n` tells apart the forms one row draws more than once (a Remove per item), so every id on the page is its own and
// each label names its own field.
function shell(
  spec: PolicyFormSpec,
  o: RenderOpts,
  op: PolicyOp,
  inner: string,
  button: string,
  extra = "",
  n = "",
): string {
  const at = `${o.id}-${op}${n}`;
  const showEnds = spec.key === "export.targets" || opCanQuiet(spec, op, o.canQuiet);
  const ends = showEnds ? endsField(spec, at) : "";
  const metricsHint =
    spec.key === "observe.endpoint"
      ? `<p class="hint" data-metrics-hint>${escHtml(FORM_WORDS.metrics_families_hint)}</p>`
      : "";
  const effect =
    o.effectHtml === undefined && o.effectMeta === undefined
      ? ""
      : `<p class="hint change-effect" data-change-effect="${attr(o.effectMeta ?? "")}">${o.effectHtml ?? ""}</p>`;
  const precheck = (o.precheck?.notes ?? [])
    .map(
      (line) =>
        `<p class="${o.precheck?.disabled ? "warn precheck-blocked" : "hint precheck-cap"}">${escHtml(line)}</p>`,
    )
    .join("");
  const disabled = o.precheck?.disabled === true ? " disabled" : "";
  return authorityDraftForm(
    "policy.change",
    `<input type="hidden" name="intent" value="${attr(o.intent)}"><input type="hidden" name="key" value="${attr(spec.key)}"><input type="hidden" name="op" value="${op}">${extra}${precheck}${metricsHint}${inner}${effect}${ends}<label for="${at}-note">${FORM_WORDS.why}</label><input type="text" id="${at}-note" name="note" maxlength="200" required><p class="button-row"><button type="submit" class="primary"${disabled}>${escHtml(button)}</button></p>`,
    "policy-form",
  );
}

export function proposalForm(
  key: "allowlists.deployer_principals" | "network.org_egress_cidrs",
  value: string,
  intent: string,
  id: string,
): string {
  const row = policyRow(key);
  if (!row) return "";
  return shell(
    policyForm(row),
    { intent, id },
    "add",
    `<input type="hidden" name="v" value="${attr(value)}">`,
    "Review and sign",
  );
}

function endsField(spec: PolicyFormSpec, at: string): string {
  const id = `${at}-ends`;
  const ceiling = spec.ceiling
    ? `<label for="${at}-ceiling">${FORM_WORDS.ceiling}</label><input type="number" id="${at}-ceiling" name="ceiling" min="1" step="1">`
    : "";
  return `<p class="ends-field" data-ends-field><label for="${id}">${FORM_WORDS.ends_utc}</label><input type="datetime-local" id="${id}" name="expires"><span class="hint">${spec.key === "export.targets" ? FORM_WORDS.export_ends : FORM_WORDS.ends_hint}</span><span class="hint ends-readback" data-ends-readback></span>${ceiling}</p>`;
}

/**
 * The value now, above the field that changes it, so the form reads as now and then the change. A text value stored
 * in another spelling than its words ("Etc/UTC" for "UTC") shows the stored one too, as the field holds it.
 */
function nowLine(key: string, current: Json, field: FieldSpec): string {
  const words = settingScreenValueWords(policyRow(key) ?? { key }, current);
  const stored =
    field.kind === "text" && typeof current === "string" && current !== words
      ? ` <code>${escHtml(current)}</code>`
      : "";
  return `<p class="policy-now">${FORM_WORDS.now} <strong>${escHtml(words)}</strong>${stored}</p>`;
}

/** List items a row never lets go of, shown fixed instead of with a Remove. */
const FIXED_ITEMS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "rules.packs": ["core"],
  "detectors.packs": ["core"],
});

export function fixedPolicyValue(spec: PolicyFormSpec): boolean {
  return spec.shape === "value" && spec.field.kind === "enum" && spec.field.values.length === 1;
}

function subjectBounds(key: string, subject: string): Extract<FieldSpec, { kind: "int" }> {
  if (key === "assurance.solo_locks") {
    const lock = lockRow(subject as LockRowId);
    return { kind: "int", min: lock.min_s, max: Math.min(604800, lock.max_s) };
  }
  const kind = subject as UnlockedCapKind;
  return { kind: "int", min: unlockedCapMin(kind), max: FLOORS.assurance.unlocked_caps[kind].ceiling };
}

/** What one wait or limit is now: the signed value, or the release's own. */
function subjectNow(key: string, subject: string, current: Json): string {
  if (key === "assurance.solo_locks") return durationWords(soloLockSeconds(subject as LockRowId, current));
  const signed =
    typeof current === "object" && current !== null && !Array.isArray(current)
      ? (current as Readonly<Record<string, Json>>)[subject]
      : undefined;
  return String(
    typeof signed === "number" ? signed : FLOORS.assurance.unlocked_caps[subject as UnlockedCapKind].default,
  );
}

/** Rows whose change form is a list of folds: they open on their own page, never inside another fold. */
export const opensOnOwnPage = (key: string): boolean =>
  key === "assurance.solo_locks" || key === "assurance.unlocked_caps";

/**
 * The form for one row at its value now: the value editor for a value row, Add and one Remove per item for a list,
 * a For field with its value and one Clear per subject for a map. Every form posts to the one draft route.
 */
export function renderEmberPolicyForm(current: Json, scan: EmberScan | null, o: RenderOpts): string {
  const row = policyRow("assets.embers");
  if (row === null) return "";
  if (current !== null)
    return shell(
      policyForm(row),
      { ...o, canQuiet: false },
      "set",
      '<input type="hidden" name="ember_action" value="retire">',
      "Review retirement",
    );
  if (scan?.result !== "ready" || scan.proposal === null)
    return `<p class="hint">${terminalCommand(["embers", "create"], OPERATOR_SESSION)} Wait for the next full scan.</p>`;
  return shell(
    policyForm(row),
    { ...o, canQuiet: false },
    "set",
    `<input type="hidden" name="ember_action" value="activate"><input type="hidden" name="ember_scan" value="${attr(scan.run_id)}">`,
    "Review registration",
  );
}

export function renderPolicyForm(spec: PolicyFormSpec, current: Json, o: RenderOpts): string {
  if (spec.key === "assets.embers") return renderEmberPolicyForm(current, null, o);
  if (fixedPolicyValue(spec)) return "";
  const name = settingHeadline(spec.key);
  const widget = WIDGETS[spec.key];
  if (widget !== undefined) return widget.render(spec, current, o, name);
  switch (spec.shape) {
    case "value": {
      const field = spec.field;
      // The value's own field carries the setting's name for a screen reader; the row's heading names it for the eye.
      const named =
        field.kind === "object"
          ? objectFields(field, "v", `${o.id}-v`, current, {}, name)
          : `<label for="${o.id}-v">${FORM_WORDS.change_to}<span class="sr-only"> ${escHtml(name)}</span></label>${input(field, "v", `${o.id}-v`, current, (c) => settingValueText(spec.key, c), rowUnit(spec.key), TIME_OF_DAY.has(spec.key), { otlp: spec.key === "observe.otlp" })}`;
      return shell(
        spec,
        o,
        "set",
        `${o.omitNow === true ? "" : nowLine(spec.key, current, field)}${named}`,
        FORM_WORDS.review,
      );
    }
    case "list": {
      const items = Array.isArray(current) ? current : [];
      const fixed = FIXED_ITEMS[spec.key] ?? [];
      const removes = `${items.length === 0 ? "" : `<p class="policy-now">${FORM_WORDS.now}</p>`}${items
        .map((item, i) =>
          // `core` is fixed in the pack lists (the kernel refuses its removal, fixed_key), so it is shown fixed and
          // offers no Remove.
          fixed.includes(item as string)
            ? `<p class="value">${escHtml(WATCHING_WORDS.core_fixed)}</p>`
            : shell(
                spec,
                o,
                "remove",
                `<p class="value">${escHtml(settingItemText(spec.key, item))}</p>`,
                FORM_WORDS.remove,
                `<input type="hidden" name="item" value="${attr(canon(item))}">`,
                `-${i}`,
              ),
        )
        .join("")}`;
      const field = spec.field;
      // A choice already in the list, or one the list always holds, is not offered again.
      const offered =
        field.kind === "enum"
          ? {
              ...field,
              values: field.values.filter((c) => !fixed.includes(c as string) && !items.some((x) => x === c)),
            }
          : field;
      if (offered.kind === "enum" && offered.values.length === 0) return removes;
      const add =
        offered.kind === "object"
          ? objectFields(offered, "v", `${o.id}-v`, undefined, autoFields(spec.key, offered, items), name)
          : `<label for="${o.id}-v">${escHtml(FORM_WORDS.add_to(name))}</label>${input(offered, "v", `${o.id}-v`, o.addValue, (c) => settingItemText(spec.key, c))}`;
      const help = spec.key === "export.targets" ? `<p class="hint">${escHtml(FORM_WORDS.finding_exports)}</p>` : "";
      return removes + shell(spec, o, "add", help + add, FORM_WORDS.add);
    }
    case "map": {
      const entries = typeof current === "object" && current !== null && !Array.isArray(current) ? current : {};
      const clears = Object.entries(entries)
        .map(([subject, v], i) =>
          shell(
            spec,
            o,
            "unset",
            `<p class="value">${escHtml(settingValueText(spec.key, { [subject]: v }))}</p>`,
            FORM_WORDS.clear,
            `<input type="hidden" name="subject" value="${attr(subject)}">`,
            `-${i}`,
          ),
        )
        .join("");
      const sub = spec.subject ?? { kind: "json" as const };
      if (sub.kind === "enum" && (spec.key === "assurance.solo_locks" || spec.key === "assurance.unlocked_caps")) {
        // One record signs one change, so each wait or limit is a row that opens its own form, one at a time.
        const fields = sub.values.map((subject, i) => {
          const id = `${o.id}-subject-${i}`;
          const bounds = subjectBounds(spec.key, String(subject));
          const label = subjectWords(spec.key, subject);
          const inner = `<input type="hidden" name="subject" value="${attr(String(subject))}"><label for="${id}">${escHtml(label)}</label>${intInput(bounds, "v", id, undefined, rowUnit(spec.key))}`;
          return `<details class="fold" name="${attr(o.id)}-rows" data-subject-row><summary>${escHtml(label)}: <span data-subject-now>${escHtml(subjectNow(spec.key, String(subject), current))}</span></summary>${shell(spec, o, "set", inner, FORM_WORDS.review, "", `-${i}`)}</details>`;
        });
        return clears + fields.join("");
      }
      const value =
        spec.field.kind === "object"
          ? objectFields(spec.field, "v", `${o.id}-v`, undefined, {}, FORM_WORDS.value, true)
          : `<label for="${o.id}-v">${FORM_WORDS.value}</label>${input(spec.field, "v", `${o.id}-v`, undefined, undefined, rowUnit(spec.key))}`;
      const set = `<label for="${o.id}-s">${FORM_WORDS.set_for}</label>${input(sub.kind === "object" ? { kind: "json" } : sub, "subject", `${o.id}-s`, o.subject, (c) => subjectWords(spec.key, c), null, false, { rawSubject: true })}${value}`;
      return clears + shell(spec, o, "set", set, FORM_WORDS.review);
    }
  }
}

/** The fields of a list's new item the form fills itself: an export target takes the next free slot. */
function autoFields(
  key: string,
  spec: Extract<FieldSpec, { kind: "object" }>,
  items: readonly Json[],
): Readonly<Record<string, Json>> {
  if (key !== "export.targets") return {};
  const slot = fieldOf(spec.required.id ?? null);
  if (slot.kind !== "enum") return {};
  const used = new Set(
    items.map((x) =>
      typeof x === "object" && x !== null && !Array.isArray(x) ? (x as Record<string, Json>).id : null,
    ),
  );
  const free = slot.values.find((v) => !used.has(v as string));
  return free === undefined ? {} : { id: free };
}

// ---------------------------------------------------------------------------------------------------------------
// Rows with their own controls: a scope is all or a ticked list, a pause a time, a model one the release allows.

interface Widget {
  render(spec: PolicyFormSpec, current: Json, o: RenderOpts, name: string): string;
  /** The value the form posted, or undefined when it is not one this form could post. */
  read(
    form: URLSearchParams,
    state?: FoldState,
    refused?: (why: string) => void,
    homeRegion?: string,
  ): Json | undefined;
}

const SCOPE_LIST = /^[A-Za-z0-9:/._-]{1,256}$/;

/**
 * What choosing one option alone would do to the scope signed now, as the kernel judges it (FormChoices.effect): it
 * widens at once or after a wait, narrows with an end date and a wait, or is refused in the kernel's own words. ""
 * for no change, or when the page has no verdict to give.
 */
export function renderScopeEffect(effectOf: FormChoices["effect"], key: string, before: Json, after: Json): string {
  if (effectOf === undefined || canon(before) === canon(after)) return "";
  const e = effectOf(key, before, after);
  if (e === null) return "";
  const W = SCOPE_FORM_WORDS.effect;
  if ("refused" in e) {
    const why =
      e.refused === "census_drop_unavailable" && e.until_ms != null
        ? WAIT_WORDS.census_drop_refused(dateTimeWords(e.until_ms))
        : Object.hasOwn(EFFECT_REFUSAL_WORDS, e.refused)
          ? EFFECT_REFUSAL_WORDS[e.refused as keyof typeof EFFECT_REFUSAL_WORDS]
          : W.refused;
    return ` <span class="hint" data-effect="refused">${escHtml(why)}</span>`;
  }
  const wait = durationWords(e.lock_s);
  const base =
    e.cls === "quiet"
      ? e.lock_s === 0
        ? e.quorum > 1
          ? W.narrows_approvals(e.quorum)
          : W.narrows_now
        : e.solo_notice
          ? W.narrows_notice(wait)
          : W.narrows(wait)
      : e.lock_s === 0
        ? e.quorum > 1
          ? W.widens_approvals(e.quorum)
          : W.widens_now
        : e.solo_notice
          ? W.widens_notice(wait)
          : e.away_hold_until_ms !== null
            ? W.widens_waits(wait)
            : W.widens_wait(wait);
  const parts = [base];
  if (e.quorum > 1 && e.lock_s > 0) parts.push(WAIT_WORDS.approvals(e.quorum));
  if (e.away_hold_until_ms !== null) parts.push(WAIT_WORDS.held_away(dateTimeWords(e.away_hold_until_ms)));
  if (e.capped) parts.push(W.capped);
  return ` <span class="hint" data-effect="${e.cls}">${escHtml(parts.join(" "))}</span>`;
}

function scopeWidget(
  field: "regions" | "clusters" | "accounts",
  modes: readonly ("all" | "only" | "except")[],
): Widget {
  return {
    render(spec, current, o, name) {
      const v =
        typeof current === "object" && current !== null && !Array.isArray(current)
          ? (current as Readonly<Record<string, Json>>)
          : {};
      const mode = typeof v.mode === "string" && modes.includes(v.mode as never) ? v.mode : "all";
      const named = new Set(Array.isArray(v[field]) ? (v[field] as Json[]).filter((x) => typeof x === "string") : []);
      const found = o.choices?.items ?? [];
      const all: readonly FormChoice[] = [
        ...found,
        ...[...named]
          .filter((x) => !found.some((c) => c.value === x))
          .map((x) => ({ value: x as string, label: x as string })),
      ];
      const W = SCOPE_FORM_WORDS[field];
      const signed = { mode, [field]: mode === "all" ? [] : [...named].sort() } as Json;
      const as = (m: string, items: readonly string[]): Json => ({
        mode: m,
        [field]: m === "all" ? [] : [...items].sort(),
      });
      const fixedValues = all.filter((c) => c.fixed === true).map((c) => c.value);
      const toggled = (value: string): string[] => {
        const next = new Set(named as Set<string>);
        if (next.has(value)) next.delete(value);
        else next.add(value);
        for (const f of fixedValues) mode === "only" ? next.add(f) : next.delete(f);
        return [...next];
      };
      const modeItems = (m: string): string[] => {
        const next = new Set(named as Set<string>);
        for (const f of fixedValues) m === "only" ? next.add(f) : next.delete(f);
        return [...next];
      };
      const radios = modes
        .map(
          (m) =>
            `<label class="choice"><input type="radio" name="v.mode" value="${m}"${mode === m ? " checked" : ""}> ${escHtml(W.modes[m])}${renderScopeEffect(o.choices?.effect, spec.key, signed, as(m, modeItems(m)))}</label>`,
        )
        .join("");
      const boxes = all
        .map((c, i) =>
          c.fixed === true
            ? `<label class="choice"><input type="checkbox" checked disabled> <span>${escHtml(c.label)} <span class="muted">${escHtml(W.fixed)}</span></span></label>`
            : `<label class="choice" for="${o.id}-i${i}"><input type="checkbox" id="${o.id}-i${i}" name="v.item" value="${attr(c.value)}"${named.has(c.value) ? " checked" : ""}> ${escHtml(c.label)}${mode === "all" ? "" : renderScopeEffect(o.choices?.effect, spec.key, signed, as(mode, toggled(c.value)))}</label>`,
        )
        .join("");
      // The one Warden runs in is always watched: put in a list of the only ones watched, kept out of a list of
      // exceptions, as the kernel requires (scope_self_excluded).
      const fixed = all
        .filter((c) => c.fixed === true)
        .map((c) => `<input type="hidden" name="v.fixed" value="${attr(c.value)}">`)
        .join("");
      const inner = `${fixed}<fieldset><legend>${escHtml(`${name}: ${W.which}`)}</legend>${radios}</fieldset><fieldset><legend>${escHtml(W.list)}</legend>${boxes === "" ? `<p class="muted">${escHtml(W.none)}</p>` : boxes}</fieldset>`;
      return shell(spec, o, "set", inner, FORM_WORDS.review);
    },
    read(form) {
      // The dedicated account picker has already assembled the exact list, including the fixed hub.
      if (field === "accounts" && form.has("v")) return readField({ kind: "json" }, form, "v");
      const mode = form.get("v.mode");
      if (mode === null || !modes.includes(mode as never)) return undefined;
      const ticked = new Set(form.getAll("v.item").map((x) => x.trim()));
      for (const f of form.getAll("v.fixed").map((x) => x.trim())) {
        if (mode === "only") ticked.add(f);
        else ticked.delete(f);
      }
      const items = [...ticked];
      if (items.some((x) => !SCOPE_LIST.test(x))) return undefined;
      return { mode, [field]: mode === "all" ? [] : items.sort() };
    },
  };
}

/** A time a row holds until (a pause, an away), or none: an empty field means none. */
function untilWidget(label: string, wrap: (iso: string) => Json): Widget {
  return {
    render(spec, current, o) {
      const at =
        typeof current === "string"
          ? current
          : typeof current === "object" && current !== null && !Array.isArray(current)
            ? textOf((current as Readonly<Record<string, Json>>).until)
            : "";
      const local = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}/.exec(at)?.[0] ?? "";
      const inner = `<label for="${o.id}-v">${escHtml(`${label} (${FORM_WORDS.utc})`)}</label><input type="datetime-local" id="${o.id}-v" name="v" value="${attr(local)}"><span class="hint">${escHtml(FORM_WORDS.until_hint)}</span>`;
      return shell(spec, o, "set", inner, FORM_WORDS.review);
    },
    read(form) {
      const raw = (form.get("v") ?? "").trim();
      if (raw === "") return null;
      if (LOCAL_MINUTE.test(raw)) return wrap(`${raw}:00Z`);
      // Watching's own Pause choices post the value whole, as JSON; the kernel judges either the same way.
      const p = parseStrict(raw);
      return p.ok ? p.value : undefined;
    },
  };
}

/** Each role's model, one form a role: the models this release allows it, or off. */
const MODELS_WIDGET: Widget = {
  render(spec, current, o) {
    const now =
      typeof current === "object" && current !== null && !Array.isArray(current)
        ? (current as Readonly<Record<string, Json>>)
        : {};
    const roleWords = SUBJECT_WORDS["agents.models"] ?? {};
    return AGENT_ROLES.map((role: AgentRole, i) => {
      const chosen = typeof now[role] === "string" ? (now[role] as string) : null;
      const options = [...agentModelChoices(role), MODEL_OFF]
        .map(
          (m) =>
            `<option value="${attr(m)}"${m === chosen ? " selected" : ""}>${escHtml(m === MODEL_OFF ? FORM_WORDS.model_off : m)}</option>`,
        )
        .join("");
      const id = `${o.id}-${role}`;
      const inner = `<input type="hidden" name="subject" value="${role}"><label for="${id}">${escHtml(roleWords[role] ?? role)}</label><select id="${id}" name="v">${chosen === null ? `<option value="" selected disabled>${escHtml(FORM_WORDS.model_default)}</option>` : ""}${options}</select>`;
      return shell(spec, o, "set", inner, FORM_WORDS.review, "", `-${i}`);
    }).join("");
  },
  read(form) {
    const v = (form.get("v") ?? "").trim();
    if (v === "") return undefined;
    // A model id is posted as the select names it; a value posted as JSON text (the generic form's) reads the same.
    const p = v.startsWith('"') ? parseStrict(v) : null;
    return p?.ok === true && typeof p.value === "string" ? p.value : v;
  },
};

const WIDGETS: Readonly<Record<string, Widget>> = Object.freeze({
  "scope.accounts": scopeWidget("accounts", ["all", "only", "except"]),
  "scope.regions": scopeWidget("regions", ["all", "only"]),
  "scope.clusters": scopeWidget("clusters", ["all", "only", "except"]),
  "scan.paused": untilWidget(FORM_WORDS.paused_until, (iso) => ({ until: iso })),
  "assurance.away_until": untilWidget(FORM_WORDS.away_until, (iso) => iso),
  "agents.models": MODELS_WIDGET,
  "agents.model_target": {
    render(spec, current, o) {
      return (
        `<p>Choose one lane to review. Each new revision gets one billed access probe. A model must return a structured tool response. For an independent second opinion, choose a different model maker.</p>` +
        LANES.map((lane) =>
          shell(
            spec,
            { ...o, canQuiet: false },
            "set",
            targetFields(lane, `${o.id}-${lane}`, current, o.choices?.modelRegion),
            FORM_WORDS.review,
            "",
            `-${lane}`,
          ),
        ).join("")
      );
    },
    read(form, state, refused, homeRegion) {
      if (!state) return undefined;
      const result = readTargetFields(form, state, homeRegion);
      if ("error" in result) {
        refused?.(result.error);
        return undefined;
      }
      return result.value;
    },
  },
});

// ---------------------------------------------------------------------------------------------------------------
// One map entry, built by a page

export interface EntryFormOpts {
  readonly key: string;
  readonly subject: string;
  /** The whole value for the subject, as the page built it. Each field posts as the generic form would. */
  readonly value: Readonly<Record<string, Json>>;
  readonly intent: string;
  readonly id: string;
  /** One field the person chooses on the form, with its default first; every other field posts as built. */
  readonly choose?: {
    readonly field: string;
    readonly options: readonly { readonly value: string; readonly label: string; readonly hint: string }[];
  };
  readonly button: string;
}

/**
 * The generic policy form for setting one subject of a map row to a value a page built, such as a customer rule from
 * the wizard: the same draft route, the same fields `readPolicyForm` reads back, the class and the effect computed
 * there from the fold. A field of the row's object spec posts as its own input; only `choose` is the person's to pick
 * on this form. Nothing is decided here.
 */
export function renderPolicyEntryForm(o: EntryFormOpts): string {
  const row = policyRow(o.key);
  if (row === null || row.shape !== "map") throw new RangeError("not a map row");
  const spec = policyForm(row).field;
  if (spec.kind !== "object") throw new RangeError("not an object row");
  const hiddenField = (k: string, v: Json): string => {
    const s = fieldOf(Object.hasOwn(spec.required, k) ? (spec.required[k] ?? null) : (spec.optional[k] ?? null));
    const text = s.kind === "enum" ? JSON.stringify(v) : typeof v === "string" ? v : textOf(v);
    return `<input type="hidden" name="v.${attr(k)}" value="${attr(text)}">`;
  };
  const fields = Object.entries(o.value)
    .filter(([k]) => k !== o.choose?.field)
    .map(([k, v]) => hiddenField(k, v))
    .join("");
  const choose =
    o.choose === undefined
      ? ""
      : `<fieldset>${o.choose.options
          .map(
            (c, i) =>
              `<label><input type="radio" name="v.${attr(o.choose?.field ?? "")}" value="${attr(JSON.stringify(c.value))}"${i === 0 ? " checked" : ""}> ${escHtml(c.label)}</label><span class="hint">${escHtml(c.hint)}</span>`,
          )
          .join("")}</fieldset>`;
  return authorityDraftForm(
    "policy.change",
    `<input type="hidden" name="intent" value="${attr(o.intent)}"><input type="hidden" name="key" value="${attr(o.key)}"><input type="hidden" name="op" value="set"><input type="hidden" name="subject" value="${attr(o.subject)}">${fields}${choose}<label for="${attr(o.id)}-note">${FORM_WORDS.why}</label><input type="text" id="${attr(o.id)}-note" name="note" maxlength="200" required><div class="button-row"><button type="submit" class="primary">${escHtml(o.button)}</button></div>`,
    "policy-form",
  );
}

/** Progressive enhancement for single-setting forms: live direction/wait preview, quieter-only Ends on, UTC readback. */
export function settingChangeScript(nonce: string): string {
  return `<script nonce="${escHtml(nonce)}">(function(){var f=document.querySelector('form.policy-form');if(!f)return;var box=f.querySelector('[data-change-effect]');var line=box&&box.querySelector('[data-effect-line]');var ends=f.querySelector('[data-ends-field]');var inp=f.querySelector('[name="v"]');var exp=f.querySelector('[name="expires"]');var rb=f.querySelector('[data-ends-readback]');var meta=null;try{meta=box&&box.dataset.changeEffect?JSON.parse(box.dataset.changeEffect):null;}catch(e){}function upd(){if(!meta||!inp)return;var n=Number(inp.value);if(!Number.isFinite(n))return;var d=n<meta.current?meta.lower:n>meta.current?meta.higher:null;if(d&&line)line.textContent=d.line;if(ends)ends.hidden=d?!d.quiet:false;}if(inp){inp.addEventListener('input',upd);inp.addEventListener('change',upd);}if(exp&&rb){var mo=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];exp.addEventListener('input',function(){var m=/^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}:\\d{2})$/.exec(exp.value);rb.textContent=m?'Ends '+Number(m[3])+' '+mo[Number(m[2])-1]+' '+m[1]+', '+m[4]+' UTC: alerts resume then.':'';});}})();</script>`;
}
