// The shape of one policy row, and the small checks and classifiers the area files build rows from.
//
// A row says what one policy key holds, which operations a `policy.change` may apply to it, and which class each
// change takes: "classes both ways", so a change and its reverse are each classed on their own, and a value can
// never be walked quieter by one-keeper steps. Rows live one area per file in this directory; policykeys/index.ts
// registers each area by one line; kernel/policykeys.ts assembles the table.
//
// The value checks are the kernel's own copies of the loader's schema (src/model/config.ts), never looser: anything a
// row admits, the loader admits too (policykeys.test.ts holds a corpus to that). Where the loader's rule is hard to
// copy exactly the row is stricter. Text a row admits carries no hidden or control characters.
//
// This file imports only sibling kernel files.

import type { AssuranceKeeper } from "../assurance.js";
import { hasHiddenChar } from "../canon.js";
import { type AwsInstant, civilUtcMs, parseUtcSeconds } from "../clock.js";
import type { Json } from "../strictjson.js";
import type { KeyClass } from "../webauthn.js";
import type { ModelAuthority } from "./model-target.js";

/** The classes a `policy.change` can take. */
export type PolicyClass = "restraint" | "loud" | "quiet" | "access" | "root";

/** How a key holds its value: one value, a list of items, or a map from a subject to a value. */
export type RowShape = "value" | "list" | "map";

export const POLICY_OPS = Object.freeze(["set", "add", "remove", "unset"] as const);
export type PolicyOp = (typeof POLICY_OPS)[number];

/** The ops each shape admits. */
export const SHAPE_OPS: Readonly<Record<RowShape, readonly PolicyOp[]>> = Object.freeze({
  value: Object.freeze(["set"] as const),
  list: Object.freeze(["add", "remove"] as const),
  map: Object.freeze(["set", "unset"] as const),
});

/** The refusals a row's own rule may give. Each is one fixed word. */
export const ROW_REFUSALS = Object.freeze([
  // The key or this part of it is fixed in this build (`core` packs, `dns.providers`).
  "fixed_key",
  // The change would quiet a rule that is never quiet (data/never-quiet.json).
  "never_quiet_rule",
  // The change would raise metric series past the ceiling (rows in policykeys/observe.ts).
  "obs_cardinality",
  // The change both widens and narrows one value: each direction takes its own class, so it is signed as two changes.
  "split_change",
  // A stricter key floor or second path no quorum of keepers could meet yet.
  "floor_unmeetable",
  // An assurance value past its row's bounds.
  "row_out_of_bounds",
  // The refuter's model would share a maker with a model that drafts.
  "refuter_same_maker",
  // The model is served only through an inference profile, so its bare id cannot be called: choose a profile.
  "model_needs_profile",
  "bad_model_target",
  "stale_model_target",
  // Watch scope would leave out the hub account or the cluster Warden runs in, or cannot show it does not.
  "scope_self_excluded",
  // `only` with nothing in it.
  "scope_empty",
  // Narrowing would leave out an account or cluster where Defend holds are live, or cannot show none are.
  "scope_holds_live",
  // A range wider than the floor (/8 for IPv4, /24 for IPv6) for the organisation's own egress.
  "cidr_too_wide",
  // A rule pack the folder did not supply by hash, or one that does not verify or read.
  "pack_unknown",
] as const);
export type RowRefusal = (typeof ROW_REFUSALS)[number];

/**
 * A row's own bound on a change's `expires`, beyond the class rule (quiet requires it, loud refuses it): the change
 * must carry `expires` when `required`, and it may end at most `max_s` seconds after it was created.
 */
export interface ExpiryRule {
  readonly required: boolean;
  readonly max_s: number;
}

export type RowVerdict =
  | {
      readonly ok: true;
      readonly class: PolicyClass;
      readonly long?: true;
      /** Ends away mode early: root on its own 12-hour row (`assurance.away_end`, kernel/sologuards.ts). */
      readonly away_end?: true;
      readonly expires?: ExpiryRule;
    }
  | { readonly ok: false; readonly reason: RowRefusal };

/** One change as its row sees it: the op, the value before and after, and for a list or a map, the item or subject. */
export interface Transition {
  readonly op: PolicyOp;
  readonly before: Json;
  readonly after: Json;
  /** A map's subject. */
  readonly subject?: string;
  /** A list's item, or a map's new value. */
  readonly item?: Json;
}

/** The scope sizes metric series are priced at (kernel/data/obs-series.json `caps` names). */
export interface ScopeSizes {
  readonly accounts: number;
  readonly regions: number;
  readonly clusters: number;
  readonly rules: number;
  readonly orders: number;
}

/**
 * What a row's admission check may know beyond the change. The fold passes nothing it has not folded from signed
 * records: with no signed scope, `obs_scope` is absent and series are priced at the largest scope (fail closed).
 */
export interface PolicyContext {
  /** Installation and authority generation verified by the fold. */
  readonly modelAuthority?: ModelAuthority;
  readonly obs_scope?: ScopeSizes;
  /** The keepers at the record's position, for the meetable rule. */
  readonly assurance?: AssuranceFacts;
  /** The record's LastModified, for a row whose bounds are relative to it (`assurance.away_until`). */
  readonly at_ms?: AwsInstant;
  /** What the scope rows' refusals need. Absent, any narrowed scope is refused (fail closed). */
  readonly scope?: ScopeFacts;
  /**
   * Bodies the folder supplies by the sha256 of their exact bytes (rule packs), already checked against their names.
   * Absent, a row whose class needs a body refuses the change (fail closed).
   */
  readonly bodies?: (sha256: string) => Uint8Array | null;
}

/**
 * Facts the scope rows check a change against. A null field is unknown, and an unknown fact refuses every change
 * that would need it: a scope that is not `all` needs the self fact, and a narrowing needs the holds.
 */
export interface ScopeFacts {
  /** The hub account, from genesis. */
  readonly hub_account_id: string | null;
  /** The EKS cluster Warden runs in. */
  readonly own_cluster_arn: string | null;
  readonly home_region?: string | null;
  readonly on_ecs?: boolean;
  /** Accounts with a live Defend hold. */
  readonly held_accounts: readonly string[] | null;
  /** Clusters with a live Defend hold. */
  readonly held_clusters: readonly string[] | null;
}

/** What the meetable rule needs: every keeper's live and frozen key classes, and the current authority floor. */
export interface AssuranceFacts {
  readonly keepers: readonly AssuranceKeeper[];
  readonly floor_authority: KeyClass;
}

/**
 * What a check admits, said as data, for the console's generated form. It describes and never decides: the check
 * function is the rule, and a form value is always judged by it. A hand-written check has none, and the form then
 * edits the value as JSON.
 */
export type CheckSpec =
  | { readonly kind: "int"; readonly min: number; readonly max: number }
  | { readonly kind: "enum"; readonly values: readonly (string | boolean)[] }
  | { readonly kind: "bool" }
  | { readonly kind: "text"; readonly max: number }
  | { readonly kind: "date" }
  | { readonly kind: "datetime" }
  | { readonly kind: "array"; readonly item: CheckSpec | null; readonly max: number }
  | {
      readonly kind: "object";
      readonly required: Readonly<Record<string, CheckSpec | null>>;
      readonly optional: Readonly<Record<string, CheckSpec | null>>;
    };

/** A check of one value: true when the row admits it. */
export type Check = ((v: unknown) => boolean) & { readonly spec?: CheckSpec };

export function described(fn: (v: unknown) => boolean, spec: CheckSpec): Check {
  return Object.freeze(Object.assign(fn, { spec: Object.freeze(spec) }));
}

/** The spec a check carries, or null for a hand-written check. */
export function checkSpec(c: Check | undefined): CheckSpec | null {
  return c?.spec ?? null;
}

export interface PolicyRowSpec {
  readonly key: string;
  readonly shape: RowShape;
  /** `value`: the whole value. `list`: one item. `map`: one subject's value. */
  readonly check: Check;
  /** `map`: the subject. */
  readonly subject?: Check;
  /** `list` and `map`: at most this many items or subjects. */
  readonly max_items?: number;
  /** `list`: two items may not share this field (the loader refuses one identity twice). */
  readonly unique_by?: string;
  /** The value is held as an integer in thousandths; the loader reads it divided by 1000 (the kernel has no floats). */
  readonly encoding?: "permille";
  /**
   * The runtime reader that uses this key: a Settings row says "In effect" only when the running release's
   * readers.json lists this reader with this key. Absent: the area's reader (the scheduled run, or the kernel for
   * assurance rows).
   */
  readonly reader?: string;
  /** The value needs a stack, a user or a cluster object changed: it takes effect through the install gate. */
  readonly applies?: "gate";
  /** An allowlist or asset row: a quieting change carries a ceiling (kernel/effect.ts). */
  readonly ceiling?: true;
  /** Narrowing this row needs no license (admits it in every license state). */
  readonly license_exempt_narrowing?: true;
  /**
   * The signer words for a change to this row: by `class`, or by `class:token` where the token is the change's value
   * (a string) or its `word_by` field. kernel/describe.ts shows them as the warrant's reach line.
   */
  readonly words?: Readonly<Record<string, string>>;
  /** The field of an object value whose string picks the words (`class:token`). */
  readonly word_by?: string;
  /**
   * A check made once, when a change is admitted, on the value after it (never on replay, so a record admitted at
   * its position keeps its place). Returns the row's refusal or null.
   */
  readonly admit?: (t: Transition, ctx: PolicyContext) => RowRefusal | null;
  /**
   * The class of one change, or the row's refusal. Called only with a change that applies and changes the value.
   * `ctx` is present when a change is admitted (evaluateChange) and absent on replay.
   */
  readonly classify: (t: Transition, ctx?: PolicyContext) => RowVerdict;
  /**
   * `signed_before`: the class needs bodies the replay does not have (`rules.vendor_pack`), so on replay a change
   * applies only over the exact value it was admitted against (its signed `before_sha256`), where the class the
   * kernel computed at admission still holds; over any other value it is moot.
   */
  readonly replay?: "signed_before";
}

// ---------------------------------------------------------------------------------------------------------------
// Verdicts

export function cls(c: PolicyClass): RowVerdict {
  return Object.freeze({ ok: true, class: c });
}

/** A class with the row's own bound on `expires`. */
export function bounded(c: PolicyClass, rule: ExpiryRule): RowVerdict {
  return Object.freeze({ ok: true, class: c, expires: Object.freeze({ ...rule }) });
}

export function rootLong(): RowVerdict {
  return Object.freeze({ ok: true, class: "root", long: true });
}

/** Ending away mode early: root, waiting its own 12-hour row. */
export function awayEnd(): RowVerdict {
  return Object.freeze({ ok: true, class: "root", away_end: true });
}

/** Quiet rows added by carry `expires`, at most 90 days out. */
export const QUIET_MAX_S = 90 * 86_400;

export function quietBounded(max_s = QUIET_MAX_S): RowVerdict {
  return bounded("quiet", { required: true, max_s });
}

const STRICTNESS: readonly PolicyClass[] = ["restraint", "loud", "quiet", "access", "root"];

/** The stricter of two raise verdicts (loud, access, root): the cost and load rule never makes a class lighter. */
export function stricter(a: RowVerdict, b: RowVerdict): RowVerdict {
  if (!a.ok) return a;
  if (!b.ok) return b;
  return STRICTNESS.indexOf(b.class) > STRICTNESS.indexOf(a.class) ? b : a;
}

export function refuse(reason: RowRefusal): RowVerdict {
  return Object.freeze({ ok: false, reason });
}

// ---------------------------------------------------------------------------------------------------------------
// Checks

const MAX_TEXT = 2048;

function isPlainObject(v: unknown): v is Readonly<Record<string, unknown>> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** A string the pattern matches in whole, of at most `max` characters, with no hidden or control characters. */
export function text(pattern: RegExp, max = MAX_TEXT): Check {
  return described(
    (v) =>
      typeof v === "string" && v.length > 0 && v.length <= max && !hasHiddenChar(v) && !/[\p{Cc}]/u.test(v)
        ? pattern.test(v)
        : false,
    { kind: "text", max },
  );
}

export function oneOf(...values: readonly (string | boolean)[]): Check {
  return described((v) => (typeof v === "string" || typeof v === "boolean") && values.includes(v), {
    kind: "enum",
    values: Object.freeze([...values]),
  });
}

export function int(min: number, max: number): Check {
  return described((v) => typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max, {
    kind: "int",
    min,
    max,
  });
}

export const bool: Check = described((v) => typeof v === "boolean", { kind: "bool" });

/** An array of scalar items each passing `item`, at most `max` long, no two equal. */
export function arr(item: Check, max: number): Check {
  return described(
    (v) => Array.isArray(v) && v.length <= max && v.every((x) => item(x)) && new Set(v).size === v.length,
    { kind: "array", item: checkSpec(item), max },
  );
}

/** An object with exactly the required fields and any of the optional ones. */
export function obj(required: Readonly<Record<string, Check>>, optional: Readonly<Record<string, Check>> = {}): Check {
  const specs = (o: Readonly<Record<string, Check>>) =>
    Object.freeze(Object.fromEntries(Object.entries(o).map(([k, c]) => [k, checkSpec(c)])));
  return described(
    (v) => {
      if (!isPlainObject(v)) return false;
      for (const k of Object.keys(required)) if (!Object.hasOwn(v, k)) return false;
      for (const [k, x] of Object.entries(v)) {
        const c = Object.hasOwn(required, k) ? required[k] : Object.hasOwn(optional, k) ? optional[k] : undefined;
        if (c === undefined || !c(x)) return false;
      }
      return true;
    },
    { kind: "object", required: specs(required), optional: specs(optional) },
  );
}

/** Both checks pass. */
export function and(a: Check, b: (v: Readonly<Record<string, unknown>>) => boolean): Check {
  const both = (v: unknown) => a(v) && isPlainObject(v) && b(v);
  const spec = checkSpec(a);
  return spec === null ? both : described(both, spec);
}

/** `YYYY-MM-DD`, a day the calendar has. */
export const isoDate: Check = described((v) => dayMs(v) !== null, { kind: "date" });

/** `YYYY-MM-DDTHH:MM:SSZ`: stricter than the loader, which also takes fractions. */
export const isoDateTime: Check = described((v) => typeof v === "string" && parseUtcSeconds(v) !== null, {
  kind: "datetime",
});

/** `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`: the form uses a date field while the kernel accepts either. */
export const isoDateOrDateTime: Check = described((v) => isoDate(v) || isoDateTime(v), { kind: "date" });

export function dayMs(v: unknown): number | null {
  if (typeof v !== "string") return null;
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(v);
  if (m === null) return null;
  return civilUtcMs(Number(m[1]), Number(m[2]), Number(m[3]), 0, 0, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// Classifiers

/** Any change takes one class. */
export function always(c: PolicyClass): (t: Transition) => RowVerdict {
  return () => cls(c);
}

/** A list where adding lowers detection (an allowlist): add quiet, remove loud. */
export function addQuiets(t: Transition): RowVerdict {
  return cls(t.op === "add" ? "quiet" : "loud");
}

/** A list where adding raises detection or ranking: add loud, remove quiet. */
export function addLouds(t: Transition): RowVerdict {
  return cls(t.op === "add" ? "loud" : "quiet");
}

/**
 * A value on a scale from loudest to quietest: a step toward the loud end is loud, any other step quiet. Values off
 * the scale never reach here (the row's check refuses them).
 */
export function scale(loudestFirst: readonly Json[]): (t: Transition) => RowVerdict {
  return (t) => cls(loudestFirst.indexOf(t.after) < loudestFirst.indexOf(t.before) ? "loud" : "quiet");
}

/** A number where a smaller value is louder. */
export function smallerLouder(t: Transition): RowVerdict {
  return cls((t.after as number) < (t.before as number) ? "loud" : "quiet");
}
