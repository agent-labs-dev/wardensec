// The observe area: what the product exposes about itself. Every row defaults to off.
//
// Classes both ways. Widening what a reader sees (an endpoint family, a metric label, an embedded-metric level, an
// OTLP signal or collector, debug logging) is `access`: the access lock (at once with two approvers, 1 hour with
// one), a veto and a quorum of min(2, K), because it
// makes estate data readable by someone new. Narrowing is `quiet`, with an expiry of at most 365 days, so a thief who
// holds one key cannot cut what the security team sees for good. A change that both widens and narrows one value is
// refused (`split_change`): it is signed as two changes, each with its own class.
//
// Narrowing an `observe.*` row needs no license: every row here carries `license_exempt_narrowing`.
//
// `observe.labels` is priced before it is admitted: the series each label opt-in adds, from kernel/data/obs-series.json
// (rendered from the signal catalogue) and the scope sizes, each capped by `caps`. An opt-in over its ceiling is
// refused with `obs_cardinality`.
//
// This file imports only sibling kernel files and kernel data.

import obsSeriesFile from "../data/obs-series.json" with { type: "json" };
import type { Json } from "../strictjson.js";
import {
  arr,
  bool,
  bounded,
  cls,
  int,
  isoDate,
  obj,
  oneOf,
  type PolicyContext,
  type PolicyRowSpec,
  type RowVerdict,
  refuse,
  type ScopeSizes,
  type Transition,
  text,
} from "./row.js";

const DAY_S = 86_400;

/** Quiet changes to an observe or export row end within this. */
export const OBS_QUIET_MAX_S = 365 * DAY_S;
/** A looser service level ends within this. */
export const SLO_LOOSER_MAX_S = 180 * DAY_S;
/** Debug logging ends within this. */
export const DEBUG_MAX_S = DAY_S;

export const OBS_QUIET = Object.freeze({ required: true, max_s: OBS_QUIET_MAX_S });

/** The sentence every signer page that adds a reader carries. */
export const FORWARDING_SENTENCE =
  "Collectors and scrapers commonly forward what they receive to services outside your environment.";

export const OBS_FAMILIES = Object.freeze(["detail", "estate", "defend"] as const);
export const OBS_SCOPES = Object.freeze(["none", "account", "account_region"] as const);
export const EMF_LEVELS = Object.freeze(["off", "summary", "detailed"] as const);
export const OTLP_SIGNALS = Object.freeze(["metrics", "traces", "logs"] as const);
export const LOG_LEVELS = Object.freeze(["info", "debug"] as const);

/**
 * The release's service-level targets in permille (src/obs/thresholds.ts, `slo.*.target`; a test holds them equal).
 * A signed `observe.slo` entry overrides one; an absent entry is the release's target.
 */
export const SLO_TARGETS: Readonly<Record<string, number>> = Object.freeze({
  completeness: 970,
  cadence: 990,
  freshness: 980,
  coverage: 950,
  duration: 950,
  witness: 990,
  delivery: 990,
});

const SCOPE_RANK: Readonly<Record<string, number>> = { none: 0, account: 1, account_region: 2 };
const SHA256 = text(/^[0-9a-f]{64}$/, 64);
const isObj = (v: Json): v is { readonly [k: string]: Json } =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const has = (list: Json, x: Json): boolean => Array.isArray(list) && list.includes(x);

/** How many of `after`'s items `before` lacks, and how many of `before`'s `after` lacks. */
function setDelta(before: Json, after: Json): { added: number; removed: number } {
  const b = Array.isArray(before) ? before : [];
  const a = Array.isArray(after) ? after : [];
  return { added: a.filter((x) => !has(b, x)).length, removed: b.filter((x) => !has(a, x)).length };
}

/** Widening takes `wide`, narrowing quiet with the observe bound, and both at once is refused. */
export function widenOrNarrow(widened: boolean, narrowed: boolean, wide: RowVerdict): RowVerdict {
  if (widened && narrowed) return refuse("split_change");
  return widened ? wide : bounded("quiet", OBS_QUIET);
}

// ---------------------------------------------------------------------------------------------------------------
// Pricing `observe.labels` (kernel/data/obs-series.json)

interface SeriesTerm {
  readonly coef: number;
  readonly per: readonly (keyof ScopeSizes)[];
}
interface OptInPrice {
  readonly ceiling: number;
  readonly terms: readonly SeriesTerm[];
}
export type ObsOptIn = "scope_account" | "scope_account_region" | "rules" | "orders";
const OPT_INS: readonly ObsOptIn[] = ["scope_account", "scope_account_region", "rules", "orders"];
const SIZE_KEYS: readonly (keyof ScopeSizes)[] = ["accounts", "regions", "clusters", "rules", "orders"];

function loadSeries(): { readonly caps: ScopeSizes; readonly opt_ins: Readonly<Record<ObsOptIn, OptInPrice>> } {
  const raw: unknown = obsSeriesFile;
  const bad = (): never => {
    throw new Error("kernel/data/obs-series.json is malformed");
  };
  if (typeof raw !== "object" || raw === null) return bad();
  const f = raw as Record<string, unknown>;
  if (f.version !== 1) return bad();
  const capsRaw = f.caps as Record<string, unknown> | undefined;
  const caps: Record<string, number> = {};
  for (const k of SIZE_KEYS) {
    const c = capsRaw?.[k];
    if (typeof c !== "number" || !Number.isSafeInteger(c) || c < 0) return bad();
    caps[k] = c;
  }
  const optRaw = f.opt_ins as Record<string, unknown> | undefined;
  const opt: Record<string, OptInPrice> = {};
  for (const o of OPT_INS) {
    const p = optRaw?.[o] as Record<string, unknown> | undefined;
    if (p === undefined || typeof p.ceiling !== "number" || !Number.isSafeInteger(p.ceiling) || !Array.isArray(p.terms))
      return bad();
    const terms: SeriesTerm[] = [];
    for (const t of p.terms as unknown[]) {
      const tt = t as Record<string, unknown>;
      if (typeof tt.coef !== "number" || !Number.isSafeInteger(tt.coef) || !Array.isArray(tt.per)) return bad();
      const per = tt.per as unknown[];
      if (!per.every((v) => (SIZE_KEYS as readonly unknown[]).includes(v))) return bad();
      terms.push(Object.freeze({ coef: tt.coef, per: Object.freeze([...per]) as readonly (keyof ScopeSizes)[] }));
    }
    opt[o] = Object.freeze({ ceiling: p.ceiling, terms: Object.freeze(terms) });
  }
  return Object.freeze({
    caps: Object.freeze(caps) as unknown as ScopeSizes,
    opt_ins: Object.freeze(opt) as Readonly<Record<ObsOptIn, OptInPrice>>,
  });
}

const SERIES = loadSeries();

/** The largest scope series are priced at: every size at its cap. */
export const MAX_PRICED_SCOPE: ScopeSizes = SERIES.caps;

/** The label opt-ins a value of `observe.labels` turns on. */
export function optInsOf(labels: Json): readonly ObsOptIn[] {
  if (!isObj(labels)) return [];
  const out: ObsOptIn[] = [];
  if (labels.scope === "account") out.push("scope_account");
  if (labels.scope === "account_region") out.push("scope_account_region");
  if (labels.rules === true) out.push("rules");
  if (labels.orders === true) out.push("orders");
  return out;
}

/** The series one opt-in adds at these sizes, each size first capped by obs-series.json `caps`. */
export function optInSeries(optIn: ObsOptIn, sizes: ScopeSizes): number {
  const size = (k: keyof ScopeSizes): number => {
    const v = sizes[k];
    return Math.min(Number.isSafeInteger(v) && v > 0 ? v : 0, SERIES.caps[k]);
  };
  let total = 0;
  for (const t of SERIES.opt_ins[optIn].terms) total += t.per.reduce((acc, k) => acc * size(k), t.coef);
  return total;
}

export function optInCeiling(optIn: ObsOptIn): number {
  return SERIES.opt_ins[optIn].ceiling;
}

/** The series a value of `observe.labels` adds over no opt-ins, and whether every opt-in is within its ceiling. */
export function obsLabelSeries(labels: Json, sizes: ScopeSizes): { readonly added: number; readonly within: boolean } {
  let added = 0;
  let within = true;
  for (const o of optInsOf(labels)) {
    const n = optInSeries(o, sizes);
    added += n;
    if (n > optInCeiling(o)) within = false;
  }
  return Object.freeze({ added, within });
}

// Only an opt-in this change turns on is priced: narrowing (a scope stepping down included), or keeping an opt-in
// admitted before, is never refused.
function priceLabels(t: Transition, ctx: PolicyContext): "obs_cardinality" | null {
  const had = optInsOf(t.before);
  const scopeRank = (v: Json): number => (isObj(v) ? (SCOPE_RANK[v.scope as string] ?? 0) : 0);
  const scopeWidened = scopeRank(t.after) > scopeRank(t.before);
  const sizes = ctx.obs_scope ?? MAX_PRICED_SCOPE;
  for (const o of optInsOf(t.after)) {
    const isNew = o.startsWith("scope_") ? scopeWidened : !had.includes(o);
    if (isNew && optInSeries(o, sizes) > optInCeiling(o)) return "obs_cardinality";
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Classifiers

function classifyEndpoint(t: Transition): RowVerdict {
  const b = t.before as { readonly [k: string]: Json };
  const a = t.after as { readonly [k: string]: Json };
  const d = setDelta(b.families ?? null, a.families ?? null);
  const widened = d.added > 0 || (a.health_json === true && b.health_json !== true);
  const narrowed = d.removed > 0 || (a.health_json !== true && b.health_json === true);
  return widenOrNarrow(widened, narrowed, cls("access"));
}

function classifyLabels(t: Transition): RowVerdict {
  const b = t.before as { readonly [k: string]: Json };
  const a = t.after as { readonly [k: string]: Json };
  const sb = SCOPE_RANK[b.scope as string] ?? 0;
  const sa = SCOPE_RANK[a.scope as string] ?? 0;
  const widened = sa > sb || (a.rules === true && b.rules !== true) || (a.orders === true && b.orders !== true);
  const narrowed = sa < sb || (a.rules !== true && b.rules === true) || (a.orders !== true && b.orders === true);
  return widenOrNarrow(widened, narrowed, cls("access"));
}

function classifyEmf(t: Transition): RowVerdict {
  const rank = (v: Json): number => (EMF_LEVELS as readonly Json[]).indexOf(v);
  return widenOrNarrow(rank(t.after) > rank(t.before), rank(t.after) < rank(t.before), cls("access"));
}

function classifyOtlp(t: Transition): RowVerdict {
  const b = t.before as { readonly [k: string]: Json };
  const a = t.after as { readonly [k: string]: Json };
  const d = setDelta(b.signals ?? null, a.signals ?? null);
  const flowing = Array.isArray(a.signals) && a.signals.length > 0;
  // A new collector while anything still flows is a new reader.
  const moved = flowing && a.endpoint_sha256 !== b.endpoint_sha256;
  return widenOrNarrow(d.added > 0 || moved, d.removed > 0, cls("access"));
}

function classifyLogLevel(t: Transition): RowVerdict {
  return t.after === "debug" ? bounded("access", { required: true, max_s: DEBUG_MAX_S }) : cls("restraint");
}

// A target in permille: higher is stricter (loud), lower looser (quiet, at most 180 days). The value before an
// absent entry, and after an unset, is the release's target.
function classifySlo(t: Transition): RowVerdict {
  const subject = t.subject ?? "";
  const target = (m: Json): number => {
    const v = isObj(m) ? m[subject] : undefined;
    return typeof v === "number" ? v : (SLO_TARGETS[subject] ?? 0);
  };
  return target(t.after) >= target(t.before)
    ? cls("loud")
    : bounded("quiet", { required: true, max_s: SLO_LOOSER_MAX_S });
}

// ---------------------------------------------------------------------------------------------------------------
// Rows

const ADDING_A_READER = ` ${FORWARDING_SENTENCE}`;

export const OBSERVE_ROWS: readonly PolicyRowSpec[] = [
  {
    key: "observe.endpoint",
    shape: "value",
    check: obj({ families: arr(oneOf(...OBS_FAMILIES), OBS_FAMILIES.length), health_json: bool }),
    license_exempt_narrowing: true,
    classify: classifyEndpoint,
    words: {
      access: `This lets every scraper of the metrics endpoint read more about Warden's own runs.${ADDING_A_READER}`,
      quiet: "This stops part of what the metrics endpoint serves. It comes back by itself when this ends.",
    },
  },
  {
    key: "observe.labels",
    shape: "value",
    check: obj({ scope: oneOf(...OBS_SCOPES), rules: bool, orders: bool }),
    license_exempt_narrowing: true,
    classify: classifyLabels,
    admit: priceLabels,
    words: {
      access: `This labels metrics by account, region, rule or standing order, so every scraper sees where Warden is busy.${ADDING_A_READER}`,
      quiet: "This takes labels off the metrics. They come back by themselves when this ends.",
    },
  },
  {
    key: "observe.emf",
    shape: "value",
    check: oneOf(...EMF_LEVELS),
    license_exempt_narrowing: true,
    classify: classifyEmf,
    words: {
      "access:summary": `This writes a summary of each run's health as CloudWatch metrics, which anyone in the hub account who may read metrics can see.${ADDING_A_READER}`,
      "access:detailed": `This writes detailed run metrics to CloudWatch. They reveal investigation and detection activity to every metric reader in the hub account.${ADDING_A_READER}`,
      quiet: "This writes fewer CloudWatch metrics, or none. They come back by themselves when this ends.",
    },
  },
  {
    key: "observe.otlp",
    shape: "value",
    check: (v) =>
      obj({
        signals: arr(oneOf(...OTLP_SIGNALS), OTLP_SIGNALS.length),
        endpoint_sha256: (x) => x === null || SHA256(x),
      })(v) &&
      // Something flows only to a named collector.
      ((v as { signals: unknown[] }).signals.length === 0 ||
        (v as { endpoint_sha256: unknown }).endpoint_sha256 !== null),
    license_exempt_narrowing: true,
    classify: classifyOtlp,
    words: {
      access: `This sends Warden's own metrics, traces or logs to the collector you named.${ADDING_A_READER}`,
      quiet: "This sends less to the collector, or nothing. It comes back by itself when this ends.",
    },
  },
  {
    key: "observe.log_level",
    shape: "value",
    check: oneOf(...LOG_LEVELS),
    license_exempt_narrowing: true,
    classify: classifyLogLevel,
    words: {
      access: `This turns on debug logging for at most 24 hours. Debug lines say more about what each run read.${ADDING_A_READER}`,
      restraint: "This turns debug logging off.",
    },
  },
  {
    key: "observe.slo",
    shape: "map",
    subject: oneOf(...Object.keys(SLO_TARGETS)),
    check: int(1, 999),
    max_items: Object.keys(SLO_TARGETS).length,
    license_exempt_narrowing: true,
    classify: classifySlo,
    words: {
      loud: "This makes a service level stricter, so a miss is reported sooner.",
      quiet: "This makes a service level looser, so a miss is reported later. It goes back by itself when this ends.",
    },
  },
  // Prices change no data and send nothing: they only put a total beside quantities the console already shows.
  {
    key: "observe.unit_prices",
    shape: "list",
    check: obj({ unit: text(/^[a-z][a-z0-9_]{0,63}$/, 64), usd_micros: int(0, 1_000_000_000_000), dated: isoDate }),
    max_items: 32,
    unique_by: "unit",
    license_exempt_narrowing: true,
    classify: () => cls("loud"),
    words: { loud: "This sets a price Warden uses to total what its own observability costs. It sends nothing." },
  },
];
