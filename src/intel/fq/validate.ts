import { Region, type Sha256Hex, sha256Hex } from "../../model/primitives.js";
import { isVocab } from "../../quarantine/vocab.js";
import { canonicalJson } from "../../state/chain.js";
import type { EvidenceStore } from "../store.js";
import {
  type EventsQ,
  FQ_LIMITS,
  type FqRefusal,
  type FqRefusalCode,
  Query,
  type RefSlot,
  refKind,
  SLOT_KINDS,
  type Window,
} from "./types.js";

// FQ validation (step 1).

const MINT = Symbol("fq.validated");

// A query that passed validation.
export class ValidatedQuery {
  #brand = 0;
  readonly query: Query;
  readonly ast_sha256: Sha256Hex;
  constructor(mint: symbol, query: Query, ast_sha256: Sha256Hex) {
    if (mint !== MINT) throw new Error("ValidatedQuery: only validateQuery makes one");
    this.query = deepFreeze(query);
    this.ast_sha256 = ast_sha256;
    void this.#brand;
    Object.freeze(this);
  }

  static is(v: unknown): v is ValidatedQuery {
    return typeof v === "object" && v !== null && #brand in v;
  }
}

function deepFreeze<T>(v: T): T {
  if (typeof v === "object" && v !== null && !Object.isFrozen(v)) {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

export interface FqContext {
  // Every handle and ref in the case's closure.
  readonly closure: readonly string[];
  // The ast_sha256 of every query already asked in this case: asking one again is FQ_DUPLICATE.
  readonly asked?: readonly Sha256Hex[];
}

class Refused {
  constructor(
    readonly code: FqRefusalCode,
    readonly slot?: RefSlot,
  ) {}
}

function refuse(code: FqRefusalCode, slot?: RefSlot): never {
  throw new Refused(code, slot);
}

function unique<T>(list: readonly T[] | undefined): void {
  if (list !== undefined && new Set(list).size !== list.length) refuse("FQ_DUPLICATE");
}

function inRange(n: number, min: number, max: number): void {
  if (n < min || n > max) refuse("FQ_LIMIT");
}

function eventsLimits(q: EventsQ): void {
  inRange(q.limit, FQ_LIMITS.rows_min, FQ_LIMITS.rows_max);
  if ((q.where.event_name?.length ?? 0) > FQ_LIMITS.event_names_max) refuse("FQ_LIMIT");
}

function eventsWords(q: EventsQ): void {
  unique(q.where.event_name);
  unique(q.where.ip_class);
  for (const n of q.where.event_name ?? []) if (!isVocab("event_name", n)) refuse("FQ_VOCAB");
}

const HOUR_MS = 3_600_000;

// The hour's start, or NaN for an hour that does not exist (a day 31 in a 30-day month, hour 24).
function hourStart(bucket: string): number {
  const t = Date.parse(`${bucket}:00:00Z`);
  return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 13) === bucket ? t : Number.NaN;
}

// A window sits inside [horizon - window_days, horizon], from before to. Hours are compared by their start.
function window(w: Window | undefined, store: EvidenceStore): void {
  if (w === undefined) return;
  const horizon = Date.parse(store.horizon);
  const earliest = horizon - FQ_LIMITS.window_days * 24 * HOUR_MS;
  const from = w.from === undefined ? null : hourStart(w.from);
  const to = w.to === undefined ? null : hourStart(w.to);
  for (const t of [from, to]) {
    if (t === null) continue;
    if (Number.isNaN(t) || t > horizon || t + HOUR_MS <= earliest) refuse("FQ_WINDOW");
  }
  if (from !== null && to !== null && from > to) refuse("FQ_WINDOW");
}

// One reference: its kind for the place it sits, then the closure, then the store.
function ref(r: string | undefined, slot: RefSlot, closure: ReadonlySet<string>, store: EvidenceStore): void {
  if (r === undefined) return;
  const kind = refKind(r);
  if (!SLOT_KINDS[slot].includes(kind)) refuse("FQ_KIND_MISMATCH", slot);
  if (!closure.has(r)) refuse("FQ_UNKNOWN_REF", slot);
  const known =
    kind === "eid"
      ? store.evidence.has(r)
      : kind === "tid"
        ? store.events.has(r)
        : (kind === "user" || kind === "res") && store.handles.has(r);
  if (!known) refuse("FQ_UNKNOWN_REF", slot);
}

function eventsRefs(q: EventsQ, closure: ReadonlySet<string>, store: EvidenceStore): void {
  ref(q.where.actor, "actor", closure, store);
  ref(q.where.credential, "credential", closure, store);
  ref(q.where.resource, "resource", closure, store);
  ref(q.where.network, "network", closure, store);
}

// A store built without the run's graph carries none, and a query that needs it is refused.
function graphAvailable(store: EvidenceStore): boolean {
  return "graph" in store;
}

function check(q: Query, closure: ReadonlySet<string>, store: EvidenceStore): void {
  // Limits and duplicates.
  if (q.op === "events") eventsLimits(q);
  if (q.op === "count") eventsLimits(q.of);
  if (q.op === "history") inRange(q.days, FQ_LIMITS.history_days_min, FQ_LIMITS.history_days_max);
  if (q.op === "findings") unique(q.where.state);
  // Vocabulary and windows.
  if (q.op === "events" || q.op === "count") {
    const e = q.op === "events" ? q : q.of;
    eventsWords(e);
    window(e.window, store);
  }
  if (q.op === "coverage") {
    if (q.event_name !== undefined && !isVocab("event_name", q.event_name)) refuse("FQ_VOCAB");
    const region = q.scope.region;
    if (region !== undefined) {
      const known = Object.values(store.coverage.regions_by_account).some((rs) => rs.includes(region));
      if (!Region.safeParse(region).success || !known) refuse("FQ_VOCAB");
    }
  }
  // References.
  switch (q.op) {
    case "events":
      eventsRefs(q, closure, store);
      break;
    case "count":
      eventsRefs(q.of, closure, store);
      break;
    case "entity":
      ref(q.ref, "entity", closure, store);
      break;
    case "lineage":
      ref(q.from, "lineage_from", closure, store);
      break;
    case "reach":
      ref(q.from, "reach_from", closure, store);
      if (q.to !== "jewels") ref(q.to, "reach_to", closure, store);
      break;
    case "reached_by":
      ref(q.to, "reach_to", closure, store);
      break;
    case "baseline":
      ref(q.actor, "actor", closure, store);
      break;
    case "findings":
      ref(q.where.subject, "subject", closure, store);
      break;
    case "history": {
      const known = store.findings.has(q.finding) || store.history.baseline.some((f) => f.finding_id === q.finding);
      if (!known) refuse("FQ_UNKNOWN_REF");
      break;
    }
    case "coverage":
      ref(q.scope.account, "account", closure, store);
      break;
  }
  // The graph.
  if ((q.op === "reach" || q.op === "reached_by") && !graphAvailable(store)) refuse("FQ_GRAPH_UNAVAILABLE");
}

export function validateQuery(ast: unknown, ctx: FqContext, store: EvidenceStore): ValidatedQuery | FqRefusal {
  const parsed = Query.safeParse(ast);
  if (!parsed.success) return { ok: false, code: "FQ_SCHEMA" };
  const q = parsed.data;
  try {
    check(q, new Set(ctx.closure), store);
  } catch (e) {
    if (e instanceof Refused) return { ok: false, code: e.code, ...(e.slot === undefined ? {} : { slot: e.slot }) };
    throw e;
  }
  const ast_sha256 = sha256Hex(canonicalJson(q));
  if (ctx.asked?.includes(ast_sha256) === true) return { ok: false, code: "FQ_DUPLICATE" };
  return new ValidatedQuery(MINT, q, ast_sha256);
}

export function isRefusal(v: ValidatedQuery | FqRefusal): v is FqRefusal {
  return !ValidatedQuery.is(v);
}
