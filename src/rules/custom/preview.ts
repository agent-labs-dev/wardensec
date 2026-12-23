import { createHash } from "node:crypto";
import { setImmediate as nextTurn } from "node:timers/promises";
import { z } from "zod";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { EventRecord } from "../../model/event.js";
import type { EvidenceKind, EvidenceRecord } from "../../model/evidence.js";
import { PREVIEW_WINDOWS } from "../../model/run-request.js";
import { indexPrincipal, principalHash } from "./caller.js";
import { atomFields, nodesOf } from "./cost.js";
import { CustomWindow } from "./count-window.js";
import {
  type CompiledAssetRule,
  type CompiledEventRule,
  type Counter,
  compileRule,
  evalAssetRecord,
  type KeyedHasher,
} from "./eval.js";
import { type EventRuleCore, evalEventRule, type FirstTimeBaselines, type FirstTimeDimension } from "./event-eval.js";
import { FIELD_TABLE, type FieldDef, type FieldTable, fieldOf } from "./fields.js";
import { aliasesOf, eventView, pickedRefs, type RowView, recordView } from "./read.js";
import { buildRelationIndex, relationOf } from "./relations.js";
import { FixtureRow, FixtureValue, type P, WDC1_LIMITS, type Wdc1Rule } from "./types.js";

// The preview of a customer rule (step 3, 4.5 "Preview fixtures"): the rule's conditions over the last 1, 7, 14 or 30
// days of stored snapshots and event objects, read one day at a time and never held whole.

export const PREVIEW_CPU_LIMIT_MS = 60_000;
export const PREVIEW_SAMPLE_EVERY = 7;
export const PREVIEW_FIRST_MAX = 20;
// How many (dimension, principal, value) facts a back-test learns for `first_time` before it says it is estimating.
const LEARN_MAX = 500_000;
const DAY_MS = 86_400_000;
// The clock is looked at this often inside a day's read.
const CPU_CHECK_EVERY = 256;
// Yield to the event loop this often under a live signal so pending OS termination signals are delivered promptly.
const YIELD_EVERY = 1024;

export { PREVIEW_WINDOWS };

// ---------------------------------------------------------------------------------------------------------------
//
// The file

export const PreviewFile = z.strictObject({
  v: z.literal(1),
  key: z.string().regex(/^[0-9a-f]{64}$/),
  now: z.number().int().min(0),
  window_days: z.union([z.literal(1), z.literal(7), z.literal(14), z.literal(30)]),
  days: z.array(z.number().int().min(0)).max(30),
  first: z.array(z.strictObject({ name: z.string().max(2048) })).max(PREVIEW_FIRST_MAX),
  unread: z.number().int().min(0),
  estimated: z.boolean(),
  cost_per_run: z.number().int().min(0),
  fixtures: z.strictObject({
    matched: z.array(FixtureRow).max(WDC1_LIMITS.fixtures),
    unmatched: z.array(FixtureRow).max(WDC1_LIMITS.fixtures),
  }),
});
export type PreviewFile = z.infer<typeof PreviewFile>;

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

/** What a preview is keyed by: the language, the field table and the conditions, and nothing the keeper describes. */
export function previewKey(match: Wdc1Rule["match"], fields_sha256: string): string {
  return sha(canon({ lang: "wdc1", fields_sha256, match } as unknown as Json));
}

/** The file's exact bytes: canonical JSON, so the same preview is the same bytes and its hash is what a signature binds. */
export function previewBytes(file: PreviewFile): Uint8Array {
  return new TextEncoder().encode(canon(file as unknown as Json));
}

// ---------------------------------------------------------------------------------------------------------------
//
// The source: stored history, one day at a time

/** One UTC day of the window. */
export interface PreviewDay {
  /** YYYY-MM-DD. */
  readonly day: string;
  /** The day's start, in ms. */
  readonly at: number;
}

export interface EvidenceDay {
  /** When the snapshot was taken: the clock its age fields are read against. */
  readonly at: string;
  readonly records: AsyncIterable<EvidenceRecord> | Iterable<EvidenceRecord>;
}

export interface PreviewSource {
  /** The newest stored snapshot of the day, streamed; null when the day has none. A read that throws is unread. */
  evidence(day: PreviewDay, signal?: AbortSignal): Promise<EvidenceDay | null>;
  /** The day's events in the order they were stored, streamed; null when the day has none or cannot be listed. */
  events(
    day: PreviewDay,
    signal?: AbortSignal,
    calls?: readonly string[],
  ): Promise<AsyncIterable<EventRecord> | Iterable<EventRecord> | null>;
}

export interface PreviewInput {
  readonly match: Wdc1Rule["match"];
  readonly fields_sha256: string;
  readonly keyed: KeyedHasher;
  /** The clock, in ms: the window ends with this UTC day. */
  readonly now: number;
  readonly window_days: (typeof PREVIEW_WINDOWS)[number];
  readonly source: PreviewSource;
  readonly table?: FieldTable;
  /** A CPU clock in ms (default: this process's user and system time) and its stop (default 60 s). */
  readonly cpu_ms?: () => number;
  readonly cpu_limit_ms?: number;
  /** Days read per window; tests narrow the 1-in-7 rule. */
  readonly sample_every?: number;
  /** Cancellation signal: aborts I/O waits and loops promptly without producing a partial result. */
  readonly signal?: AbortSignal;
}

function defaultCpu(): number {
  const u = process.cpuUsage();
  return (u.user + u.system) / 1000;
}

export function windowDays(now: number, window: number): PreviewDay[] {
  const today = Math.floor(now / DAY_MS) * DAY_MS;
  return Array.from({ length: window }, (_, i) => {
    const at = today - (window - 1 - i) * DAY_MS;
    return { day: new Date(at).toISOString().slice(0, 10), at };
  });
}

// ---------------------------------------------------------------------------------------------------------------
//
// Fixture rows: typed values and keyed hashes, never text

function fieldsOfRule(m: Wdc1Rule["match"], table: FieldTable): { main: FieldDef[]; joined: FieldDef[] } {
  const named = (names: string[], over: EvidenceKind | "event"): FieldDef[] => {
    const out = new Map<string, FieldDef>();
    for (const n of names) {
      const f = fieldOf(table, over, n);
      if (f !== undefined) out.set(f.name, f);
    }
    return [...out.values()];
  };
  if (m.over === "event") return { main: named(atomFields(m.where as P), "event"), joined: [] };
  const rel = m.join === undefined ? undefined : relationOf(m.join.via);
  return {
    main: named(atomFields(m.where as P), m.kind),
    joined: m.join === undefined || rel === undefined ? [] : named(atomFields(m.join.where as P), rel.to),
  };
}

/**
 * The values a record holds for `fields`, as a fixture row. A field that carries attacker text keeps its keyed hash and
 * nothing else; any other value must pass the fixture value grammar or it is left out, so a row is always one the
 * preview file's strict reader takes.
 */
export function fixtureRowOf(view: RowView, fields: readonly FieldDef[]): { fields: Record<string, FixtureValue[]> } {
  const out: Record<string, FixtureValue[]> = {};
  for (const f of fields) {
    const vs = view.values(f);
    if (vs === undefined) continue;
    const kept = vs.filter((v) => (f.attacker_text ? typeof v === "object" : FixtureValue.safeParse(v).success));
    if (kept.length > 0) out[f.name] = [...kept];
  }
  return { fields: out };
}

// ---------------------------------------------------------------------------------------------------------------
//
// The back-test

interface DayCounts {
  count: number;
  visits: number;
  first: string[];
  matched: FixtureRow[];
  unmatched: FixtureRow[];
}

// Fixture replay has no historical snapshot. Keep the picked hash beside each matched ARN
// so the same predicate can be evaluated after a field-table upgrade.
function capturePickedIds(rows: FixtureRow[], fields: FieldDef[], ids: Map<string, string[]>): void {
  for (const field of fields) {
    if (field.type !== "ref") continue;
    for (const row of rows) {
      const values = row.fields[field.name];
      if (!values) continue;
      const hashes = new Set(values.flatMap((v) => (typeof v === "object" ? [v.h] : [])));
      for (const hash of hashes) {
        for (const id of ids.get(hash) ?? []) {
          if (!hashes.has(id)) values.push({ h: id });
        }
      }
    }
  }
}

class Stopped extends Error {}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("The operation was aborted", "AbortError");
}

export function awaitWithAbort<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return work;
  if (signal.aborted) {
    work.catch(() => undefined);
    return Promise.reject(abortReason(signal));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(abortReason(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

/** The baselines a back-test learns from the stream itself: a value is new until an earlier event had it. */
class LearnedBaselines implements FirstTimeBaselines {
  private readonly seen = new Set<string>();
  full = false;
  read(dimension: FirstTimeDimension, principalH: string, value: string): "seen" | "new" {
    return this.seen.has(`${dimension}|${principalH}|${value}`) ? "seen" : "new";
  }
  observe(rec: EventRecord): void {
    const p = principalHash(rec);
    const facts = [
      `principal_event|${p}|${rec.event_name}`,
      `principal_regions|${p}|${rec.region}`,
      ...(rec.src.net_h === undefined ? [] : [`principal_net|${p}|${rec.src.net_h}`]),
    ];
    for (const f of facts) {
      if (this.seen.size >= LEARN_MAX) {
        this.full = true;
        return;
      }
      this.seen.add(f);
    }
  }
}

export async function backtest(input: PreviewInput): Promise<PreviewFile> {
  const signal = input.signal;
  signal?.throwIfAborted();
  const table = input.table ?? FIELD_TABLE;
  const cpu = input.cpu_ms ?? defaultCpu;
  const limit = input.cpu_limit_ms ?? PREVIEW_CPU_LIMIT_MS;
  const every = input.sample_every ?? PREVIEW_SAMPLE_EVERY;
  const t0 = cpu();
  const overCpu = (): boolean => cpu() - t0 >= limit;
  const days = windowDays(input.now, input.window_days);
  const match = input.match;
  const fields = fieldsOfRule(match, table);
  const stub = { match } as Pick<Wdc1Rule, "match">;
  const picked = new Set(pickedRefs(match));
  const base = compileRule(stub, table, { keyed: input.keyed });

  // Which days are read: all of them up to a week, else one in seven counting back from the newest.
  const readIdx = days.flatMap((_, i) => (input.window_days <= 7 || (days.length - 1 - i) % every === 0 ? [i] : []));
  const sampled = readIdx.length < days.length;
  const learned = new LearnedBaselines();
  const window = new CustomWindow();
  const counts = new Map<number, DayCounts>();
  let unread = 0;
  let stopped = false;
  let wholeRuleUnread = false;

  const readDay = async (i: number): Promise<void> => {
    signal?.throwIfAborted();
    const day = days[i] as PreviewDay;
    const c: DayCounts = { count: 0, visits: 0, first: [], matched: [], unmatched: [] };
    const counter: Counter = { visits: 0 };
    let n = 0;
    const tick = (): void => {
      signal?.throwIfAborted();
      n += 1;
      if (n % CPU_CHECK_EVERY === 0 && overCpu()) throw new Stopped();
    };
    const ids = new Map<string, string[]>();
    let compiled = base;
    let got =
      base.over === "asset" || picked.size > 0
        ? await awaitWithAbort(input.source.evidence(day, signal), signal)
        : null;
    signal?.throwIfAborted();
    if (picked.size > 0 && got !== null) {
      // The referenced record may come after the record being tested. Keep only the relevant kinds
      // and picked aliases, and never carry a day's identities into a different day.
      const records: EvidenceRecord[] = [];
      const targets: EvidenceRecord[] = [];
      for await (const r of iterateAbortable(got.records, signal)) {
        tick();
        if (picked.has(r.resource.stable_id_h)) targets.push(r);
        if (base.over === "asset" && (r.kind === base.kind || r.kind === base.join?.to)) records.push(r);
      }
      got = { at: got.at, records };
      const aliases = aliasesOf(targets);
      for (const id of picked) {
        for (const hash of aliases(id)) ids.set(hash, [...(ids.get(hash) ?? []), id]);
      }
      compiled = compileRule(stub, table, { keyed: input.keyed, aliases });
    }
    if (compiled.over === "asset") {
      if (got === null) throw new Error("no snapshot");
      await evalAssetDay(compiled, match, table, fields, got, counter, c, tick, signal);
    } else {
      const core = eventCore(compiled, match);
      const principals = new Map<string, EvidenceRecord>();
      if (core.needsPrincipal) {
        const evidence = await awaitWithAbort(input.source.evidence(day, signal), signal);
        if (evidence) {
          for await (const row of iterateAbortable(evidence.records, signal)) {
            tick();
            indexPrincipal(principals, row);
          }
        }
      }
      signal?.throwIfAborted();
      const evs = await awaitWithAbort(input.source.events(day, signal, [...compiled.calls]), signal);
      if (evs === null) throw new Error("no events");
      window.drop("preview");
      const verdict = await evalEventDay(
        core,
        principals,
        fields.main,
        evs,
        window,
        learned,
        c,
        counter,
        tick,
        nodesOf(match.where as P) + 1,
        signal,
      );
      if (verdict === "principal" || verdict === "baseline") {
        wholeRuleUnread = true;
        return;
      }
    }
    signal?.throwIfAborted();
    if (ids.size) {
      const rows = [...c.matched, ...c.unmatched];
      capturePickedIds(rows, fields.main, ids);
      capturePickedIds(
        rows.flatMap((row) => row.joined ?? []),
        fields.joined,
        ids,
      );
    }
    c.visits = counter.visits;
    counts.set(i, c);
  };

  const order = needsOldestFirst(match) ? [...readIdx] : [...readIdx].reverse();
  for (const i of order) {
    signal?.throwIfAborted();
    if (wholeRuleUnread) break;
    if (stopped || overCpu()) {
      stopped = true;
      unread += 1;
      continue;
    }
    try {
      await readDay(i);
    } catch (e) {
      if (signal?.aborted) throw e;
      if (e instanceof Stopped) stopped = true;
      unread += 1;
    }
  }
  signal?.throwIfAborted();
  if (signal !== undefined) {
    await nextTurn();
    signal.throwIfAborted();
  }
  if (wholeRuleUnread) unread = days.length;

  // Per-day counts: the days read as counted, the others as the mean of those read (and the file says it estimated).
  const read = readIdx.filter((i) => counts.has(i));
  const mean =
    read.length === 0 ? 0 : Math.round(read.reduce((a, i) => a + (counts.get(i)?.count ?? 0), 0) / read.length);
  const perDay = days.map((_, i) =>
    counts.has(i) ? (counts.get(i) as DayCounts).count : sampled && !readIdx.includes(i) ? mean : 0,
  );
  const newest = [...read].sort((a, b) => b - a)[0];
  const head = newest === undefined ? undefined : counts.get(newest);
  const estimated = sampled || stopped || learned.full;

  return {
    v: 1,
    key: previewKey(match, input.fields_sha256),
    now: head?.count ?? 0,
    window_days: input.window_days,
    days: perDay,
    first: (head?.first ?? []).slice(0, PREVIEW_FIRST_MAX).map((name) => ({ name })),
    unread,
    estimated,
    cost_per_run: head?.visits ?? 0,
    fixtures: {
      matched: (head?.matched ?? []).slice(0, WDC1_LIMITS.fixtures),
      unmatched: (head?.unmatched ?? []).slice(0, WDC1_LIMITS.fixtures),
    },
  };
}

// A rule that learns from the stream (first_time) reads oldest first; any other reads newest first, so a stop at the
// CPU limit costs the oldest days, not the ones the keeper cares about most.
function needsOldestFirst(m: Wdc1Rule["match"]): boolean {
  return m.over === "event" && m.first_time !== undefined;
}

function eventCore(compiled: CompiledAssetRule | CompiledEventRule, m: Wdc1Rule["match"]): EventRuleCore {
  if (compiled.over !== "event" || m.over !== "event") throw new Error("not an event rule");
  return {
    id: "preview",
    version: 1,
    severity: "info",
    enabled_by: "preview",
    compiled,
    count: m.count,
    first: m.first_time,
    needsPrincipal: m.principal !== undefined,
  };
}

async function* iterateAbortable<T>(
  source: AsyncIterable<T> | Iterable<T>,
  signal: AbortSignal | undefined,
): AsyncGenerator<T> {
  if (signal === undefined) {
    yield* source;
    return;
  }
  let seen = 0;
  if (Symbol.asyncIterator in source) {
    const it = source[Symbol.asyncIterator]();
    let exhausted = false;
    try {
      while (true) {
        signal.throwIfAborted();
        const step = await awaitWithAbort(it.next(), signal);
        signal.throwIfAborted();
        if (step.done) {
          exhausted = true;
          return;
        }
        yield step.value;
        seen += 1;
        if (seen % YIELD_EVERY === 0) {
          await nextTurn();
          signal.throwIfAborted();
        }
      }
    } finally {
      if (!exhausted && typeof it.return === "function") {
        if (signal.aborted) {
          void Promise.resolve(it.return()).catch(() => undefined);
        } else {
          await awaitWithAbort(Promise.resolve(it.return()), signal).catch(() => undefined);
        }
      }
    }
  } else {
    for (const item of source) {
      signal.throwIfAborted();
      yield item;
      seen += 1;
      if (seen % YIELD_EVERY === 0) {
        await nextTurn();
        signal.throwIfAborted();
      }
    }
  }
}

async function evalAssetDay(
  rule: CompiledAssetRule,
  m: Wdc1Rule["match"],
  table: FieldTable,
  fields: { main: FieldDef[]; joined: FieldDef[] },
  got: EvidenceDay,
  counter: Counter,
  out: DayCounts,
  tick: () => void,
  signal?: AbortSignal,
): Promise<void> {
  if (m.over !== "asset") return;
  const rel = m.join === undefined ? undefined : relationOf(m.join.via);
  const record = (rec: EvidenceRecord, matched: boolean, joinedTargets: readonly EvidenceRecord[]): void => {
    if (matched) {
      out.count += 1;
      if (out.first.length < PREVIEW_FIRST_MAX) out.first.push(rec.resource.handle);
    }
    const bucket = matched ? out.matched : out.unmatched;
    if (bucket.length >= WDC1_LIMITS.fixtures) return;
    const row = fixtureRowOf(recordView(rec, got.at), fields.main);
    const joined = joinedTargets.slice(0, 4).map((t) => fixtureRowOf(recordView(t, got.at), fields.joined));
    bucket.push({ ...row, ...(joined.length > 0 ? { joined } : {}) } as FixtureRow);
  };
  if (rule.join === undefined || rel === undefined) {
    for await (const rec of iterateAbortable(got.records, signal)) {
      tick();
      if (rec.kind !== rule.kind) continue;
      record(rec, evalAssetRecord(rule, rec, got.at, undefined, counter), []);
    }
    return;
  }
  // A join needs the source kind and the target kind whole; every other kind is let go as it streams past.
  const from: EvidenceRecord[] = [];
  const to: EvidenceRecord[] = [];
  for await (const rec of iterateAbortable(got.records, signal)) {
    tick();
    if (rec.kind === rel.from) from.push(rec);
    if (rec.kind === rel.to) to.push(rec);
  }
  const index = buildRelationIndex(rel, table, (k) => (k === rel.from ? from : k === rel.to ? to : []), got.at);
  let joinedSeen = 0;
  for (const rec of from) {
    tick();
    const hit = evalAssetRecord(rule, rec, got.at, index, counter);
    record(rec, hit, index.targets(rec));
    if (signal !== undefined) {
      joinedSeen += 1;
      if (joinedSeen % YIELD_EVERY === 0) {
        await nextTurn();
        signal.throwIfAborted();
      }
    }
  }
}

async function evalEventDay(
  core: EventRuleCore,
  principals: ReadonlyMap<string, EvidenceRecord>,
  fields: FieldDef[],
  events: AsyncIterable<EventRecord> | Iterable<EventRecord>,
  window: CustomWindow,
  learned: LearnedBaselines,
  out: DayCounts,
  counter: Counter,
  tick: () => void,
  perEvent: number,
  signal?: AbortSignal,
): Promise<"baseline" | "principal" | null> {
  const ports = {
    window,
    keyed: (v: string) => sha(v).slice(0, 32),
    baselines: learned,
    principalOf: (rec: EventRecord) => principals.get(principalHash(rec)),
  };
  for await (const rec of iterateAbortable(events, signal)) {
    tick();
    const calls = core.compiled.calls.has(`${rec.event_source}|${rec.event_name}`);
    if (calls) {
      const v = evalEventRule(core, rec, ports);
      if (v === "principal" || v === "baseline") return v;
      if (v === "full") throw new Error("window full");
      counter.visits += perEvent;
      const view = eventView(rec);
      if (v === "hit") {
        out.count += 1;
        if (out.first.length < PREVIEW_FIRST_MAX) out.first.push(rec.principal.handle);
        if (out.matched.length < WDC1_LIMITS.fixtures) out.matched.push(fixtureRowOf(view, fields) as FixtureRow);
      } else if (out.unmatched.length < WDC1_LIMITS.fixtures) {
        out.unmatched.push(fixtureRowOf(view, fields) as FixtureRow);
      }
    }
    if (core.first !== undefined) learned.observe(rec);
  }
  return null;
}
