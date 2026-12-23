// Counter files (.2). A metrics reader that restarts keeps every counter exactly: it reads the newest file of each
// profile and nothing else, so it never resets with a pod and never skips a run it was down for (CT T10, T11).

import { createHash } from "node:crypto";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { type RunState, type StateScope, scopeProfile, stateKeys } from "../model/manifest.js";
import { RunId, Sev, Sha256Hex } from "../model/primitives.js";
import { CollectorId } from "../model/receipt.js";
import { STEP_LABELS } from "../run/budgets.js";
import { isStateError } from "../state/errors.js";
import type { WriteOnceOutcome, WriteOnceSink } from "../state/s3.js";
import { BUCKETS, type BucketSetId } from "./catalog.js";
import { ERROR_CLASSES } from "./errors.js";
import { LABEL_DOMAINS } from "./labels.js";
import type { DiedRun, RunTelemetry } from "./telemetry.js";

// ---- Limits ----

// The largest counters file a reader opens. A real file is a few kilobytes; anything near this is not one we wrote.
export const COUNTERS_MAX_BYTES = 1024 * 1024;
// How many of the newest files a writer opens looking for a readable one before it restarts from zero.
export const COUNTERS_READ_MAX = 8;
// The first listing looks this far back from the run; only when it finds no readable file does the writer list all.
export const COUNTERS_WINDOW_MS = 7 * 86_400_000;

// The self code a broken carry raises (medium).
export const COUNTERS_BROKEN = "COUNTERS_BROKEN" as const;

// Why a carry was broken. `unreadable`: one or more newer files did not parse and were skipped.
export const COUNTERS_BROKEN_REASONS = ["unreadable", "prev_mismatch", "prev_missing"] as const;
export type CountersBrokenReason = (typeof COUNTERS_BROKEN_REASONS)[number];

// ---- Domains ----

const PROFILES = LABEL_DOMAINS.profile;
const STATES = LABEL_DOMAINS.state;
const TRIGGERS = LABEL_DOMAINS.trigger;
const CAUSES = LABEL_DOMAINS.cause;
const OUTCOMES = LABEL_DOMAINS.outcome;
const SERVICES = LABEL_DOMAINS.service;
const BROKER = LABEL_DOMAINS.broker_status;
const CANARY = LABEL_DOMAINS.canary_class;
const GATES = LABEL_DOMAINS.gate;
const CLAIM_BY = LABEL_DOMAINS.claim_by;
const CLAIM_STATUS = LABEL_DOMAINS.claim_status;
const ACTIONS = LABEL_DOMAINS.action;
const SOURCES = LABEL_DOMAINS.act_source;
const ACT_OUTCOMES = LABEL_DOMAINS.act_outcome;
const MODES = LABEL_DOMAINS.mode;
const SEVERITIES = Sev.options;
const COLLECTORS = CollectorId.options;

// ---- Schemas ----

const Count = z.int().nonnegative();

// A record over a closed list. Written: every key present. Read: a key may be missing (a release added it after the
// file was written, and it counted nothing then), but no other key is admitted, so the file's keys are always ours.
type Mode = "write" | "read";

function record<const K extends string, V extends z.ZodType>(mode: Mode, keys: readonly K[], value: V) {
  const shape = Object.fromEntries(keys.map((k) => [k, mode === "write" ? value : value.optional()]));
  return z.strictObject(shape as { [P in K]: V });
}

function histOf<const B extends BucketSetId>(b: B) {
  return z.strictObject({
    b: z.literal(b),
    c: z.array(Count).length(BUCKETS[b].length + 1),
    sum: z.number().nonnegative(),
    n: Count,
  });
}
const LatHist = histOf("lat_s");
const TtxHist = histOf("ttx_s");
export type LatHist = z.infer<typeof LatHist>;
export type TtxHist = z.infer<typeof TtxHist>;
type AnyHist = LatHist | TtxHist;

function body(mode: Mode) {
  const rec = <const K extends string, V extends z.ZodType>(keys: readonly K[], value: V) => record(mode, keys, value);
  const obj = <S extends z.ZodRawShape>(shape: S) => z.strictObject(shape);
  return {
    runs: rec(STATES, rec(TRIGGERS, Count)),
    died: rec(CAUSES, Count),
    step_outcomes: rec(STEP_LABELS, rec(OUTCOMES, Count)),
    collector: rec(COLLECTORS, obj({ api_calls: Count, bytes: Count, errors: rec(ERROR_CLASSES, Count) })),
    ratelimit: rec(SERVICES, obj({ wait_ms: Count, throttles: Count })),
    model: obj({
      calls: rec(BROKER, Count),
      tokens_in: Count,
      tokens_out: Count,
      usd_reported_micros: Count,
      latency: LatHist,
    }),
    canary: obj({ planted: rec(CANARY, Count), hits: rec(CANARY, Count) }),
    gates: rec(GATES, Count),
    claims: rec(CLAIM_BY, rec(CLAIM_STATUS, Count)),
    estate: obj({
      opened: rec(SEVERITIES, Count),
      resolved: rec(SEVERITIES, Count),
      ttd: rec(SEVERITIES, TtxHist),
      ttr: rec(SEVERITIES, TtxHist),
    }),
    defend: obj({
      acts: rec(ACTIONS, rec(SOURCES, rec(ACT_OUTCOMES, Count))),
      ttc: rec(SOURCES, TtxHist),
      order_matches: rec(MODES, Count),
    }).nullable(),
  };
}

function header() {
  return {
    v: z.literal(1),
    run_id: RunId,
    profile: z.enum(PROFILES),
    prev_run_id: RunId.nullable(),
    prev_sha256: Sha256Hex.nullable(),
  };
}

function linked<T extends { run_id: string; prev_run_id: string | null; prev_sha256: string | null }>(
  ctx: z.core.ParsePayload<T>,
): void {
  const c = ctx.value;
  if ((c.prev_run_id === null) !== (c.prev_sha256 === null)) {
    ctx.issues.push({ code: "custom", message: "prev_run_id and prev_sha256 are set together", input: c });
  }
  if (c.prev_run_id !== null && c.prev_run_id >= c.run_id) {
    ctx.issues.push({ code: "custom", message: "a counters file carries only from an earlier run", input: c });
  }
}

// The file as it is written: every key of every closed domain.
export const CountersV1 = z.strictObject({ ...header(), ...body("write") }).check(linked);
export type CountersV1 = z.infer<typeof CountersV1>;

// The file as it is read: the same, with a missing closed key allowed and read as nothing counted.
export const CountersRead = z.strictObject({ ...header(), ...body("read") }).check(linked);
type CountersRead = z.infer<typeof CountersRead>;

export type CountersBody = Omit<CountersV1, "v" | "run_id" | "profile" | "prev_run_id" | "prev_sha256">;
type Profile = CountersV1["profile"];

// ---- Zeros and arithmetic ----

function zeros<const K extends string, V>(keys: readonly K[], make: () => V): Record<K, V> {
  return Object.fromEntries(keys.map((k) => [k, make()])) as Record<K, V>;
}

function zeroHist<const B extends BucketSetId>(b: B): { b: B; c: number[]; sum: number; n: number } {
  return { b, c: new Array<number>(BUCKETS[b].length + 1).fill(0), sum: 0, n: 0 };
}

function zeroDefend(): NonNullable<CountersBody["defend"]> {
  return {
    acts: zeros(ACTIONS, () => zeros(SOURCES, () => zeros(ACT_OUTCOMES, () => 0))),
    ttc: zeros(SOURCES, () => zeroHist("ttx_s")),
    order_matches: zeros(MODES, () => 0),
  };
}

function zeroBody(): CountersBody {
  return {
    runs: zeros(STATES, () => zeros(TRIGGERS, () => 0)),
    died: zeros(CAUSES, () => 0),
    step_outcomes: zeros(STEP_LABELS, () => zeros(OUTCOMES, () => 0)),
    collector: zeros(COLLECTORS, () => ({ api_calls: 0, bytes: 0, errors: zeros(ERROR_CLASSES, () => 0) })),
    ratelimit: zeros(SERVICES, () => ({ wait_ms: 0, throttles: 0 })),
    model: {
      calls: zeros(BROKER, () => 0),
      tokens_in: 0,
      tokens_out: 0,
      usd_reported_micros: 0,
      latency: zeroHist("lat_s"),
    },
    canary: { planted: zeros(CANARY, () => 0), hits: zeros(CANARY, () => 0) },
    gates: zeros(GATES, () => 0),
    claims: zeros(CLAIM_BY, () => zeros(CLAIM_STATUS, () => 0)),
    estate: {
      opened: zeros(SEVERITIES, () => 0),
      resolved: zeros(SEVERITIES, () => 0),
      ttd: zeros(SEVERITIES, () => zeroHist("ttx_s")),
      ttr: zeros(SEVERITIES, () => zeroHist("ttx_s")),
    },
    defend: null,
  };
}

// A file with nothing counted and no predecessor: what a profile starts from at install.
export function zeroCounters(runId: string, profile: Profile): CountersV1 {
  return { v: 1, run_id: runId, profile, prev_run_id: null, prev_sha256: null, ...zeroBody() };
}

function isHist(v: object): v is AnyHist {
  return "b" in v && "c" in v && "n" in v;
}

// Adds `src` into `into`, key by key.
function addInto(into: Record<string, unknown>, src: Record<string, unknown>): void {
  for (const [k, v] of Object.entries(src)) {
    if (v === undefined || v === null || !Object.hasOwn(into, k)) continue;
    const cur = into[k];
    if (typeof v === "number" && typeof cur === "number") into[k] = cur + v;
    else if (typeof v === "object" && typeof cur === "object" && cur !== null) {
      if (isHist(v) && isHist(cur)) {
        if (v.b !== cur.b) continue;
        cur.c = cur.c.map((n, i) => n + (v.c[i] ?? 0));
        cur.sum += v.sum;
        cur.n += v.n;
      } else addInto(cur as Record<string, unknown>, v as Record<string, unknown>);
    }
  }
}

function sumBodies(parts: readonly (Partial<CountersBody> | CountersRead)[]): CountersBody {
  const out = zeroBody();
  for (const part of parts) {
    // Defend counts exist only once something counted them; a null stays null until then.
    if (part.defend !== undefined && part.defend !== null && out.defend === null) out.defend = zeroDefend();
    addInto(out as unknown as Record<string, unknown>, part as unknown as Record<string, unknown>);
  }
  return out;
}

// A copy of `h` with one value observed: the first bucket whose bound holds it, or the overflow bucket.
export function observe<H extends AnyHist>(h: H, value: number): H {
  const v = Number.isFinite(value) && value > 0 ? value : 0;
  const bounds: readonly number[] = BUCKETS[h.b];
  let i = bounds.findIndex((b) => v <= b);
  if (i < 0) i = bounds.length;
  const c = [...h.c];
  c[i] = (c[i] ?? 0) + 1;
  return { ...h, c, sum: h.sum + v, n: h.n + 1 };
}

const nonNeg = (n: number): number => (Number.isSafeInteger(n) && n > 0 ? n : 0);

// Adds `n` to a closed record's own key; a key outside the domain is not counted.
function bump(rec: Record<string, number>, key: string, n: number): void {
  if (Object.hasOwn(rec, key)) rec[key] = (rec[key] ?? 0) + n;
}

// ---- This run's own contribution ----

// What this run adds, read from its own telemetry record and the died records whose write it won.
export function contributionOf(t: RunTelemetry, state: RunState, diedWon: readonly DiedRun[]): CountersBody {
  const c = zeroBody();
  c.runs[state][t.trigger] += 1;

  const counted = new Set<string>();
  for (const d of diedWon) {
    if (d.found_by !== t.run_id || counted.has(d.run_id)) continue;
    counted.add(d.run_id);
    c.died[d.cause] += 1;
  }

  for (const s of t.steps) c.step_outcomes[s.step][s.outcome] += 1;

  for (const id of COLLECTORS) {
    const row = t.collect.by_collector[id];
    const into = c.collector[id];
    into.api_calls += nonNeg(row.api_calls);
    into.bytes += nonNeg(row.bytes);
    for (const e of ERROR_CLASSES) into.errors[e] += nonNeg(row.errors[e]);
  }

  for (const b of t.collect.buckets) {
    const into = Object.hasOwn(c.ratelimit, b.service) ? c.ratelimit[b.service] : undefined;
    if (into === undefined) continue;
    into.wait_ms += nonNeg(b.waited_ms);
    into.throttles += nonNeg(b.throttles);
  }

  for (const call of t.intel.calls) {
    bump(c.model.calls, call.status, 1);
    c.model.tokens_in += nonNeg(call.tokens_in);
    c.model.tokens_out += nonNeg(call.tokens_out);
    c.model.usd_reported_micros += nonNeg(call.usd_reported_micros);
    c.model.latency = observe(c.model.latency, nonNeg(call.latency_ms) / 1000);
  }

  for (const k of CANARY) c.canary.planted[k] += nonNeg(t.intel.canary.planted[k]);
  for (const h of t.intel.canary.hits) c.canary.hits[h.subject] += 1;
  for (const g of GATES) bump(c.gates, g, nonNeg((t.intel.gates as Record<string, number>)[g] ?? 0));
  for (const cl of t.intel.claims) c.claims[cl.by][cl.status] += nonNeg(cl.n);

  for (const s of SEVERITIES) {
    c.estate.opened[s] += nonNeg(t.estate.opened[s]);
    c.estate.resolved[s] += nonNeg(t.estate.resolved[s]);
  }
  addInto(c.estate.ttd as unknown as Record<string, unknown>, t.estate.ttd as unknown as Record<string, unknown>);
  addInto(c.estate.ttr as unknown as Record<string, unknown>, t.estate.ttr as unknown as Record<string, unknown>);
  return c;
}

// ---- Reading the previous file ----

// What the counters step needs of the state store: a listing, a bounded read and a write-once put. The store's prefix
// must be the instance's, so every profile's directory is its own key.
export interface CountersStore {
  listKeys(
    dir: string,
    opts?: { sinceMs?: number; maxPages?: number; keepPartial?: true },
  ): Promise<{ keys: string[]; complete: boolean; failedPage?: number }>;
  getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null>;
  putBytesOnce(
    key: string,
    bytes: Uint8Array,
    contentType: string,
    sink?: WriteOnceSink,
  ): Promise<Exclude<WriteOnceOutcome, "refused">>;
}

export interface PreviousCounters {
  // The newest readable file of the profile before this run, and the SHA-256 of its bytes. null at install, or when
  // no file could be read.
  file: CountersRead | null;
  listingGap?: string;
  sha256: string | null;
  // Newer files that did not parse and were passed over.
  skipped: number;
  broken: CountersBrokenReason | null;
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function ulidMs(id: string): number {
  let ms = 0;
  for (const ch of id.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(ch);
  return ms;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

// The run ids of the counters files in `keys`, newest first, before `runId`.
function candidates(keys: readonly string[], dir: string, runId: string): string[] {
  const ids: string[] = [];
  for (const key of keys) {
    if (!key.startsWith(dir) || !key.endsWith(".json")) continue;
    const id = key.slice(dir.length, -".json".length);
    if (RunId.safeParse(id).success && id < runId) ids.push(id);
  }
  return ids.sort().reverse();
}

// One file read and checked: its bytes parse as a counters file of this profile, under its own run id.
async function readFile(
  store: CountersStore,
  key: string,
  id: string,
  profile: Profile,
): Promise<{ file: CountersRead; bytes: Uint8Array } | null> {
  let bytes: Uint8Array | null;
  try {
    bytes = await store.getBytes(key, COUNTERS_MAX_BYTES);
  } catch (e) {
    // Larger than any file we write.
    if (isStateError(e, "STATE_OBJECT_INVALID")) return null;
    throw e;
  }
  if (bytes === null) return null;
  let doc: unknown;
  try {
    doc = parseUnknown(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  const parsed = CountersRead.safeParse(doc);
  if (!parsed.success || parsed.data.run_id !== id || parsed.data.profile !== profile) return null;
  return { file: parsed.data, bytes };
}

// The newest readable counters file of the scope's profile before `runId`, and whether the carry from it is broken.
export async function readPreviousCounters(
  store: CountersStore,
  scope: StateScope,
  runId: string,
): Promise<PreviousCounters> {
  const profile = scopeProfile(scope);
  const dir = stateKeys.countersDir(scope);
  const tried = new Set<string>();
  let skipped = 0;
  let listingGap: string | undefined;
  let found: { file: CountersRead; bytes: Uint8Array } | null = null;

  // The recent window first; the whole directory only when the window holds nothing readable.
  for (const sinceMs of [ulidMs(runId) - COUNTERS_WINDOW_MS, undefined]) {
    const listing = await store.listKeys(dir, { keepPartial: true, ...(sinceMs === undefined ? {} : { sinceMs }) });
    listingGap = listing.complete
      ? undefined
      : listing.failedPage === undefined
        ? "Counter listing reached its page limit"
        : `Counter listing page ${listing.failedPage} failed`;
    for (const id of candidates(listing.keys, dir, runId)) {
      if (tried.has(id)) continue;
      if (tried.size >= COUNTERS_READ_MAX) break;
      tried.add(id);
      found = await readFile(store, `${dir}${id}.json`, id, profile);
      if (found !== null) break;
      skipped += 1;
    }
    if (found !== null || tried.size >= COUNTERS_READ_MAX) break;
  }

  if (found === null)
    return {
      file: null,
      sha256: null,
      skipped,
      ...(listingGap && { listingGap }),
      broken: skipped > 0 || listingGap !== undefined ? "unreadable" : null,
    };

  let broken: CountersBrokenReason | null = skipped > 0 || listingGap !== undefined ? "unreadable" : null;
  const prevId = found.file.prev_run_id;
  if (broken === null && prevId !== null) {
    let prevBytes: Uint8Array | null;
    try {
      prevBytes = await store.getBytes(`${dir}${prevId}.json`, COUNTERS_MAX_BYTES);
    } catch (e) {
      if (!isStateError(e, "STATE_OBJECT_INVALID")) throw e;
      prevBytes = new Uint8Array(0);
    }
    if (prevBytes === null) broken = "prev_missing";
    else if (sha256Hex(prevBytes) !== found.file.prev_sha256) broken = "prev_mismatch";
  }
  return { file: found.file, sha256: sha256Hex(found.bytes), skipped, broken, ...(listingGap && { listingGap }) };
}

// ---- Writing this run's file ----

export interface CountersInput {
  // This run's telemetry record: the run id, profile and trigger, and every count the run contributes.
  telemetry: RunTelemetry;
  // The state the run's manifest records.
  state: RunState;
  // Died records this run wrote and won. Only those naming this run as finder are counted.
  died_won: readonly DiedRun[];
}

export interface CountersWritten {
  key: string;
  bytes: number;
  outcome: Exclude<WriteOnceOutcome, "refused">;
  prev_run_id: string | null;
  skipped: number;
  broken: CountersBrokenReason | null;
  code: typeof COUNTERS_BROKEN | null;
  counters: CountersV1;
}

// The file this run writes: the previous readable file of the profile plus this run's contribution, linked to it.
export function nextCounters(prev: PreviousCounters, input: CountersInput): CountersV1 {
  const t = input.telemetry;
  const contribution = contributionOf(t, input.state, input.died_won);
  const total = sumBodies(prev.file === null ? [contribution] : [prev.file, contribution]);
  return CountersV1.parse({
    v: 1,
    run_id: t.run_id,
    profile: t.profile,
    prev_run_id: prev.file?.run_id ?? null,
    prev_sha256: prev.file === null ? null : prev.sha256,
    ...total,
  });
}

// Persist step `counters`: read the previous file, add this run, and write the result once.
export async function writeCounters(
  store: CountersStore,
  scope: StateScope,
  input: CountersInput,
  sink?: WriteOnceSink,
): Promise<CountersWritten> {
  const t = input.telemetry;
  if (t.profile !== scopeProfile(scope)) throw new Error("the telemetry record names another profile");
  const prev = await readPreviousCounters(store, scope, t.run_id);
  if (prev.listingGap) throw new Error(prev.listingGap);
  const counters = nextCounters(prev, input);
  const bytes = new TextEncoder().encode(JSON.stringify(counters));
  if (bytes.byteLength > COUNTERS_MAX_BYTES) throw new Error("the counters file is over its cap");
  const key = stateKeys.counters(scope, t.run_id);
  const outcome = await store.putBytesOnce(key, bytes, "application/json", sink);
  return {
    key,
    bytes: bytes.byteLength,
    outcome,
    prev_run_id: counters.prev_run_id,
    skipped: prev.skipped,
    broken: prev.broken,
    code: prev.broken === null ? null : COUNTERS_BROKEN,
    counters,
  };
}
