import { z } from "zod";
import { eventKeys, lineageKeyId } from "../correlate/lineage.js";
import type { EventFamily, EventName, EvidenceKind, JsonValue } from "../model/index.js";
import {
  AccountId,
  BehavioralAggregates,
  ClusterRef,
  CollectorReceipt,
  ControlResult,
  type Eid,
  EventFamilyCoverage,
  EventRecord,
  EvidenceRecord,
  Finding,
  type FindingId,
  familyOf,
  type Handle,
  IsoDateTime,
  KeyedHash,
  Region,
  RunId,
  RunProfile,
  type Sha256Hex,
  type Tid,
} from "../model/index.js";
import { EventRead } from "../model/manifest.js";
import { canonicalHash } from "../normalise/canonical.js";

// The evidence store. One immutable store per run, built after the seal, read by FQ and the claim checkers (L1).

// A read-only map. Private storage; the public surface is exactly the store's read methods (tools/purity.typecheck.ts).
export class ReadonlyMapView<K, V> {
  readonly #m: ReadonlyMap<K, V>;
  constructor(entries: readonly (readonly [K, V])[]) {
    this.#m = new Map(entries);
    Object.freeze(this);
  }
  get(k: K): V | undefined {
    return this.#m.get(k);
  }
  has(k: K): boolean {
    return this.#m.has(k);
  }
  get size(): number {
    return this.#m.size;
  }
  keys(): IterableIterator<K> {
    return [...this.#m.keys()].values();
  }
  values(): IterableIterator<V> {
    return [...this.#m.values()].values();
  }
  entries(): IterableIterator<[K, V]> {
    return [...this.#m.entries()].values();
  }
  [Symbol.iterator](): IterableIterator<[K, V]> {
    return this.entries();
  }
}

// Why a store was not built. Closed; the message carries the code and a format-validated id at most, never a value.
export type StoreBuildCode = "STORE_SCHEMA" | "STORE_DUPLICATE" | "STORE_HORIZON";
export class StoreBuildError extends Error {
  readonly code: StoreBuildCode;
  constructor(code: StoreBuildCode, where: string) {
    super(`${code}: ${where}`);
    this.name = "StoreBuildError";
    this.code = code;
  }
}

// RESOLVED history as data (rules/types.ts ResolvedRecord, without the lookup method: L1 receives data).
const ResolvedEntry = z.strictObject({
  fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  resolved_at: IsoDateTime,
  principal_h: KeyedHash.optional(),
});
export type ResolvedEntry = z.infer<typeof ResolvedEntry>;

const History = z.strictObject({ baseline: z.array(Finding), resolved: z.array(ResolvedEntry) });
export type StoreHistory = z.infer<typeof History>;

// The data half of rules/types.ts CoverageView: receipts, controls, enabled regions, clusters.
const Coverage = z.strictObject({
  event_reads: z.array(EventRead).optional(),
  receipts: z.array(CollectorReceipt),
  controls: z.array(ControlResult),
  regions_by_account: z.record(AccountId, z.array(Region)),
  clusters: z.array(ClusterRef),
  // The per-name event read of each account-region: which names were looked up and drained.
  event_families: z
    .array(z.strictObject({ account: AccountId, region: Region, families: z.array(EventFamilyCoverage) }))
    .optional(),
  // What the source read of each key's own calls, per account-region (.1; quiet_interval): `read_from` to the horizon,
  // every management call of every key when `read_events` (a trail stream that reads read events as well as writes),
  // otherwise only the long-term keys the uniform AccessKeyId= sweep observed (keyed as
  // EventRecord.principal.access_key_h).
  activity: z
    .array(
      z.strictObject({
        account: AccountId,
        region: Region,
        read_from: IsoDateTime,
        read_events: z.boolean(),
        swept_keys_h: z.array(KeyedHash).max(10_000),
      }),
    )
    .optional(),
});
export type StoreCoverage = z.infer<typeof Coverage>;

const Header = z.strictObject({
  run_id: RunId,
  profile: RunProfile,
  aws_now: IsoDateTime,
  horizon: IsoDateTime,
  snapshot_age_hours: z.number().nonnegative().finite().optional(),
});

export interface EvidenceStoreInput {
  readonly run_id: string;
  readonly profile: RunProfile;
  readonly aws_now: string;
  readonly horizon: string;
  readonly snapshot_age_hours?: number;
  readonly evidence: readonly EvidenceRecord[];
  readonly events: readonly EventRecord[];
  readonly findings: readonly Finding[];
  readonly history: StoreHistory;
  readonly aggregates: BehavioralAggregates | null;
  readonly coverage: StoreCoverage;
  // When the install first watched (state/manifest.ts watchingSinceOf), and the calls proven its own deployment
  // (rules/shared/deployment.ts). Absent: unknown, and none.
  readonly watching_since?: IsoDateTime | null;
  readonly deployment?: readonly Tid[];
}

// `${GroupKeyKind}:${KeyedHash}`, as correlate/lineage.ts lineageKeyId writes it.
export type LineageKeyString = string;

export interface EvidenceStore {
  readonly run_id: RunId;
  readonly profile: RunProfile;
  readonly store_sha256: Sha256Hex;
  readonly aws_now: IsoDateTime;
  readonly horizon: IsoDateTime;
  readonly snapshot_age_hours?: number;
  readonly evidence: ReadonlyMapView<Eid, EvidenceRecord>;
  readonly events: ReadonlyMapView<Tid, EventRecord>;
  readonly byKind: ReadonlyMapView<EvidenceKind, readonly Eid[]>;
  readonly byFamily: ReadonlyMapView<EventFamily, readonly Tid[]>;
  readonly byEventName: ReadonlyMapView<EventName, readonly Tid[]>;
  readonly byPrincipal: ReadonlyMapView<KeyedHash, readonly Tid[]>;
  readonly byResource: ReadonlyMapView<KeyedHash, readonly (Eid | Tid)[]>;
  readonly lineage: ReadonlyMapView<LineageKeyString, readonly Tid[]>;
  readonly findings: ReadonlyMapView<FindingId, Finding>;
  readonly history: StoreHistory;
  readonly aggregates: BehavioralAggregates | null;
  readonly coverage: StoreCoverage;
  // Handle -> keyed identity, from principal and resource handles only. A handle seen with two identities is left out:
  // FQ then refuses it as unknown rather than guess which one was meant.
  readonly handles: ReadonlyMapView<Handle, KeyedHash>;
  readonly watching_since: IsoDateTime | null;
  readonly deployment: ReadonlyMapView<Tid, true>;
}

function deepFreeze<T>(v: T): T {
  if (typeof v === "object" && v !== null && !Object.isFrozen(v)) {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

function parse<S extends z.ZodType>(schema: S, value: unknown, where: string): z.infer<S> {
  const r = schema.safeParse(value);
  if (!r.success) throw new StoreBuildError("STORE_SCHEMA", where);
  return r.data;
}

function json(v: unknown): JsonValue {
  return v as JsonValue;
}

// Parses, copies and de-duplicates one record list by id: an identical repeat collapses, a differing one refuses.
function byId<S extends z.ZodType, K extends string>(
  schema: S,
  list: readonly unknown[],
  id: (r: z.infer<S>) => K,
  where: string,
): Map<K, { rec: z.infer<S>; sha: Sha256Hex }> {
  const out = new Map<K, { rec: z.infer<S>; sha: Sha256Hex }>();
  list.forEach((raw, i) => {
    const rec = parse(schema, raw, `${where}[${i}]`);
    const sha = canonicalHash(json(rec));
    const k = id(rec);
    const prev = out.get(k);
    if (prev !== undefined && prev.sha !== sha) throw new StoreBuildError("STORE_DUPLICATE", `${where} ${k}`);
    out.set(k, { rec: deepFreeze(rec), sha });
  });
  return out;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
  const l = m.get(k);
  if (l === undefined) m.set(k, [v]);
  else l.push(v);
}

function view<K, V>(m: Map<K, V[]>): ReadonlyMapView<K, readonly V[]> {
  const keys = [...m.keys()].sort((a, b) => cmp(String(a), String(b)));
  return new ReadonlyMapView(keys.map((k) => [k, Object.freeze([...new Set(m.get(k) ?? [])])] as const));
}

// The hash form of the history and the coverage: every array in them is a set (no reader depends on its order), so each
// is written with its elements sorted by their own canonical text, built bottom-up in one pass, and the store hash
// moves on content, never on the order a caller listed receipts, regions or resolved lines in (review; bound by phase
// A).
function setForm(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(setForm).sort(cmp).join(",")}]`;
  if (typeof v === "object" && v !== null) {
    const keys = Object.keys(v)
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .sort(cmp);
    return `{${keys.map((k) => `${JSON.stringify(k)}:${setForm((v as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

/**
 * Whether a held call is judged: made at or after the time the install first watched, and not proven the install's own
 * deployment. What is not judged is history or the install's own work: it may be cited as context, and never joins,
 * grows, anchors or signals a case. With no watch start recorded every call but the proven deployment is judged.
 */
export function judgedCall(
  store: Pick<EvidenceStore, "watching_since" | "deployment">,
  e: Pick<EventRecord, "tid" | "time">,
): boolean {
  if (store.deployment.has(e.tid)) return false;
  const since = store.watching_since === null ? Number.NaN : Date.parse(store.watching_since);
  return !Number.isFinite(since) || Date.parse(e.time) >= since;
}

/**
 * The same for any record a finding cites: a held call by its time and proof; an inventory record is the present state
 * and a call this store does not hold cannot be shown to be history, so neither is.
 */
export function judgedRef(
  store: Pick<EvidenceStore, "events" | "watching_since" | "deployment">,
  ref: string,
): boolean {
  const e = ref.startsWith("t/") ? store.events.get(ref as Tid) : undefined;
  return e === undefined || judgedCall(store, e);
}

export function buildEvidenceStore(input: EvidenceStoreInput): EvidenceStore {
  const head = parse(
    Header,
    {
      run_id: input.run_id,
      profile: input.profile,
      aws_now: input.aws_now,
      horizon: input.horizon,
      snapshot_age_hours: input.snapshot_age_hours,
    },
    "header",
  );
  if (Date.parse(head.horizon) > Date.parse(head.aws_now)) throw new StoreBuildError("STORE_HORIZON", "header");

  const ev = byId(EvidenceRecord, input.evidence, (r) => r.eid, "evidence");
  const te = byId(EventRecord, input.events, (r) => r.tid, "events");
  const fi = byId(Finding, input.findings, (r) => r.finding_id, "findings");
  const history = deepFreeze(parse(History, input.history, "history"));
  const aggregates =
    input.aggregates === null ? null : deepFreeze(parse(BehavioralAggregates, input.aggregates, "aggregates"));
  const coverage = deepFreeze(parse(Coverage, input.coverage, "coverage"));

  // Evidence in eid order; events in time order, tid breaking ties. Every index list inherits that order.
  const eids = [...ev.keys()].sort(cmp);
  const records = eids.map((k) => ev.get(k)?.rec as EvidenceRecord);
  const events = [...te.values()]
    .map((x) => x.rec as EventRecord)
    .sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || cmp(a.tid, b.tid));

  const byKind = new Map<EvidenceKind, Eid[]>();
  const byFamily = new Map<EventFamily, Tid[]>();
  const byEventName = new Map<EventName, Tid[]>();
  const byPrincipal = new Map<KeyedHash, Tid[]>();
  const byResource = new Map<KeyedHash, (Eid | Tid)[]>();
  const lineage = new Map<LineageKeyString, Tid[]>();
  const handleIds = new Map<Handle, Set<KeyedHash>>();
  const seeHandle = (h: Handle, k: KeyedHash): void => {
    const s = handleIds.get(h) ?? new Set<KeyedHash>();
    s.add(k);
    handleIds.set(h, s);
  };

  for (const r of records) {
    push(byKind, r.kind, r.eid);
    push(byResource, r.resource.stable_id_h, r.eid);
    seeHandle(r.resource.handle, r.resource.stable_id_h);
  }
  for (const e of events) {
    const fam = familyOf(e.event_source, e.event_name);
    if (fam !== undefined) push(byFamily, fam, e.tid);
    push(byEventName, e.event_name, e.tid);
    push(byPrincipal, e.principal.arn_h, e.tid);
    seeHandle(e.principal.handle, e.principal.arn_h);
    for (const res of e.resources) {
      push(byResource, res.arn_h, e.tid);
      seeHandle(res.handle, res.arn_h);
    }
    for (const k of eventKeys(e)) push(lineage, lineageKeyId(k), e.tid);
  }
  const handles = [...handleIds.entries()]
    .filter(([, s]) => s.size === 1)
    .map(([h, s]) => [h, [...s][0] as KeyedHash] as const)
    .sort((a, b) => cmp(a[0], b[0]));

  const fids = [...fi.keys()].sort(cmp);
  const watching = input.watching_since ?? null;
  const deployment = [...new Set(input.deployment ?? [])].filter((t) => te.has(t)).sort(cmp);
  const store_sha256 = canonicalHash({
    v: 1,
    header: json(head),
    evidence: eids.map((k) => [k, ev.get(k)?.sha ?? ""]),
    events: events.map((e) => [e.tid, te.get(e.tid)?.sha ?? ""]),
    findings: fids.map((k) => [k, fi.get(k)?.sha ?? ""]),
    history: setForm(history),
    aggregates: json(aggregates),
    coverage: setForm(coverage),
    ...(watching === null ? {} : { watching_since: watching }),
    ...(deployment.length === 0 ? {} : { deployment }),
  });

  const store: EvidenceStore = {
    run_id: head.run_id,
    profile: head.profile,
    store_sha256,
    aws_now: head.aws_now,
    horizon: head.horizon,
    ...(head.snapshot_age_hours === undefined ? {} : { snapshot_age_hours: head.snapshot_age_hours }),
    evidence: new ReadonlyMapView(records.map((r) => [r.eid, r] as const)),
    events: new ReadonlyMapView(events.map((e) => [e.tid, e] as const)),
    byKind: view(byKind),
    byFamily: view(byFamily),
    byEventName: view(byEventName),
    byPrincipal: view(byPrincipal),
    byResource: view(byResource),
    lineage: view(lineage),
    findings: new ReadonlyMapView(fids.map((k) => [k, fi.get(k)?.rec as Finding] as const)),
    history,
    aggregates,
    coverage,
    handles: new ReadonlyMapView(handles),
    watching_since: watching,
    deployment: new ReadonlyMapView(deployment.map((t) => [t, true] as const)),
  };
  return Object.freeze(store);
}
