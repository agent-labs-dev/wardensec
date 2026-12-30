import { GetObjectCommand, type S3Client } from "@aws-sdk/client-s3";
import { z } from "zod";
import { type Baseline, loadBaseline, type ReleaseFiles } from "../advisories/baseline.js";
import type { ChainState } from "../advisories/chain.js";
import type { VerifiedDelegation } from "../advisories/delegation.js";
import { MIRROR_PREFIX } from "../advisories/fetch/mirror.js";
import { Advisory, BOUNDS, FILE_KINDS, HEAD_LIFETIME_MS, REJECT_CHECKS } from "../advisories/format.js";
import { emptyGuard, type GuardState, type Held } from "../advisories/guard.js";
import { advisoriesStale, FEED_SOURCE_NAMES, FETCH_ERRORS, type FetchStatus } from "../advisories/stale.js";
import {
  type AdvisoryObjects,
  type HeldKnowledge,
  type Knowledge,
  type KnowledgeNotice,
  loadKnowledge,
  s3Objects,
  type View,
  type Watermark,
} from "../advisories/store.js";
import { clientUntil } from "../collectors/aws/until.js";
import { verifyStocked } from "../gate/release-load.js";
import { ADVISORIES_FETCH_MODES, type AdvisoriesFetchMode } from "../model/config.js";
import type { Facts } from "../model/finding.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import {
  type AccountId,
  IsoDateTime,
  type JsonValue,
  NonNegInt,
  type Region,
  Sha256Hex,
  sha256Hex,
} from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import type { FileLine } from "../release/files.js";
import type { RootState } from "../release/root.js";
import type { SelfSignal } from "../rules/types.js";
import type { PackageRaw, PlatformRaw } from "../vulns/inventory.js";
import {
  type FeedRecord,
  indexFeed,
  matchAll,
  type PackageComponent,
  type ResourceInventory,
  type VulnMatch,
  wantedIdentities,
} from "../vulns/match/index.js";
import type { PurlIdentity } from "../vulns/purl.js";
import type { StepContext } from "./lifecycle.js";
import { scanReadPass } from "./scan-read.js";
import { readStockedPacks, type StockedPacks } from "./vendor-pack.js";

// The vulnerability chain of the full run. The state it goes on from is overwritable, so its feed floor is also held to
// what every run and check recorded (list-floor.ts): a rewrite of that object can never take this run's floor below it.

/** Why a run holds no root chain: closed words, the record's and the signal's, never a refusal's text. */
export const ROOT_REASONS = ["no_builtin_root", "release_unknown", "release_unverified", "release_unread"] as const;
export type RootReason = (typeof ROOT_REASONS)[number];

/** What the step reads advisories from. Production: the advisories bucket and the stocked release's root chain. */
export interface AdvisorySources {
  objects: AdvisoryObjects;
  /** The verified root chain; null when this build holds no root it may trust, so nothing can verify. */
  root: RootState | null;
  /** Why `root` is null, when the source knows; the ADVISORIES_STALE it raises carries it. */
  root_reason?: RootReason;
  /** The running release's baseline and its files, when the release ships one this process can read. */
  baseline: { baseline: Baseline; files: ReleaseFiles } | null;
  /** the verified release itself: its name, its image index and its files by their verified lines. */
  release?: VerifiedStocked;
}

export interface VerifiedStocked {
  version: string;
  /** The release's OCI image index digest, "sha256:…": every Warden workload runs it. */
  image: string;
  files: ReleaseFiles;
}

/** The fetch function's `status/fetch` (stale.ts FetchStatus), read strictly: anything else is no status. */
export const FetchStatusSchema = z.strictObject({
  v: z.literal(1),
  mode: z.enum(ADVISORIES_FETCH_MODES),
  last_success: IsoDateTime.nullable(),
  failing_since: IsoDateTime.nullable(),
  failed: z
    .array(
      z.strictObject({
        source: z.enum(FEED_SOURCE_NAMES),
        error: z.enum(FETCH_ERRORS),
        status: z.number().int().min(100).max(599).optional(),
      }),
    )
    .max(FEED_SOURCE_NAMES.length),
  last_error: z.enum(FETCH_ERRORS).nullable(),
  // Absent in a status an older fetch function wrote.
  last_attempt: IsoDateTime.optional(),
  head: z
    .strictObject({ seq: NonNegInt, issued: IsoDateTime, expired_since: IsoDateTime.nullable() })
    .nullable()
    .optional(),
  // Absent in a status an older fetch function wrote.
  rejected: z
    .strictObject({ kind: z.enum(FILE_KINDS), check: z.enum(REJECT_CHECKS), since: IsoDateTime })
    .nullable()
    .optional(),
});
export const STATUS_OBJECT = "status/fetch";
const STATUS_BYTES = 16 * 1024;

const Anchor = z.strictObject({
  seq: NonNegInt,
  sha256: Sha256Hex,
  at: NonNegInt,
  signers: z.array(z.string().max(128)).max(16),
  from: z.enum(["head", "snapshot", "reset", "baseline"]),
});
const Delegation = z.strictObject({
  serial: NonNegInt,
  issued: IsoDateTime,
  notAfter: IsoDateTime,
  active: z.array(z.string().max(128)).max(64),
  reset: z.strictObject({ seq: NonNegInt, head_sha256: Sha256Hex }).nullable(),
  sha256: Sha256Hex,
});
const HeldChange = z.strictObject({
  key: z.string().max(600),
  identity: z.string().max(300),
  next: Advisory.nullable(),
  reason: z.enum(["volume", "exploited"]),
  since: z.string().max(128),
});

/** What one run leaves the next (stateKeys.knowledgeState): the chain, the newest delegation and floor, the guard. */
export const KnowledgeState = z.strictObject({
  v: z.literal(1),
  // The first run that wrote it: a fresh install's thresholds count from here (stale.ts installed_at).
  first_run_at: IsoDateTime,
  chain: z
    .strictObject({
      last: Anchor,
      snapshotSerial: NonNegInt,
      resetSerial: NonNegInt,
      lastIssued: IsoDateTime.nullable(),
    })
    .nullable(),
  held: z.strictObject({ delegation: Delegation.nullable(), snapshotSerial: NonNegInt, feedSeq: NonNegInt }).nullable(),
  guard: z.array(HeldChange).max(100_000),
});
export type KnowledgeState = z.infer<typeof KnowledgeState>;

function delegationOf(d: z.infer<typeof Delegation> | null): VerifiedDelegation | null {
  return d === null ? null : { ...d, active: new Set(d.active) };
}

function delegationJson(d: VerifiedDelegation | null): z.infer<typeof Delegation> | null {
  return d === null ? null : { ...d, active: [...d.active].sort() };
}

/**
 * The run's inventory: one resource per platform or package row's resource, its rows in a fixed order, its receipt
 * their hash. A resource with platform rows only hashes exactly as it did before package sources joined.
 */
export function inventoryOf(
  platforms: readonly PlatformRaw[],
  packages: readonly PackageRaw[] = [],
): ResourceInventory[] {
  const by = new Map<string, PlatformRaw[]>();
  for (const p of platforms) by.set(p.resource, [...(by.get(p.resource) ?? []), p]);
  const pkgs = new Map<string, Map<string, PackageRaw>>();
  for (const p of packages) {
    const m = pkgs.get(p.resource) ?? new Map<string, PackageRaw>();
    // One row per stable key: two sources reporting one package at one version are one component.
    if (!m.has(p.key)) m.set(p.key, p);
    pkgs.set(p.resource, m);
  }
  const out: ResourceInventory[] = [];
  for (const resource of [...new Set([...by.keys(), ...pkgs.keys()])].sort()) {
    const rows = (by.get(resource) ?? [])
      .map((p) => ({ p, k: canonicalJson(p as unknown as JsonValue) }))
      .sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : 0));
    const unique = rows.filter((r, i) => i === 0 || r.k !== rows[i - 1]?.k);
    const own = [...(pkgs.get(resource)?.values() ?? [])].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    const hashed: string[] = [...unique.map((r) => r.k), ...own.map((p) => canonicalJson(p as unknown as JsonValue))];
    out.push({
      resource,
      receipt: sha256Hex(canonicalJson(hashed)),
      packages: own.map(
        (p): PackageComponent => ({
          kind: "package",
          purl: p.purl as PurlIdentity,
          ...(p.path === undefined ? {} : { path: p.path }),
          source: p.source,
          reported_by: p.reported_by,
        }),
      ),
      platforms: unique.map((r) => r.p),
    });
  }
  return out;
}

/** The view as the matcher's feed records, each citing the verified file and record it came from. */
export function feedRecordsOf(view: View): FeedRecord[] {
  return [...view.values()].map((r) => ({ identity: r.identity, advisory: r.advisory, cite: r.cite }));
}

export interface ChainInput {
  sources: AdvisorySources | null;
  platforms: readonly PlatformRaw[];
  /** the package rows the scanner's sources returned (Inspector, SSM inventory). */
  packages?: readonly PackageRaw[];
  /** identities the store keeps beyond the inventory's (Warden's own list), matched by vulns-self.ts. */
  also_wanted?: ReadonlySet<string>;
  /** an inventory already built (the tick re-matches the one the last full run wrote); then the rows are unused. */
  inventory?: readonly ResourceInventory[];
  now: Date;
  hub: AccountId;
  mode: AdvisoriesFetchMode;
  /** What the last run left; null on an install's first run (or when the object did not read). */
  prior: KnowledgeState | null;
  /** The list no accepted one may be below, whatever `prior` says (list-floor.ts). */
  sealed: { feed_seq: number; head_sha256?: string } | null;
  /** A state object that may hold a higher floor is there and does not read: nothing is matched, whatever the list. */
  floor_unread?: boolean;
}

export interface ChainResult {
  record: KnowledgeRecord;
  /** the inventory the matches stand on, which the run writes for the tick's re-match. */
  inventory: ResourceInventory[];
  matches: VulnMatch[];
  /** the advisories the matches cite, by id, for the facts and the group of each item the rules read. */
  advisories: ReadonlyMap<string, Advisory>;
  /** the verified knowledge as the matcher's records, for Warden's own match; empty with no knowledge. */
  records: FeedRecord[];
  signals: SelfSignal[];
  /** What to persist for the next run; null when nothing changed that is worth keeping (no source at all). */
  next: KnowledgeState | null;
}

function heldOf(
  prior: KnowledgeState | null,
  sealed: { feed_seq: number; head_sha256?: string } | null,
): HeldKnowledge | null {
  const h = prior?.held ?? null;
  if (h === null && sealed === null) return null;
  return {
    delegation: delegationOf(h?.delegation ?? null),
    snapshotSerial: h?.snapshotSerial ?? 0,
    feedSeq: Math.max(h?.feedSeq ?? 0, sealed?.feed_seq ?? 0),
    ...(sealed ? { sealed } : {}),
  };
}

function guardOf(prior: KnowledgeState | null): GuardState {
  if (prior === null) return emptyGuard();
  return { held: new Map(prior.guard.map((h) => [h.key, h as Held])) };
}

function watermarkRecord(w: Watermark): NonNullable<KnowledgeRecord["watermark"]> {
  return {
    feed_seq: w.feed_seq,
    head_sha256: w.head_sha256,
    delegation_serial: w.delegation_serial,
    issued: w.issued,
    baseline_release: w.baseline_release,
    source: w.source,
    age_ms: Math.max(0, Math.round(w.age_ms)),
  };
}

async function readStatus(objects: AdvisoryObjects): Promise<FetchStatus | null> {
  try {
    const bytes = await objects.bytes(STATUS_OBJECT, STATUS_BYTES);
    if (bytes === null || bytes.length > STATUS_BYTES) return null;
    const parsed = FetchStatusSchema.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return parsed.success ? (parsed.data as FetchStatus) : null;
  } catch {
    return null;
  }
}

function staleSignal(
  input: ChainInput,
  status: FetchStatus | null,
  watermark: Watermark | null,
  firstRunAt: number,
): SelfSignal | null {
  const issued = watermark === null ? null : Date.parse(watermark.issued);
  // The feed head the run matched against expires a fixed lifetime after its issue (advisories/format.ts); with no
  // knowledge this run, the head the fetch function last held says it.
  const expires =
    watermark?.source === "feed" && issued !== null
      ? issued + HEAD_LIFETIME_MS
      : watermark === null && status?.head?.expired_since != null
        ? Date.parse(status.head.expired_since)
        : null;
  const s = advisoriesStale({
    mode: input.mode,
    now: input.now.getTime(),
    installed_at: firstRunAt,
    // The fetch function's last success; without its status, the feed head the store verified is the last known one.
    last_success:
      status?.last_success != null
        ? Date.parse(status.last_success)
        : watermark?.source === "feed" && issued !== null
          ? issued
          : null,
    baseline_issued: watermark?.source === "baseline" ? issued : null,
    head_expired_at: expires !== null && Number.isFinite(expires) && expires < input.now.getTime() ? expires : null,
    status,
  });
  if (s === null) return null;
  return {
    code: "ADVISORIES_STALE",
    account: input.hub,
    subject: "advisories",
    facts: {
      level: s.severity,
      mode: s.facts.mode,
      hours: s.facts.hours,
      ...(s.facts.failed.length === 0 ? {} : { failed: s.facts.failed.join("+") }),
      ...(s.facts.last_error === null ? {} : { last_error: s.facts.last_error }),
      ...(s.facts.since === null ? {} : { since: s.facts.since }),
      ...(s.facts.expired_since === null ? {} : { expired_since: s.facts.expired_since }),
    },
  };
}

/** The feed has nothing in it yet: no head, or no delegation. A snapshot a head names and nobody holds is a failure. */
const feedAbsent = (f: NonNullable<Knowledge["fallback"]>): boolean =>
  f.check === "empty" && (f.kind === "head" || f.kind === "delegation");

/** The split view the fetch function refused, as its status records it until a verified fetch settles it. */
function splitViewSignal(hub: AccountId, status: FetchStatus | null): SelfSignal[] {
  const r = status?.rejected;
  if (r?.check !== "split_view") return [];
  return [
    {
      code: "ADVISORIES_SPLIT_VIEW",
      account: hub,
      subject: "advisories",
      facts: { kind: r.kind, since: r.since },
    },
  ];
}

/**
 * The expired snapshots the run's notices name, as facts: how many, and their serials in order. A fact is a bounded
 * token, so past its length the newest serials are listed and the count still covers every one.
 */
export function expiredFacts(notices: readonly KnowledgeNotice[]): Facts {
  const serials = [...new Set(notices.flatMap((n) => n.expired_snapshots ?? []))].sort((a, b) => a - b);
  if (serials.length === 0) return {};
  // Each serial takes a digit and a separator at least, so no more than half the length ever fits.
  let from = Math.max(0, serials.length - FACT_CHARS / 2);
  while (serials.slice(from).join("+").length > FACT_CHARS) from++;
  return { expired_snapshots: serials.length, expired_snapshot_serials: serials.slice(from).join("+") };
}
/** The most characters a finding's fact holds (model/primitives.ts Token). */
const FACT_CHARS = 128;

/** One run's chain: knowledge, matches, the record the manifest and ledger carry, its signals and the state to keep. */
export async function runVulnChain(input: ChainInput): Promise<ChainResult> {
  const inventory =
    input.inventory !== undefined ? [...input.inventory] : inventoryOf(input.platforms, input.packages ?? []);
  const wanted = wantedIdentities(inventory);
  const firstRunAt = input.prior === null ? input.now.getTime() : Date.parse(input.prior.first_run_at);
  // The record counts the estate's identities; Warden's own join the store's keep after.
  const counts = { inventory: { resources: inventory.length, identities: wanted.size } };
  for (const id of input.also_wanted ?? []) wanted.add(id);
  const none = (reason: NonNullable<KnowledgeRecord["none_reason"]>, fallback: Knowledge["fallback"] = null) => ({
    source: "none" as const,
    watermark: null,
    none_reason: reason,
    fallback,
    ...counts,
    records: 0,
    matches: 0,
    held: 0,
  });

  if (input.sources === null || input.sources.root === null) {
    const reason = input.sources === null ? "no_source" : "no_root";
    const record = none(input.floor_unread === true ? "unread" : reason);
    // a run that can verify nothing is never quiet about it, whatever the age thresholds of its mode say: the keeper is
    // told why there is no knowledge, at medium at least, so "no matches" can never read as "no vulnerabilities".
    const stale = staleSignal(input, null, null, firstRunAt);
    const level = stale?.facts?.level === "high" ? "high" : "medium";
    const rootReason = input.sources?.root_reason;
    // The fetch function's status needs no root to read, so a split view it recorded is still said.
    const status = input.sources === null ? null : await readStatus(input.sources.objects);
    const signal: SelfSignal = {
      code: "ADVISORIES_STALE",
      account: input.hub,
      subject: "advisories",
      facts: {
        ...(stale?.facts ?? { mode: input.mode, hours: 0 }),
        level,
        reason,
        ...(rootReason === undefined ? {} : { root: rootReason }),
      },
    };
    return {
      record,
      inventory,
      matches: [],
      advisories: new Map(),
      records: [],
      signals: [...splitViewSignal(input.hub, status), signal],
      next: input.prior === null ? emptyState(input.now) : input.prior,
    };
  }

  const src = input.sources;
  const status = await readStatus(src.objects);
  let k: Knowledge;
  try {
    if (input.floor_unread === true) throw new Error("the floor did not read");
    k = await loadKnowledge({
      objects: src.objects,
      baseline: src.baseline?.baseline ?? null,
      baselineFiles: src.baseline?.files ?? null,
      root: src.root as RootState,
      inventory: wanted,
      now: input.now,
      guard: guardOf(input.prior),
      chain: (input.prior?.chain ?? null) as ChainState | null,
      held: heldOf(input.prior, input.sealed),
    });
  } catch {
    // The bucket did not answer (the store refuses what it can check; a read that throws is a read that did not
    // happen).
    const stale = staleSignal(input, status, null, firstRunAt);
    return {
      record: none("unread"),
      inventory,
      matches: [],
      advisories: new Map(),
      records: [],
      signals: [...splitViewSignal(input.hub, status), ...(stale === null ? [] : [stale])],
      next: input.prior ?? emptyState(input.now),
    };
  }
  const signals: SelfSignal[] = splitViewSignal(input.hub, status);
  // A file that failed a check, or that a verified file names and is missing, is a rejection.
  if (k.fallback !== null && !feedAbsent(k.fallback)) {
    signals.push({
      code: "ADVISORIES_REJECTED",
      account: input.hub,
      subject: "advisories",
      facts: { kind: k.fallback.kind, check: k.fallback.check },
    });
  }
  const heldCount = k.notices.reduce((sum, n) => sum + n.held, 0);
  if (k.notices.length > 0) {
    // One signal a run: the engine refuses a second finding with the same subject.
    signals.push({
      code: "ADVISORIES_DIFF_HELD",
      account: input.hub,
      subject: "advisories",
      facts: {
        held: heldCount,
        volume: k.notices.some((n) => n.volume),
        exploited: k.notices.reduce((sum, n) => sum + n.exploited, 0),
        ...expiredFacts(k.notices),
      },
    });
  }
  const stale = staleSignal(input, status, k.watermark, firstRunAt);
  if (stale !== null) signals.push(stale);

  const matches = k.watermark === null ? [] : matchAll(inventory, indexFeed(feedRecordsOf(k.view)));
  const record: KnowledgeRecord =
    k.watermark === null
      ? {
          ...none(k.fallback === null || feedAbsent(k.fallback) ? "no_feed" : "rejected", k.fallback),
          held: heldCount,
        }
      : {
          source: k.watermark.source,
          watermark: watermarkRecord(k.watermark),
          fallback: k.fallback,
          ...counts,
          records: k.view.size,
          matches: matches.length,
          held: heldCount,
        };
  // The same list again leaves the chain as it was: one that does not say when its list was issued takes that list's.
  const lastIssued = k.chain?.lastIssued ?? (k.watermark?.source === "feed" ? k.watermark.issued : null);
  const next: KnowledgeState = {
    v: 1,
    first_run_at: new Date(firstRunAt).toISOString(),
    chain:
      k.chain === null
        ? null
        : { ...k.chain, last: { ...k.chain.last, signers: [...k.chain.last.signers] }, lastIssued },
    held:
      k.watermark === null
        ? (input.prior?.held ?? null)
        : {
            delegation: delegationJson(k.delegation),
            snapshotSerial:
              k.watermark.source === "feed" && k.chain
                ? k.chain.snapshotSerial
                : Math.max(input.prior?.held?.snapshotSerial ?? 0, k.chain?.snapshotSerial ?? 0),
            feedSeq:
              k.watermark.source === "feed"
                ? k.watermark.feed_seq
                : Math.max(input.prior?.held?.feedSeq ?? 0, k.watermark.feed_seq),
          },
    guard: [...k.guard.held.values()],
  };
  const advisories = new Map<string, Advisory>();
  for (const r of k.view.values()) advisories.set(r.advisory.id, r.advisory);
  const records = k.watermark === null ? [] : feedRecordsOf(k.view);
  return { record, inventory, matches, advisories, records, signals, next };
}

function emptyState(now: Date): KnowledgeState {
  return { v: 1, first_run_at: now.toISOString(), chain: null, held: null, guard: [] };
}

const STATE_BUCKET = /^wardensec-state-([0-9]{12})-([a-z2-7]{8})$/;

/** The advisories bucket beside an install's state bucket (wardensec-hub.yaml AdvisoriesBucket), or null. */
export function advisoriesBucketOf(stateBucket: string): string | null {
  const m = STATE_BUCKET.exec(stateBucket);
  return m === null ? null : `wardensec-advisories-${m[1]}-${m[2]}`;
}

/** Reads one stocked object whole, at most `maxBytes`; null when the key holds none. Throws when it cannot read. */
export type StockedGet = (key: string, maxBytes: number) => Promise<Uint8Array | null>;

/** The most a stocked release object the chain reads may be: a baseline shard's bound (advisories/format.ts). */
const STOCKED_MAX_BYTES = BOUNDS.shard;

function oneChunk(bytes: Uint8Array): AsyncIterable<Uint8Array> {
  return {
    [Symbol.asyncIterator]() {
      let done = false;
      return {
        next: () => {
          const r = done ? { done: true as const, value: undefined } : { done: false as const, value: bytes };
          done = true;
          return Promise.resolve(r);
        },
      };
    },
  };
}

/** A stocked release's files by name, through their verified `release.txt` lines: read by content address only. */
export function stockedReleaseFiles(get: StockedGet, lines: readonly FileLine[]): ReleaseFiles {
  const bytesOf = async (name: string, maxBytes: number): Promise<Uint8Array | null> => {
    const line = lines.find((l) => l.name === name);
    if (line === undefined || line.bytes > maxBytes) return null;
    const bytes = await get(`sha256/${line.sha256}`, maxBytes);
    // A stocked object is named by its hash: one that does not hash to its name is not the file the release signed.
    if (bytes === null || sha256Hex(bytes) !== line.sha256) return null;
    return bytes;
  };
  return {
    bytes: bytesOf,
    async stream(name) {
      const bytes = await bytesOf(name, STOCKED_MAX_BYTES);
      return bytes === null ? null : oneChunk(bytes);
    },
  };
}

export interface StockedRoot {
  root: RootState | null;
  root_reason?: RootReason;
  baseline: { baseline: Baseline; files: ReleaseFiles } | null;
  release?: VerifiedStocked;
}

/**
 * the root chain and the release baseline the scanner stands on, verified the way the fetch function verifies them
 * (src/advisories/fetch/handler.ts roots): the release this scanner runs, as stocked in the release bucket, from the
 * root built into this code, root chain and release threshold both (gate/release-load.ts verifyStocked).
 */
export async function stockedRoot(input: {
  release_sha256: string | null;
  builtInRoot: Uint8Array | null;
  get: StockedGet;
  allowTestRoots?: boolean;
}): Promise<StockedRoot> {
  if (input.builtInRoot === null) return { root: null, root_reason: "no_builtin_root", baseline: null };
  if (input.release_sha256 === null) return { root: null, root_reason: "release_unknown", baseline: null };
  let v: Awaited<ReturnType<typeof verifyStocked>>;
  try {
    v = await verifyStocked(
      { get: (key) => input.get(key, STOCKED_MAX_BYTES) },
      input.release_sha256,
      input.builtInRoot,
      input.allowTestRoots === true,
    );
  } catch {
    return { root: null, root_reason: "release_unread", baseline: null };
  }
  if (!v.ok) return { root: null, root_reason: "release_unverified", baseline: null };
  const files = stockedReleaseFiles(input.get, v.release.text.files);
  let baseline: StockedRoot["baseline"] = null;
  try {
    const b = await loadBaseline({
      release: v.release.text.release,
      files: v.release.text.files,
      read: files,
      root: v.roots,
    });
    if (b.ok) baseline = { baseline: b.baseline, files };
  } catch {
    // A baseline that cannot be read leaves the feed alone to stand on; the record then says what it stood on.
  }
  return {
    root: v.roots,
    baseline,
    release: { version: v.release.text.release, image: v.release.text.image.index, files },
  };
}

/** A bucket's GetObject over the hub session, bounded and owner-checked, below `prefix`. */
function s3StockedGet(s3: S3Client, bucket: string, owner: string, prefix: string): StockedGet {
  return async (key, maxBytes) => {
    try {
      const out = await scanReadPass("vulns_state", () =>
        s3.send(new GetObjectCommand({ Bucket: bucket, Key: `${prefix}${key}`, ExpectedBucketOwner: owner }), {
          abortSignal: AbortSignal.timeout(STOCKED_READ_MS),
        }),
      );
      if (out.ContentLength === undefined || out.ContentLength > maxBytes || out.Body === undefined) {
        throw new RangeError("object too large or empty");
      }
      return await out.Body.transformToByteArray();
    } catch (e) {
      if ((e as { name?: unknown })?.name === "NoSuchKey") return null;
      throw e;
    }
  };
}
const STOCKED_READ_MS = 30_000;

/**
 * The deployed run's advisory sources: the advisories bucket over the hub session's S3 client (GetObject only, the
 * scanner's read of the bucket the fetch function writes), and the root chain and baseline of the release the authority
 * ledger adopted, verified from the stocked objects the fetch function copies beside the feed
 * (advisories/fetch/mirror.ts) exactly as the gate and the fetch function verify them.
 */
export async function sdkAdvisories(
  ctx: StepContext,
  hub: { account: AccountId; region: Region },
  release_sha256: string | null = null,
): Promise<AdvisorySources | null> {
  const scope = ctx.broker.scope(hub.account, hub.region);
  if (scope === null) return null;
  return await advisorySourcesOf({
    s3: clientUntil(ctx.clients.client("s3", scope), ctx.signal),
    stateBucket: ctx.run.config.config.state.bucket,
    release_sha256,
    account: hub.account,
  });
}

/**
 * the deployed run's vendor packs: the release the authority ledger adopted, as stocked, read from the copies the
 * advisories function keeps beside the feed (advisories/fetch/mirror.ts) and verified from the root built into this
 * code, release and index chain both (run/vendor-pack.ts).
 */
export async function sdkVendorPacks(
  ctx: StepContext,
  hub: { account: AccountId; region: Region },
  release_sha256: string,
): Promise<StockedPacks | null> {
  const scope = ctx.broker.scope(hub.account, hub.region);
  const bucket = advisoriesBucketOf(ctx.run.config.config.state.bucket);
  const builtInRoot = builtInRootBytes();
  if (scope === null || bucket === null || builtInRoot === null) return null;
  const get = s3StockedGet(ctx.clients.client("s3", scope), bucket, hub.account, MIRROR_PREFIX);
  return await readStockedPacks({ release_sha256, builtInRoot, get: (key) => get(key, STOCKED_MAX_BYTES) });
}

const NO_OBJECTS: AdvisoryObjects = { bytes: () => Promise.resolve(null), stream: () => Promise.resolve(null) };

/** The same sources over any hub S3 client (the tick's): the step's composition without a StepContext. */
export async function advisorySourcesOf(i: {
  s3: S3Client;
  stateBucket: string;
  release_sha256: string | null;
  account: AccountId;
}): Promise<AdvisorySources | null> {
  const bucket = advisoriesBucketOf(i.stateBucket);
  if (bucket === null) return null;
  const stocked = await stockedRoot({
    release_sha256: i.release_sha256,
    builtInRoot: builtInRootBytes(),
    get: s3StockedGet(i.s3, bucket, i.account, MIRROR_PREFIX),
  });
  return {
    // Before the first signature no release says what to trust: nothing in the bucket is read, its status included.
    objects: i.release_sha256 === null ? NO_OBJECTS : s3Objects(i.s3, bucket),
    root: stocked.root,
    ...(stocked.root_reason === undefined ? {} : { root_reason: stocked.root_reason }),
    baseline: stocked.baseline,
    ...(stocked.release === undefined ? {} : { release: stocked.release }),
  };
}
