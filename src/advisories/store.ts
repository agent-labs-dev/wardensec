import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { createGunzip } from "node:zlib";
import { GetObjectCommand } from "@aws-sdk/client-s3";
import type { RootState } from "../release/root.js";
import { type Baseline, baselineAgeMs, baselineShardName, type ReleaseFiles } from "./baseline.js";
import { advance, baselineChain, type ChainState, onDelegation, onDistrust, resetAhead, resetChain } from "./chain.js";
import { leftDelegation, newestDelegation, type VerifiedDelegation, verifyDelegation } from "./delegation.js";
import {
  type Advisory,
  BOUNDS,
  byteLess,
  CatchupHeader,
  DeltaHeader,
  type FileKind,
  type Manifest,
  parseCatchup,
  parseDelta,
  parseLine,
  type RecordLine,
  RecordLine as RecordLineSchema,
  type RejectCheck,
  type Rejected,
  recordKey,
  reject,
  ShardHeader,
} from "./format.js";
import { changesOf, emptyGuard, type GuardResult, type GuardState, guard, snapshotChanges } from "./guard.js";
import {
  curatedLinesOk,
  curatedSignatureOk,
  fileMatches,
  headNamesManifest,
  type VerifiedHead,
  verifyHead,
  verifyManifest,
} from "./verify.js";

// The advisory store.

const MiB = 1024 * 1024;
/** The matcher's share of the run's heap: the kept lines of the view, counted in their JSON bytes. */
export const MAX_VIEW_BYTES = 384 * MiB;
/** What one shard may inflate to; a shard past it is a decompression bomb, rejected whole. */
export const MAX_INFLATED_SHARD = 512 * MiB;

const DAY = 24 * 60 * 60 * 1000;
/** How long the advisories bucket keeps a snapshot (wardensec-hub.yaml AdvisoriesBucket, lifecycle rule `snapshots`). */
export const SNAPSHOT_KEPT_DAYS = 35;
/**
 * From this age of the held chain on, an earlier snapshot that is gone from the bucket has expired there. The feed
 * never names a snapshot more than two days old, so a chain is past this before the lifecycle takes its snapshot.
 */
export const SNAPSHOT_EXPIRED_MS = (SNAPSHOT_KEPT_DAYS - 5) * DAY;
/** How long a fetch may need from replacing the catch-up to replacing the head that names it. */
const PUBLISH_SETTLE_MS = 1_000;

/** The advisories bucket's object names (written by the fetch function). */
export const OBJECTS = {
  head: "head",
  delegation: "delegation",
  catchup: "catchup",
  manifest: (serial: number) => `snapshot/${serial}/manifest`,
  shard: (serial: number, name: string) => `snapshot/${serial}/${name}.ndjson.gz`,
  delta: (seq: number) => `delta/${seq}`,
  /** The head a delegation's reset names, as the fetch function verified it: the scanner verifies it again. */
  resetHead: (serial: number) => `reset/${serial}/head`,
} as const;

/** Reads an object whole (bounded) or as a stream; null when absent. The bucket and the release share the shape. */
export type AdvisoryObjects = ReleaseFiles;

type S3Like = { send(command: GetObjectCommand): Promise<{ Body?: unknown; ContentLength?: number }> };

function notFound(e: unknown): boolean {
  const x = e as { name?: string; $metadata?: { httpStatusCode?: number } };
  return x?.name === "NoSuchKey" || x?.name === "NotFound" || x?.$metadata?.httpStatusCode === 404;
}

/** The bucket over S3: GetObject only. A body larger than asked for is refused before it is read. */
export function s3Objects(s3: S3Like, bucket: string, prefix = ""): AdvisoryObjects {
  const get = async (name: string) => {
    try {
      return await s3.send(new GetObjectCommand({ Bucket: bucket, Key: `${prefix}${name}` }));
    } catch (e) {
      if (notFound(e)) return null;
      throw e;
    }
  };
  return {
    async bytes(name, maxBytes) {
      const out = await get(name);
      if (out === null) return null;
      const body = out.Body as { transformToByteArray(): Promise<Uint8Array>; destroy?: () => void } | undefined;
      if (out.ContentLength !== undefined && out.ContentLength > maxBytes) {
        body?.destroy?.();
        // Past the bound: an over-long stand-in, which every caller's size check refuses, never read in full.
        return new Uint8Array(maxBytes + 1);
      }
      const bytes = body === undefined ? new Uint8Array() : await body.transformToByteArray();
      return bytes;
    },
    async stream(name) {
      const out = await get(name);
      if (out === null) return null;
      return (out.Body as AsyncIterable<Uint8Array> | undefined) ?? Readable.from([]);
    },
  };
}

/**
 * Where a view record came from: the sha256 of the verified file that carried it (a snapshot shard as the manifest or
 * the release lists it, a delta or the catch-up as the head lists it) and the record's 0-based place among that file's
 * records.
 */
export type ViewCite = { file_sha256: string; index: number };
export type ViewRecord = { identity: string; advisory: Advisory; cite: ViewCite };
/** The run's view: record key (identity, then advisory id) to the record. */
export type View = Map<string, ViewRecord>;

/** What every run records in its manifest and ledger about the knowledge it matched against. */
export type Watermark = {
  feed_seq: number;
  head_sha256: string;
  delegation_serial: number | null;
  issued: string;
  baseline_release: string | null;
  source: "feed" | "baseline";
  /** From `issued` to the run's clock: the age every page states. */
  age_ms: number;
};

/**
 * What the guard held. `expired_snapshots` names, in order, every earlier snapshot that expired from the bucket: the
 * verified new one stands with no comparison against them.
 */
export type KnowledgeNotice = NonNullable<GuardResult["notice"]> & { expired_snapshots?: readonly number[] };

export type StoreStats = { keptBytes: number; keptRecords: number; peakPendingBytes: number; linesRead: number };

export type Knowledge = {
  view: View;
  watermark: Watermark | null;
  guard: GuardState;
  delegation: VerifiedDelegation | null;
  /** The chain state after this run's head, to persist and pass back as `chain`; null when none was built. */
  chain: ChainState | null;
  notices: KnowledgeNotice[];
  /** Why the feed path was not used, when it was not: the file kind and the check. */
  fallback: { kind: FileKind; check: RejectCheck } | null;
  stats: StoreStats;
};

type Budget = { limit: number; stats: StoreStats };

/**
 * Streams one gzip shard: hashes and counts the compressed bytes as they arrive, inflates within its bound, checks
 * every line (schema, bounds, order, curated signature), and keeps the lines whose identity `keep` holds.
 */
export async function streamShard(input: {
  chunks: AsyncIterable<Uint8Array>;
  expect: { sha256: string; bytes: number };
  header: { name: string; serial: number };
  keep: ReadonlySet<string>;
  root: RootState;
  budget: Budget;
}): Promise<{ ok: true; lines: RecordLine[]; at: number[] } | Rejected> {
  const kind: FileKind = "shard";
  const hash = createHash("sha256");
  let compressed = 0;
  let tooBig = false;
  async function* counted() {
    for await (const c of input.chunks) {
      compressed += c.length;
      if (compressed > input.expect.bytes) {
        tooBig = true;
        return;
      }
      hash.update(c);
      yield c;
    }
  }
  const kept: RecordLine[] = [];
  // Each kept line's place among the shard's records (the header is not a record).
  const at: number[] = [];
  let records = 0;
  let pending: Buffer = Buffer.alloc(0);
  let inflated = 0;
  let header = false;
  let last: string | null = null;
  const stats = input.budget.stats;
  const onLine = (line: Buffer): Rejected | null => {
    stats.linesRead++;
    if (!header) {
      const h = parseLine(kind, line, ShardHeader);
      if (!h.ok) return { ...h, check: h.check === "schema" ? "header" : h.check };
      if (h.value.name !== input.header.name || h.value.serial !== input.header.serial) return reject(kind, "header");
      header = true;
      return null;
    }
    const r = parseLine(kind, line, RecordLineSchema);
    if (!r.ok) return r;
    const index = records++;
    const key = recordKey(r.value);
    if (last !== null && !byteLess(last, key)) return reject(kind, "order");
    last = key;
    const a = r.value.advisory;
    if (a.curated !== undefined && !curatedSignatureOk(a, input.root.current, input.root.distrusted)) {
      return reject(kind, "curated");
    }
    if (input.keep.has(r.value.identity)) {
      stats.keptBytes += line.length;
      stats.keptRecords++;
      if (stats.keptBytes > input.budget.limit) return reject(kind, "memory");
      kept.push(r.value);
      at.push(index);
    }
    return null;
  };
  const source = Readable.from(counted());
  const gunzip = createGunzip();
  source.on("error", (error) => gunzip.destroy(error));
  try {
    source.pipe(gunzip);
    for await (const chunk of gunzip as AsyncIterable<Buffer>) {
      inflated += chunk.length;
      if (inflated > MAX_INFLATED_SHARD) {
        return reject(kind, "inflate");
      }
      let start = 0;
      for (let i = chunk.indexOf(0x0a); i !== -1; i = chunk.indexOf(0x0a, start)) {
        const line = pending.length > 0 ? Buffer.concat([pending, chunk.subarray(start, i)]) : chunk.subarray(start, i);
        pending = Buffer.alloc(0);
        start = i + 1;
        const bad = onLine(line);
        if (bad !== null) {
          return bad;
        }
      }
      if (start < chunk.length) {
        pending = Buffer.concat([pending, chunk.subarray(start)]);
        stats.peakPendingBytes = Math.max(stats.peakPendingBytes, pending.length);
        if (pending.length > BOUNDS.line) {
          return reject(kind, "line_bytes");
        }
      }
    }
  } catch {
    return reject(kind, tooBig ? "size" : "inflate");
  } finally {
    source.destroy();
    gunzip.destroy();
    if (input.chunks instanceof Readable) input.chunks.destroy();
  }
  if (tooBig || compressed !== input.expect.bytes) return reject(kind, "size");
  if (hash.digest("hex") !== input.expect.sha256) return reject(kind, "digest");
  if (pending.length > 0) return reject(kind, "file_ascii");
  if (!header) return reject(kind, "header");
  return { ok: true, lines: kept, at };
}

async function streamSnapshot(
  read: (shard: string) => Promise<AsyncIterable<Uint8Array> | null>,
  manifest: Manifest,
  expect: (shard: string) => { sha256: string; bytes: number },
  keep: ReadonlySet<string>,
  root: RootState,
  budget: Budget,
): Promise<{ ok: true; view: View } | Rejected> {
  const view: View = new Map();
  for (const s of manifest.shards) {
    const chunks = await read(s.name);
    if (chunks === null) return reject("shard", "empty");
    const r = await streamShard({
      chunks,
      expect: expect(s.name),
      header: { name: s.name, serial: manifest.serial },
      keep,
      root,
      budget,
    });
    if (!r.ok) return r;
    const file_sha256 = expect(s.name).sha256;
    for (const [i, l] of r.lines.entries()) {
      view.set(recordKey(l), {
        identity: l.identity,
        advisory: l.advisory,
        cite: { file_sha256, index: r.at[i] as number },
      });
    }
  }
  return { ok: true, view };
}

/** Applies one file's lines (for inventory identities only) to the view through the guard; returns the guard result. */
function applyFile(
  view: View,
  lines: readonly RecordLine[],
  state: GuardState,
  opts: { kind: "delta" | "catchup"; label: string; keep: ReadonlySet<string>; sha256: string },
): GuardResult {
  const place = new Map<string, number>();
  for (const [i, l] of lines.entries()) place.set(recordKey(l), i);
  const mine = lines.filter((l) => opts.keep.has(l.identity));
  const r = guard(
    state,
    changesOf(mine, (k) => view.get(k)?.advisory),
    {
      kind: opts.kind,
      label: opts.label,
      estateIdentities: opts.keep.size,
      inEstate: (id) => opts.keep.has(id),
    },
  );
  for (const c of r.apply) {
    if (c.next === null) continue;
    view.set(c.key, {
      identity: c.identity,
      advisory: c.next,
      cite: { file_sha256: opts.sha256, index: place.get(c.key) ?? 0 },
    });
  }
  return r;
}

/** A digest of a view in key order: the same files and inventory give the same digest. */
export function viewDigest(view: View): string {
  const h = createHash("sha256");
  for (const key of [...view.keys()].sort((a, b) => (byteLess(a, b) ? -1 : byteLess(b, a) ? 1 : 0))) {
    h.update(JSON.stringify(view.get(key)));
    h.update("\n");
  }
  return h.digest("hex");
}

class Refused extends Error {
  constructor(readonly r: Rejected) {
    super(`${r.kind}:${r.check}`);
  }
}
/** An earlier snapshot, or a part of it, that the bucket does not hold. */
class Missing extends Refused {}
/** A catch-up that is not the one the verified head of this seq names. */
class CatchupMismatch extends Refused {
  constructor(
    r: Rejected,
    readonly seq: number,
  ) {
    super(r);
  }
}
const must = <T>(r: ({ ok: true } & T) | Rejected): T => {
  if (!r.ok) throw new Refused(r);
  return r;
};

/** What the last run stood on, persisted between runs: the newest delegation it held and its watermark. */
export type HeldKnowledge = {
  delegation: VerifiedDelegation | null;
  snapshotSerial: number;
  feedSeq: number;
  sealed?: { feed_seq: number; head_sha256?: string };
};

const SNAPSHOT_HOLD = /^snapshot \d{1,16} from (\d{1,16}) ([a-f0-9]{64}|baseline)$/;

/** Builds the run's knowledge. `inventory` is every identity row of the run's inventory (repeats allowed). */
export async function loadKnowledge(input: {
  objects: AdvisoryObjects;
  baseline: Baseline | null;
  baselineFiles: ReleaseFiles | null;
  root: RootState;
  inventory: Iterable<string>;
  now: Date;
  guard: GuardState;
  chain: ChainState | null;
  held: HeldKnowledge | null;
  budgetBytes?: number;
}): Promise<Knowledge> {
  const keep = new Set<string>();
  for (const id of input.inventory) keep.add(id);
  const stats: StoreStats = { keptBytes: 0, keptRecords: 0, peakPendingBytes: 0, linesRead: 0 };
  const budget: Budget = { limit: input.budgetBytes ?? MAX_VIEW_BYTES, stats };
  const fromBaseline = async (fallback: Knowledge["fallback"]): Promise<Knowledge> => {
    stats.keptBytes = 0;
    stats.keptRecords = 0;
    const b = input.baseline;
    const empty = {
      view: new Map() as View,
      guard: input.guard,
      chain: input.chain,
      notices: [] as Knowledge["notices"],
      fallback,
      stats,
    };
    // The newest delegation held survives a fallback, so the next run cannot be handed an older one.
    const keptDelegation = (d: VerifiedDelegation | null) => {
      const h = input.held?.delegation ?? null;
      return d === null ? h : h === null ? d : newestDelegation(h, d).delegation;
    };
    if (b === null || input.baselineFiles === null) {
      return { ...empty, watermark: null, delegation: keptDelegation(null) };
    }
    const files = input.baselineFiles;
    const r = await streamSnapshot(
      (s) => files.stream(baselineShardName(s)),
      b.manifest,
      (s) => b.shards.get(s) as { sha256: string; bytes: number },
      keep,
      input.root,
      budget,
    );
    if (!r.ok) return { ...empty, watermark: null, delegation: keptDelegation(b.delegation), fallback: fallback ?? r };
    return {
      ...empty,
      view: r.view,
      delegation: keptDelegation(b.delegation),
      watermark: {
        feed_seq: b.manifest.anchor_seq,
        head_sha256: b.manifest.anchor_sha256,
        delegation_serial: b.delegation?.serial ?? null,
        issued: b.manifest.issued,
        baseline_release: b.release,
        source: "baseline",
        age_ms: baselineAgeMs(b, input.now),
      },
    };
  };

  try {
    return await fromFeed();
  } catch (e) {
    let refusal: unknown = e;
    if (e instanceof CatchupMismatch) {
      // A fetch replaces the catch-up first and the head last, so a read between the two meets the new catch-up under
      // the old head. One read of the head decides: it verifies at a later seq and is the head used, or the mismatch
      // stands, whatever went wrong with that read or that head.
      await new Promise((done) => setTimeout(done, PUBLISH_SETTLE_MS));
      Object.assign(stats, { keptBytes: 0, keptRecords: 0, peakPendingBytes: 0, linesRead: 0 } satisfies StoreStats);
      const retry = { mismatch: e, later: false };
      try {
        const head = await input.objects.bytes(OBJECTS.head, BOUNDS.head);
        if (head !== null) return await fromFeed(Object.assign(retry, { head }));
      } catch (again) {
        if (retry.later) refusal = again;
      }
    }
    if (refusal instanceof Refused) return fromBaseline({ kind: refusal.r.kind, check: refusal.r.check });
    throw refusal;
  }

  /**
   * One pass over the bucket. A second pass brings the head it read, which must verify past the first pass's seq:
   * `later` says it did, and only from there on does the second pass's own outcome count.
   */
  async function fromFeed(retry?: { head: Uint8Array; mismatch: CatchupMismatch; later: boolean }): Promise<Knowledge> {
    const o = input.objects;
    const dBytes = await o.bytes(OBJECTS.delegation, BOUNDS.delegation);
    const hBytes = retry === undefined ? await o.bytes(OBJECTS.head, BOUNDS.head) : retry.head;
    if (dBytes === null || hBytes === null) throw new Refused(reject(dBytes === null ? "delegation" : "head", "empty"));
    const fetched = must(verifyDelegation(dBytes, input.root, input.now)).delegation;
    // The newest of the baseline's, the last run's and the fetched delegation: an older one never comes back.
    const prior = [
      input.baseline?.delegation ?? null,
      input.held?.delegation ?? null,
    ].reduce<VerifiedDelegation | null>((a, b) => (b === null ? a : newestDelegation(a, b).delegation), null);
    const delegation = newestDelegation(prior, fetched).delegation;
    const b = input.baseline;
    const baseChain = b === null ? null : baselineChain(b.manifest, Date.parse(b.manifest.issued));
    const removed = leftDelegation(input.held?.delegation ?? prior, delegation);
    for (const kid of input.root.distrusted) removed.add(kid);
    for (const kid of input.root.current.distrust.keys()) removed.add(kid);
    const revoked = input.chain?.last.signers.some((kid) => removed.has(kid)) === true;
    let chain = input.chain ?? baseChain;
    if (revoked && chain) chain = baseChain ? onDistrust(chain, removed, baseChain) : null;

    // Determine eligibility after removing the old anchor. A revoked fork may be ahead of the reset.
    const reset = delegation.reset;
    let resetHead: VerifiedHead | undefined;
    if (reset && (chain ? resetAhead(chain, delegation) : delegation.serial > (input.chain?.resetSerial ?? 0))) {
      const rb = await o.bytes(OBJECTS.resetHead(delegation.serial), BOUNDS.head);
      const rv = rb === null ? null : verifyHead(rb, { root: input.root, delegation, now: input.now });
      if (rv?.ok && rv.verified.head.seq === reset.seq && rv.verified.sha256 === reset.head_sha256)
        resetHead = rv.verified;
      if (revoked && !resetHead) throw new Refused(reject("head", "digest"));
    }
    let resetApplied = false;
    if (chain) {
      const applied = onDelegation(chain, delegation, baseChain ?? chain, {
        now: input.now,
        removed,
        ...(resetHead === undefined ? {} : { resetHead }),
      });
      if (applied.refused) throw new Refused(reject("head", applied.refused));
      chain = applied.state;
      resetApplied = applied.outcome === "reset";
    } else if (resetHead) {
      if (input.chain?.lastIssued && Date.parse(resetHead.head.issued) < Date.parse(input.chain.lastIssued))
        throw new Refused(reject("head", "issued_regressed"));
      chain = resetChain(resetHead, delegation.serial, input.now);
      resetApplied = true;
    }
    // Heads and manifests already accepted stay in use (stale) after the delegation lapses; nothing new does.
    const accepted = new Set<string>(chain === null ? [] : [chain.last.sha256]);
    const ctx = { root: input.root, delegation, now: input.now, accepted };
    const head: VerifiedHead = must(verifyHead(hBytes, ctx)).verified;
    const h = head.head;
    if (retry !== undefined) {
      if (h.seq <= retry.mismatch.seq) throw retry.mismatch;
      retry.later = true;
    }
    // Only a head inside its lifetime spends a reset on an existing chain, whether the reset moves the chain or finds it
    // already there or past. An expired one is refused, and the chain, the held changes and the unspent reset all stay
    // for a current head. The head already held stays in use past its expiry, with the reset unspent: it brings no
    // snapshot to compare, so it releases nothing.
    const before = input.chain;
    if (head.stale && before !== null && chain !== null && chain.resetSerial > before.resetSerial) {
      if (revoked || resetApplied || head.sha256 !== before.last.sha256)
        throw new Refused(reject("head", "chain_broken"));
      chain = before;
    }
    // The baseline wins when the bucket holds nothing newer than it.
    if (b !== null && h.seq <= b.manifest.anchor_seq) throw new Refused(reject("head", "seq_not_increasing"));
    // Only the discarded chain's own floors can move, and only for a head inside its lifetime: under an expired one the
    // floors and the held changes stay. An independent sealed watermark still binds the run.
    const held = input.held;
    const sealed = held?.sealed;
    const sealedOnChain =
      sealed !== undefined &&
      input.chain !== null &&
      sealed.feed_seq === input.chain.last.seq &&
      sealed.head_sha256 === input.chain.last.sha256;
    const replacing =
      (revoked || resetApplied) &&
      !head.stale &&
      input.chain !== null &&
      held?.feedSeq === input.chain.last.seq &&
      (!sealed || sealedOnChain || h.seq >= sealed.feed_seq);
    if (!replacing && held && h.seq < held.feedSeq) throw new Refused(reject("head", "seq_not_increasing"));
    if (!chain && input.chain?.lastIssued && Date.parse(h.issued) < Date.parse(input.chain.lastIssued))
      throw new Refused(reject("head", "issued_regressed"));
    const floor = Math.max(replacing ? 0 : (held?.snapshotSerial ?? 0), b?.manifest.serial ?? 0);
    if (h.snapshot.serial < floor) throw new Refused(reject("manifest", "snapshot_serial"));
    if (accepted.has(head.sha256)) accepted.add(h.snapshot.manifest_sha256);
    const mBytes = await o.bytes(OBJECTS.manifest(h.snapshot.serial), BOUNDS.manifest);
    if (mBytes === null) throw new Refused(reject("manifest", "empty"));
    const manifest = must(verifyManifest(mBytes, ctx)).verified;
    if (!headNamesManifest(h, manifest)) throw new Refused(reject("manifest", "manifest_mismatch"));
    if (chain !== null) {
      const step = advance(chain, head, { now: input.now, manifest });
      if (!step.ok) throw new Refused(step);
      chain = step.state;
    } else {
      // An install's first head, with no baseline to chain from: the chain starts here, anchored at the head's own
      // signed issue time (never later than now) as in the fetch function.
      const last = {
        seq: h.seq,
        sha256: head.sha256,
        at: Math.min(input.now.getTime(), Date.parse(h.issued)),
        signers: head.signers,
        from: "head" as const,
      };
      chain = {
        last,
        snapshotSerial: manifest.manifest.serial,
        resetSerial: input.chain?.resetSerial ?? 0,
        lastIssued: h.issued,
      };
    }
    const m = manifest.manifest;
    if (m.serial < floor) throw new Refused(reject("manifest", "snapshot_serial"));
    const lineOf = (s: string) => m.shards.find((x) => x.name === s) as { sha256: string; bytes: number };
    const view = must(
      await streamSnapshot((s) => o.stream(OBJECTS.shard(m.serial, s)), m, lineOf, keep, input.root, budget),
    ).view;

    // Ordinary rotation still compares the two snapshots. A discarded fork cannot supply the comparison.
    const discard =
      replacing &&
      (h.seq < held.feedSeq ||
        m.serial < held.snapshotSerial ||
        input.chain?.last.signers.some(
          (kid) => input.root.distrusted.has(kid) || input.root.current.distrust.has(kid),
        ));
    let state = discard ? emptyGuard() : input.guard;
    const notices: Knowledge["notices"] = [];
    const priorSerial = discard ? 0 : (held?.snapshotSerial ?? 0);
    const compared = priorSerial > 0 && priorSerial < m.serial;
    const previous = compared ? await unexpiredView(priorSerial, head, ctx) : null;
    const expired = new Set<number>();
    if (compared && previous === null) {
      // The snapshot to compare with has expired. The new one, verified above, is the base; what the deltas since then
      // held is settled by it, and only a hold whose own source still reads goes on.
      expired.add(priorSerial);
      state = { held: new Map([...state.held].filter(([, h]) => h.since.startsWith("snapshot "))) };
    }
    const restored = await restoreHolds(previous?.view ?? view, state, head, ctx);
    state = restored.state;
    for (const serial of restored.expired) expired.add(serial);
    if (expired.size > 0) {
      const expired_snapshots = [...expired].sort((a, b) => a - b);
      notices.push({ code: "ADVISORIES_DIFF_HELD", held: 0, volume: false, exploited: 0, expired_snapshots });
    }
    if (previous) {
      // The bounded label pins the snapshot that still supplies the record, including its original citation.
      const label = `snapshot ${m.serial} from ${priorSerial} ${previous.digest}`;
      const r = guard(state, snapshotChanges([...view.values()], previous.view), {
        kind: "snapshot",
        label,
        estateIdentities: keep.size,
        inEstate: (id) => keep.has(id),
      });
      // Only a head inside its lifetime releases a held change, whether or not a reset came with it. Under an expired one
      // the chain, the held changes and an unspent reset all stay for a current head.
      if (head.stale && r.released.length > 0) throw new Refused(reject("head", "chain_broken"));
      state = r.state;
      if (r.notice !== null) notices.push(r.notice);
      for (const change of r.held) {
        const prev = previous.view.get(change.key);
        if (!prev) throw new Refused(reject("manifest", "manifest_mismatch"));
        if (!SNAPSHOT_HOLD.test(change.since)) change.since = label;
        view.set(change.key, prev);
      }
    }

    // The changes since the snapshot: the deltas when they cover anchor+1..seq, else the catch-up, then the deltas past
    // it.
    const anchor = m.anchor_seq;
    const files = await changeFiles(h, anchor, m.serial);
    for (const f of files) {
      must(curatedLinesOk(f.kind, f.lines, input.root));
      const r = applyFile(view, f.lines, state, { kind: f.kind, label: f.label, keep, sha256: f.sha256 });
      state = r.state;
      if (r.notice !== null) notices.push(r.notice);
    }
    return {
      view,
      guard: state,
      delegation,
      chain,
      notices,
      fallback: null,
      stats,
      watermark: {
        feed_seq: h.seq,
        head_sha256: head.sha256,
        delegation_serial: delegation.serial,
        issued: h.issued,
        baseline_release: input.baseline?.release ?? null,
        source: "feed",
        age_ms: Math.max(0, input.now.getTime() - Date.parse(h.issued)),
      },
    };
  }

  async function restoreHolds(
    view: View,
    state: GuardState,
    head: VerifiedHead,
    ctx: Parameters<typeof verifyManifest>[1],
  ): Promise<{ state: GuardState; expired: ReadonlySet<number> }> {
    const expired = new Set<number>();
    const sources = new Map<string, Set<string>>();
    for (const change of state.held.values()) {
      if (!keep.has(change.identity) || !change.since.startsWith("snapshot ")) continue;
      const keys = sources.get(change.since) ?? new Set<string>();
      keys.add(change.key);
      sources.set(change.since, keys);
    }
    if (!sources.size) return { state, expired };
    const held = new Map(state.held);
    for (const [label, keys] of sources) {
      const match = SNAPSHOT_HOLD.exec(label);
      // Earlier runs named only the snapshot that introduced the hold. Require the preceding
      // signed snapshot to contain the record and pin it on this read.
      const legacy = /^snapshot (\d{1,16})$/.exec(label);
      const serial = match ? Number(match[1]) : Number(legacy?.[1]) - 1;
      if (!Number.isSafeInteger(serial) || serial < 1) throw new Refused(reject("manifest", "manifest_mismatch"));
      const source = await unexpiredView(serial, head, ctx, match?.[2]);
      if (source === null) {
        // The record the hold kept in use has expired with its snapshot: the snapshot in use decides it.
        for (const key of keys) held.delete(key);
        expired.add(serial);
        continue;
      }
      for (const key of keys) {
        const record = source.view.get(key);
        const change = held.get(key);
        if (!record || !change) throw new Refused(reject("manifest", "manifest_mismatch"));
        if (legacy) held.set(key, { ...change, since: `${label} from ${serial} ${source.digest}` });
        view.set(key, record);
      }
    }
    return { state: { held }, expired };
  }

  /**
   * An earlier snapshot's view, or null once the bucket's lifecycle has expired it. Missing any sooner is a refusal, and
   * so is missing it under a head past its own expiry: going on without the comparison takes a current head.
   */
  async function unexpiredView(
    serial: number,
    head: VerifiedHead,
    ctx: Parameters<typeof verifyManifest>[1],
    pin?: string,
  ) {
    try {
      return await previousView(serial, ctx, pin);
    } catch (e) {
      const chain = input.chain;
      if (!(e instanceof Missing) || head.stale || chain === null) throw e;
      const heldFrom = chain.lastIssued === null ? chain.last.at : Date.parse(chain.lastIssued);
      if (input.now.getTime() - heldFrom < SNAPSHOT_EXPIRED_MS) throw e;
      return null;
    }
  }

  async function previousView(serial: number, ctx: Parameters<typeof verifyManifest>[1], pin?: string) {
    const b = input.baseline;
    const priorBudget = {
      limit: budget.limit,
      stats: { keptBytes: 0, keptRecords: 0, peakPendingBytes: 0, linesRead: 0 },
    };
    if (b && input.baselineFiles && serial === b.manifest.serial && (!pin || pin === "baseline")) {
      const files = input.baselineFiles;
      const { view } = must(
        await streamSnapshot(
          (s) => files.stream(baselineShardName(s)),
          b.manifest,
          (s) => b.shards.get(s) as { sha256: string; bytes: number },
          keep,
          input.root,
          priorBudget,
        ),
      );
      return { view, digest: "baseline" };
    }
    const bytes = await input.objects.bytes(OBJECTS.manifest(serial), BOUNDS.manifest);
    if (bytes === null) throw new Missing(reject("manifest", "empty"));
    // A pinned comparison must still meet the root's quorum, retirement bounds and distrust checks.
    let result = verifyManifest(
      bytes,
      pin
        ? {
            ...ctx,
            delegation: { ...ctx.delegation, active: new Set(input.root.current.feed.map((k) => k.kid)) },
            accepted: new Set([pin]),
          }
        : ctx,
    );
    const held = input.held;
    const prior = held?.delegation;
    if (!result.ok && !pin && held?.snapshotSerial === serial && prior && prior.serial < ctx.delegation.serial) {
      // A rotation can leave the previous snapshot signed only by the old pair. Check that exact
      // serial against its original authority at expiry, never a new snapshot or a new head.
      const now = new Date(Math.min(ctx.now.getTime(), Date.parse(prior.notAfter)));
      result = verifyManifest(bytes, { root: ctx.root, delegation: prior, now });
    }
    const { verified } = must(result);
    const pm = verified.manifest;
    if (pm.serial !== serial || (held && pm.anchor_seq > held.feedSeq) || (pin && verified.sha256 !== pin))
      throw new Refused(reject("manifest", "manifest_mismatch"));
    const streamed = await streamSnapshot(
      (s) => input.objects.stream(OBJECTS.shard(serial, s)),
      pm,
      (s) => pm.shards.find((x) => x.name === s) as { sha256: string; bytes: number },
      keep,
      input.root,
      priorBudget,
    );
    // The lifecycle removes a snapshot's objects one by one, so a shard can be gone before the manifest.
    if (!streamed.ok && streamed.check === "empty") throw new Missing(streamed);
    return { view: must(streamed).view, digest: verified.sha256 };
  }

  async function changeFiles(
    h: VerifiedHead["head"],
    anchor: number,
    serial: number,
  ): Promise<{ kind: "delta" | "catchup"; label: string; lines: RecordLine[]; sha256: string }[]> {
    const deltas = async (from: number) => {
      const out: { kind: "delta"; label: string; lines: RecordLine[]; sha256: string }[] = [];
      for (let seq = from; seq <= h.seq; seq++) {
        const line = h.deltas.find((d) => d.seq === seq);
        if (line === undefined) return null;
        const bytes = await input.objects.bytes(OBJECTS.delta(seq), BOUNDS.delta);
        if (bytes === null || !fileMatches("delta", bytes, line).ok) return null;
        const p = parseDelta(bytes);
        if (!p.ok || !DeltaHeader.safeParse(p.header).success || p.header.seq !== seq) return null;
        out.push({ kind: "delta", label: `delta ${seq}`, lines: p.lines, sha256: line.sha256 });
      }
      return out;
    };
    if (h.seq === anchor) return [];
    const direct = await deltas(anchor + 1);
    if (direct !== null) return direct;
    const c = h.catchup;
    const bytes = await input.objects.bytes(OBJECTS.catchup, BOUNDS.catchup);
    if (bytes === null) throw new Refused(reject("catchup", "empty"));
    const matches = fileMatches("catchup", bytes, c);
    if (!matches.ok) throw new CatchupMismatch(matches, h.seq);
    const p = must(parseCatchup(bytes));
    if (!CatchupHeader.safeParse(p.header).success || p.header.snapshot_serial !== serial) {
      throw new Refused(reject("catchup", "header"));
    }
    if (p.header.through_seq !== c.through_seq || c.through_seq < anchor)
      throw new Refused(reject("catchup", "header"));
    const rest = c.through_seq === h.seq ? [] : await deltas(c.through_seq + 1);
    if (rest === null) throw new Refused(reject("delta", "delta_gap"));
    return [{ kind: "catchup", label: `catch-up ${c.through_seq}`, lines: p.lines, sha256: c.sha256 }, ...rest];
  }
}
