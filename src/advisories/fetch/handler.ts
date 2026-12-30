import { createHash } from "node:crypto";
import { AwsError, type Transport, TransportError } from "../../awslite/http.js";
import { type Environment, EnvironmentError, lambdaCredentialSource, lambdaRegion } from "../../awslite/lambda.js";
import { RELEASE_ORIGIN } from "../../awslite/publication-origin.js";
import { s3Client } from "../../awslite/s3.js";
import { verifyStocked } from "../../gate/release-load.js";
import { ADVISORIES_FETCH_MODES, type AdvisoriesFetchMode } from "../../model/config.js";
import { builtInRootBytes } from "../../release/builtin-root.js";
import type { RootState } from "../../release/root.js";
import { parseStock, stockKey } from "../../release/stock.js";
import { readStoredVersion } from "../../state/stored-version.js";
import { advance, type ChainState, onDelegation, resetAhead } from "../chain.js";
import { leftDelegation, newestDelegation, type VerifiedDelegation, verifyDelegation } from "../delegation.js";
import { BOUNDS, type FileKind, parseHead, type RejectCheck } from "../format.js";
import type { FeedSourceName, FetchError, FetchRejection, FetchStatus, HeldHead } from "../stale.js";
import { OBJECTS } from "../store.js";
import {
  fileMatches,
  headNamesManifest,
  type VerifiedHead,
  type VerifiedManifest,
  verifyHead,
  verifyManifest,
} from "../verify.js";
import { type GetResult, type RunGetter, runGetter } from "./http.js";
import { MIRROR_PREFIX, MIRRORED_BASELINE_FILES, MIRRORED_RELEASE_FILES, mirrorStocked } from "./mirror.js";

// The scanner verifies the stored advisory records before using them.
export const ADVISORY_FEED_BASE = new URL("/feed/", RELEASE_ORIGIN).href;
export const MAX_DELAY_MS = 300_000;
export const STATUS_KEY = "status/fetch";
export const CHAIN_KEY = "state/chain";
const STATE_MAX = 64 * 1024;

export interface FeedSource {
  name: FeedSourceName;
  /** The base every fixed path is appended to, ending in "/". */
  base: string;
}

/** The verified profile selects the feed host. Nothing in a customer account reaches any other host for the feed. */
export function feedSources(): FeedSource[] {
  return [{ name: "r2", base: ADVISORY_FEED_BASE }];
}

export const FEED_PATHS = {
  delegation: "delegation",
  head: "head",
  /** Head <seq> as the feed published it, written once: what a delegation reset names. */
  headAt: (seq: number) => `head/${seq}`,
  content: (sha256: string) => `sha256/${sha256}`,
} as const;

export interface AdvisoriesBucket {
  get(key: string, maxBytes: number): Promise<Uint8Array | null>;
  /** Write-once: a content-addressed key that already holds an object is left as it is. */
  putOnce(key: string, bytes: Uint8Array): Promise<void>;
  /** A key that is replaced: the head, the delegation, the catch-up, status and state. */
  replace(key: string, bytes: Uint8Array): Promise<void>;
}

export interface FetchDeps {
  now(): Date;
  random(): number;
  sleep(ms: number): Promise<void>;
  /** One getter per run: a fresh connection pool that is closed when the run ends. */
  getter(): RunGetter;
  bucket: AdvisoriesBucket;
  /** The verified root chain of the release this install runs; null when it cannot be verified. */
  roots(): Promise<RootState | null>;
  sources: readonly FeedSource[];
  mode: AdvisoriesFetchMode;
}

export interface FetchSignal {
  code: "ADVISORIES_REJECTED" | "ADVISORIES_SPLIT_VIEW" | "ADVISORIES_FEED_KEY_DISTRUSTED";
  source?: FeedSourceName;
  kind?: FileKind;
  check?: RejectCheck;
  keys?: number;
}

export interface FetchOutcome {
  outcome: "written" | "unchanged" | "failed";
  seq: number | null;
  written: number;
  signals: FetchSignal[];
  status: FetchStatus;
}

interface Persisted {
  v: 1;
  chain: ChainState | null;
}

type Read =
  | { source: FeedSourceName; bytes: Uint8Array }
  | { source: FeedSourceName; error: FetchError; status?: number };

class Refusal extends Error {
  constructor(readonly signal: FetchSignal) {
    super(signal.check ?? signal.code);
  }
}

const json = (v: unknown) => new TextEncoder().encode(`${JSON.stringify(v)}\n`);

async function readJson<T>(bucket: AdvisoriesBucket, key: string): Promise<T | null> {
  const b = await bucket.get(key, STATE_MAX);
  if (b === null) return null;
  try {
    return JSON.parse(new TextDecoder().decode(b)) as T;
  } catch {
    return null;
  }
}

/**
 * A feed file the bucket holds, to compare with the one a verified file names. One past its bound is not that file: it
 * reads as no bytes, which no check accepts, so it is replaced. Any other failed read is thrown.
 */
async function storedFile(bucket: AdvisoriesBucket, key: string, maxBytes: number): Promise<Uint8Array | null> {
  try {
    return await bucket.get(key, maxBytes);
  } catch (e) {
    if (e instanceof TransportError && e.failure === "too_large") return new Uint8Array();
    throw e;
  }
}

/**
 * The head the bucket holds, as the status names it: read back, so it is the head the install stands on after the run.
 * Its expiry is judged by the clock once it is read, not when the run began: a head can expire while a run goes on.
 */
async function heldHead(bucket: AdvisoriesBucket, now: () => Date): Promise<HeldHead | null> {
  let bytes: Uint8Array | null;
  try {
    bytes = await bucket.get(OBJECTS.head, BOUNDS.head);
  } catch {
    return null;
  }
  const at = now();
  if (bytes === null) return null;
  const p = parseHead(bytes);
  if (!p.ok) return null;
  const { seq, issued, expires } = p.file.body;
  return { seq, issued, expired_since: at.getTime() > Date.parse(expires) ? new Date(expires).toISOString() : null };
}

/** Whether the feed showed this install another file than the one it already accepted in the same place. */
const splitView = (s: FetchSignal) => s.kind !== undefined && s.check === "split_view";

/**
 * The refusal a run names: a split view when there was one, else its last ADVISORIES_REJECTED signal that names a
 * check, dated from the first refusal of the row.
 */
export function rejectionOf(
  signals: readonly FetchSignal[],
  prior: FetchRejection | null,
  at: Date,
): FetchRejection | null {
  const refusals = signals.filter(
    (s) => s.code === "ADVISORIES_REJECTED" && s.kind !== undefined && s.check !== undefined,
  );
  // "Nothing left to try" follows the refusal that caused it: that one is named.
  const last = signals.find(splitView) ?? refusals.filter((s) => s.check !== "empty").at(-1) ?? refusals.at(-1);
  if (last?.kind === undefined || last.check === undefined) return null;
  // Refused since the first refusal in the row, whichever check refused since.
  return { kind: last.kind, check: last.check, since: prior?.since ?? at.toISOString() };
}

export async function runFetch(deps: FetchDeps, input: { now?: boolean } = {}): Promise<FetchOutcome> {
  if (input.now !== true) await deps.sleep(Math.floor(deps.random() * (MAX_DELAY_MS + 1)));
  const at = deps.now();
  const prior = await readJson<FetchStatus>(deps.bucket, STATUS_KEY);
  const signals: FetchSignal[] = [];
  const failed: FetchStatus["failed"] = [];
  let written = 0;
  // Whether the feed served the delegation held, or a newer one, and it verified.
  let delegationAgrees = false;

  const finish = async (outcome: FetchOutcome["outcome"], seq: number | null, error: FetchError | null) => {
    const fetched = outcome === "written" || outcome === "unchanged";
    const head = await heldHead(deps.bucket, () => deps.now());
    // A head past its expiry is out-of-date knowledge: holding it is not a successful fetch, whatever this run did.
    const ok = fetched && head?.expired_since == null;
    const status: FetchStatus = {
      v: 1,
      mode: deps.mode,
      last_success: ok ? at.toISOString() : (prior?.last_success ?? null),
      failing_since: fetched ? null : (prior?.failing_since ?? at.toISOString()),
      // One failure a source, its first, in source order: a strict reader takes no more entries than there are sources.
      failed: deps.sources.flatMap((s) => failed.find((f) => f.source === s.name) ?? []),
      last_error: fetched ? null : error,
      last_attempt: at.toISOString(),
      head,
    };
    // Written only while a refusal stands: a status with none stays the shape an older strict reader parses. A second
    // delegation for the serial held is refused while the run goes on with the one held, so it is named either way.
    const before = prior?.rejected ?? null;
    const refused = error === "rejected" || signals.some(splitView);
    const named = refused ? rejectionOf(signals, before, at) : null;
    // A run that could not check the feed settles nothing. A split view outlasts every later failure, and one between
    // two delegations also a second head and a fetch that read no delegation: only a successful fetch, the head read
    // back and inside its lifetime, that verified the delegation held, or a newer one, settles it.
    const split = before?.check === "split_view";
    const open = split && before.kind === "delegation" && !(ok && head !== null && delegationAgrees);
    const rejected = open
      ? before
      : fetched || named?.check === "split_view"
        ? named
        : split
          ? before
          : (named ?? before);
    if (rejected !== null) status.rejected = rejected;
    await deps.bucket.replace(STATUS_KEY, json(status));
    return { outcome, seq, written, signals, status };
  };

  const root = await deps.roots();
  if (root === null) {
    signals.push({ code: "ADVISORIES_REJECTED", kind: "delegation", check: "delegation_signatures" });
    return finish("failed", null, "signature");
  }

  const getter = deps.getter();
  try {
    const fetchAll = async (path: string, maxBytes: number): Promise<Read[]> => {
      const out: Read[] = [];
      for (const s of deps.sources) {
        const r: GetResult = await getter.get(`${s.base}${path}`, maxBytes);
        out.push(
          r.ok
            ? { source: s.name, bytes: r.bytes }
            : { source: s.name, error: r.error, ...(r.status === undefined ? {} : { status: r.status }) },
        );
      }
      return out;
    };
    // The copy that matches what a verified file named.
    const content = async (kind: FileKind, want: { sha256: string; bytes: number }): Promise<Uint8Array> => {
      for (const s of deps.sources) {
        const r = await getter.get(`${s.base}${FEED_PATHS.content(want.sha256)}`, want.bytes);
        if (!r.ok) {
          failed.push({ source: s.name, error: r.error, ...(r.status === undefined ? {} : { status: r.status }) });
          continue;
        }
        const m = fileMatches(kind, r.bytes, want);
        if (m.ok) return r.bytes;
        signals.push({ code: "ADVISORIES_REJECTED", source: s.name, kind, check: m.check });
      }
      throw new Refusal({ code: "ADVISORIES_REJECTED", kind, check: "empty" });
    };

    // Puts the file a verified head or manifest names at its key. A key is a seq or a serial, not a hash, so a feed
    // that was reset can reuse one: other bytes already there are replaced, never left for the scanner to refuse.
    const store = async (kind: "shard" | "delta", key: string, want: { sha256: string; bytes: number }) => {
      const stored = await storedFile(deps.bucket, key, BOUNDS[kind]);
      const taken = stored !== null;
      if (taken && fileMatches(kind, stored, want).ok) return;
      const bytes = await content(kind, { sha256: want.sha256, bytes: want.bytes });
      await (taken ? deps.bucket.replace(key, bytes) : deps.bucket.putOnce(key, bytes));
      written += 1;
    };

    // The head a reset names: head/<seq> as published, verified like any head (both feed keys under the delegation, not
    // issued in the future, not past the delegation), at the very seq and digest the reset names.
    const resetHead = async (
      want: { seq: number; head_sha256: string },
      trust: Parameters<typeof verifyHead>[1],
    ): Promise<
      { ok: true; head: VerifiedHead; bytes: Uint8Array } | { ok: false; kind: FileKind; check: RejectCheck }
    > => {
      let refused: { ok: false; kind: FileKind; check: RejectCheck } = { ok: false, kind: "head", check: "empty" };
      for (const r of await fetchAll(FEED_PATHS.headAt(want.seq), BOUNDS.head)) {
        if (!("bytes" in r)) continue;
        const v = verifyHead(r.bytes, trust);
        if (!v.ok) refused = { ok: false, kind: v.kind, check: v.check };
        else if (v.verified.head.seq !== want.seq || v.verified.sha256 !== want.head_sha256)
          refused = { ok: false, kind: "head", check: "digest" };
        else return { ok: true, head: v.verified, bytes: r.bytes };
      }
      return refused;
    };

    const delegations = await fetchAll(FEED_PATHS.delegation, BOUNDS.delegation);
    const heads = await fetchAll(FEED_PATHS.head, BOUNDS.head);
    for (const r of [...delegations, ...heads])
      if ("error" in r)
        failed.push({ source: r.source, error: r.error, ...(r.status === undefined ? {} : { status: r.status }) });

    const persisted = await readJson<Persisted>(deps.bucket, CHAIN_KEY);
    const heldBytes = await deps.bucket.get(OBJECTS.delegation, BOUNDS.delegation);
    const held = heldBytes === null ? null : verifyDelegation(heldBytes, root, at);
    const heldDelegation = held?.ok === true ? held.delegation : null;
    let delegation: VerifiedDelegation | null = heldDelegation;
    let delegationBytes: Uint8Array | null = null;
    for (const r of delegations) {
      if (!("bytes" in r)) continue;
      const v = verifyDelegation(r.bytes, root, at);
      if (!v.ok) {
        signals.push({ code: "ADVISORIES_REJECTED", source: r.source, kind: v.kind, check: v.check });
        continue;
      }
      const n = newestDelegation(delegation, v.delegation);
      if (n.conflict)
        signals.push({ code: "ADVISORIES_SPLIT_VIEW", source: r.source, kind: "delegation", check: "split_view" });
      if (v.delegation.sha256 === n.delegation.sha256) delegationAgrees = true;
      if (n.changed) {
        delegation = n.delegation;
        delegationBytes = r.bytes;
      }
    }
    if (delegation === null)
      return await finish("failed", null, failed.length > 0 ? (failed[0]?.error ?? "rejected") : "rejected");

    // A key that left the delegation, or that the root distrusts, takes the chain it signed with it: the next verified
    // head anchors it again, and the scanner re-checks that head against its release baseline.
    let chain = persisted?.chain ?? null;
    const removed = leftDelegation(heldDelegation, delegation);
    const gone = new Set([...removed, ...root.distrusted]);
    if (chain?.last.signers.some((k) => gone.has(k)) === true) {
      signals.push({
        code: "ADVISORIES_FEED_KEY_DISTRUSTED",
        keys: chain.last.signers.filter((k) => gone.has(k)).length,
      });
      chain = null;
    }

    // A reset the newest delegation carries that this chain has not taken (once per delegation serial). Its head is
    // kept for the scanner whenever this chain applies or spends the reset: a scanner on its release baseline needs it.
    // Ahead of the chain the reset re-anchors on that head; one the chain stands on or past is spent and moves nothing,
    // but stays open until its head is kept. A reset head missing or refused is signalled and moves nothing.
    let reset = false;
    let named: { head: VerifiedHead; bytes: Uint8Array } | null = null;
    let resetBytes: Uint8Array | null = null;
    if (delegation.reset !== null && delegation.serial > (chain?.resetSerial ?? 0)) {
      const r = await resetHead(delegation.reset, { root, delegation, now: at });
      if (r.ok) named = { head: r.head, bytes: r.bytes };
      else signals.push({ code: "ADVISORIES_REJECTED", kind: r.kind, check: r.check });
      if (chain !== null) {
        const applied = onDelegation(chain, delegation, chain, {
          now: at,
          removed: new Set(),
          ...(named === null ? {} : { resetHead: named.head }),
        });
        if (applied.refused !== undefined)
          signals.push({ code: "ADVISORIES_REJECTED", kind: "head", check: applied.refused });
        reset = applied.outcome === "reset";
        const taken = applied.refused === undefined && applied.state.resetSerial === delegation.serial;
        if (taken && named !== null) resetBytes = named.bytes;
        chain = taken && named === null ? { ...applied.state, resetSerial: chain.resetSerial } : applied.state;
      }
    }

    const ctx = { root, delegation, now: at, accepted: new Set<string>(chain === null ? [] : [chain.last.sha256]) };
    const verified: { source: FeedSourceName; head: VerifiedHead; bytes: Uint8Array }[] = [];
    for (const r of heads) {
      if (!("bytes" in r)) continue;
      const v = verifyHead(r.bytes, ctx);
      if (!v.ok) signals.push({ code: "ADVISORIES_REJECTED", source: r.source, kind: v.kind, check: v.check });
      else verified.push({ source: r.source, head: v.verified, bytes: r.bytes });
    }
    const best = [...verified].sort((x, y) => y.head.head.seq - x.head.head.seq)[0];
    if (best === undefined) return await finish("failed", null, failed[0]?.error ?? "rejected");
    const head = best.head;
    const h = head.head;

    // Just reset onto this very head: its content is fetched as on a first fetch, never taken as already held.
    if (!reset && chain !== null && chain.last.sha256 === head.sha256) {
      if (resetBytes !== null) {
        await deps.bucket.putOnce(OBJECTS.resetHead(delegation.serial), resetBytes);
        await deps.bucket.replace(CHAIN_KEY, json({ v: 1, chain } satisfies Persisted));
      }
      if (delegationBytes !== null) await deps.bucket.replace(OBJECTS.delegation, delegationBytes);
      return await finish("unchanged", h.seq, null);
    }

    // The manifest of the snapshot the head names, verified, then the head itself against the chain.
    let found: { bytes: Uint8Array; manifest: VerifiedManifest } | null = null;
    for (const s of deps.sources) {
      const r = await getter.get(`${s.base}${FEED_PATHS.content(h.snapshot.manifest_sha256)}`, BOUNDS.manifest);
      if (!r.ok) {
        failed.push({ source: s.name, error: r.error, ...(r.status === undefined ? {} : { status: r.status }) });
        continue;
      }
      const v = verifyManifest(r.bytes, ctx);
      if (!v.ok) signals.push({ code: "ADVISORIES_REJECTED", source: s.name, kind: v.kind, check: v.check });
      else if (!headNamesManifest(h, v.verified))
        signals.push({ code: "ADVISORIES_REJECTED", source: s.name, kind: "manifest", check: "manifest_mismatch" });
      else {
        found = { bytes: r.bytes, manifest: v.verified };
        break;
      }
    }
    if (found === null) throw new Refusal({ code: "ADVISORIES_REJECTED", kind: "manifest", check: "empty" });
    const mBytes = found.bytes;
    const manifest = { verified: found.manifest };
    let next: ChainState;
    if (chain === null) {
      // An install's first head, anchored at its own signed issue time (never later than now), so a head replayed long
      // after it was signed leaves the bound at the feed's pace since then. A reset the delegation carries that this
      // head already stands on or past is spent once its head is kept, so a later fetch never takes the chain back to
      // it; one still ahead of it stays to be applied by the next fetch.
      const first: ChainState = {
        last: {
          seq: h.seq,
          sha256: head.sha256,
          at: Math.min(at.getTime(), Date.parse(h.issued)),
          signers: head.signers,
          from: "head",
        },
        snapshotSerial: h.snapshot.serial,
        resetSerial: 0,
        lastIssued: h.issued,
      };
      next = first;
      if (named !== null && !resetAhead(first, delegation)) {
        resetBytes = named.bytes;
        next = { ...first, resetSerial: delegation.serial };
      }
    } else {
      const step = advance(chain, head, { now: at, manifest: manifest.verified });
      if (!step.ok) throw new Refusal({ code: "ADVISORIES_REJECTED", kind: step.kind, check: step.check });
      next = step.state;
    }

    // Content first, the head last. A snapshot already held is not fetched again while the chain goes on from it: its
    // manifest must be the one the head names and still verify, signatures included. A chain that starts over (a reset,
    // or no chain kept) takes nothing in the bucket on trust: each shard is read back and checked.
    const serial = h.snapshot.serial;
    const heldManifest = await storedFile(deps.bucket, OBJECTS.manifest(serial), BOUNDS.manifest);
    const kept = heldManifest === null ? null : verifyManifest(heldManifest, ctx);
    const same = kept?.ok === true && headNamesManifest(h, kept.verified);
    if (!same || reset || chain === null)
      for (const s of manifest.verified.manifest.shards) await store("shard", OBJECTS.shard(serial, s.name), s);
    if (!same) {
      if (heldManifest === null) await deps.bucket.putOnce(OBJECTS.manifest(serial), mBytes);
      else await deps.bucket.replace(OBJECTS.manifest(serial), mBytes);
      written += 1;
    }
    const catchup = await content("catchup", { sha256: h.catchup.sha256, bytes: h.catchup.bytes });
    for (const d of h.deltas) await store("delta", OBJECTS.delta(d.seq), d);
    if (resetBytes !== null) await deps.bucket.putOnce(OBJECTS.resetHead(delegation.serial), resetBytes);
    await deps.bucket.replace(OBJECTS.catchup, catchup);
    if (delegationBytes !== null) await deps.bucket.replace(OBJECTS.delegation, delegationBytes);
    else if (heldBytes === null) {
      const fromSource = delegations.find((r): r is { source: FeedSourceName; bytes: Uint8Array } => "bytes" in r);
      if (fromSource !== undefined) await deps.bucket.replace(OBJECTS.delegation, fromSource.bytes);
    }
    await deps.bucket.replace(OBJECTS.head, best.bytes);
    written += 3;
    await deps.bucket.replace(CHAIN_KEY, json({ v: 1, chain: next } satisfies Persisted));
    return await finish("written", h.seq, null);
  } catch (e) {
    if (!(e instanceof Refusal)) throw e;
    signals.push(e.signal);
    return await finish("failed", null, "rejected");
  } finally {
    getter.close();
  }
}

// ---- the Lambda entry ----

const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const SHA = /^[0-9a-f]{64}$/;

export class FetchConfigError extends Error {
  override readonly name = "FetchConfigError";
}

export interface FetchConfig {
  region: string;
  bucket: string;
  releaseBucket: string;
  releaseSha256: string;
  mode: AdvisoriesFetchMode;
}

/** The function's configuration: its own bucket, the release it verifies with, and the mode. */
export function configFromEnvironment(env: Environment): FetchConfig {
  const region = lambdaRegion(env);
  const bucket = env.WARDEN_ADVISORIES_BUCKET ?? "";
  const releaseBucket = env.WARDEN_RELEASE_BUCKET ?? "";
  const releaseSha256 = env.WARDEN_RELEASE_SHA256 ?? "";
  const mode = env.WARDEN_ADVISORIES_FETCH ?? "";
  if (!BUCKET.test(bucket)) throw new FetchConfigError("WARDEN_ADVISORIES_BUCKET is malformed");
  if (!BUCKET.test(releaseBucket)) throw new FetchConfigError("WARDEN_RELEASE_BUCKET is malformed");
  if (releaseSha256 !== "" && !SHA.test(releaseSha256))
    throw new FetchConfigError("WARDEN_RELEASE_SHA256 is malformed");
  if (!(ADVISORIES_FETCH_MODES as readonly string[]).includes(mode))
    throw new FetchConfigError("WARDEN_ADVISORIES_FETCH is not a fetch mode");
  return { region, bucket, releaseBucket, releaseSha256, mode: mode as AdvisoriesFetchMode };
}

const notFound = (e: unknown) => e instanceof AwsError && e.status === 404;

/** The function's own composition. */
export function productionDeps(
  config: FetchConfig,
  env: Environment,
  /** Test seams: the suites pass their own root 1 (src/release/__fixtures__/root-1.ts) with `allowTestRoots`. */
  opts: {
    readonly transport?: Transport;
    readonly allowTestRoots?: boolean;
    readonly builtInRoot?: Uint8Array | null;
  } = {},
): FetchDeps {
  const s3 = s3Client({
    region: config.region,
    credentials: lambdaCredentialSource(env),
    deadlineMs: 60_000,
    ...(opts.transport === undefined ? {} : { transport: opts.transport }),
  });
  const get = async (bucket: string, key: string, maxBytes: number) => {
    try {
      return new Uint8Array((await s3.getObject(bucket, key, { maxBytes: Math.max(1, maxBytes) })).body);
    } catch (e) {
      if (notFound(e)) return null;
      throw e;
    }
  };
  const bucket: AdvisoriesBucket = {
    get: (key, maxBytes) => get(config.bucket, key, maxBytes),
    async putOnce(key, bytes) {
      await s3.putObjectIfAbsent(config.bucket, key, bytes, { contentType: "application/octet-stream" });
    },
    async replace(key, bytes) {
      const first = await s3.putObjectIfAbsent(config.bucket, key, bytes, { contentType: "application/octet-stream" });
      if (first.ok) return;
      const { etag } = await readStoredVersion(
        async () => {
          const attributes = await s3.getObjectAttributes(config.bucket, key);
          if (attributes.etag === null) throw new FetchConfigError(`${key}: no ETag to replace`);
          return { etag: attributes.etag };
        },
        ({ etag }) => etag,
      );
      if (etag === null) throw new FetchConfigError(`${key}: no ETag to replace`);
      const r = await s3.putObjectIfMatch(config.bucket, key, bytes, etag, { contentType: "application/octet-stream" });
      if (!r.ok) throw new FetchConfigError(`${key}: replaced by another writer (${r.reason})`);
    },
  };
  return {
    now: () => new Date(),
    random: Math.random,
    sleep: (ms) => new Promise((done) => setTimeout(done, ms)),
    getter: runGetter,
    bucket,
    async roots() {
      const builtIn = opts.builtInRoot !== undefined ? opts.builtInRoot : builtInRootBytes();
      if (builtIn === null || config.releaseSha256 === "") return null;
      const read = new Map<string, Uint8Array>();
      const v = await verifyStocked(
        {
          get: async (key) => {
            const bytes = await get(config.releaseBucket, key, 64 * 1024 * 1024);
            if (bytes !== null) read.set(key, bytes);
            return bytes;
          },
        },
        config.releaseSha256,
        builtIn,
        opts.allowTestRoots === true,
      );
      if (!v.ok) return null;
      // the release's own software list, by the hash its verified release.txt names, for the scanner's self match.
      for (const name of MIRRORED_RELEASE_FILES) {
        const line = v.release.text.files.find((f) => f.name === name);
        if (line === undefined) continue;
        const key = `sha256/${line.sha256}`;
        const bytes = await get(config.releaseBucket, key, 64 * 1024 * 1024).catch(() => null);
        if (bytes !== null && createHash("sha256").update(bytes).digest("hex") === line.sha256) read.set(key, bytes);
      }
      // the index chain stocked with the release and its signatures, so the scanner can verify a vendor pack's index
      // line from the root built into its own code (run/vendor-pack.ts).
      const stockBytes = read.get(stockKey(config.releaseSha256));
      const stock = stockBytes === undefined ? null : parseStock(stockBytes);
      for (const h of stock === null ? [] : [...stock.indexes.values(), ...stock.sigs["index.txt"]]) {
        const key = `sha256/${h}`;
        const bytes = await get(config.releaseBucket, key, 64 * 1024 * 1024).catch(() => null);
        if (bytes !== null && createHash("sha256").update(bytes).digest("hex") === h) read.set(key, bytes);
      }
      // the scanner verifies the same chain from the same objects, copied where its boundary lets it read.
      await mirrorStocked(bucket, read);
      // then the release's advisory baseline, a file at a time.
      for (const name of MIRRORED_BASELINE_FILES) {
        const line = v.release.text.files.find((f) => f.name === name);
        if (line === undefined) continue;
        const key = `sha256/${line.sha256}`;
        const bytes = await get(config.releaseBucket, key, 64 * 1024 * 1024).catch(() => null);
        if (bytes === null || createHash("sha256").update(bytes).digest("hex") !== line.sha256) continue;
        await bucket.putOnce(`${MIRROR_PREFIX}${key}`, bytes).catch(() => undefined);
      }
      return v.roots;
    },
    sources: feedSources(),
    mode: config.mode,
  };
}

let warm: FetchDeps | null = null;

/** The event is read for one thing only: whether a person asked ("Check now"), which skips the random delay. */
export async function handler(event: unknown): Promise<{ outcome: FetchOutcome["outcome"]; seq: number | null }> {
  if (warm === null) {
    try {
      const env: Environment = process.env;
      warm = productionDeps(configFromEnvironment(env), env);
    } catch (e) {
      if (!(e instanceof FetchConfigError || e instanceof EnvironmentError)) throw e;
      return { outcome: "failed", seq: null };
    }
  }
  const now = (event as { op?: unknown } | null)?.op === "now";
  const r = await runFetch(warm, { now });
  return { outcome: r.outcome, seq: r.seq };
}
