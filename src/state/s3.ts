import {
  GetBucketVersioningCommand,
  GetObjectCommand,
  GetObjectLockConfigurationCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  ListObjectVersionsCommand,
  PutObjectCommand,
  type PutObjectCommandOutput,
  type S3Client,
} from "@aws-sdk/client-s3";
import { z } from "zod";
import { clientUntil } from "../collectors/aws/until.js";
import { parseUnknown } from "../json/parse.js";
import { obs as rootLog } from "../log.js";
import { ACCOUNT_READS_MAX_BYTES, type AccountReads, DashboardAccountReads } from "../model/account-reads.js";
import type { BehavioralAggregates } from "../model/aggregates.js";
import { BehavioralAggregates as BehavioralAggregatesSchema, ExcludedIndex, ExcludedSet } from "../model/aggregates.js";
import { SweepEntry, SweepState } from "../model/blast-sweep.js";
import { BOARD_HELD_MAX, BOARD_MEASURED_MAX, HeldQuiet, MeasuredQuiet } from "../model/board-quiet.js";
import { CaseIndex, CasesCurrent } from "../model/case-index.js";
import { RunCheckpoint } from "../model/checkpoint.js";
import { DecisionHead, DecisionRecord } from "../model/decision.js";
import { EnrolmentHead, EnrolmentRecord } from "../model/enrolment.js";
import { EventRecord } from "../model/event.js";
import { EvidenceRecord } from "../model/evidence.js";
import { Finding } from "../model/finding.js";
import { LlmCacheEntry, PushRecord, PushStatus, RunLedgerRecord, RunObjectsList } from "../model/ledger.js";
import {
  manifestWithReadObservations,
  RunState,
  S3VersionId,
  SchemaVersion,
  SnapshotManifest,
  StateKey,
  type StateScope,
  scopeProfile,
  stateKeyClass,
  stateKeys,
  statePrefix,
} from "../model/manifest.js";
import {
  addIssue,
  type DecisionId,
  type Eid,
  type EnrolmentId,
  InstanceId,
  IsoDateTime,
  NonNegInt,
  PosInt,
  RunId,
  Sha256Hex,
  sha256Hex,
} from "../model/primitives.js";
import { RunProfile } from "../model/profile.js";
import { DashboardReadManagement, READ_MANAGEMENT_MAX_BYTES, type ReadManagement } from "../model/read-management.js";
import { ReceiptObservations } from "../model/receipt.js";
import { ResolvedIndex } from "../model/resolved.js";
import { RuleSummary } from "../model/rule-summary.js";
import { RunContain } from "../model/run-contain.js";
import { RunDeliveryRecord } from "../model/run-delivery.js";
import {
  MeasureRequest,
  PreviewRequest,
  RUN_REQUEST_MAX_BYTES,
  RUN_REQUEST_RECORD_MAX_BYTES,
  RUN_START_MAX_BYTES,
  RunFailure,
  RunRequest,
  RunRequestRecord,
  RunStart,
} from "../model/run-request.js";
import type { ObsLog } from "../obs/log.js";
import { DiedRun } from "../obs/telemetry.js";
import { untrusted } from "../obs/untrusted.js";
import {
  DashboardExtras,
  DashboardHistory,
  DashboardInput,
  DashboardRunSummary,
  StoredDashboard,
} from "../render/dashboard-types.js";
import { canonicalJson, reportHash } from "./chain.js";
import { checksumHex, sha256Of } from "./checksums.js";
import { jsonWriteVersion } from "./conditional-json.js";
import { awsErrorName, isNotFound, isPreconditionFailed, isStateError, OversizedObject, StateError } from "./errors.js";
import { inflate } from "./inflate.js";
import { unreadManifestObservations } from "./manifest-observations.js";
import {
  beforeDeadline,
  type DetailFailure,
  DetailReadError,
  detailDeadline,
  newOutcome,
  optionalWrite,
  readDetails,
  readListingPage,
  resolveOutcome,
  unavailableDetails,
} from "./optional-details.js";
import { cutAtLimit, readBody, readOptions } from "./read-body.js";
import { assertLiveReadable, encodeStored, parseStored, readableGz, readableJson } from "./readable-write.js";
import { type RequestIds, readRequestIds } from "./request-ids.js";
import {
  addRunKey,
  collectRequestPages,
  type ListingFailure,
  listedRuns,
  MEASURE_KEY_RE,
  PREVIEW_KEY_RE,
  type RequestListOptions,
  type RunListing,
  runKeyKind,
  ULID_KEY_RE,
  ulidFloor,
  ulidTimeMs,
} from "./run-listing.js";
import { type OpenWrite, RunWrites } from "./run-writes.js";
import { readStoredMerge, replaceableDetail, storedCondition } from "./stored-merge.js";
import { readStoredVersion } from "./stored-version.js";

export { unreadManifestObservations } from "./manifest-observations.js";
export {
  type ListingFailure,
  listingFailureWords,
  type RequestListOptions,
  type RunListing,
  runKeyKind,
  ulidTimeMs,
} from "./run-listing.js";

// Object formats under s3://<STATE_BUCKET>/wardensec/<install id>/, validated in and out: an invalid object is never
// written and never trusted.

// snapshots/<run_id>.json.gz: the normalised evidence set and the 25 h event window.
export const Snapshot = z.strictObject({
  schema_version: SchemaVersion,
  run_id: RunId,
  instance_id: InstanceId,
  evidence: z.array(EvidenceRecord),
  events: z.array(EventRecord),
});
export type Snapshot = z.infer<typeof Snapshot>;

// The same object as a baseline: evidence only, events shape-checked and not materialised. Parsed a record at a time,
// since the schema library keeps the last input of a nesting schema alive until it parses again.
const SnapshotEnvelope = Snapshot.extend({ evidence: z.array(z.unknown()), events: z.array(z.unknown()) });

// findings/<run_id>.json.gz. report_hash is recomputed on parse: an edited board fails to load.
export const FindingsBoard = z
  .strictObject({
    schema_version: SchemaVersion,
    run_id: RunId,
    instance_id: InstanceId,
    report_hash: Sha256Hex,
    findings: z.array(Finding),
    measured: z.array(MeasuredQuiet).max(BOARD_MEASURED_MAX).optional(),
    held: z.array(HeldQuiet).max(BOARD_HELD_MAX).optional(),
  })
  .check((ctx) => {
    if (ctx.value.report_hash !== reportHash(ctx.value.findings)) {
      addIssue(ctx, ["report_hash"], "report_hash must equal sha256(RFC8785(findings))");
    }
  });
export type FindingsBoard = z.infer<typeof FindingsBoard>;

// runs/<run_id>.post.json, written after the post; "pending" lives only in the ledger, never in a post record.
export const PostRecord = z
  .strictObject({
    run_id: RunId,
    instance_id: InstanceId,
    posted_at: IsoDateTime,
    push_status: PushStatus,
    digest_sha256: Sha256Hex,
    attempts: PosInt,
    payloads: NonNegInt,
    // Optional, so older records parse. An empty `configured` is a console-only install, not a failed push.
    push: PushRecord.optional(),
    notice_published: NonNegInt.optional(),
    notice_held: NonNegInt.optional(),
    notice_subscriptions: z.strictObject({ at: IsoDateTime, confirmed: NonNegInt, pending: NonNegInt }).optional(),
    full_baseline: z.strictObject({ run_id: RunId, started: IsoDateTime }).optional(),
  })
  .check((ctx) => {
    if (ctx.value.push_status === "pending") addIssue(ctx, ["push_status"], "a post record is never pending");
  });
export type PostRecord = z.infer<typeof PostRecord>;

// runs/<run_id>.unrecorded.json: written once by a run whose ledger record failed, for the console to list.
export const UnrecordedRun = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  profile: RunProfile,
  state: RunState,
  at: IsoDateTime,
  failed: z
    .array(z.string().regex(/^[a-z_]{1,24}$/))
    .min(1)
    .max(16),
  codes: z.array(z.string().regex(/^[A-Z_]{1,40}$/)).max(16),
});
export type UnrecordedRun = z.infer<typeof UnrecordedRun>;
const UNRECORDED_MAX_BYTES = 4096;

// console/intent-key.json: the shared HMAC key for intent tokens across replicas. Written once; `key` is 32 random
// bytes in base64, the length IntentSigner refuses below.
export const ConsoleIntentKey = z.strictObject({
  v: z.literal(1),
  created: IsoDateTime,
  key: z.string().regex(/^[A-Za-z0-9+/]{43}=$/),
});
export type ConsoleIntentKey = z.infer<typeof ConsoleIntentKey>;
// Three short fields; anything larger is not one this console wrote.
export const INTENT_KEY_MAX_BYTES = 1024;
// A preview request: the tick gate neither reads nor warns about it. The wizard's reader refuses more too.
const PREVIEW_MAX_BYTES = 1_048_576;

export interface StateLockStatus {
  versioning: string;
  object_lock_enabled: boolean;
  mode: "COMPLIANCE" | "GOVERNANCE" | null;
  retention_days: number | null;
}

export interface StateStoreOptions {
  s3: S3Client;
  bucket: string;
  instance_id: InstanceId;
  // A `log` store keeps its objects under profiles/log/ inside the instance prefix.
  profile?: RunProfile;
  log?: ObsLog;
  // Raw and inflated ceilings: our own bucket, but still an attack surface.
  max_object_bytes?: number;
  max_inflated_bytes?: number;
  // The run's write record: one for every store of the run (run/state-store.ts). Absent: the store's own.
  run_writes?: RunWrites | undefined;
}

const MiB = 1024 * 1024;
const CASES_MAX_BYTES = 4 * MiB;

// Served with the stored type; a page stored as octet-stream downloads.
export const HTML_CONTENT_TYPE = "text/html; charset=utf-8";
// Decision-ledger objects are small by construction; anything larger is not a record.
export const DECISION_HEAD_MAX_BYTES = 4 * 1024;
export const DIED_RECORD_MAX_BYTES = 4 * 1024;
export const DECISION_RECORD_MAX_BYTES = 64 * 1024;
// A run cites at most a few thousand records; a longer list is not one a run wrote.
export const OBJECTS_LIST_MAX_BYTES = 16 * 1024 * 1024;

// `idempotent`: a retry whose first attempt landed; `refused`: other bytes left in place (STATE_OVERWRITE_REFUSED).
export type WriteOnceOutcome = "written" | "idempotent" | "refused";

export interface VersionedPut {
  key: string;
  version_id: S3VersionId | null;
  sha256: Sha256Hex;
}

export interface ListedObject {
  key: string;
  sha256: Sha256Hex;
  bytes: number;
}

type WriteCondition = { ifNoneMatch: true } | { ifMatch: string };

// Told of each settled write-once put; a refused one with the bytes this writer meant, never what it found.
export type WriteOnceSink = (object: ListedObject, outcome: WriteOnceOutcome) => void;

export interface StoredChecksum {
  bytes: number;
  sha256: Sha256Hex | null;
}

// Exactly one version and no delete marker.
export interface ObjectVersionCount {
  versions: number;
  delete_markers: number;
}

export const VERSION_LIST_PAGES = 10_000;

export function objectBytes(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "utf8"));
}

// One instance's prefix; every key is checked against it before any request (State Sid).
// Compatibility binds the projection to the exact bytes read, even if two inputs parse to the same board.
const DashboardExtrasRead = DashboardExtras.extend({
  pack_inputs: z.unknown().optional(),
  known_good_candidates: z.unknown().optional(),
});
const DashboardHistoryRead = DashboardHistory.extend({ runs: z.array(z.unknown()).max(400) });
const SweepForRead = SweepState.extend({ entries: z.array(z.unknown()).max(2_000) });

type DashboardExtrasLookup =
  | { value: z.output<typeof DashboardExtras>; object: string; partial: boolean }
  | { reason: DetailFailure; retry: boolean };

const dashboardHashes = new WeakMap<DashboardInput, Sha256Hex>();
export const dashboardHash = (input: DashboardInput) => dashboardHashes.get(input);
const dashboardSavedExtras = new WeakMap<DashboardInput, string>();
const bindDashboard = (input: DashboardInput, bytes: Uint8Array): Sha256Hex => {
  const digest = sha256Hex(bytes);
  dashboardHashes.set(input, digest);
  return digest;
};

export class StateStore {
  readonly bucket: string;
  readonly instance_id: InstanceId;
  readonly scope: StateScope;
  readonly prefix: string;
  private readonly s3: S3Client;
  private readonly log: ObsLog;
  private readonly maxObjectBytes: number;
  private readonly maxInflatedBytes: number;
  readonly runWrites: RunWrites;

  constructor(options: StateStoreOptions) {
    this.s3 = options.s3;
    this.bucket = options.bucket;
    this.instance_id = options.instance_id;
    this.scope =
      options.profile === undefined || options.profile === "full"
        ? options.instance_id
        : { instance_id: options.instance_id, profile: options.profile };
    this.prefix = statePrefix(this.scope);
    this.log = options.log ?? rootLog.child({ module: "state" });
    this.maxObjectBytes = options.max_object_bytes ?? 64 * MiB;
    this.maxInflatedBytes = options.max_inflated_bytes ?? 512 * MiB;
    this.runWrites = options.run_writes ?? new RunWrites();
  }

  // The same bucket and client under another profile's prefix.
  withProfile(profile: RunProfile, s3 = this.s3): StateStore {
    return new StateStore({
      s3,
      bucket: this.bucket,
      instance_id: this.instance_id,
      profile,
      log: this.log,
      max_object_bytes: this.maxObjectBytes,
      max_inflated_bytes: this.maxInflatedBytes,
      run_writes: this.runWrites,
    });
  }

  // The same store for as long as `signal` stands: past it no request leaves.
  until(signal: AbortSignal): StateStore {
    return this.withProfile(scopeProfile(this.scope), clientUntil(this.s3, signal));
  }

  // Boot check (state.bucket): versioning and Object Lock COMPLIANCE with retention >= `retentionDays`; anything else,
  // an API failure included, is FAILED before any state is read.
  async verifyLock(retentionDays: number): Promise<StateLockStatus> {
    let status: StateLockStatus;
    try {
      const versioning = await this.s3.send(new GetBucketVersioningCommand({ Bucket: this.bucket }));
      const lock = await this.s3.send(new GetObjectLockConfigurationCommand({ Bucket: this.bucket }));
      const rule = lock.ObjectLockConfiguration?.Rule?.DefaultRetention;
      const mode = rule?.Mode === "COMPLIANCE" || rule?.Mode === "GOVERNANCE" ? rule.Mode : null;
      const days = rule?.Days ?? (rule?.Years === undefined ? null : rule.Years * 365);
      status = {
        versioning: versioning.Status ?? "Disabled",
        object_lock_enabled: lock.ObjectLockConfiguration?.ObjectLockEnabled === "Enabled",
        mode,
        retention_days: days,
      };
    } catch (e) {
      throw new StateError("STATE_LOCK_UNVERIFIED", `bucket ${this.bucket}: lock configuration unreadable`, {
        cause: e,
      });
    }
    const failures: string[] = [];
    if (status.versioning !== "Enabled") failures.push(`versioning ${status.versioning}`);
    if (!status.object_lock_enabled) failures.push("object lock disabled");
    if (status.mode !== "COMPLIANCE") failures.push(`retention mode ${status.mode ?? "absent"}`);
    if (status.retention_days === null || status.retention_days < retentionDays) {
      failures.push(`default retention ${status.retention_days ?? "absent"} < ${retentionDays} d`);
    }
    if (failures.length > 0) {
      throw new StateError("STATE_LOCK_UNVERIFIED", `bucket ${this.bucket}: ${failures.join(", ")}`);
    }
    return status;
  }

  assertOwnKey(key: string): void {
    const segments = key.split("/");
    const dotted = segments.some((seg) => seg === "" || seg === "." || seg === "..");
    if (dotted || !key.startsWith(`${this.prefix}/`) || !StateKey.safeParse(key).success) {
      throw new StateError("STATE_KEY_FOREIGN", `key outside ${this.prefix}/`, { key });
    }
  }

  // A key prefix ending in `/` whose path is an own key.
  private assertOwnDir(dir: string): void {
    if (!dir.endsWith("/")) throw new StateError("STATE_KEY_FOREIGN", "a directory ends in /", { key: dir });
    this.assertOwnKey(dir.slice(0, -1));
  }

  // Keys in one directory, in key order, from the later of `sinceMs`'s ULID floor and `startAfter`. `complete` is false
  // at `maxPages`. Keys are never trusted: the caller checks each against its grammar.
  async listKeys(
    dir: string,
    opts: {
      sinceMs?: number;
      maxPages?: number;
      maxKeys?: number;
      startAfter?: string;
      signal?: AbortSignal;
      keepPartial?: true;
    } = {},
  ): Promise<{ keys: string[]; complete: boolean; failedPage?: number; failure?: ListingFailure }> {
    this.assertOwnDir(dir);
    if (opts.startAfter !== undefined && !opts.startAfter.startsWith(dir)) {
      throw new StateError("STATE_KEY_FOREIGN", "startAfter lies outside the directory", { key: opts.startAfter });
    }
    const bounds = [opts.sinceMs === undefined ? null : `${dir}${ulidFloor(opts.sinceMs)}`, opts.startAfter ?? null];
    const after = bounds
      .filter((b): b is string => b !== null)
      .sort()
      .at(-1);
    const keys: string[] = [];
    const maxPages = Math.max(1, opts.maxPages ?? 100);
    let token: string | undefined;
    for (let page = 0; page < maxPages; page += 1) {
      opts.signal?.throwIfAborted();
      const next = () =>
        this.s3.send(
          new ListObjectsV2Command({
            Bucket: this.bucket,
            Prefix: dir,
            ...(opts.maxKeys === undefined ? {} : { MaxKeys: opts.maxKeys }),
            // StartAfter on every page keeps the bound stated.
            ...(after === undefined ? {} : { StartAfter: after }),
            ...(token === undefined ? {} : { ContinuationToken: token }),
          }),
          opts.signal === undefined ? undefined : { abortSignal: opts.signal },
        );
      const read = opts.keepPartial
        ? await readListingPage(next, detailDeadline(), opts.signal)
        : { value: await next() };
      if ("reason" in read)
        return { keys, complete: false, failedPage: page + 1, failure: { page: page + 1, reason: read.reason } };
      const out = read.value;
      for (const obj of out.Contents ?? []) if (obj.Key !== undefined) keys.push(obj.Key);
      if (out.IsTruncated !== true) return { keys, complete: true };
      token = out.NextContinuationToken;
      if (token === undefined)
        return { keys, complete: false, failure: { page: page + 1, reason: "missing continuation" } };
    }
    return { keys, complete: false };
  }

  // null when absent; every other failure propagates.
  async getBytes(key: string, maxBytes = this.maxObjectBytes, signal?: AbortSignal): Promise<Uint8Array | null> {
    return (await this.getBytesWithEtag(key, maxBytes, false, signal))?.bytes ?? null;
  }

  // A plain put. A write-once key is refused before sending (RunObjectsWriteOnce would too), naming the caller.
  async putBytes(
    key: string,
    bytes: Uint8Array,
    contentType: string,
    metadata?: Record<string, string>,
  ): Promise<void> {
    await this.putBytesVersioned(key, bytes, contentType, metadata);
  }

  // Returns S3's version id (null when none) and the SHA-256 sent.
  async putBytesVersioned(
    key: string,
    bytes: Uint8Array,
    contentType: string,
    metadata?: Record<string, string>,
  ): Promise<VersionedPut> {
    return await this.recorded(key, async (open) => {
      const sum = sha256Of(bytes);
      open.carries(sum.b64);
      this.assertOwnKey(key);
      if (stateKeyClass(key) === "write_once") {
        throw new StateError("STATE_WRITE_FAILED", "a write-once key is written only with If-None-Match", { key });
      }
      // Same bytes already current are not rewritten: a retried persist binds the first version, so its write-once
      // manifest keeps the same bytes.
      const held = await this.currentChecksum(key);
      if (
        held !== null &&
        held.sha256 === sum.hex &&
        held.version_id !== null &&
        canonicalJson(held.metadata) === canonicalJson(metadata ?? {})
      ) {
        return { key, version_id: held.version_id, sha256: sum.hex };
      }
      let versionId: string | undefined;
      try {
        versionId = (await this.send(open, key, bytes, contentType, null, sum.b64, metadata))?.VersionId;
      } catch (e) {
        throw new StateError("STATE_WRITE_FAILED", "PutObject failed", { key, cause: e });
      }
      this.log.debug("state.object.written", { key: untrusted(key), bytes: bytes.byteLength });
      const parsed = S3VersionId.safeParse(versionId);
      return { key: StateKey.parse(key), version_id: parsed.success ? parsed.data : null, sha256: sum.hex };
    });
  }

  // Bounded as getBytes is; null when the key or version does not exist.
  async getBytesVersion(
    key: string,
    versionId: string,
    maxBytes = this.maxObjectBytes,
  ): Promise<{ bytes: Uint8Array; sha256: Sha256Hex } | null> {
    this.assertOwnKey(key);
    const oversized = () => new StateError("STATE_OBJECT_INVALID", `object exceeds ${maxBytes} bytes`, { key });
    let bytes: Uint8Array;
    try {
      const out = await this.s3.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: key, VersionId: versionId }),
        readOptions(maxBytes),
      );
      bytes = await readBody(out, maxBytes, oversized);
    } catch (e) {
      if (isNotFound(e) || awsErrorName(e) === "NoSuchVersion") return null;
      if (cutAtLimit(e, maxBytes) !== null) throw oversized();
      throw e;
    }
    return { bytes, sha256: sha256Of(bytes).hex };
  }

  // With `sha256`, bytes that do not hash to it are never parsed: `value` is null.
  async getJsonVersion<S extends z.ZodType>(
    schema: S,
    key: string,
    versionId: string,
    opts: { sha256?: Sha256Hex; maxBytes?: number } = {},
  ): Promise<{ value: z.output<S> | null; sha256: Sha256Hex } | null> {
    const got = await this.getBytesVersion(key, versionId, opts.maxBytes);
    if (got === null) return null;
    if (opts.sha256 !== undefined && got.sha256 !== opts.sha256) return { value: null, sha256: got.sha256 };
    return { value: this.decode(schema, key, Buffer.from(got.bytes).toString("utf8")), sha256: got.sha256 };
  }

  // null when the key holds nothing.
  private async currentChecksum(
    key: string,
  ): Promise<{ metadata: Record<string, string>; sha256: Sha256Hex | null; version_id: string | null } | null> {
    try {
      const out = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key, ChecksumMode: "ENABLED" }));
      const parsed = S3VersionId.safeParse(out.VersionId);
      return {
        metadata: out.Metadata ?? {},
        sha256: checksumHex(out.ChecksumSHA256),
        version_id: parsed.success ? parsed.data : null,
      };
    } catch (e) {
      if (isNotFound(e)) return null;
      throw new StateError("STATE_WRITE_FAILED", "HeadObject before a trusted write failed", { key, cause: e });
    }
  }

  // "absent" when no current version (never written, or a delete marker); null when S3 named no id.
  async currentVersion(key: string): Promise<{ version_id: string | null } | "absent"> {
    this.assertOwnKey(key);
    try {
      const out = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      const parsed = S3VersionId.safeParse(out.VersionId);
      return { version_id: parsed.success ? parsed.data : null };
    } catch (e) {
      if (isNotFound(e)) return "absent";
      throw e;
    }
  }

  // The run's record of one write (run-writes.ts), open from before the write's first step. `send` takes it, so a new
  // writer cannot leave it out, and only private methods do, so no caller can bring another store's.
  private recorded<T>(key: string, write: (open: OpenWrite) => Promise<T>): Promise<T> {
    return this.runWrites.track({ prefix: this.prefix, key }, write);
  }

  // Bytes that cannot be made, or a read before the put that fails, lose the object as a refused put does. `put` opens
  // the record of its own request within this one, and no function on the stack by then reaches the value: whatever keeps
  // a trace of the request would keep the value too, and a checkpoint's lists the whole estate.
  private made<T>(key: string, make: () => Uint8Array, put: (bytes: Uint8Array) => Promise<T>): Promise<T> {
    let making = make;
    return this.recorded(key, async (open) => {
      const bytes = making();
      making = () => bytes;
      open.carries(sha256Of(bytes).b64);
      return await put(bytes);
    });
  }

  private madeJson<S extends z.ZodType, T>(
    schema: S,
    key: string,
    value: z.input<S>,
    put: (bytes: Uint8Array) => Promise<T>,
    maxBytes?: number,
  ): Promise<T> {
    return this.made(key, () => this.readable(key, objectBytes(this.encode(schema, key, value)), maxBytes), put);
  }

  private madeGzJson<S extends z.ZodType, T>(
    schema: S,
    key: string,
    value: z.input<S>,
    put: (bytes: Uint8Array) => Promise<T>,
  ): Promise<T> {
    return this.made(key, () => this.gzEncode(schema, key, value), put);
  }

  // The store's one PutObject. It carries the body's SHA-256 (Object Lock needs an integrity header), so S3 refuses
  // altered bytes and can state the hash via HEAD without a read.
  private async send(
    open: OpenWrite,
    key: string,
    bytes: Uint8Array,
    contentType: string,
    cond: WriteCondition | null,
    checksum: string,
    metadata?: Record<string, string>,
    signal?: AbortSignal,
  ) {
    open.carries(checksum);
    assertLiveReadable(key, this.liveSnapshotKey(), bytes);
    try {
      return await this.s3.send(
        new PutObjectCommand({
          Bucket: this.bucket,
          Key: key,
          Body: bytes,
          ContentType: contentType,
          ChecksumAlgorithm: "SHA256",
          ChecksumSHA256: checksum,
          ...(metadata && { Metadata: metadata }),
          ...(cond === null ? {} : "ifMatch" in cond ? { IfMatch: cond.ifMatch } : { IfNoneMatch: "*" }),
        }),
        signal === undefined ? undefined : { abortSignal: signal },
      );
    } catch (e) {
      if (cond !== null && isPreconditionFailed(e)) open.conflicted();
      throw e;
    }
  }

  // If-None-Match plus SHA-256: same bytes are an idempotent retry, other bytes are STATE_OVERWRITE_REFUSED and the
  // next run's objects check raises RUN_OBJECT_REWRITTEN.
  async putBytesOnce(
    key: string,
    bytes: Uint8Array,
    contentType: string,
    sink?: WriteOnceSink,
    metadata?: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<Exclude<WriteOnceOutcome, "refused">> {
    return await this.recorded(key, async (open) => {
      const sum = sha256Of(bytes);
      const listed: ListedObject = { key, sha256: sum.hex, bytes: bytes.byteLength };
      try {
        await this.sendConditional(open, key, bytes, contentType, { ifNoneMatch: true }, sum.b64, metadata, signal);
      } catch (e) {
        if (signal?.aborted || !isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
        const stored = await this.storedSha256(key, signal);
        // Nothing there after a lost condition (409 race or gone): not known to be ours, so failed and not listed.
        if (stored === null) throw e;
        if (stored === sum.hex) {
          sink?.(listed, "idempotent");
          return "idempotent";
        }
        sink?.(listed, "refused");
        throw new StateError("STATE_OVERWRITE_REFUSED", "a write-once key holds other bytes; left as it was", {
          key,
          cause: e,
        });
      }
      sink?.(listed, "written");
      this.log.debug("state.object.written", { key: untrusted(key), bytes: bytes.byteLength });
      return "written";
    });
  }

  // null when none. Too large to read means not ours, so it differs from anything we could hold.
  private async storedSha256(key: string, signal?: AbortSignal): Promise<Sha256Hex | "oversize" | null> {
    try {
      const bytes = await this.getBytes(key, undefined, signal);
      return bytes === null ? null : sha256Of(bytes).hex;
    } catch (e) {
      if (isStateError(e, "STATE_OBJECT_INVALID")) return "oversize";
      throw e;
    }
  }

  // Size and stored SHA-256 without a read; null when the key holds nothing.
  async headChecksum(key: string): Promise<StoredChecksum | null> {
    this.assertOwnKey(key);
    try {
      const out = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key, ChecksumMode: "ENABLED" }));
      return { bytes: out.ContentLength ?? 0, sha256: checksumHex(out.ChecksumSHA256) };
    } catch (e) {
      if (isNotFound(e)) return null;
      throw e;
    }
  }

  // A poller's "has it changed"; null when the key holds nothing.
  async headEtag(key: string, projection?: "extras" | "reach"): Promise<string | null> {
    this.assertOwnKey(key);
    try {
      const out = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      const reference = projection && out.Metadata?.[projection];
      return reference && out.ETag ? `${out.ETag}:${reference}` : (out.ETag ?? "");
    } catch (e) {
      if (isNotFound(e)) return null;
      throw e;
    }
  }

  // S3's LastModified (epoch ms), AWS's time, not the writer's; null when the key holds nothing.
  async headLastModified(key: string): Promise<number | null> {
    this.assertOwnKey(key);
    try {
      const out = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      return out.LastModified === undefined ? null : out.LastModified.getTime();
    } catch (e) {
      if (isNotFound(e)) return null;
      throw e;
    }
  }

  // For `warden verify --ledger`. `complete` is false at the page cap; an unreached key is then not known.
  async listVersions(
    maxPages = VERSION_LIST_PAGES,
    under?: string,
  ): Promise<{ index: Map<string, ObjectVersionCount>; complete: boolean; failure?: ListingFailure }> {
    // Narrows to one directory inside this store's prefix, never outside it.
    const listPrefix = under ?? `${this.prefix}/`;
    if (under !== undefined) this.assertOwnDir(under);
    const index = new Map<string, ObjectVersionCount>();
    const count = (key: string | undefined, field: keyof ObjectVersionCount): void => {
      if (key === undefined) return;
      const entry = index.get(key) ?? { versions: 0, delete_markers: 0 };
      entry[field] += 1;
      index.set(key, entry);
    };
    let keyMarker: string | undefined;
    let versionIdMarker: string | undefined;
    for (let page = 0; page < maxPages; page += 1) {
      const next = () =>
        this.s3.send(
          new ListObjectVersionsCommand({
            Bucket: this.bucket,
            Prefix: listPrefix,
            ...(keyMarker === undefined ? {} : { KeyMarker: keyMarker }),
            ...(versionIdMarker === undefined ? {} : { VersionIdMarker: versionIdMarker }),
          }),
        );
      const read =
        page === 0
          ? { value: await beforeDeadline(next, detailDeadline()) }
          : await readListingPage(next, detailDeadline());
      if ("reason" in read) return { index, complete: false, failure: { page: page + 1, reason: read.reason } };
      const out = read.value;
      for (const v of out.Versions ?? []) count(v.Key, "versions");
      for (const d of out.DeleteMarkers ?? []) count(d.Key, "delete_markers");
      if (out.IsTruncated !== true) return { index, complete: true };
      if (out.NextKeyMarker === undefined)
        return { index, complete: false, failure: { page: page + 1, reason: "missing continuation" } };
      keyMarker = out.NextKeyMarker;
      versionIdMarker = out.NextVersionIdMarker;
    }
    return { index, complete: false };
  }

  private decode<S extends z.ZodType>(
    schema: S,
    key: string,
    text: string,
    repair?: (value: unknown) => unknown,
  ): z.output<S> {
    const doc = this.jsonOf(key, text);
    return parseStored(schema, key, repair ? repair(doc) : doc);
  }

  private jsonOf(key: string, text: string): unknown {
    try {
      return parseUnknown(text);
    } catch (e) {
      throw new StateError("STATE_OBJECT_INVALID", "not JSON", { key, cause: e });
    }
  }

  private encode<S extends z.ZodType>(schema: S, key: string, value: unknown): string {
    return encodeStored(schema, key, value);
  }

  async getJson<S extends z.ZodType>(
    schema: S,
    key: string,
    maxBytes?: number,
    signal?: AbortSignal,
  ): Promise<z.output<S> | null> {
    const bytes = await this.getBytes(key, maxBytes, signal);
    if (bytes === null) return null;
    return this.decode(schema, key, Buffer.from(bytes).toString("utf8"));
  }

  async putJson<S extends z.ZodType>(schema: S, key: string, value: z.input<S>): Promise<void> {
    await this.putJsonVersioned(schema, key, value);
  }

  async putJsonVersioned<S extends z.ZodType>(schema: S, key: string, value: z.input<S>): Promise<VersionedPut> {
    return await this.madeJson(schema, key, value, (bytes) => this.putBytesVersioned(key, bytes, "application/json"));
  }

  async getGzJson<S extends z.ZodType>(
    schema: S,
    key: string,
    signal?: AbortSignal,
    pin?: { sha256: Sha256Hex },
  ): Promise<z.output<S> | null> {
    const text = await this.getGzText(key, pin, signal);
    return text === null ? null : this.decode(schema, key, text);
  }

  private async getGzText(key: string, pin?: { sha256: Sha256Hex }, signal?: AbortSignal): Promise<string | null> {
    const bytes = await this.getBytes(key, undefined, signal);
    if (bytes === null) return null;
    // Checked against the sealed list's hash before inflating or parsing.
    if (pin !== undefined && sha256Of(bytes).hex !== pin.sha256) {
      throw new StateError("STATE_OBJECT_INVALID", "the stored bytes are not the pinned ones", { key });
    }
    let inflated: Buffer;
    try {
      inflated = await inflate(bytes, this.maxInflatedBytes);
    } catch (e) {
      throw new StateError("STATE_OBJECT_INVALID", "gzip inflate failed or exceeded the ceiling", { key, cause: e });
    }
    return inflated.toString("utf8");
  }

  async putGzJson<S extends z.ZodType>(schema: S, key: string, value: z.input<S>): Promise<void> {
    await this.madeGzJson(schema, key, value, (bytes) => this.putBytes(key, bytes, "application/gzip"));
  }

  private gzEncode<S extends z.ZodType>(schema: S, key: string, value: z.input<S>): Uint8Array {
    return readableGz(key, this.encode(schema, key, value), this.maxObjectBytes, this.maxInflatedBytes);
  }

  private readable(key: string, bytes: Uint8Array, maxBytes = this.maxObjectBytes): Uint8Array {
    return readableJson(key, bytes, maxBytes, this.maxInflatedBytes);
  }

  readVersionedJsonForMerge<S extends z.ZodType>(schema: S, key: string) {
    return readStoredVersion(
      () => this.getBytesWithEtag(key),
      ({ bytes }) => this.decode(schema, key, Buffer.from(bytes).toString("utf8")),
    );
  }

  async putVersionedJsonForMerge<S extends z.ZodType>(schema: S, key: string, value: z.input<S>, etag: string | null) {
    // Measured again with its write version, as it is stored.
    await this.madeJson(schema, key, value, (b) =>
      this.putBytesConditional(key, this.readable(key, jsonWriteVersion(b)), "application/json", storedCondition(etag)),
    );
  }

  private putJsonConditional<S extends z.ZodType>(
    schema: S,
    key: string,
    value: z.input<S>,
    cond: WriteCondition,
    maxBytes: number,
  ) {
    const put = (bytes: Uint8Array) => this.putBytesConditional(key, bytes, "application/json", cond);
    return this.madeJson(schema, key, value, put, maxBytes);
  }

  async putJsonOnce<S extends z.ZodType>(
    schema: S,
    key: string,
    value: z.input<S>,
    sink?: WriteOnceSink,
    maxBytes?: number,
  ): Promise<Exclude<WriteOnceOutcome, "refused">> {
    const put = (bytes: Uint8Array) => this.putBytesOnce(key, bytes, "application/json", sink);
    return await this.madeJson(schema, key, value, put, maxBytes);
  }

  async putGzJsonOnce<S extends z.ZodType>(
    schema: S,
    key: string,
    value: z.input<S>,
    sink?: WriteOnceSink,
  ): Promise<Exclude<WriteOnceOutcome, "refused">> {
    return await this.madeGzJson(schema, key, value, (bytes) =>
      this.putBytesOnce(key, bytes, "application/gzip", sink),
    );
  }

  // --- typed objects ---

  async getManifest(runId: RunId, signal?: AbortSignal): Promise<SnapshotManifest | null> {
    const stored = await this.getJson(SnapshotManifest, stateKeys.manifest(this.scope, runId), undefined, signal);
    if (stored === null) return null;
    try {
      const observations = await this.getJson(
        ReceiptObservations,
        stateKeys.readObservations(this.scope, runId),
        undefined,
        signal,
      );
      return manifestWithReadObservations(stored, observations);
    } catch (error) {
      return unreadManifestObservations(stored, error);
    }
  }

  async putManifest(manifest: SnapshotManifest, sink?: WriteOnceSink): Promise<void> {
    this.assertInstance(manifest.instance_id);
    const { observations_unread: _unread, ...persisted } = manifest;
    const coverage = manifest.coverage;
    const observations = coverage.receipts.flatMap(({ read_observations }, index) =>
      read_observations === undefined ? [] : [{ index, observations: read_observations }],
    );
    const stored = {
      ...persisted,
      coverage: { ...coverage, receipts: coverage.receipts.map(({ read_observations: _read, ...receipt }) => receipt) },
    };
    // Both objects are measured before either is sent, so a refused one leaves nothing behind.
    const key = stateKeys.manifest(this.scope, manifest.run_id);
    const besideKey = stateKeys.readObservations(this.scope, manifest.run_id);
    await this.madeJson(SnapshotManifest, key, stored, async (bytes) => {
      if (observations.length > 0) await this.putJsonOnce(ReceiptObservations, besideKey, observations, sink);
      await this.putBytesOnce(key, bytes, "application/json", sink);
    });
  }

  async getPost(runId: RunId): Promise<PostRecord | null> {
    return await this.getJson(PostRecord, stateKeys.post(this.scope, runId));
  }

  async putPost(post: PostRecord, sink?: WriteOnceSink): Promise<void> {
    this.assertInstance(post.instance_id);
    await this.putJsonOnce(PostRecord, stateKeys.post(this.scope, post.run_id), post, sink);
  }

  async getRunDelivery(runId: RunId): Promise<RunDeliveryRecord | null> {
    const record = await this.getJson(RunDeliveryRecord, stateKeys.runDelivery(this.scope, runId));
    if (record && (record.run_id !== runId || record.instance_id !== this.instance_id)) {
      throw new DetailReadError("invalid fields");
    }
    return record;
  }

  async putRunDelivery(record: RunDeliveryRecord, sink?: WriteOnceSink): Promise<void> {
    this.assertInstance(record.instance_id);
    await this.putJsonOnce(RunDeliveryRecord, stateKeys.runDelivery(this.scope, record.run_id), record, sink);
  }

  async putUnrecorded(record: UnrecordedRun): Promise<void> {
    this.assertInstance(record.instance_id);
    await this.putJsonOnce(UnrecordedRun, stateKeys.unrecorded(this.scope, record.run_id), record);
  }

  async getUnrecorded(runId: RunId): Promise<UnrecordedRun | null> {
    return await this.getJson(UnrecordedRun, stateKeys.unrecorded(this.scope, runId), UNRECORDED_MAX_BYTES);
  }

  // runs/<run_id>.checkpoint.json: written once at the freeze seal.
  async putCheckpoint(checkpoint: RunCheckpoint, sink?: WriteOnceSink): Promise<void> {
    this.assertInstance(checkpoint.instance_id);
    await this.putJsonOnce(RunCheckpoint, stateKeys.checkpoint(this.scope, checkpoint.run_id), checkpoint, sink);
  }

  // runs/<run_id>.excluded.json: written once after the seal.
  async putExcluded(runId: RunId, set: ExcludedSet, sink?: WriteOnceSink): Promise<void> {
    await this.putJsonOnce(ExcludedSet, stateKeys.excluded(this.scope, runId), set, sink);
  }

  // runs/<run_id>.rules.json: written once by persist.
  async putRuleSummary(runId: RunId, summary: RuleSummary, sink?: WriteOnceSink): Promise<void> {
    await this.putJsonOnce(RuleSummary, stateKeys.ruleSummary(this.scope, runId), summary, sink);
  }

  async getRuleSummary(runId: RunId): Promise<RuleSummary | null> {
    return await this.getJson(RuleSummary, stateKeys.ruleSummary(this.scope, runId));
  }

  // runs/<run_id>.cases.json: written once by persist_post, listed with the run.
  async putRunCases(index: CaseIndex, sink?: WriteOnceSink): Promise<void> {
    const key = stateKeys.runCases(this.scope, index.run_id);
    await this.putJsonOnce(CaseIndex, key, index, sink, CASES_MAX_BYTES);
  }

  // blast/sweep.json: overwritable cache; unreadable means no cache.
  async getBlastSweep(
    signal?: AbortSignal,
  ): Promise<{ sweep: SweepState | null; etag: string; incomplete?: true } | null> {
    const key = stateKeys.blastSweep(this.scope);
    const base = await readStoredMerge(
      () => this.getBytesWithEtag(key, CASES_MAX_BYTES, true, signal),
      (got) => {
        let incomplete = false;
        const sweep = this.decode(SweepState, key, Buffer.from(got.bytes).toString("utf8"), (doc) => {
          const raw = parseStored(SweepForRead, key, doc);
          const entries = raw.entries.flatMap((value) => {
            const entry = SweepEntry.safeParse(value);
            if (!entry.success) return [];
            if (!got.evaluated) entry.data.checked = entry.data.pairs.map((p) => p.resource.replace(/\/\*$/, ""));
            return [entry.data];
          });
          incomplete = entries.length !== raw.entries.length;
          return { ...raw, entries, last_sweep_at: incomplete ? null : raw.last_sweep_at };
        });
        return { sweep, incomplete };
      },
      detailDeadline(),
      signal,
    );
    if (base.etag === null) return null;
    return {
      sweep: base.value?.sweep ?? null,
      etag: base.etag,
      ...((base.reason || base.value?.incomplete) && { incomplete: true }),
    };
  }

  async putBlastSweep(state: SweepState, etag: string | null, signal?: AbortSignal): Promise<void> {
    const key = stateKeys.blastSweep(this.scope);
    const metadata = { evaluated: "yes" };
    await this.madeJson(SweepState, key, state, (made) => {
      const bytes = this.readable(key, jsonWriteVersion(made), CASES_MAX_BYTES);
      const cond = storedCondition(etag);
      return this.putBytesConditional(key, bytes, "application/json", cond, undefined, metadata, signal);
    });
  }

  // runs/<run_id>.contain.json: written once by persist_post, listed with the run.
  async putRunContain(contain: RunContain, sink?: WriteOnceSink): Promise<void> {
    await this.putJsonOnce(RunContain, stateKeys.runContain(this.scope, contain.run_id), contain, sink);
  }

  // cases/current.json: rewritten after each index lands.
  async putCasesCurrent(pointer: CasesCurrent): Promise<void> {
    await this.putJson(CasesCurrent, stateKeys.casesCurrent(this.scope), pointer);
  }

  // Held to the pointer's hash and run id, else STATE_OBJECT_INVALID: the caller reads no prior (a case re-mints its
  // id), never a case set someone else put there. null when none yet.
  async getPriorCaseIndex(signal?: AbortSignal): Promise<CaseIndex | null> {
    const pointer = await this.getJson(CasesCurrent, stateKeys.casesCurrent(this.scope), 4 * 1024, signal);
    if (pointer === null) return null;
    const key = stateKeys.runCases(this.scope, pointer.run_id);
    signal?.throwIfAborted();
    const bytes = await this.getBytes(key, CASES_MAX_BYTES, signal);
    if (bytes === null) {
      throw new StateError("STATE_OBJECT_INVALID", "the case index named by the pointer is missing", { key });
    }
    if (sha256Of(bytes).hex !== pointer.sha256) {
      throw new StateError("STATE_OBJECT_INVALID", "the case index is not the bytes its pointer names", { key });
    }
    const index = this.decode(CaseIndex, key, Buffer.from(bytes).toString("utf8"));
    if (index.run_id !== pointer.run_id) {
      throw new StateError("STATE_OBJECT_INVALID", "the case index names another run", { key });
    }
    return index;
  }

  // live/snapshot.json, through the same strict seam both ways.
  async putLiveSnapshotBytes(
    bytes: Uint8Array,
    reference?: string,
    etag?: string | null,
    pqExpected?: boolean,
  ): Promise<void> {
    const key = this.liveSnapshotKey();
    // The readiness expectation rides in the metadata, where a reader that predates it ignores the unknown entry.
    const metadata = { ...(reference ? { reach: reference } : {}), ...(pqExpected ? { pq: "1" } : {}) };
    await this.recorded(key, async (open) => {
      open.carries(sha256Of(bytes).b64);
      const cond = storedCondition(etag === undefined ? await this.headEtag(key) : etag);
      await this.putBytesConditional(key, jsonWriteVersion(bytes), "application/json", cond, undefined, metadata);
    });
  }

  liveSnapshotKey(): string {
    return stateKeys.liveSnapshot(this.scope);
  }

  async putExcludedIndex(index: ExcludedIndex): Promise<VersionedPut> {
    return await this.putJsonVersioned(ExcludedIndex, stateKeys.excludedIndex(this.scope), index);
  }

  excludedIndexKey(): string {
    return stateKeys.excludedIndex(this.scope);
  }

  async getCheckpoint(runId: RunId): Promise<RunCheckpoint | null> {
    return await this.getJson(RunCheckpoint, stateKeys.checkpoint(this.scope, runId));
  }

  // runs/<run_id>.objects.json, schema-checked before writing.
  async putObjectsList(runId: RunId, bytes: Uint8Array, sink?: WriteOnceSink): Promise<void> {
    const key = stateKeys.objects(this.scope, runId);
    await this.recorded(key, async () => {
      this.decode(RunObjectsList, key, Buffer.from(bytes).toString("utf8"));
      await this.putBytesOnce(key, this.readable(key, bytes, OBJECTS_LIST_MAX_BYTES), "application/json", sink);
    });
  }

  // The exact stored bytes, for hashing, and their parse; null when none.
  async getObjectsList(
    runId: RunId,
    signal?: AbortSignal,
  ): Promise<{ bytes: Uint8Array; list: RunObjectsList } | null> {
    const key = stateKeys.objects(this.scope, runId);
    const bytes = await this.getBytes(key, OBJECTS_LIST_MAX_BYTES, signal);
    if (bytes === null) return null;
    return { bytes, list: this.decode(RunObjectsList, key, Buffer.from(bytes).toString("utf8")) };
  }

  async getSnapshot(runId: RunId): Promise<Snapshot | null> {
    return await this.getGzJson(Snapshot, stateKeys.snapshot(this.scope, runId));
  }

  // One record at a time, so raw and parsed snapshots are never whole at once. `pin` is the required SHA-256.
  async getBaselineSnapshot(runId: RunId, pin?: { sha256: Sha256Hex }, signal?: AbortSignal): Promise<Snapshot | null> {
    const key = stateKeys.snapshot(this.scope, runId);
    const text = await this.getGzText(key, pin, signal);
    if (text === null) return null;
    const doc = this.jsonOf(key, text) as Record<string, unknown>;
    const envelope = parseStored(SnapshotEnvelope, key, doc);
    const raw = envelope.evidence;
    doc.evidence = null;
    doc.events = null;
    envelope.events = [];
    const evidence: EvidenceRecord[] = new Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) {
      evidence[i] = parseStored(EvidenceRecord, key, raw[i], ["evidence", i]);
      raw[i] = null;
    }
    return {
      schema_version: envelope.schema_version,
      run_id: envelope.run_id,
      instance_id: envelope.instance_id,
      evidence,
      events: [],
    };
  }

  async putSnapshot(snapshot: Snapshot, sink?: WriteOnceSink): Promise<void> {
    this.assertInstance(snapshot.instance_id);
    await this.putGzJsonOnce(Snapshot, stateKeys.snapshot(this.scope, snapshot.run_id), snapshot, sink);
  }

  async getFindings(runId: RunId, signal?: AbortSignal): Promise<FindingsBoard | null> {
    return await this.getGzJson(FindingsBoard, stateKeys.findings(this.scope, runId), signal);
  }

  async putFindings(board: FindingsBoard, sink?: WriteOnceSink): Promise<void> {
    this.assertInstance(board.instance_id);
    await this.putGzJsonOnce(FindingsBoard, stateKeys.findings(this.scope, board.run_id), board, sink);
  }

  async getEvidence(runId: RunId, eid: Eid): Promise<EvidenceRecord | null> {
    return await this.getJson(EvidenceRecord, stateKeys.evidence(this.scope, runId, eid));
  }

  // evidence/<run_id>/<eid>.json: cited records only, handles and keyed hashes, never values. Returns once every put
  // settled, so the list is whole; a refused overwrite is reported first, as the one failure that is not an outage.
  async putEvidence(
    runId: RunId,
    records: readonly EvidenceRecord[],
    concurrency = 8,
    sink?: WriteOnceSink,
  ): Promise<void> {
    const queue = [...records];
    const failures: unknown[] = [];
    const worker = async (): Promise<void> => {
      for (let r = queue.shift(); r !== undefined; r = queue.shift()) {
        try {
          await this.putJsonOnce(EvidenceRecord, stateKeys.evidence(this.scope, runId, r.eid), r, sink);
        } catch (e) {
          failures.push(e);
        }
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, queue.length)) }, worker));
    const first = failures.find((e) => isStateError(e, "STATE_OVERWRITE_REFUSED")) ?? failures[0];
    if (first !== undefined) throw first;
  }

  async getAggregates(): Promise<BehavioralAggregates | null> {
    return await this.getJson(BehavioralAggregatesSchema, stateKeys.aggregates(this.scope));
  }

  async putAggregates(aggregates: BehavioralAggregates): Promise<VersionedPut> {
    return await this.putJsonVersioned(BehavioralAggregatesSchema, stateKeys.aggregates(this.scope), aggregates);
  }

  async getResolvedIndex(): Promise<ResolvedIndex | null> {
    return await this.getJson(ResolvedIndex, stateKeys.resolvedIndex(this.scope));
  }

  async putResolvedIndex(index: ResolvedIndex): Promise<VersionedPut> {
    return await this.putJsonVersioned(ResolvedIndex, stateKeys.resolvedIndex(this.scope), index);
  }

  resolvedIndexKey(): string {
    return stateKeys.resolvedIndex(this.scope);
  }

  aggregatesKey(): string {
    return stateKeys.aggregates(this.scope);
  }

  // llm-cache/<key>.json: an expired entry reads as absent.
  async getLlmCache(key: Sha256Hex, now: Date): Promise<LlmCacheEntry | null> {
    const entry = await this.getJson(LlmCacheEntry, stateKeys.llmCache(this.scope, Sha256Hex.parse(key)));
    if (entry === null) return null;
    if (entry.key !== key) throw new StateError("STATE_OBJECT_INVALID", "cache entry key differs from its path");
    return Date.parse(entry.expires) <= now.getTime() ? null : entry;
  }

  async putLlmCache(entry: LlmCacheEntry): Promise<void> {
    return await this.putJson(LlmCacheEntry, stateKeys.llmCache(this.scope, entry.key), entry);
  }

  getCadenceForMerge<T>(decode: (text: string) => T, signal?: AbortSignal) {
    const key = stateKeys.cadence(this.scope);
    return readStoredMerge(
      () => this.getBytesWithEtag(key, 4 * 1024, true, signal),
      ({ bytes }) => decode(Buffer.from(bytes).toString("utf8")),
      detailDeadline(),
      signal,
    );
  }

  async putCadenceText(text: string, etag: string | null, signal?: AbortSignal): Promise<string> {
    const key = stateKeys.cadence(this.scope);
    const out = await this.recorded(key, async (open) => {
      const bytes = jsonWriteVersion(objectBytes(text));
      const cond = storedCondition(etag);
      return await this.sendConditional(open, key, bytes, "application/json", cond, undefined, undefined, signal);
    });
    if (!out?.ETag) throw new StateError("STATE_WRITE_FAILED", "cadence write returned no ETag", { key });
    return out.ETag;
  }

  async getLedgerHead(signal?: AbortSignal): Promise<RunLedgerRecord | null> {
    return await this.getJson(RunLedgerRecord, stateKeys.ledgerHead(this.scope), undefined, signal);
  }

  async putLedgerHead(record: RunLedgerRecord): Promise<void> {
    this.assertInstance(record.instance_id);
    return await this.putJson(RunLedgerRecord, stateKeys.ledgerHead(this.scope), record);
  }

  // Under the instance prefix, so the bundle's bucket policy gates the board.
  async getDashboardHistory(): Promise<DashboardHistory | null> {
    return await this.getJson(DashboardHistory, stateKeys.dashboardHistory(this.scope));
  }

  getDashboardHistoryForMerge() {
    const key = stateKeys.dashboardHistory(this.scope);
    return readStoredMerge(
      () => this.getBytesWithEtag(key),
      ({ bytes }) => {
        let incomplete = false;
        const history = this.decode(DashboardHistory, key, Buffer.from(bytes).toString("utf8"), (doc) => {
          const raw = parseStored(DashboardHistoryRead, key, doc);
          const runs = raw.runs.flatMap((row) => {
            const record = DashboardRunSummary.safeParse(row);
            return record.success ? [record.data] : [];
          });
          incomplete = runs.length !== raw.runs.length;
          return { ...raw, runs };
        });
        return { history, incomplete };
      },
      detailDeadline(),
    );
  }

  async putDashboardHistory(history: DashboardHistory, etag?: string | null): Promise<void> {
    if (etag === undefined) return this.putJson(DashboardHistory, stateKeys.dashboardHistory(this.scope), history);
    await this.putVersionedJsonForMerge(DashboardHistory, stateKeys.dashboardHistory(this.scope), history, etag);
  }

  async putDashboardIndex(html: Uint8Array): Promise<void> {
    return await this.putBytes(stateKeys.dashboardIndex(this.scope), html, HTML_CONTENT_TYPE);
  }

  async putDashboardRun(runId: RunId, html: Uint8Array): Promise<void> {
    return await this.putBytes(stateKeys.dashboardRun(this.scope, runId), html, HTML_CONTENT_TYPE);
  }

  // This run's copy first, then current.json. Returns the run copy as stored.
  async putDashboardInput(runId: RunId, input: DashboardInput): Promise<ListedObject> {
    const key = stateKeys.dashboardRunInput(this.scope, runId);
    const currentKey = stateKeys.dashboardCurrent(this.scope);
    return await this.recorded(key, () => this.recorded(currentKey, () => this.writeBoard(key, currentKey, input)));
  }

  private async writeBoard(key: string, currentKey: string, input: DashboardInput): Promise<ListedObject> {
    const deadline = detailDeadline();
    const [base, currentEtag] = await Promise.all([
      readStoredMerge(
        () => this.getBytesWithEtag(key),
        async (held) => {
          const prior = await this.decodeDashboard(key, held.bytes, held.extras, deadline, input.run);
          return { held, input: prior };
        },
        deadline,
      ),
      beforeDeadline(() => this.headEtag(currentKey), deadline),
    ]);
    const { held, input: prior } = base.value ?? {};
    const board = this.encodeBoard(key, input);
    const packs = input.pack_inputs ?? prior?.pack_inputs;
    const candidates = input.known_good_candidates ?? prior?.known_good_candidates;
    const extras = {
      ...(packs?.length && { pack_inputs: packs }),
      ...(candidates?.length && { known_good_candidates: candidates }),
    };
    const reason = input.extras_unread ? (input.extras_reason ?? "read failed") : (base.reason ?? prior?.extras_reason);
    let reference = reason ? `not saved: ${reason}` : "empty";
    const encodeExtras = (details: z.input<typeof DashboardExtras>) =>
      objectBytes(this.encode(DashboardExtras, key, details));
    const known = prior && { pack_inputs: prior.pack_inputs, known_good_candidates: prior.known_good_candidates };
    const unchanged = known && !prior.extras_unread && JSON.stringify(extras) === JSON.stringify(known);
    if (unchanged && held?.extras) reference = held.extras;
    else if (Object.keys(extras).length) {
      let fallback = prior ? dashboardSavedExtras.get(prior) : undefined;
      if (!fallback && (known?.pack_inputs?.length || known?.known_good_candidates?.length)) {
        const bytes = encodeExtras(known);
        fallback = sha256Hex(bytes);
        const legacyKey = stateKeys.dashboardExtras(this.scope, fallback);
        await beforeDeadline(() => this.putBytesOnce(legacyKey, bytes, "application/json"), deadline);
      }
      if (fallback && input.pack_inputs === undefined && input.known_good_candidates === undefined) {
        reference = reason ? `not saved: ${reason}|${fallback}` : fallback;
      } else {
        const outcome = newOutcome();
        reference = fallback ? `${outcome.reference}|${fallback}` : outcome.reference;
        const outcomeKey = stateKeys.dashboardExtras(this.scope, `${outcome.id}.outcome`);
        optionalWrite(
          async () => {
            const bytes = encodeExtras(extras);
            const digest = sha256Hex(bytes);
            await this.putBytesOnce(stateKeys.dashboardExtras(this.scope, digest), bytes, "application/json");
            return digest;
          },
          (outcome) => this.putBytesOnce(outcomeKey, Buffer.from(JSON.stringify(outcome)), "application/json"),
          outcome.deadline,
        );
      }
    }
    const bytes =
      held && held.extras === reference && Buffer.from(held.bytes).toString("utf8").trimEnd() === board
        ? held.bytes
        : this.readable(key, jsonWriteVersion(objectBytes(board)));
    for (const [dest, etag] of [
      [key, base.etag],
      [currentKey, currentEtag],
    ] as const) {
      await this.putBytesConditional(dest, bytes, "application/json", storedCondition(etag), undefined, {
        extras: reference,
      });
    }
    bindDashboard(input, bytes);
    return { key, sha256: sha256Of(bytes).hex, bytes: bytes.byteLength };
  }

  private encodeBoard(key: string, input: DashboardInput): string {
    const { pack_inputs, known_good_candidates, extras_unread, extras_reason, ...base } = input;
    return this.encode(StoredDashboard, key, base);
  }

  async getDashboardCurrent(): Promise<{ input: DashboardInput; etag: string } | null> {
    const key = stateKeys.dashboardCurrent(this.scope);
    const got = await this.getBytesWithEtag(key);
    if (got === null) return null;
    const input = await this.decodeDashboard(key, got.bytes, got.extras);
    return {
      input,
      etag: got.extras ? `${got.etag}:${got.extras}` : got.etag,
    };
  }

  async getDashboardRunInput(runId: RunId, signal?: AbortSignal): Promise<DashboardInput | null> {
    const key = stateKeys.dashboardRunInput(this.scope, runId);
    const got = await this.getBytesWithEtag(key, this.maxObjectBytes, false, signal);
    return got === null ? null : this.decodeDashboard(key, got.bytes, got.extras);
  }

  private async decodeDashboard(
    key: string,
    bytes: Uint8Array,
    storedReference?: string,
    deadline = detailDeadline(),
    mergeRun?: Pick<DashboardInput["run"], "run_id" | "instance_id">,
  ): Promise<DashboardInput> {
    const input = this.decode(DashboardInput, key, Buffer.from(bytes).toString("utf8"));
    if (mergeRun && (input.run.run_id !== mergeRun.run_id || input.run.instance_id !== mergeRun.instance_id)) {
      throw new DetailReadError("invalid fields");
    }
    const digest = bindDashboard(input, bytes);
    if (storedReference !== "empty") {
      const [primary, fallback] = storedReference?.split("|", 2) ?? [];
      const read = async (reference?: string): Promise<DashboardExtrasLookup> => {
        const resolved = await resolveOutcome(
          reference,
          (id) => this.getBytes(stateKeys.dashboardExtras(this.scope, `${id}.outcome`), 1024),
          deadline,
        );
        const reason = unavailableDetails(resolved);
        if (reason) return { reason, retry: resolved !== reference && !replaceableDetail(reason) };
        if (resolved && !Sha256Hex.safeParse(resolved).success)
          return { reason: "invalid reference" as const, retry: false };
        const object = resolved ?? digest;
        const detail = await readDetails(
          DashboardExtrasRead,
          () => this.getBytes(stateKeys.dashboardExtras(this.scope, object), 64 * 1024),
          resolved,
          deadline,
        );
        if ("reason" in detail) return { ...detail, retry: !replaceableDetail(detail.reason) };
        const packs = DashboardExtras.shape.pack_inputs.safeParse(detail.value.pack_inputs);
        const candidates = DashboardExtras.shape.known_good_candidates.safeParse(detail.value.known_good_candidates);
        return {
          value: DashboardExtras.parse({
            ...(packs.data !== undefined && { pack_inputs: packs.data }),
            ...(candidates.data !== undefined && { known_good_candidates: candidates.data }),
          }),
          object,
          partial: !packs.success || !candidates.success,
        };
      };
      const earlier = fallback ? read(fallback) : undefined;
      const details = await read(primary);
      const usable = "value" in details && !details.partial;
      const previous = usable ? undefined : await earlier;
      const saved = "value" in details ? details : (previous ?? details);
      if (mergeRun) {
        if ("retry" in details && details.retry) throw new DetailReadError(details.reason);
        if (previous && "retry" in previous && previous.retry) throw new DetailReadError(previous.reason);
      }
      if ("value" in saved) {
        if (previous && "value" in previous) Object.assign(input, previous.value);
        Object.assign(input, saved.value);
        if (!saved.partial) dashboardSavedExtras.set(input, saved.object);
      }
      if ("partial" in saved && saved.partial) {
        input.extras_unread = true;
        input.extras_reason = "invalid fields";
      }
      if ("reason" in details && (primary !== undefined || details.reason !== "object missing")) {
        input.extras_unread = true;
        input.extras_reason = !details.retry && "reason" in saved ? saved.reason : details.reason;
      }
    }
    return input;
  }

  async putDashboardAccountReads(input: DashboardInput, reads: AccountReads): Promise<void> {
    const runId = RunId.parse(input.run.run_id);
    this.assertInstance(input.run.instance_id);
    if (scopeProfile(this.scope) !== "full") {
      throw new StateError("STATE_OBJECT_INVALID", "account coverage requires a full scan");
    }
    const key = stateKeys.dashboardAccountReads(this.scope, runId);
    await this.recorded(key, async () => {
      const digest = dashboardHashes.get(input);
      if (!digest)
        throw new StateError("STATE_OBJECT_INVALID", "dashboard projection requires a published board", { key });
      const bound = { run_id: runId, instance_id: input.run.instance_id, board_sha256: digest, reads };
      const body = objectBytes(this.encode(DashboardAccountReads, key, bound));
      if (body.byteLength > ACCOUNT_READS_MAX_BYTES)
        throw new StateError("STATE_OBJECT_INVALID", "account coverage exceeds its byte limit", { key });
      await this.putBytesOnce(key, body, "application/json");
    });
  }

  async getDashboardAccountReads(input: DashboardInput, generation: number): Promise<AccountReads | null> {
    if (scopeProfile(this.scope) !== "full" || input.run.instance_id !== this.instance_id) return null;
    const digest = dashboardHashes.get(input);
    if (digest === undefined) return null;
    const runId = RunId.parse(input.run.run_id);
    const projection = await this.getJson(
      DashboardAccountReads,
      stateKeys.dashboardAccountReads(this.scope, runId),
      ACCOUNT_READS_MAX_BYTES,
    );
    if (
      projection === null ||
      projection.run_id !== runId ||
      projection.instance_id !== this.instance_id ||
      projection.reads.generation !== generation ||
      projection.reads.rows.length !== input.accounts.length ||
      projection.reads.rows.some(
        (row, i) =>
          row.account !== input.accounts[i]?.id ||
          (row.result === "complete"
            ? row.last_full?.started !== input.run.started || row.last_full.finished !== input.run.finished
            : row.last_full !== null && Date.parse(row.last_full.finished) > Date.parse(input.run.started)),
      ) ||
      projection.board_sha256 !== digest
    )
      return null;
    return projection.reads;
  }

  async putDashboardReadManagement(input: DashboardInput, reads: ReadManagement): Promise<void> {
    const runId = RunId.parse(input.run.run_id);
    this.assertInstance(input.run.instance_id);
    if (scopeProfile(this.scope) !== "full") {
      throw new StateError("STATE_OBJECT_INVALID", "management-read evidence requires a full scan");
    }
    const key = stateKeys.dashboardReadManagement(this.scope, runId);
    await this.recorded(key, async () => {
      const digest = dashboardHashes.get(input);
      if (!digest)
        throw new StateError("STATE_OBJECT_INVALID", "dashboard projection requires a published board", { key });
      const bound = { run_id: runId, instance_id: input.run.instance_id, board_sha256: digest, reads };
      const body = objectBytes(this.encode(DashboardReadManagement, key, bound));
      if (body.byteLength > READ_MANAGEMENT_MAX_BYTES)
        throw new StateError("STATE_OBJECT_INVALID", "management-read evidence exceeds its byte limit", { key });
      await this.putBytesOnce(key, body, "application/json");
    });
  }

  async getDashboardReadManagement(input: DashboardInput, generation: number): Promise<ReadManagement | null> {
    if (scopeProfile(this.scope) !== "full" || input.run.instance_id !== this.instance_id) return null;
    const digest = dashboardHashes.get(input);
    if (digest === undefined) return null;
    const runId = RunId.parse(input.run.run_id);
    const projection = await this.getJson(
      DashboardReadManagement,
      stateKeys.dashboardReadManagement(this.scope, runId),
      READ_MANAGEMENT_MAX_BYTES,
    );
    if (
      projection === null ||
      projection.run_id !== runId ||
      projection.instance_id !== this.instance_id ||
      projection.reads.generation !== generation ||
      projection.board_sha256 !== digest
    )
      return null;
    const accounts = new Set(input.accounts.map((account) => account.id));
    return projection.reads.rows.every((row) => accounts.has(row.account)) ? projection.reads : null;
  }

  // An object and its ETag for conditional writes, bounded as it streams (read-body.ts).
  async getBytesWithEtag(
    key: string,
    maxBytes = this.maxObjectBytes,
    needEtag = true,
    signal?: AbortSignal,
  ): Promise<{
    bytes: Uint8Array;
    etag: string;
    versionId?: S3VersionId;
    lastModified?: number;
    extras?: string;
    reach?: string;
    pq?: boolean;
    evaluated?: boolean;
  } | null> {
    this.assertOwnKey(key);
    let bytes: Uint8Array;
    let etag: string | undefined;
    let versionId: S3VersionId | undefined;
    let lastModified: number | undefined;
    let metadata: Record<string, string> | undefined;
    try {
      const out = await this.s3.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: key }),
        readOptions(maxBytes, signal),
      );
      bytes = await readBody(out, maxBytes, () => new OversizedObject(key, maxBytes, out.ETag));
      etag = out.ETag;
      versionId = S3VersionId.safeParse(out.VersionId).data;
      lastModified = out.LastModified?.getTime();
      metadata = out.Metadata;
    } catch (e) {
      if (isNotFound(e)) return null;
      const cut = cutAtLimit(e, maxBytes);
      if (cut !== null) throw new OversizedObject(key, maxBytes, cut.etag);
      throw e;
    }
    if (etag === undefined) {
      if (needEtag) throw new StateError("STATE_OBJECT_INVALID", "object carries no ETag", { key });
      etag = "";
    }
    return {
      bytes,
      etag,
      ...(versionId === undefined ? {} : { versionId }),
      ...(lastModified === undefined ? {} : { lastModified }),
      ...(metadata?.extras && { extras: metadata.extras }),
      ...(metadata?.reach && { reach: metadata.reach }),
      ...(metadata?.pq && { pq: true }),
      ...(metadata?.evaluated === "yes" && { evaluated: true }),
    };
  }

  // S3 conditional writes (ifNoneMatch / ifMatch); a lost condition is STATE_PRECONDITION_FAILED, never an overwrite.
  async putBytesConditional(
    key: string,
    bytes: Uint8Array,
    contentType: string,
    cond: WriteCondition,
    checksum?: string,
    metadata?: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<void> {
    await this.recorded(key, (open) =>
      this.sendConditional(open, key, bytes, contentType, cond, checksum, metadata, signal),
    );
  }

  private async sendConditional(
    open: OpenWrite,
    key: string,
    bytes: Uint8Array,
    contentType: string,
    cond: WriteCondition,
    checksum: string = sha256Of(bytes).b64,
    metadata?: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<PutObjectCommandOutput> {
    this.assertOwnKey(key);
    try {
      return await this.send(open, key, bytes, contentType, cond, checksum, metadata, signal);
    } catch (e) {
      if (signal?.aborted || isStateError(e, "STATE_OBJECT_INVALID")) throw e;
      if (isPreconditionFailed(e)) {
        throw new StateError("STATE_PRECONDITION_FAILED", "conditional PutObject lost", { key, cause: e });
      }
      throw new StateError("STATE_WRITE_FAILED", "PutObject failed", { key, cause: e });
    }
  }

  // console/: the decision ledger.
  async getDecisionHead(): Promise<{ head: DecisionHead; etag: string } | null> {
    const key = stateKeys.consoleHead(this.scope);
    const got = await readStoredVersion(
      () => this.getBytesWithEtag(key, DECISION_HEAD_MAX_BYTES),
      (object) => this.decode(DecisionHead, key, Buffer.from(object.bytes).toString("utf8")),
    );
    return got.etag === null ? null : { head: got.value, etag: got.etag };
  }

  async putDecisionHead(head: DecisionHead, cond: WriteCondition): Promise<void> {
    await this.putJsonConditional(DecisionHead, stateKeys.consoleHead(this.scope), head, cond, DECISION_HEAD_MAX_BYTES);
  }

  async getDecision(id: DecisionId): Promise<DecisionRecord | null> {
    return await this.getJson(DecisionRecord, stateKeys.consoleDecision(this.scope, id), DECISION_RECORD_MAX_BYTES);
  }

  async putDecision(record: DecisionRecord): Promise<void> {
    const key = stateKeys.consoleDecision(this.scope, record.id);
    await this.putJsonConditional(DecisionRecord, key, record, { ifNoneMatch: true }, DECISION_RECORD_MAX_BYTES);
  }

  // console/operators/: written like the decision ledger: records only where absent, heads only against the read ETag.
  async getEnrolmentHead(): Promise<{ head: EnrolmentHead; etag: string } | null> {
    const key = stateKeys.consoleOperatorsHead(this.scope);
    const got = await readStoredVersion(
      () => this.getBytesWithEtag(key, DECISION_HEAD_MAX_BYTES),
      (object) => this.decode(EnrolmentHead, key, Buffer.from(object.bytes).toString("utf8")),
    );
    return got.etag === null ? null : { head: got.value, etag: got.etag };
  }

  async putEnrolmentHead(head: EnrolmentHead, cond: WriteCondition): Promise<void> {
    const key = stateKeys.consoleOperatorsHead(this.scope);
    await this.putJsonConditional(EnrolmentHead, key, head, cond, DECISION_HEAD_MAX_BYTES);
  }

  async getEnrolment(id: EnrolmentId): Promise<EnrolmentRecord | null> {
    return await this.getJson(EnrolmentRecord, stateKeys.consoleEnrolment(this.scope, id), DECISION_RECORD_MAX_BYTES);
  }

  async putEnrolment(record: EnrolmentRecord): Promise<void> {
    const key = stateKeys.consoleEnrolment(this.scope, record.id);
    await this.putJsonConditional(EnrolmentRecord, key, record, { ifNoneMatch: true }, DECISION_RECORD_MAX_BYTES);
  }

  // Capped well under the default: read first at boot, so a large object must not be buffered before refusal.
  async getConsoleIntentKey(): Promise<ConsoleIntentKey | null> {
    return await this.getJson(ConsoleIntentKey, stateKeys.consoleIntentKey(this.scope), INTENT_KEY_MAX_BYTES);
  }

  // If-None-Match: a replica losing the race reads the winner's key; overwriting would void the winner's forms.
  async putConsoleIntentKey(record: ConsoleIntentKey): Promise<void> {
    const key = stateKeys.consoleIntentKey(this.scope);
    await this.putJsonConditional(ConsoleIntentKey, key, record, { ifNoneMatch: true }, INTENT_KEY_MAX_BYTES);
  }

  // Every run that left a manifest or post record, newest first.
  async listRuns(signal?: AbortSignal): Promise<RunListing[]> {
    const { runs } = await this.readRunListing(false, undefined, signal);
    return runs;
  }

  async listRunsPartial(sinceMs?: number): Promise<{ runs: RunListing[]; failure?: ListingFailure }> {
    return await this.readRunListing(true, sinceMs);
  }

  private async readRunListing(
    partial: boolean,
    sinceMs?: number,
    signal?: AbortSignal,
    limit?: { maxKeys: number; maxPages: number },
  ): Promise<{ runs: RunListing[]; failure?: ListingFailure; truncated?: true }> {
    const prefix = stateKeys.runs(this.scope);
    const runs = new Map<RunId, RunListing>();
    let token: string | undefined;
    for (let page = 1; ; page++) {
      signal?.throwIfAborted();
      const next = () =>
        this.s3.send(
          new ListObjectsV2Command({
            Bucket: this.bucket,
            Prefix: prefix,
            ...(limit && { MaxKeys: limit.maxKeys }),
            ContinuationToken: token,
            ...(sinceMs === undefined ? {} : { StartAfter: prefix + ulidFloor(sinceMs) }),
          }),
          signal === undefined ? undefined : { abortSignal: signal },
        );
      const read = partial ? await readListingPage(next, detailDeadline()) : { value: await next() };
      if ("reason" in read) return { runs: listedRuns(runs), failure: { page, reason: read.reason } };
      for (const obj of read.value.Contents ?? []) {
        const m = obj.Key === undefined ? null : runKeyKind(obj.Key.slice(prefix.length));
        if (m === null) {
          this.log.warn("state.key.unexpected", { prefix: "runs/", key: untrusted(obj.Key ?? "") });
          continue;
        }
        addRunKey(runs, m);
      }
      if (read.value.IsTruncated !== true) return { runs: listedRuns(runs) };
      token = read.value.NextContinuationToken;
      if (limit && (page >= limit.maxPages || !token)) return { runs: listedRuns(runs), truncated: true };
      if (token === undefined) {
        if (!partial) throw new StateError("STATE_OBJECT_INVALID", "run listing lacks a continuation token");
        return { runs: listedRuns(runs), failure: { page, reason: "missing continuation" } };
      }
    }
  }

  // ---- the tick gate (src/run/gate.ts) ----

  // Written once, conditional even on a fresh ULID: a rewritable marker would let a later write move a recorded start.
  async putRunStart(start: RunStart): Promise<void> {
    this.assertInstance(start.instance_id);
    const key = stateKeys.runStart(this.scope, start.run_id);
    await this.putJsonOnce(RunStart, key, start, undefined, RUN_START_MAX_BYTES);
  }

  async getRunStart(runId: RunId): Promise<RunStart | null> {
    return await this.getJson(RunStart, stateKeys.runStart(this.scope, runId), RUN_START_MAX_BYTES);
  }

  async putRunFailure(record: RunFailure): Promise<void> {
    this.assertInstance(record.instance_id);
    await this.putJsonOnce(RunFailure, stateKeys.runFailure(this.scope, record.run_id), record);
  }

  async getRunFailure(runId: RunId): Promise<RunFailure | null> {
    const record = await this.getJson(RunFailure, stateKeys.runFailure(this.scope, runId), 4096);
    if (record && (record.run_id !== runId || record.instance_id !== this.instance_id)) {
      throw new DetailReadError("invalid fields");
    }
    return record;
  }

  // Written once at runs/<run_id>.died.json (the arbiter), then, if won, under obs/died/ by `foundId`. `lost`: another
  // record is there. A failed obs/ copy throws after the runs/ copy landed.
  async putDied(record: DiedRun, foundId: string): Promise<"won" | "lost"> {
    const key = stateKeys.died(this.scope, record.run_id);
    let bytes: Uint8Array;
    try {
      const put = async (body: Uint8Array) => {
        await this.putBytesConditional(key, body, "application/json", { ifNoneMatch: true });
        return body;
      };
      bytes = await this.madeJson(DiedRun, key, record, put, DIED_RECORD_MAX_BYTES);
    } catch (e) {
      if (isStateError(e, "STATE_PRECONDITION_FAILED")) return "lost";
      throw e;
    }
    // obs/ is under the instance prefix, so a log store writes it through the full scope.
    const instance = scopeProfile(this.scope) === "full" ? this : this.withProfile("full");
    const found = stateKeys.diedFound(this.scope, foundId, record.run_id);
    await instance.putBytesConditional(found, bytes, "application/json", { ifNoneMatch: true });
    return "won";
  }

  async getDied(runId: RunId): Promise<DiedRun | null> {
    return await this.getJson(DiedRun, stateKeys.died(this.scope, runId), DIED_RECORD_MAX_BYTES);
  }

  // Keep the gate's single-page budget by default. History readers can request a bounded walk.
  async listRunsSince(
    sinceMs: number,
    maxKeys = 1000,
    signal?: AbortSignal,
    maxPages = 1,
  ): Promise<{ runs: RunListing[]; truncated: boolean }> {
    const { runs, truncated } = await this.readRunListing(false, sinceMs, signal, { maxKeys, maxPages });
    return { runs, truncated: truncated === true };
  }

  // ---- signed run requests (model/run-request.ts) ----

  // Conditional so the console cannot replace a request a tick read; DenyRunRequestOverwrite enforces it in the bucket.
  async putRunRequest(id: string, request: RunRequest): Promise<void> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a run request id is a ULID");
    this.assertInstance(request.instance_id);
    const key = stateKeys.consoleRun(this.scope, id);
    await this.putJsonConditional(RunRequest, key, request, { ifNoneMatch: true }, RUN_REQUEST_MAX_BYTES);
  }

  // Keys dated in [fromMs, toMs], oldest first. The console picks these keys and could write far-future ULIDs, so the
  // window is two-sided, pages are capped, and truncation is reported.
  async listRunRequests(
    fromMs: number,
    toMs: number,
    opts: RequestListOptions = {},
  ): Promise<{ ids: string[]; truncated: boolean; failure?: ListingFailure }> {
    return await this.listRequests(fromMs, toMs, opts, false);
  }

  private listRequests(fromMs: number, toMs: number, opts: RequestListOptions, preview: boolean) {
    const root = stateKeys.consoleRuns(this.scope);
    const prefix = preview ? `${root}preview-` : root;
    const re = preview ? PREVIEW_KEY_RE : ULID_KEY_RE;
    return collectRequestPages({
      root,
      fromMs,
      toMs,
      maxPages: Math.max(1, opts.maxPages ?? 2),
      ...(opts.keepPartial ? { keepPartial: true } : {}),
      ...(opts.signal === undefined ? {} : { signal: opts.signal }),
      parseId: (name) => re.exec(name)?.[1] ?? null,
      timeOf: ulidTimeMs,
      onUnexpected: (name, key) => {
        if (!preview && !PREVIEW_KEY_RE.test(name) && !MEASURE_KEY_RE.test(name))
          this.log.warn("state.key.unexpected", { prefix: "console/runs/", key: untrusted(key) });
      },
      fetchPage: (token) =>
        this.s3.send(
          new ListObjectsV2Command({
            Bucket: this.bucket,
            Prefix: prefix,
            ...(token === undefined ? { StartAfter: `${prefix}${ulidFloor(fromMs)}` } : { ContinuationToken: token }),
            MaxKeys: opts.maxKeys ?? 1000,
          }),
          opts.signal === undefined ? undefined : { abortSignal: opts.signal },
        ),
    });
  }

  // ---- customer-rule previews (PreviewRequest; src/preview/job.ts) ----

  // Conditional, same prefix and bucket policy as run requests.
  async putPreviewRequest(id: string, request: PreviewRequest): Promise<void> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a preview request id is a ULID");
    this.assertInstance(request.instance_id);
    const key = stateKeys.consolePreviewRun(this.scope, id);
    await this.putJsonConditional(PreviewRequest, key, request, { ifNoneMatch: true }, RUN_REQUEST_MAX_BYTES);
  }

  // Bounded as listRunRequests: the keys are the console's to choose.
  async listPreviewRequests(
    fromMs: number,
    toMs: number,
    opts: RequestListOptions = {},
  ): Promise<{ ids: string[]; truncated: boolean; failure?: ListingFailure }> {
    return await this.listRequests(fromMs, toMs, opts, true);
  }

  async getPreviewRequest(id: string, signal?: AbortSignal): Promise<PreviewRequest | null> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a preview request id is a ULID");
    const key = stateKeys.consolePreviewRun(this.scope, id);
    return await this.getJson(PreviewRequest, key, RUN_REQUEST_MAX_BYTES, signal);
  }

  // previews/<key>.json as stored (the wizard binds a signature to their hash), or null.
  async getPreviewBytes(key: string, signal?: AbortSignal): Promise<Uint8Array | null> {
    if (!/^[0-9a-f]{64}$/.test(key)) throw new StateError("STATE_KEY_FOREIGN", "a preview key is a sha256");
    return await this.getBytes(stateKeys.preview(this.scope, key), PREVIEW_MAX_BYTES, signal);
  }

  // Write-once; same bytes are idempotent.
  async putPreviewOnce(key: string, bytes: Uint8Array, signal?: AbortSignal): Promise<"written" | "idempotent"> {
    if (!/^[0-9a-f]{64}$/.test(key)) throw new StateError("STATE_KEY_FOREIGN", "a preview key is a sha256");
    const k = stateKeys.preview(this.scope, key);
    return await this.recorded(k, async () => {
      if (bytes.byteLength > PREVIEW_MAX_BYTES) throw new StateError("STATE_OBJECT_INVALID", "a preview file is small");
      return await this.putBytesOnce(k, bytes, "application/json", undefined, undefined, signal);
    });
  }

  // ---- quiet measurements (MeasureRequest; src/run/quiet.ts) ----

  // Conditional, under console/runs/, same bucket policy.
  async putMeasureRequest(id: string, request: MeasureRequest): Promise<void> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a measure request id is a ULID");
    this.assertInstance(request.instance_id);
    const key = stateKeys.consoleMeasureRun(this.scope, id);
    await this.putJsonConditional(MeasureRequest, key, request, { ifNoneMatch: true }, RUN_REQUEST_MAX_BYTES);
  }

  listMeasureRequests(fromMs: number, toMs: number, max: number, signal?: AbortSignal): Promise<RequestIds> {
    return readRequestIds(this.s3, this.log, {
      bucket: this.bucket,
      prefix: `${stateKeys.consoleRuns(this.scope)}measure-`,
      fromMs,
      maxKeys: 1000,
      maxPages: 8,
      signal,
      newest: { through: toMs, limit: Math.max(0, max) },
    });
  }

  async getMeasureRequest(id: string, signal?: AbortSignal): Promise<MeasureRequest | null> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a measure request id is a ULID");
    const request = await this.getJson(
      MeasureRequest,
      stateKeys.consoleMeasureRun(this.scope, id),
      RUN_REQUEST_MAX_BYTES,
      signal,
    );
    return request === null || request.instance_id !== this.instance_id ? null : request;
  }

  async getRunRequest(id: string): Promise<RunRequest | null> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a run request id is a ULID");
    return await this.getJson(RunRequest, stateKeys.consoleRun(this.scope, id), RUN_REQUEST_MAX_BYTES);
  }

  // Written before acting: a lost precondition means another tick took it, so one press starts one run.
  async putRunRequestRecord(record: RunRequestRecord): Promise<void> {
    this.assertInstance(record.instance_id);
    const key = stateKeys.runRequested(this.scope, record.request_id);
    await this.putJsonConditional(RunRequestRecord, key, record, { ifNoneMatch: true }, RUN_REQUEST_RECORD_MAX_BYTES);
  }

  async getRunRequestRecord(id: string, signal?: AbortSignal): Promise<RunRequestRecord | null> {
    if (!RunId.safeParse(id).success) throw new StateError("STATE_KEY_FOREIGN", "a run request id is a ULID");
    return await this.getJson(
      RunRequestRecord,
      stateKeys.runRequested(this.scope, id),
      RUN_REQUEST_RECORD_MAX_BYTES,
      signal,
    );
  }

  // The gate and console keep their single-page limit. The optional daily observation can follow short pages.
  listRunRequestRecords(sinceMs: number, maxKeys = 1000, maxPages = 1, signal?: AbortSignal): Promise<RequestIds> {
    return readRequestIds(this.s3, this.log, {
      bucket: this.bucket,
      prefix: stateKeys.runsRequested(this.scope),
      fromMs: sinceMs,
      maxKeys,
      maxPages,
      signal,
    });
  }

  // Only writers ask. One refused here has no key of this store to lose, so its prefix stands for it in the record.
  private assertInstance(instanceId: string): void {
    if (instanceId !== this.instance_id) {
      this.runWrites.lose({ prefix: this.prefix, key: `${this.prefix}/` });
      throw new StateError(
        "STATE_KEY_FOREIGN",
        `object belongs to instance ${instanceId}, store is ${this.instance_id}`,
      );
    }
  }
}
