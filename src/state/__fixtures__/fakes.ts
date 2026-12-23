import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
// Offline fakes for the state tests: an in-memory bucket and log group behind aws-sdk-client-mock. Nothing here
// names a real estate; both record a shared trace so ordering can be asserted across services.
import {
  CloudWatchLogsClient,
  CreateLogStreamCommand,
  type CreateLogStreamCommandInput,
  DescribeLogStreamsCommand,
  type DescribeLogStreamsCommandInput,
  GetLogEventsCommand,
  type GetLogEventsCommandInput,
  PutLogEventsCommand,
  type PutLogEventsCommandInput,
} from "@aws-sdk/client-cloudwatch-logs";
import {
  GetBucketVersioningCommand,
  GetObjectCommand,
  type GetObjectCommandInput,
  type GetObjectCommandOutput,
  GetObjectLockConfigurationCommand,
  HeadObjectCommand,
  type HeadObjectCommandInput,
  ListObjectsV2Command,
  type ListObjectsV2CommandInput,
  ListObjectVersionsCommand,
  type ListObjectVersionsCommandInput,
  PutObjectCommand,
  type PutObjectCommandInput,
  S3Client,
} from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { createObsLogger } from "../../log.js";
import {
  event,
  evidence,
  finding,
  ledgerRecord,
  manifest,
  PREV_RUN_ID,
  RUN_ID,
  SHA_A,
  SHA_B,
} from "../../model/__fixtures__/samples.js";
import type { RunLedgerRecord } from "../../model/ledger.js";
import { chainHash, GENESIS_CHAIN_HASH, type SnapshotManifest } from "../../model/manifest.js";
import type { RunId, Sha256Hex } from "../../model/primitives.js";
import { canonicalJson, reportHash } from "../chain.js";
import type { FindingsBoard, Snapshot } from "../s3.js";

// Tests assert on results, not log lines.
export const silentLog = createObsLogger({ level: "silent" });

export const BUCKET = "wardensec-state-123456789012-abcdefgh";
export const INSTANCE = "wardensec";
// Three runs in time order (ULIDs sort lexically).
export const RUN_A: RunId = PREV_RUN_ID;
export const RUN_B: RunId = RUN_ID;
export const RUN_C: RunId = "01J9Q7ZZZZZZZZZZZZZZZZZZZZ";

function awsError(name: string, status: number, message = name): Error {
  return Object.assign(new Error(message), { name, $metadata: { httpStatusCode: status } });
}

export interface FakeLock {
  enabled: boolean;
  mode?: "COMPLIANCE" | "GOVERNANCE";
  days?: number;
  years?: number;
}

export interface FakeBucket {
  client: S3Client;
  objects: Map<string, Uint8Array>;
  // The ContentType each PutObject carried, by key: the board's pages must be stored as HTML to open as HTML.
  metadata: Map<string, Record<string, string>>;
  contentTypes: Map<string, string>;
  trace: string[];
  versioning: string | undefined;
  lock: FakeLock | null;
  lockError: Error | null;
  failPut: (key: string) => Error | null;
  failGet: (key: string) => Error | null;
  failHead: (key: string) => Error | null;
  failList: Error | null;
  // A ContentLength HEAD reports in place of the stored one, by key: a store that misreports, or an object somebody
  // replaced with bytes of the same SHA-256 claim but another size.
  headLength: Map<string, number>;
  // The LastModified (epoch ms) a HEAD reports, by key; an object with none reports none.
  lastModified: Map<string, number>;
  // What each PutObject carried that S3 acts on, by key, last put first replaced: the write-once tests read these.
  puts: Map<string, { ifNoneMatch?: string; ifMatch?: string; checksumSha256?: string }>;
  // The full-object SHA-256 S3 stored with each object, base64, as HEAD returns it with ChecksumMode ENABLED. Only a
  // PutObject that asked for SHA-256 stores one; an object a test sets directly in `objects` has none.
  checksums: Map<string, string>;
  pageSize: number;
  // Versions S3 keeps beside the current one, by key: a rewrite that won a second version (ListObjectVersions).
  noncurrent: Map<string, number>;
  // Keys carrying a delete marker. A test that hides an object removes it from `objects` and adds its key here.
  deleteMarkers: Set<string>;
  failVersions: Error | null;
  // Every version S3 stored by key, oldest first, with the id it assigned (trusted state). A PutObject that lands and
  // the putJson/putGzJson helpers below each add one; a test that sets `objects` directly adds none, so the current
  // bytes then carry no version id S3 could name.
  versions: Map<string, { versionId: string; bytes: Uint8Array }[]>;
  // Set an object directly, as a writer outside Warden would: no condition and no SHA-256 stored beside it. Run
  // objects are written once, so the store never replaces one; a test that plays a stored run object changing under a
  // reader, a tamper or a later state it needs in place, sets the bytes here.
  putJson(key: string, value: unknown): void;
  putGzJson(key: string, value: unknown): void;
  getJson(key: string): unknown;
}

// A stable ETag per content, quoted as S3 quotes it: the conditional-write tests compare these.
export function etagOf(bytes: Uint8Array): string {
  return `"${createHash("sha256").update(bytes).digest("hex").slice(0, 32)}"`;
}

// The version id S3 would name for the current bytes of a key: the newest stored version when those are its bytes.
function currentVersionId(bucket: FakeBucket, key: string): string | undefined {
  const bytes = bucket.objects.get(key);
  const newest = bucket.versions.get(key)?.at(-1);
  return bytes !== undefined && newest !== undefined && newest.bytes === bytes ? newest.versionId : undefined;
}

// Version ids count per bucket, so two fresh buckets given the same writes assign the same ids, as two runs of one
// test compare their manifests byte for byte.
const versionSeq = new WeakMap<FakeBucket, number>();
function addVersion(bucket: FakeBucket, key: string, bytes: Uint8Array): string {
  const seq = (versionSeq.get(bucket) ?? 0) + 1;
  versionSeq.set(bucket, seq);
  const versionId = `v${String(seq).padStart(8, "0")}.fake`;
  const list = bucket.versions.get(key) ?? [];
  list.push({ versionId, bytes });
  bucket.versions.set(key, list);
  return versionId;
}

function bodyOf(bytes: Uint8Array): GetObjectCommandOutput["Body"] {
  return { transformToByteArray: () => Promise.resolve(bytes) } as unknown as GetObjectCommandOutput["Body"];
}

export function fakeBucket(trace: string[] = [], name = BUCKET): FakeBucket {
  const client = new S3Client({ region: "us-east-1", credentials: { accessKeyId: "x", secretAccessKey: "y" } });
  const bucket: FakeBucket = {
    client,
    objects: new Map(),
    contentTypes: new Map(),
    metadata: new Map(),
    trace,
    versioning: "Enabled",
    lock: { enabled: true, mode: "COMPLIANCE", days: 400 },
    lockError: null,
    failPut: () => null,
    failGet: () => null,
    failHead: () => null,
    failList: null,
    headLength: new Map(),
    lastModified: new Map(),
    puts: new Map(),
    checksums: new Map(),
    pageSize: 1000,
    noncurrent: new Map(),
    deleteMarkers: new Set(),
    failVersions: null,
    versions: new Map(),
    putJson(key, value) {
      const bytes = new Uint8Array(Buffer.from(canonicalJson(value), "utf8"));
      bucket.objects.set(key, bytes);
      addVersion(bucket, key, bytes);
      bucket.checksums.delete(key);
    },
    putGzJson(key, value) {
      const bytes = new Uint8Array(gzipSync(Buffer.from(canonicalJson(value), "utf8")));
      bucket.objects.set(key, bytes);
      addVersion(bucket, key, bytes);
      bucket.checksums.delete(key);
    },
    getJson(key) {
      const bytes = bucket.objects.get(key);
      if (bytes === undefined) throw new Error(`no object ${key}`);
      return JSON.parse(Buffer.from(bytes).toString("utf8"));
    },
  };
  const mock = mockClient(client);
  mock.on(GetBucketVersioningCommand).callsFake(() => {
    trace.push("s3:versioning");
    if (bucket.lockError !== null) throw bucket.lockError;
    return { Status: bucket.versioning };
  });
  mock.on(GetObjectLockConfigurationCommand).callsFake(() => {
    trace.push("s3:lock");
    if (bucket.lockError !== null) throw bucket.lockError;
    if (bucket.lock === null) throw awsError("ObjectLockConfigurationNotFoundError", 404);
    const rule =
      bucket.lock.mode === undefined
        ? undefined
        : { DefaultRetention: { Mode: bucket.lock.mode, Days: bucket.lock.days, Years: bucket.lock.years } };
    return { ObjectLockConfiguration: { ObjectLockEnabled: bucket.lock.enabled ? "Enabled" : undefined, Rule: rule } };
  });
  mock.on(PutObjectCommand).callsFake((input: PutObjectCommandInput) => {
    const key = input.Key ?? "";
    trace.push(`s3:put ${key}`);
    if (input.Bucket !== name) throw awsError("AccessDenied", 403);
    const err = bucket.failPut(key);
    if (err !== null) throw err;
    const body = input.Body;
    if (!(body instanceof Uint8Array)) throw new Error("fake bucket expects a Uint8Array body");
    // As S3 does: a ChecksumSHA256 that is not the body's is refused before anything is stored.
    const sum = createHash("sha256").update(body).digest("base64");
    if (input.ChecksumSHA256 !== undefined && input.ChecksumSHA256 !== sum) throw awsError("BadDigest", 400);
    bucket.puts.set(key, {
      ...(input.IfNoneMatch === undefined ? {} : { ifNoneMatch: input.IfNoneMatch }),
      ...(input.IfMatch === undefined ? {} : { ifMatch: input.IfMatch }),
      ...(input.ChecksumSHA256 === undefined ? {} : { checksumSha256: input.ChecksumSHA256 }),
    });
    const existing = bucket.objects.get(key);
    if (input.IfNoneMatch === "*" && existing !== undefined) throw awsError("PreconditionFailed", 412);
    if (input.IfMatch !== undefined && (existing === undefined || etagOf(existing) !== input.IfMatch)) {
      throw awsError("PreconditionFailed", 412);
    }
    const stored = new Uint8Array(body);
    bucket.objects.set(key, stored);
    const versionId = addVersion(bucket, key, stored);
    if (input.ChecksumSHA256 !== undefined || input.ChecksumAlgorithm === "SHA256") bucket.checksums.set(key, sum);
    else bucket.checksums.delete(key);
    bucket.metadata.set(key, input.Metadata ?? {});
    if (input.ContentType !== undefined) bucket.contentTypes.set(key, input.ContentType);
    return { ETag: etagOf(stored), VersionId: versionId };
  });
  mock.on(GetObjectCommand).callsFake((input: GetObjectCommandInput) => {
    const key = input.Key ?? "";
    trace.push(`s3:get ${key}`);
    const err = bucket.failGet(key);
    if (err !== null) throw err;
    if (input.VersionId !== undefined) {
      const version = bucket.versions.get(key)?.find((v) => v.versionId === input.VersionId);
      if (version === undefined) throw awsError("NoSuchVersion", 404, "The specified version does not exist.");
      const b = version.bytes;
      return { Body: bodyOf(b), ContentLength: b.byteLength, ETag: etagOf(b), VersionId: version.versionId };
    }
    const bytes = bucket.objects.get(key);
    if (bytes === undefined) throw awsError("NoSuchKey", 404, "The specified key does not exist.");
    const versionId = currentVersionId(bucket, key);
    return {
      Body: bodyOf(bytes),
      Metadata: bucket.metadata.get(key),
      ContentLength: bytes.byteLength,
      ETag: etagOf(bytes),
      ...(bucket.lastModified.has(key) ? { LastModified: new Date(bucket.lastModified.get(key) as number) } : {}),
      ...(versionId === undefined ? {} : { VersionId: versionId }),
    };
  });
  mock.on(HeadObjectCommand).callsFake((input: HeadObjectCommandInput) => {
    const key = input.Key ?? "";
    trace.push(`s3:head ${key}`);
    const err = bucket.failHead(key);
    if (err !== null) throw err;
    const bytes = bucket.objects.get(key);
    if (bytes === undefined) throw awsError("NotFound", 404);
    // A checksum is stored only with an object that was put with one, and set beside the bytes here only while those
    // are the bytes it was computed over: an object a test replaced in `objects` reads as stored without one.
    const sum = bucket.checksums.get(key);
    const current = sum !== undefined && createHash("sha256").update(bytes).digest("base64") === sum;
    const versionId = currentVersionId(bucket, key);
    return {
      Metadata: bucket.metadata.get(key),
      ContentLength: bucket.headLength.get(key) ?? bytes.byteLength,
      ETag: etagOf(bytes),
      ...(bucket.lastModified.has(key) ? { LastModified: new Date(bucket.lastModified.get(key) as number) } : {}),
      ...(versionId === undefined ? {} : { VersionId: versionId }),
      ...(input.ChecksumMode === "ENABLED" && current ? { ChecksumSHA256: sum, ChecksumType: "FULL_OBJECT" } : {}),
    };
  });
  mock.on(ListObjectsV2Command).callsFake((input: ListObjectsV2CommandInput) => {
    const prefix = input.Prefix ?? "";
    trace.push(`s3:list ${prefix}`);
    if (bucket.failList !== null) throw bucket.failList;
    // StartAfter and MaxKeys are honoured, because the tick gate's bounding against a hostile console is exactly
    // these two parameters: a fake that ignored them would let a test pass that S3 would not.
    const after = input.StartAfter ?? "";
    const keys = [...bucket.objects.keys()].filter((k) => k.startsWith(prefix) && k > after).sort();
    const size = Math.min(bucket.pageSize, input.MaxKeys ?? bucket.pageSize);
    const start = input.ContinuationToken === undefined ? 0 : Number(input.ContinuationToken);
    const page = keys.slice(start, start + size);
    const truncated = start + size < keys.length;
    return {
      Contents: page.map((Key) => ({ Key })),
      IsTruncated: truncated,
      NextContinuationToken: truncated ? String(start + size) : undefined,
    };
  });
  mock.on(ListObjectVersionsCommand).callsFake((input: ListObjectVersionsCommandInput) => {
    const prefix = input.Prefix ?? "";
    trace.push(`s3:versions ${prefix}`);
    if (bucket.failVersions !== null) throw bucket.failVersions;
    // One entry per version in key order: the current object, then its noncurrent versions, then a delete marker. The
    // page token is the entry index, carried in VersionIdMarker as S3 carries an opaque id there.
    const keys = [...new Set([...bucket.objects.keys(), ...bucket.noncurrent.keys(), ...bucket.deleteMarkers])]
      .filter((k) => k.startsWith(prefix))
      .sort();
    const entries: { Key: string; marker: boolean; IsLatest: boolean }[] = [];
    for (const Key of keys) {
      const marked = bucket.deleteMarkers.has(Key);
      if (marked) entries.push({ Key, marker: true, IsLatest: true });
      if (bucket.objects.has(Key)) entries.push({ Key, marker: false, IsLatest: !marked });
      for (let i = 0; i < (bucket.noncurrent.get(Key) ?? 0); i += 1)
        entries.push({ Key, marker: false, IsLatest: false });
    }
    const start = input.VersionIdMarker === undefined ? 0 : Number(input.VersionIdMarker);
    const page = entries.slice(start, start + bucket.pageSize);
    const truncated = start + bucket.pageSize < entries.length;
    return {
      Versions: page.filter((e) => !e.marker).map(({ Key, IsLatest }) => ({ Key, IsLatest })),
      DeleteMarkers: page.filter((e) => e.marker).map(({ Key, IsLatest }) => ({ Key, IsLatest })),
      IsTruncated: truncated,
      ...(truncated ? { NextKeyMarker: page.at(-1)?.Key, NextVersionIdMarker: String(start + page.length) } : {}),
    };
  });
  return bucket;
}

// The two times CloudWatch Logs keeps per event: `timestamp`, which the writer chooses, and `ingestionTime`, which AWS
// sets when the event lands.
export interface FakeLogStamp {
  timestamp: number;
  ingestionTime: number;
}

// Where a seeded event without a stamp lands: event i of a stream at FAKE_INGEST_BASE + i seconds. It is the sample
// records' `finished`, so a seeded record reads as written the moment its run ended.
export const FAKE_INGEST_BASE = Date.parse("2026-09-08T06:20:00Z");

export interface FakeLogGroup {
  client: CloudWatchLogsClient;
  streams: Map<string, string[]>;
  // Stamps by stream and event position. A position with no stamp reads as written at FAKE_INGEST_BASE + i seconds.
  stamps: Map<string, (FakeLogStamp | undefined)[]>;
  // When AWS lands the next PutLogEvents event. By default a second after the last one, from a minute past
  // FAKE_INGEST_BASE; a test whose runs follow their own clock (the offline estate) lands events on that clock.
  ingestClock: () => number;
  // The most events one GetLogEvents page returns, below the caller's limit (AWS also stops a page at 1 MB).
  pageSize: number;
  trace: string[];
  failCreate: Error | null;
  failPut: Error | null;
  failDescribe: Error | null;
  // Reads that come back empty after each PutLogEvents on a stream, as CloudWatch Logs may answer a moment after
  // accepting a record (persist_post's read-back waits for it).
  lateGets: number;
}

export function fakeLogGroup(trace: string[] = []): FakeLogGroup {
  let landed = FAKE_INGEST_BASE + 60_000;
  const client = new CloudWatchLogsClient({
    region: "us-east-1",
    credentials: { accessKeyId: "x", secretAccessKey: "y" },
  });
  const group: FakeLogGroup = {
    client,
    streams: new Map(),
    stamps: new Map(),
    ingestClock: () => {
      landed += 1000;
      return landed;
    },
    pageSize: 10_000,
    trace,
    failCreate: null,
    failPut: null,
    failDescribe: null,
    lateGets: 0,
  };
  const late = new Map<string, number>();
  const mock = mockClient(client);
  mock.on(CreateLogStreamCommand).callsFake((input: CreateLogStreamCommandInput) => {
    const name = input.logStreamName ?? "";
    trace.push(`logs:create ${name}`);
    if (group.failCreate !== null) throw group.failCreate;
    if (group.streams.has(name)) throw awsError("ResourceAlreadyExistsException", 400);
    group.streams.set(name, []);
    return {};
  });
  mock.on(PutLogEventsCommand).callsFake((input: PutLogEventsCommandInput) => {
    const name = input.logStreamName ?? "";
    trace.push(`logs:put ${name}`);
    if (group.failPut !== null) throw group.failPut;
    const events = group.streams.get(name);
    if (events === undefined) throw awsError("ResourceNotFoundException", 400);
    const stamps = group.stamps.get(name) ?? [];
    group.stamps.set(name, stamps);
    for (const ev of input.logEvents ?? []) {
      stamps[events.length] = { timestamp: ev.timestamp ?? 0, ingestionTime: group.ingestClock() };
      events.push(ev.message ?? "");
    }
    if (group.lateGets > 0) late.set(name, group.lateGets);
    return { nextSequenceToken: "1" };
  });
  mock.on(GetLogEventsCommand).callsFake((input: GetLogEventsCommandInput) => {
    const name = input.logStreamName ?? "";
    trace.push(`logs:get ${name}`);
    const events = group.streams.get(name);
    if (events === undefined) throw awsError("ResourceNotFoundException", 400);
    const owed = late.get(name) ?? 0;
    if (owed > 0 && group.lateGets > 0) {
      late.set(name, owed - 1);
      return { events: [], nextForwardToken: input.nextToken, nextBackwardToken: "b/0" };
    }
    // As the service does: events in the order of the writer's `timestamp` (ties in landing order), pages from the
    // head, and at the end of the stream the same forward token the caller sent.
    const stamps = group.stamps.get(name) ?? [];
    const all = events
      .map((message, i) => {
        const stamp = stamps[i] ?? {
          timestamp: FAKE_INGEST_BASE + i * 1000,
          ingestionTime: FAKE_INGEST_BASE + i * 1000,
        };
        return { message, ...stamp };
      })
      .sort((a, b) => a.timestamp - b.timestamp || a.ingestionTime - b.ingestionTime);
    const start = input.nextToken === undefined ? 0 : Number(input.nextToken.slice(2));
    const size = Math.min(group.pageSize, input.limit ?? 10_000);
    const page = all.slice(start, start + size);
    return { events: page, nextForwardToken: `f/${start + page.length}`, nextBackwardToken: `b/${start}` };
  });
  mock.on(DescribeLogStreamsCommand).callsFake((input: DescribeLogStreamsCommandInput) => {
    trace.push(`logs:describe ${input.logStreamNamePrefix ?? ""}`);
    if (group.failDescribe !== null) throw group.failDescribe;
    const prefix = input.logStreamNamePrefix ?? "";
    const names = [...group.streams.keys()].filter((n) => n.startsWith(prefix)).sort();
    if (input.descending === true) names.reverse();
    // Pages of `limit`, with a token while more remain, as the service pages.
    const start = input.nextToken === undefined ? 0 : Number(input.nextToken.slice(2));
    const size = input.limit ?? 50;
    const more = start + size < names.length;
    return {
      logStreams: names.slice(start, start + size).map((logStreamName) => ({ logStreamName })),
      ...(more ? { nextToken: `d/${start + size}` } : {}),
    };
  });
  return group;
}

// --- sample objects keyed by run ---

export function manifestFor(runId: RunId, patch: Partial<SnapshotManifest> = {}): SnapshotManifest {
  const base = { ...manifest(), ...patch, run_id: runId };
  return { ...base, chain_hash: chainHash(base.prev_chain_hash, base.report_hash, runId) };
}

export function ledgerFor(
  runId: RunId,
  prev: Sha256Hex,
  patch: Partial<RunLedgerRecord> = {},
  report: Sha256Hex = SHA_B,
): RunLedgerRecord {
  const base = {
    ...ledgerRecord(),
    ...patch,
    run_id: runId,
    prev_chain_hash: prev,
    report_hash: report,
    baseline_status: prev === GENESIS_CHAIN_HASH ? ("NONE" as const) : ("OK" as const),
  };
  return { ...base, chain_hash: chainHash(prev, report, runId) };
}

export function snapshotFor(runId: RunId): Snapshot {
  return {
    schema_version: "1.0",
    run_id: runId,
    instance_id: INSTANCE,
    evidence: [{ ...evidence(), collector_run_id: runId }],
    events: [event()],
  };
}

export function boardFor(runId: RunId, findings = [finding()]): FindingsBoard {
  return { schema_version: "1.0", run_id: runId, instance_id: INSTANCE, report_hash: reportHash(findings), findings };
}

export { SHA_A, SHA_B };
