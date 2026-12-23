import { createHash } from "node:crypto";
import {
  type CloudWatchLogsClient,
  CreateLogStreamCommand,
  DescribeLogStreamsCommand,
  type DescribeLogStreamsCommandOutput,
  GetLogEventsCommand,
  PutLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { dateHeaderOf } from "../collectors/aws/clock.js";
import { parseUnknown } from "../json/parse.js";
import { obs as rootLog } from "../log.js";
import { LEDGER_LOG_GROUP, ledgerStreamName, ledgerStreamPrefix, RunLedgerRecord } from "../model/ledger.js";
import { chainHash, GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { type InstanceId, RunId, type Sha256Hex } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import { errorInfo } from "../obs/errors.js";
import { logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { parseAwsDate } from "../time/trusted.js";
import { canonicalJson } from "./chain.js";
import { awsErrorName, isStateError, type LedgerReadCode, StateError } from "./errors.js";
import type { StateStore } from "./s3.js";

// The append-only run ledger (8b): one record per run in CloudWatch Logs `/wardensec/ledger`, stream
// `wardensec/<run_id>`, mirrored to `ledger/head.json`. CWL is written first (then 10f), so the CWL record is the
// authority whenever the two heads disagree.
//
// Reading the ledger by what AWS recorded. CloudWatch Logs keeps two times per event: `timestamp`,
// which the writer chooses, and `ingestionTime`, which AWS sets when the event lands. GetLogEvents returns events in
// `timestamp` order, so that order is the writer's to choose. Every decision here uses the time AWS set instead:
// - a run stream is read whole, and the record it holds is the first one ingested. A later record with other bytes
//   is a rewrite, raised and never used; an identical one is a retried write and is ignored;
// - a stream of more than MAX_RUN_STREAM_EVENTS events is refused whole: no run writes more than one;
// - a record whose run id or `finished` lies more than FUTURE_TOLERANCE_MS after its own `ingestionTime` is refused;
// - a stream whose run id lies more than FUTURE_TOLERANCE_MS after the `Date` of the listing's answer is passed over
//   as a head without being read, so a far-future name cannot pin the head.
// A refused stream yields no record, and the head is the newest run before it. Each refusal is carried by code.

export type LedgerHeadStatus = "OK" | "BOOTSTRAP" | "PARTIAL_WRITE" | "MISMATCH";

export type LedgerMismatchReason =
  | "report_hash" // same run_id, different report_hash: LEDGER_MISMATCH CRITICAL
  | "chain_hash"
  | "cwl_missing" // S3 head present, no CWL record: the ordering cannot produce this
  | "s3_ahead" // S3 head newer than the CWL head: same
  | "chain_gap" // CWL head is more than one run ahead of the S3 head
  | "s3_head_invalid"
  | "rewritten"; // the CWL head's stream holds a later, different record for its run: LEDGER_REWRITE CRITICAL

// Why a run stream yields no record although it holds one.
export type LedgerRefusal =
  | "flooded" // more events than the cap, or more pages than the service should need: LEDGER_STREAM_FLOODED
  | "future_run_id" // the run id's ULID time is ahead of the time AWS set: RUN_RECORD_INVALID
  | "future_finished"; // the record's `finished` is ahead of its own ingestionTime: RUN_RECORD_INVALID

// One thing a ledger read found wrong, by code, for the run to raise. The run id is the stream's own, which passed
// the RunId pattern; no other text from the stream is carried.
export interface LedgerIssue {
  code: LedgerReadCode;
  reason: LedgerRefusal | "rewritten";
  run_id: RunId;
}

// What one run stream holds, read whole and in ingestion order.
export interface LedgerStreamRead {
  // The first record ingested for this run, or null: no stream, no record, or the stream was refused.
  record: RunLedgerRecord | null;
  // A record for this run with other canonical bytes was ingested after the first.
  rewritten: boolean;
  refused: LedgerRefusal | null;
  // Events read. Reading stops once the cap is passed, so a flood reads as one more than the cap.
  events: number;
  // The ingestionTime of the first record, epoch milliseconds; null when the stream holds none.
  ingested_at: number | null;
  // The SHA-256 of the first record's line, in its canonical form, as the Witness keeps it (`record_sha256`). Present
  // whenever a first record was found, refused or not.
  record_sha256?: Sha256Hex;
}

// the chained records of one profile that landed since a time, newest first, each with the time AWS ingested it and the
// SHA-256 of its line. `complete` is false when the walk could not reach back past `since` (a missing link, a refused
// stream, the listing cap): a reader that derives spend or a trip from it then fails closed.
export interface ChainedRecord {
  record: RunLedgerRecord;
  ingested_at: number;
  record_sha256: Sha256Hex;
}

export type LedgerWindow = { complete: true; records: ChainedRecord[] } | { complete: false; records: ChainedRecord[] };

// Stream pages the window listing reads, at most 2,000 streams of one profile.
export const LEDGER_WINDOW_PAGES = 40;
// How long before its record lands a run may have started: the listing reads past `since` by this much, so a run that
// started before `since` and landed after it is still found.
export const LEDGER_WINDOW_SLACK_MS = 24 * 3600 * 1000;

// Every run stream of one profile, oldest name first, as `warden verify --ledger` walks them.
export interface LedgerRunListing {
  run_ids: RunId[];
  // False when the listing stopped at its page cap before the group ran out.
  complete: boolean;
}

// The newest record of this profile that the listing accepts as a head, and what the listing passed over.
export interface CwlHead {
  record: RunLedgerRecord | null;
  rewritten: boolean;
  issues: LedgerIssue[];
}

export interface LedgerHeads {
  status: LedgerHeadStatus;
  reason?: LedgerMismatchReason;
  s3: RunLedgerRecord | null;
  cwl: RunLedgerRecord | null;
  // The record this run chains from; null on BOOTSTRAP.
  head: RunLedgerRecord | null;
  prev_chain_hash: Sha256Hex;
  repaired: boolean;
  // Streams the read refused or found rewritten, newest first. Empty when the ledger reads clean.
  issues: LedgerIssue[];
}

export type LedgerWriteStatus = "WRITTEN" | "IDEMPOTENT" | "MISMATCH";

export interface LedgerWriteResult {
  status: LedgerWriteStatus;
  stream: string;
}

export interface LedgerOptions {
  // the stream prefix and the head listing are the profile's own.
  profile?: RunProfile;
  logs: CloudWatchLogsClient;
  store: StateStore;
  instance_id: InstanceId;
  log_group?: string;
  log?: ObsLog;
  clock?: () => Date;
}

// CloudWatch Logs caps one event at 256 KiB; a run record is ~2 KB.
export const MAX_LEDGER_EVENT_BYTES = 256 * 1024;
// Pages of fifty streams shared by all prefixes of one head listing.
export const LEDGER_HEAD_PAGES = 10;
// Pages of fifty streams the whole-ledger listing reads: 200,000 streams, more than fifty years of hourly runs.
export const LEDGER_LIST_PAGES = 4000;
// A run stream holds one event. A retried PutLogEvents can add an identical second; more than this is a flood.
export const MAX_RUN_STREAM_EVENTS = 100;
// GetLogEvents pages one stream reads before refusing it as a flood. A page stops at 1 MB, so the cap's 101 events of
// 256 KiB need 26 pages and one more to see the end; a service that keeps handing out new tokens past that is not
// read further.
export const MAX_RUN_STREAM_PAGES = 32;
// How far a writer-set time may run ahead of the AWS-set time it is checked against.
export const FUTURE_TOLERANCE_MS = 5 * 60 * 1000;

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// The time in a run id: its first ten characters, Crockford base32, epoch milliseconds. NaN for anything that is not
// one, and callers read NaN as "in the future", so a bad id can never pass a time check.
export function ulidTimeMs(runId: string): number {
  if (runId.length !== 26) return Number.NaN;
  let ms = 0;
  for (const ch of runId.slice(0, 10)) {
    const digit = CROCKFORD.indexOf(ch);
    if (digit < 0) return Number.NaN;
    ms = ms * 32 + digit;
  }
  return ms;
}

// True when `ms` is no more than the tolerance after `aws`. Written so that NaN on either side is false.
function notAhead(ms: number, aws: number): boolean {
  return ms <= aws + FUTURE_TOLERANCE_MS;
}

// A full run's first ULID digit carries the top three bits of its 48-bit timestamp. Filter on that digit at
// CloudWatch so hourly log/ streams, the verdict-read metric and digits beyond the time bound consume no pages.
export async function* descendingLedgerRuns(input: {
  instanceId: InstanceId;
  profile: RunProfile;
  logGroup: string;
  maxPages: number;
  throughMs: number;
  signal?: AbortSignal;
  list: (command: DescribeLogStreamsCommand) => Promise<DescribeLogStreamsCommandOutput>;
}) {
  const prefix = ledgerStreamPrefix(input.instanceId, input.profile);
  const full = input.profile === "full";
  const first = Math.min(7, Math.floor(input.throughMs / 2 ** 45));
  let pages = 0;
  for (let digit = full ? first : 0; digit >= 0; digit--) {
    const filter = full ? `${prefix}${digit}` : prefix;
    const seen = new Set<string>();
    let nextToken: string | undefined;
    for (;;) {
      if (pages >= input.maxPages || input.signal?.aborted) return;
      pages++;
      const command = new DescribeLogStreamsCommand({
        logGroupName: input.logGroup,
        logStreamNamePrefix: filter,
        orderBy: "LogStreamName",
        descending: true,
        limit: 50,
        ...(nextToken === undefined ? {} : { nextToken }),
      });
      const answered = watchDate(command);
      const out = await input.list(command);
      const listedAt = answered();
      for (const { logStreamName: name } of out.logStreams ?? []) {
        if (!name?.startsWith(filter)) continue;
        const runId = RunId.safeParse(name.slice(prefix.length));
        if (runId.success) yield { runId: runId.data, listedAt };
      }
      nextToken = out.nextToken;
      if (nextToken === undefined || seen.has(nextToken)) break;
      seen.add(nextToken);
    }
  }
}

const NO_STREAM: LedgerStreamRead = Object.freeze({
  record: null,
  rewritten: false,
  refused: null,
  events: 0,
  ingested_at: null,
});

function issuesOf(runId: RunId, read: LedgerStreamRead): LedgerIssue[] {
  const out: LedgerIssue[] = [];
  if (read.refused === "flooded") out.push({ code: "LEDGER_STREAM_FLOODED", reason: "flooded", run_id: runId });
  if (read.refused === "future_run_id" || read.refused === "future_finished") {
    out.push({ code: "RUN_RECORD_INVALID", reason: read.refused, run_id: runId });
  }
  if (read.rewritten) out.push({ code: "LEDGER_REWRITE", reason: "rewritten", run_id: runId });
  return out;
}

function sameRecord(a: RunLedgerRecord, b: RunLedgerRecord): boolean {
  return a.report_hash === b.report_hash && a.chain_hash === b.chain_hash;
}

// Pure comparison of the two heads. Exported for the fault-injection fixtures (Coverage row). A CWL head whose stream
// was rewritten is MISMATCH before anything else is compared: the record is still the first ingested and still the
// head, but nothing is repaired from it.
export function classifyHeads(
  s3: RunLedgerRecord | null,
  cwl: RunLedgerRecord | null,
  options: { rewritten?: boolean } = {},
): LedgerHeads {
  const base = { s3, cwl, repaired: false, issues: [] };
  if (cwl !== null && options.rewritten === true) {
    return { ...base, status: "MISMATCH", reason: "rewritten", head: cwl, prev_chain_hash: cwl.chain_hash };
  }
  if (s3 === null && cwl === null) {
    return { ...base, status: "BOOTSTRAP", head: null, prev_chain_hash: GENESIS_CHAIN_HASH };
  }
  if (cwl === null && s3 !== null) {
    return { ...base, status: "MISMATCH", reason: "cwl_missing", head: s3, prev_chain_hash: s3.chain_hash };
  }
  if (cwl === null) throw new TypeError("unreachable");
  const head = { head: cwl, prev_chain_hash: cwl.chain_hash };
  if (s3 === null) return { ...base, ...head, status: "PARTIAL_WRITE" };
  if (s3.run_id === cwl.run_id) {
    if (s3.report_hash !== cwl.report_hash) return { ...base, ...head, status: "MISMATCH", reason: "report_hash" };
    if (s3.chain_hash !== cwl.chain_hash) return { ...base, ...head, status: "MISMATCH", reason: "chain_hash" };
    return { ...base, ...head, status: "OK" };
  }
  if (s3.run_id > cwl.run_id) return { ...base, ...head, status: "MISMATCH", reason: "s3_ahead" };
  if (cwl.prev_chain_hash === s3.chain_hash) return { ...base, ...head, status: "PARTIAL_WRITE" };
  return { ...base, ...head, status: "MISMATCH", reason: "chain_gap" };
}

export class Ledger {
  readonly instance_id: InstanceId;
  readonly profile: RunProfile;
  readonly log_group: string;
  private readonly logs: CloudWatchLogsClient;
  private readonly store: StateStore;
  private readonly log: ObsLog;
  private readonly clock: () => Date;

  constructor(options: LedgerOptions) {
    this.logs = options.logs;
    this.store = options.store;
    this.instance_id = options.instance_id;
    this.profile = options.profile ?? "full";
    this.log_group = options.log_group ?? LEDGER_LOG_GROUP;
    this.log = options.log ?? rootLog.child({ module: "ledger" });
    this.clock = options.clock ?? (() => new Date());
  }

  streamFor(runId: RunId): string {
    return ledgerStreamName(this.instance_id, runId, this.profile);
  }

  withProfile(profile: RunProfile): Ledger {
    if (profile === this.profile) return this;
    return new Ledger({
      profile,
      instance_id: this.instance_id,
      log_group: this.log_group,
      logs: this.logs,
      store: this.store.withProfile(profile),
      log: this.log,
      clock: this.clock,
    });
  }

  // The record a run's stream holds: the first ingested, or null when the stream is absent, holds none or was
  // refused. `readStream` says why.
  async recordFor(runId: RunId): Promise<RunLedgerRecord | null> {
    return (await this.readStream(runId)).record;
  }

  // The stream for one run, read whole and judged by ingestion order (see the head of this file).
  async readStream(runId: RunId): Promise<LedgerStreamRead> {
    const stream = this.streamFor(runId);
    const landed: Landed[] = [];
    let token: string | undefined;
    for (let page = 0; page < MAX_RUN_STREAM_PAGES; page++) {
      let out: { events?: { message?: string; ingestionTime?: number }[]; nextForwardToken?: string };
      try {
        out = await this.logs.send(
          new GetLogEventsCommand({
            logGroupName: this.log_group,
            logStreamName: stream,
            startFromHead: true,
            // Never more than one past the cap: that one is enough to know the stream is a flood.
            limit: MAX_RUN_STREAM_EVENTS + 1 - landed.length,
            ...(token === undefined ? {} : { nextToken: token }),
          }),
        );
      } catch (e) {
        if (page === 0 && awsErrorName(e) === "ResourceNotFoundException") return NO_STREAM;
        throw e;
      }
      for (const ev of out.events ?? []) {
        landed.push({ message: ev.message, ingestion_time: ev.ingestionTime, position: landed.length });
      }
      if (landed.length > MAX_RUN_STREAM_EVENTS) return refusedRead("flooded", landed.length);
      // CloudWatch Logs hands back the same forward token at the end of the stream.
      const next = out.nextForwardToken;
      if (next === undefined || next === token) return firstIngested(runId, landed);
      token = next;
    }
    return refusedRead("flooded", landed.length);
  }

  private newestRuns(maxPages: number, throughMs: number) {
    return descendingLedgerRuns({
      instanceId: this.instance_id,
      profile: this.profile,
      logGroup: this.log_group,
      maxPages,
      throughMs,
      list: (command) => this.logs.send(command),
    });
  }

  // Use the local clock plus skew to select the newest possible digit. Within the listed digits, judge each
  // name against the response Date (or the local clock if absent) and each record against its ingestion time.
  async latestCwlRecord(): Promise<CwlHead> {
    const issues: LedgerIssue[] = [];
    const now = this.clock().getTime();
    for await (const { runId, listedAt } of this.newestRuns(LEDGER_HEAD_PAGES, now + FUTURE_TOLERANCE_MS)) {
      if (!notAhead(ulidTimeMs(runId), listedAt ?? now)) {
        issues.push({ code: "RUN_RECORD_INVALID", reason: "future_run_id", run_id: runId });
        continue;
      }
      const read = await this.readStream(runId);
      issues.push(...issuesOf(runId, read));
      if (read.record !== null) return { record: read.record, rewritten: read.rewritten, issues };
    }
    return { record: null, rewritten: false, issues };
  }

  // Every run stream of this profile, ascending by name, for the auditor's walk to genesis. Names are the writer's
  // choice, so the walk orders what it reads by ingestionTime, never by this listing; a stream whose suffix is not a
  // bare run id (another profile's under the full prefix) is not this chain's and is left out.
  async listRuns(maxPages = LEDGER_LIST_PAGES): Promise<LedgerRunListing> {
    const prefix = ledgerStreamPrefix(this.instance_id, this.profile);
    const run_ids: RunId[] = [];
    let nextToken: string | undefined;
    for (let page = 0; page < maxPages; page++) {
      const out = await this.logs.send(
        new DescribeLogStreamsCommand({
          logGroupName: this.log_group,
          logStreamNamePrefix: prefix,
          orderBy: "LogStreamName",
          limit: 50,
          ...(nextToken === undefined ? {} : { nextToken }),
        }),
      );
      for (const s of out.logStreams ?? []) {
        const runId = RunId.safeParse(s.logStreamName?.slice(prefix.length));
        if (runId.success) run_ids.push(runId.data);
      }
      // A token equal to the one sent is the end of the group, as GetLogEvents does it.
      if (out.nextToken === undefined || out.nextToken === nextToken) return { run_ids, complete: true };
      nextToken = out.nextToken;
    }
    return { run_ids, complete: false };
  }

  // The chained window: from `head` back along prev_chain_hash, every record AWS ingested at or after `sinceMs`.
  // Streams are listed newest name first and read until one named before `sinceMs` less the slack has been read; the
  // records found are then linked from the head, so a stream nobody chained (a fork, a forged name) is never counted.
  // No head is an empty, complete window: nothing has run, so nothing was spent and nothing tripped. Read errors
  // propagate: the caller fails closed. `ownHead` is only for the run holding the record it just wrote.
  async chainedSince(
    head: RunLedgerRecord | null,
    sinceMs: number,
    opts: { ownHead?: boolean } = {},
  ): Promise<LedgerWindow> {
    if (head === null) return { complete: true, records: [] };
    const found: ChainedRecord[] = [];
    let own: LedgerStreamRead | undefined;
    for await (const { runId } of this.newestRuns(LEDGER_WINDOW_PAGES, ulidTimeMs(head.run_id))) {
      const read = await this.readStream(runId);
      if (runId === head.run_id) own = read;
      if (read.record !== null && read.ingested_at !== null && read.record_sha256 !== undefined) {
        found.push({ record: read.record, ingested_at: read.ingested_at, record_sha256: read.record_sha256 });
      }
      if (ulidTimeMs(runId) < sinceMs - LEDGER_WINDOW_SLACK_MS) break;
    }
    found.sort((a, b) => b.ingested_at - a.ingested_at);
    // the run's own just-written record is the first link only while its stream reads back empty, never refused,
    // and only when its chain_hash recomputes from its own fields; any other caller keeps the fail-closed walk.
    if (!found.some((c) => c.record.chain_hash === head.chain_hash)) {
      if (opts.ownHead !== true) return { complete: false, records: [] };
      own ??= await this.readStream(head.run_id);
      const at = Date.parse(head.finished);
      const clean = own.record === null && own.refused === null && own.events === 0;
      if (
        !clean ||
        !Number.isFinite(at) ||
        head.chain_hash !== chainHash(head.prev_chain_hash, head.report_hash, head.run_id)
      ) {
        return { complete: false, records: [] };
      }
      const sha = createHash("sha256").update(canonicalJson(head), "utf8").digest("hex") as Sha256Hex;
      found.unshift({ record: head, ingested_at: at, record_sha256: sha });
    }
    const records: ChainedRecord[] = [];
    let expected: Sha256Hex = head.chain_hash;
    let reached = false;
    for (const c of found) {
      if (c.record.chain_hash !== expected) continue;
      if (c.ingested_at < sinceMs) {
        reached = true;
        break;
      }
      records.push(c);
      expected = c.record.prev_chain_hash;
      if (expected === GENESIS_CHAIN_HASH) {
        reached = true;
        break;
      }
    }
    return { complete: reached, records };
  }

  // read both heads, classify, repair a one-behind S3 head from the CWL record.
  async readHeads(options: { repair?: boolean } = {}): Promise<LedgerHeads> {
    let s3: RunLedgerRecord | null = null;
    let invalidS3 = false;
    try {
      s3 = await this.store.getLedgerHead();
    } catch (e) {
      if (!isStateError(e, "STATE_OBJECT_INVALID")) throw e;
      invalidS3 = true;
    }
    const cwl = await this.latestCwlRecord();
    let heads: LedgerHeads = {
      ...classifyHeads(s3, cwl.record, { rewritten: cwl.rewritten }),
      issues: cwl.issues,
    };
    if (invalidS3) {
      heads = { ...heads, status: "MISMATCH", reason: "s3_head_invalid" };
    }
    const repairFrom = heads.status === "PARTIAL_WRITE" && options.repair !== false ? heads.cwl : null;
    if (repairFrom !== null) {
      try {
        await this.store.putLedgerHead(repairFrom);
        heads = { ...heads, repaired: true };
      } catch (e) {
        this.log.warn("ledger.head.repair_failed", { error: errorInfo(e), run_id: logId("run_id", repairFrom.run_id) });
      }
    }
    this.log.info("ledger.heads.read", {
      status: heads.status,
      reason: heads.reason,
      head_run_id: heads.head === null ? null : logId("run_id", heads.head.run_id),
      repaired: heads.repaired,
      rewritten: heads.issues.filter((i) => i.code === "LEDGER_REWRITE").length,
      flooded: heads.issues.filter((i) => i.code === "LEDGER_STREAM_FLOODED").length,
      invalid: heads.issues.filter((i) => i.code === "RUN_RECORD_INVALID").length,
    });
    return heads;
  }

  // idempotent by run_id. An existing record with the same hashes is a no-op; one with different hashes is
  // LEDGER_MISMATCH and nothing is appended. Nothing is appended either to a stream the read refused (a flood, or a
  // first record from the future): a record added there would never be read.
  async writeRecord(record: RunLedgerRecord): Promise<LedgerWriteResult> {
    const parsed = RunLedgerRecord.parse(record);
    if (parsed.instance_id !== this.instance_id) {
      throw new StateError("STATE_KEY_FOREIGN", `ledger record for instance ${parsed.instance_id}`);
    }
    const stream = this.streamFor(parsed.run_id);
    const message = canonicalJson(parsed);
    if (Buffer.byteLength(message, "utf8") > MAX_LEDGER_EVENT_BYTES) {
      throw new StateError("STATE_OBJECT_INVALID", `ledger record exceeds ${MAX_LEDGER_EVENT_BYTES} bytes`);
    }
    try {
      await this.logs.send(new CreateLogStreamCommand({ logGroupName: this.log_group, logStreamName: stream }));
    } catch (e) {
      if (awsErrorName(e) !== "ResourceAlreadyExistsException") {
        throw new StateError("LEDGER_WRITE_FAILED", "CreateLogStream failed", { key: stream, cause: e });
      }
    }
    const existing = await this.readStream(parsed.run_id);
    if (existing.refused !== null) return { status: "MISMATCH", stream };
    if (existing.record !== null) {
      return { status: sameRecord(existing.record, parsed) ? "IDEMPOTENT" : "MISMATCH", stream };
    }
    try {
      const response = await this.logs.send(
        new PutLogEventsCommand({
          logGroupName: this.log_group,
          logStreamName: stream,
          logEvents: [{ timestamp: this.clock().getTime(), message }],
        }),
      );
      const rejected = response.rejectedLogEventsInfo;
      if (
        response.rejectedEntityInfo !== undefined ||
        (rejected !== undefined &&
          (rejected.tooNewLogEventStartIndex !== undefined ||
            rejected.tooOldLogEventEndIndex !== undefined ||
            rejected.expiredLogEventEndIndex !== undefined))
      ) {
        throw new StateError("LEDGER_WRITE_FAILED", "PutLogEvents rejected the ledger event", { key: stream });
      }
    } catch (e) {
      if (isStateError(e, "LEDGER_WRITE_FAILED")) throw e;
      throw new StateError("LEDGER_WRITE_FAILED", "PutLogEvents failed", { key: stream, cause: e });
    }
    return { status: "WRITTEN", stream };
  }

  // the S3 mirror, written only after the CWL record.
  writeHead(record: RunLedgerRecord): Promise<void> {
    return this.store.putLedgerHead(record);
  }
}

// One event as GetLogEvents returned it, with its place in the answer.
interface Landed {
  message: string | undefined;
  ingestion_time: number | undefined;
  position: number;
}

function refusedRead(refused: LedgerRefusal, events: number): LedgerStreamRead {
  return { record: null, rewritten: false, refused, events, ingested_at: null };
}

// The record for `runId` in an event, with its canonical bytes, or null for anything else: junk, another run's
// record, a record that fails its schema. Bytes are compared as RFC 8785 of the JSON as written, so a retry with the
// same content in another key order is the same record and any changed value is not.
function parseRecord(message: string | undefined, runId: RunId): { record: RunLedgerRecord; bytes: string } | null {
  if (message === undefined) return null;
  try {
    const raw: unknown = parseUnknown(message);
    const r = RunLedgerRecord.safeParse(raw);
    if (!r.success || r.data.run_id !== runId) return null;
    return { record: r.data, bytes: canonicalJson(raw) };
  } catch {
    return null;
  }
}

// The whole stream, judged. Events are taken in ingestionTime order, ties in the order the service returned them
// (GetLogEvents carries no event id). An event without an ingestionTime cannot be placed and is not a candidate.
function firstIngested(runId: RunId, landed: readonly Landed[]): LedgerStreamRead {
  const ordered = landed
    .filter((e): e is Landed & { ingestion_time: number } => Number.isFinite(e.ingestion_time))
    .sort((a, b) => a.ingestion_time - b.ingestion_time || a.position - b.position);
  let first: { record: RunLedgerRecord; bytes: string; at: number } | null = null;
  let rewritten = false;
  for (const ev of ordered) {
    const parsed = parseRecord(ev.message, runId);
    if (parsed === null) continue;
    if (first === null) first = { ...parsed, at: ev.ingestion_time };
    else if (parsed.bytes !== first.bytes) rewritten = true;
  }
  if (first === null) return { ...NO_STREAM, events: landed.length };
  let refused: LedgerRefusal | null = null;
  if (!notAhead(ulidTimeMs(runId), first.at)) refused = "future_run_id";
  else if (!notAhead(Date.parse(first.record.finished), first.at)) refused = "future_finished";
  return {
    record: refused === null ? first.record : null,
    rewritten,
    refused,
    events: landed.length,
    ingested_at: first.at,
    record_sha256: createHash("sha256").update(first.bytes, "utf8").digest("hex"),
  };
}

// The `Date` header of the answer to `command`, read as it passes, as epoch milliseconds; null when there was none
// or it did not parse. Only the header is read. Clients that never run middleware (test doubles) give null.
function watchDate(command: DescribeLogStreamsCommand): () => number | null {
  let date: number | null = null;
  command.middlewareStack.add(
    (next) => async (args) => {
      const out = await next(args);
      date = parseAwsDate(dateHeaderOf(out.response));
      return out;
    },
    { step: "deserialize", priority: "low", name: "wardenLedgerListingDate" },
  );
  return () => date;
}
