import { Readable } from "node:stream";
import { CloudWatchLogsClient, PutLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { describe, expect, it } from "vitest";
import type { RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import {
  BUCKET,
  FAKE_INGEST_BASE,
  type FakeLogStamp,
  fakeBucket,
  fakeLogGroup,
  INSTANCE,
  ledgerFor,
  RUN_A,
  RUN_B,
  RUN_C,
  SHA_A,
  silentLog,
} from "./__fixtures__/fakes.js";
import { canonicalJson } from "./chain.js";
import { LEDGER_READ_CODES } from "./errors.js";
import {
  classifyHeads,
  descendingLedgerRuns,
  FUTURE_TOLERANCE_MS,
  LEDGER_HEAD_PAGES,
  Ledger,
  MAX_LEDGER_EVENT_BYTES,
  MAX_RUN_STREAM_EVENTS,
  MAX_RUN_STREAM_PAGES,
  ulidTimeMs,
} from "./ledger.js";
import { StateStore } from "./s3.js";

const A = ledgerFor(RUN_A, GENESIS_CHAIN_HASH);
const B = ledgerFor(RUN_B, A.chain_hash);
const C = ledgerFor(RUN_C, B.chain_hash);

function rig(now = FAKE_INGEST_BASE) {
  const trace: string[] = [];
  const bucket = fakeBucket(trace);
  const group = fakeLogGroup(trace);
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const ledger = new Ledger({
    logs: group.client,
    store,
    instance_id: INSTANCE,
    clock: () => new Date(now),
    log: silentLog,
  });
  const seedCwl = (...records: (typeof A)[]) => {
    for (const r of records) group.streams.set(`${INSTANCE}/${r.run_id}`, [canonicalJson(r)]);
  };
  return { trace, bucket, group, store, ledger, seedCwl };
}

describe("classifyHeads", () => {
  it("BOOTSTRAP when neither head exists; chains from genesis", () => {
    expect(classifyHeads(null, null)).toMatchObject({
      status: "BOOTSTRAP",
      head: null,
      prev_chain_hash: GENESIS_CHAIN_HASH,
    });
  });

  it("OK when both heads carry the same run and hashes", () => {
    expect(classifyHeads(B, B)).toMatchObject({ status: "OK", head: B, prev_chain_hash: B.chain_hash });
  });

  it("PARTIAL_WRITE when the S3 head is missing or exactly one run behind a linked CWL head", () => {
    expect(classifyHeads(null, B)).toMatchObject({ status: "PARTIAL_WRITE", head: B });
    expect(classifyHeads(A, B)).toMatchObject({ status: "PARTIAL_WRITE", head: B, prev_chain_hash: B.chain_hash });
  });

  it("MISMATCH on a report_hash or chain_hash divergence for the same run_id", () => {
    const forged = ledgerFor(RUN_B, A.chain_hash, {}, SHA_A);
    expect(classifyHeads(forged, B)).toMatchObject({ status: "MISMATCH", reason: "report_hash", head: B });
    expect(classifyHeads({ ...B, chain_hash: SHA_A }, B)).toMatchObject({ status: "MISMATCH", reason: "chain_hash" });
  });

  it("MISMATCH on heads the write ordering cannot produce", () => {
    expect(classifyHeads(B, null)).toMatchObject({ status: "MISMATCH", reason: "cwl_missing", head: B });
    expect(classifyHeads(B, A)).toMatchObject({ status: "MISMATCH", reason: "s3_ahead", head: A });
    expect(classifyHeads(A, C)).toMatchObject({ status: "MISMATCH", reason: "chain_gap", head: C });
  });
});

describe("Ledger.readHeads", () => {
  it("reads the newest CWL stream and the S3 mirror and agrees", async () => {
    const { ledger, store, seedCwl, trace } = rig();
    seedCwl(A, B);
    await store.putLedgerHead(B);
    trace.length = 0;
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ status: "OK", repaired: false, prev_chain_hash: B.chain_hash });
    // The whole stream is read: a page, then the page that hands back the same token at the end of the stream.
    expect(trace).toEqual([
      `s3:get ${stateKeys.ledgerHead(INSTANCE)}`,
      `logs:describe ${INSTANCE}/0`,
      `logs:get ${INSTANCE}/${RUN_B}`,
      `logs:get ${INSTANCE}/${RUN_B}`,
    ]);
  });

  it.each([600, 2100])("reads the full head and window beside %i hourly log streams", async (count) => {
    const { ledger, store, group, trace } = rig();
    const hourly = ledger.withProfile("log");
    for (let i = 0; i < count; i++) group.streams.set(hourly.streamFor(runAt(FAKE_INGEST_BASE - i * HOUR)), []);
    group.streams.set(`${INSTANCE}/verdict-read`, []);
    // One full page of empty full-run streams precedes the newest commit.
    for (let i = 0; i < 50; i++) group.streams.set(ledger.streamFor(runAt(FAKE_INGEST_BASE - i)), []);
    seed(group, RUN_A, [{ message: canonicalJson(A), ingestionTime: FAKE_INGEST_BASE }]);
    seed(group, RUN_B, [{ message: canonicalJson(B), ingestionTime: FAKE_INGEST_BASE + 1 }]);
    await store.putLedgerHead(B);
    expect(await ledger.readHeads()).toMatchObject({ status: "OK", head: B, issues: [] });
    const window = await ledger.chainedSince(B, ulidTimeMs(RUN_A));
    expect(window.complete).toBe(true);
    expect(window.records.map((r) => r.record.run_id)).toEqual([RUN_B, RUN_A]);
    expect(trace.filter((t) => t === `logs:describe ${INSTANCE}/0`)).toHaveLength(4);
    expect(trace).not.toContain(`logs:describe ${INSTANCE}/`);
    expect(trace.some((t) => t.includes("/log/") || t.includes("/verdict-read"))).toBe(false);
  });

  it("keeps the hourly profile on its own prefix", async () => {
    const { ledger, group, seedCwl, trace } = rig();
    seedCwl(B);
    const hourly = ledger.withProfile("log");
    const log = ledgerFor(RUN_A, GENESIS_CHAIN_HASH, { profile: "log" });
    group.streams.set(hourly.streamFor(RUN_A), [canonicalJson(log)]);
    expect((await hourly.latestCwlRecord()).record).toEqual(log);
    expect(await hourly.chainedSince(log, 0)).toMatchObject({ complete: true, records: [{ record: log }] });
    expect(trace.filter((t) => t.startsWith("logs:describe"))).toEqual(Array(2).fill(`logs:describe ${INSTANCE}/log/`));
  });

  it("walks a chain across the ULID digit boundary and resets the page token for each prefix", async () => {
    const { ledger, group } = rig();
    const at = 2 ** 45;
    const older = ledgerFor(runAt(at - 1), GENESIS_CHAIN_HASH);
    const newer = ledgerFor(runAt(at), older.chain_hash);
    seed(group, older.run_id, [{ message: canonicalJson(older), ingestionTime: at - 1 }]);
    seed(group, newer.run_id, [{ message: canonicalJson(newer), ingestionTime: at }]);
    for (let i = 1; i <= 50; i++) group.streams.set(ledger.streamFor(runAt(at + i)), []);
    const window = await ledger.chainedSince(newer, at - 1);
    expect(window.complete).toBe(true);
    expect(window.records.map((r) => r.record)).toEqual([newer, older]);
  });

  it("retains all ten head pages even with many streams in a future digit", async () => {
    const { ledger, group, trace, seedCwl } = rig();
    seedCwl(B);
    for (let i = 0; i < 151; i++) group.streams.set(ledger.streamFor(runAt(7 * 2 ** 45 + i)), []);
    // Within the current digit, the newest acceptable record is the last entry on the last allowed page.
    for (let i = 0; i < LEDGER_HEAD_PAGES * 50 - 1; i++)
      group.streams.set(ledger.streamFor(runAt(FAKE_INGEST_BASE + HOUR + i)), []);
    const head = await ledger.latestCwlRecord();
    expect(head.record).toEqual(B);
    expect(head.issues).toHaveLength(LEDGER_HEAD_PAGES * 50 - 1);
    expect(trace.filter((t) => t.startsWith("logs:describe"))).toEqual(
      Array(LEDGER_HEAD_PAGES).fill(`logs:describe ${INSTANCE}/0`),
    );
  });

  it("includes the next digit when clock skew reaches its first millisecond", async () => {
    const at = 2 ** 45;
    const { ledger, group, trace } = rig(at - FUTURE_TOLERANCE_MS);
    const head = ledgerFor(runAt(at), GENESIS_CHAIN_HASH);
    seed(group, head.run_id, [{ message: canonicalJson(head), ingestionTime: at }]);
    expect((await ledger.latestCwlRecord()).record).toEqual(head);
    expect(trace.filter((t) => t.startsWith("logs:describe"))).toEqual([`logs:describe ${INSTANCE}/1`]);
  });

  it.each([{ tokens: ["a", "a"] }, { tokens: ["a", "b", "a"] }])(
    "stops a repeated token within one digit and continues with a fresh cursor ($tokens)",
    async ({ tokens }) => {
      const requests: [string | undefined, string | undefined][] = [];
      const runs = descendingLedgerRuns({
        instanceId: INSTANCE,
        profile: "full",
        logGroup: "ledger",
        maxPages: LEDGER_HEAD_PAGES,
        throughMs: 2 ** 45,
        list: ({ input }) => {
          requests.push([input.logStreamNamePrefix, input.nextToken]);
          if (input.logStreamNamePrefix === `${INSTANCE}/1`)
            return Promise.resolve({ $metadata: {}, nextToken: tokens[(requests.length - 1) % tokens.length] });
          return Promise.resolve({ $metadata: {}, logStreams: [{ logStreamName: `${INSTANCE}/${RUN_B}` }] });
        },
      });
      const found = [];
      for await (const { runId } of runs) found.push(runId);
      expect(found).toEqual([RUN_B]);
      expect(requests).toEqual([
        ...[undefined, ...tokens.slice(0, -1)].map((token) => [`${INSTANCE}/1`, token]),
        [`${INSTANCE}/0`, undefined],
      ]);
    },
  );

  it("stops at the shared head page limit", async () => {
    const { ledger, group, trace } = rig();
    for (let i = 0; i < LEDGER_HEAD_PAGES * 50; i++)
      group.streams.set(ledger.streamFor(runAt(FAKE_INGEST_BASE - i)), []);
    expect((await ledger.latestCwlRecord()).record).toBeNull();
    expect(trace.filter((t) => t.startsWith("logs:describe"))).toHaveLength(LEDGER_HEAD_PAGES);
  });

  it("repairs a one-behind S3 head from the CWL record and says so", async () => {
    const { ledger, store, bucket, seedCwl } = rig();
    seedCwl(A, B);
    await store.putLedgerHead(A);
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ status: "PARTIAL_WRITE", repaired: true, head: B });
    expect(bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(B);
    const again = await ledger.readHeads();
    expect(again.status).toBe("OK");
  });

  it("leaves the head alone when repair is off or the write fails", async () => {
    const { ledger, store, bucket, seedCwl } = rig();
    seedCwl(A, B);
    await store.putLedgerHead(A);
    expect(await ledger.readHeads({ repair: false })).toMatchObject({ status: "PARTIAL_WRITE", repaired: false });
    bucket.failPut = () => new Error("SlowDown");
    expect(await ledger.readHeads()).toMatchObject({ status: "PARTIAL_WRITE", repaired: false });
    expect(bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(A);
  });

  it("reports LEDGER_MISMATCH when the same run_id carries a different report_hash", async () => {
    const { ledger, store, seedCwl } = rig();
    seedCwl(A, B);
    await store.putLedgerHead(ledgerFor(RUN_B, A.chain_hash, {}, SHA_A));
    expect(await ledger.readHeads()).toMatchObject({ status: "MISMATCH", reason: "report_hash", repaired: false });
  });

  it("is BOOTSTRAP with nothing on either side, MISMATCH with an S3 head and no CWL stream, and on a corrupt head", async () => {
    const { ledger, store, bucket, group } = rig();
    expect(await ledger.readHeads()).toMatchObject({ status: "BOOTSTRAP", prev_chain_hash: GENESIS_CHAIN_HASH });
    await store.putLedgerHead(B);
    expect(await ledger.readHeads()).toMatchObject({ status: "MISMATCH", reason: "cwl_missing", head: B });
    bucket.putJson(stateKeys.ledgerHead(INSTANCE), { run_id: RUN_B });
    group.streams.set(`${INSTANCE}/${RUN_B}`, [canonicalJson(B)]);
    expect(await ledger.readHeads()).toMatchObject({ status: "MISMATCH", reason: "s3_head_invalid", head: B });
  });

  it("skips streams that are not run records and other instances' streams", async () => {
    const { ledger, group } = rig();
    group.streams.set(`${INSTANCE}/${RUN_B}`, [canonicalJson(B)]);
    group.streams.set(`${INSTANCE}/zzzz-not-a-run`, ["{}"]);
    group.streams.set(`${INSTANCE}/${RUN_C}`, ["not json", "{}"]);
    group.streams.set(`${INSTANCE}-sat/${RUN_C}`, [canonicalJson(C)]);
    expect(await ledger.readHeads()).toMatchObject({ status: "PARTIAL_WRITE", head: B });
  });
});

describe("Ledger.writeRecord", () => {
  it("creates the stream, appends once, and is a no-op for the same record", async () => {
    const { ledger, group, trace } = rig();
    expect(await ledger.writeRecord(A)).toEqual({ status: "WRITTEN", stream: `${INSTANCE}/${RUN_A}` });
    expect(trace).toEqual([
      `logs:create ${INSTANCE}/${RUN_A}`,
      `logs:get ${INSTANCE}/${RUN_A}`,
      `logs:get ${INSTANCE}/${RUN_A}`,
      `logs:put ${INSTANCE}/${RUN_A}`,
    ]);
    expect(group.streams.get(`${INSTANCE}/${RUN_A}`)).toEqual([canonicalJson(A)]);
    trace.length = 0;
    expect(await ledger.writeRecord(A)).toEqual({ status: "IDEMPOTENT", stream: `${INSTANCE}/${RUN_A}` });
    expect(trace).not.toContain(`logs:put ${INSTANCE}/${RUN_A}`);
    expect(group.streams.get(`${INSTANCE}/${RUN_A}`)).toHaveLength(1);
  });

  it("refuses to append a different record for an existing run_id", async () => {
    const { ledger, group } = rig();
    await ledger.writeRecord(A);
    const forged = ledgerFor(RUN_A, GENESIS_CHAIN_HASH, {}, SHA_A);
    expect(await ledger.writeRecord(forged)).toMatchObject({ status: "MISMATCH" });
    expect(group.streams.get(`${INSTANCE}/${RUN_A}`)).toHaveLength(1);
  });

  it("surfaces CWL failures as LEDGER_WRITE_FAILED and rejects foreign or oversized records", async () => {
    const { ledger, group } = rig();
    group.failCreate = new Error("AccessDeniedException");
    await expect(ledger.writeRecord(A)).rejects.toMatchObject({ code: "LEDGER_WRITE_FAILED" });
    group.failCreate = null;
    group.failPut = new Error("ServiceUnavailable");
    await expect(ledger.writeRecord(A)).rejects.toMatchObject({ code: "LEDGER_WRITE_FAILED" });
    await expect(ledger.writeRecord({ ...A, instance_id: "sat-1" })).rejects.toMatchObject({
      code: "STATE_KEY_FOREIGN",
    });
    await expect(ledger.writeRecord({ ...A, chain_hash: SHA_A })).rejects.toThrow();
    const huge = { ...A, policy_fingerprints: { ...A.policy_fingerprints, spoke_policies: bigMap() } };
    await expect(ledger.writeRecord(huge)).rejects.toMatchObject({ code: "STATE_OBJECT_INVALID" });
  });

  it("refuses explicit CloudWatch Logs rejectedLogEventsInfo and rejectedEntityInfo answers as LEDGER_WRITE_FAILED", async () => {
    for (const rejection of [
      { rejectedLogEventsInfo: { tooNewLogEventStartIndex: 0 } },
      { rejectedLogEventsInfo: { tooOldLogEventEndIndex: 0 } },
      { rejectedLogEventsInfo: { expiredLogEventEndIndex: 0 } },
      { rejectedEntityInfo: { errorType: "InvalidEntity" } },
    ]) {
      const { ledger, group } = rig();
      const origSend = group.client.send.bind(group.client);
      group.client.send = (async (command: unknown, options?: unknown) => {
        if (command instanceof PutLogEventsCommand) return { nextSequenceToken: "1", ...rejection };
        return await origSend(command as never, options as never);
      }) as typeof group.client.send;
      await expect(ledger.writeRecord(A)).rejects.toMatchObject({ code: "LEDGER_WRITE_FAILED" });
      expect(group.streams.get(`${INSTANCE}/${RUN_A}`)).toEqual([]);
    }
  });

  it("writes the S3 head through the store", async () => {
    const { ledger, bucket } = rig();
    await ledger.writeHead(A);
    expect(bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(A);
  });
});

// ---- Reading the ledger by what AWS recorded (failure modes to) ----
//
// CloudWatch Logs keeps two times per event. `timestamp` is the writer's, and GetLogEvents returns events in its order.
// `ingestionTime` is set by AWS when the event lands. Only the second decides which record a stream holds.

const T_HONEST = FAKE_INGEST_BASE + 60_000;
const HOUR = 3_600_000;

interface Seeded {
  message: string;
  timestamp?: number;
  ingestionTime: number;
}

// A stream seeded with events at the times given; `timestamp` defaults to the ingestion time.
function seed(group: ReturnType<typeof fakeLogGroup>, runId: string, events: Seeded[]): void {
  const name = `${INSTANCE}/${runId}`;
  group.streams.set(
    name,
    events.map((e) => e.message),
  );
  group.stamps.set(
    name,
    events.map((e): FakeLogStamp => ({ timestamp: e.timestamp ?? e.ingestionTime, ingestionTime: e.ingestionTime })),
  );
}

function junk(i: number): string {
  return i % 2 === 0 ? `junk ${i}` : JSON.stringify({ run_id: "not a run", i });
}

// A run id whose ULID time is `ms`, with fixed randomness so a test reads the same every time.
function runAt(ms: number): RunId {
  return ulid(ms, new Uint8Array(10).fill(7));
}

describe("Ledger.readStream: first ingested wins (F5, F6)", () => {
  it("decodes a run id's ULID time", () => {
    expect(ulidTimeMs(runAt(T_HONEST))).toBe(T_HONEST);
    expect(ulidTimeMs("7ZZZZZZZZZZZZZZZZZZZZZZZZZ")).toBe(2 ** 48 - 1);
    expect(LEDGER_READ_CODES).toEqual(["LEDGER_REWRITE", "LEDGER_STREAM_FLOODED", "RUN_RECORD_INVALID"]);
  });

  it("keeps the first ingested record although a backdated one is returned first, and calls the stream rewritten", async () => {
    const { ledger, group } = rig();
    const forged = ledgerFor(RUN_B, A.chain_hash, {}, SHA_A);
    seed(group, RUN_B, [
      { message: canonicalJson(B), ingestionTime: T_HONEST },
      // Landed ten seconds later, but dated an hour earlier: GetLogEvents hands it back first.
      { message: canonicalJson(forged), timestamp: T_HONEST - HOUR, ingestionTime: T_HONEST + 10_000 },
    ]);
    expect(await ledger.readStream(RUN_B)).toMatchObject({ record: B, rewritten: true, refused: null, events: 2 });
  });

  it("raises a rewritten head stream as MISMATCH/rewritten with LEDGER_REWRITE, and does not repair over it", async () => {
    const { ledger, group, store, bucket } = rig();
    seedCwl(group, A);
    const forged = ledgerFor(RUN_B, A.chain_hash, {}, SHA_A);
    seed(group, RUN_B, [
      { message: canonicalJson(B), ingestionTime: T_HONEST },
      { message: canonicalJson(forged), timestamp: T_HONEST - HOUR, ingestionTime: T_HONEST + 10_000 },
    ]);
    await store.putLedgerHead(A);
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ status: "MISMATCH", reason: "rewritten", head: B, repaired: false });
    expect(heads.issues).toEqual([{ code: "LEDGER_REWRITE", reason: "rewritten", run_id: RUN_B }]);
    expect(bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(A);
  });

  it("classifyHeads puts a rewritten stream ahead of every other status", () => {
    expect(classifyHeads(B, B, { rewritten: true })).toMatchObject({
      status: "MISMATCH",
      reason: "rewritten",
      head: B,
    });
    expect(classifyHeads(null, B, { rewritten: true })).toMatchObject({ status: "MISMATCH", reason: "rewritten" });
    expect(classifyHeads(B, B, { rewritten: false })).toMatchObject({ status: "OK" });
  });

  it("finds the honest record behind ten junk events, on any page, whether they landed before or after it", async () => {
    for (const junkFirst of [true, false]) {
      const { ledger, group } = rig();
      group.pageSize = 3;
      const events: Seeded[] = [];
      for (let i = 0; i < 10; i++) {
        events.push({
          message: junk(i),
          timestamp: T_HONEST - HOUR + i,
          ingestionTime: junkFirst ? T_HONEST - 10_000 + i : T_HONEST + 1_000 + i,
        });
      }
      events.push({ message: canonicalJson(B), ingestionTime: T_HONEST });
      seed(group, RUN_B, events);
      expect(await ledger.readStream(RUN_B)).toMatchObject({ record: B, rewritten: false, refused: null, events: 11 });
    }
  });

  it("is silent about an identical duplicate (a retried PutLogEvents), in any key order", async () => {
    const { ledger, group, store } = rig();
    seedCwl(group, A);
    const reordered = JSON.stringify(Object.fromEntries(Object.entries(B).reverse()));
    seed(group, RUN_B, [
      { message: canonicalJson(B), ingestionTime: T_HONEST },
      { message: canonicalJson(B), ingestionTime: T_HONEST + 1_000 },
      { message: reordered, ingestionTime: T_HONEST + 2_000 },
    ]);
    await store.putLedgerHead(B);
    expect(await ledger.readStream(RUN_B)).toMatchObject({ record: B, rewritten: false, refused: null });
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ status: "OK", head: B });
    expect(heads.issues).toEqual([]);
  });

  it("calls a later record with the same hashes but other bytes a rewrite, not a duplicate", async () => {
    const { ledger, group } = rig();
    // report_hash and chain_hash agree, so an append-time comparison of the two hashes would call it the same record.
    const restarted = canonicalJson({ ...B, started: "2026-09-08T06:01:00Z" });
    seed(group, RUN_B, [
      { message: canonicalJson(B), ingestionTime: T_HONEST },
      { message: restarted, ingestionTime: T_HONEST + 1_000 },
    ]);
    expect(await ledger.readStream(RUN_B)).toMatchObject({ record: B, rewritten: true });
  });

  it("reads a stream of one event per page to its end, and stops at the token the service hands back twice", async () => {
    const { ledger, group, trace } = rig();
    group.pageSize = 1;
    seed(group, RUN_B, [
      ...[0, 1, 2, 3, 4].map((i) => ({ message: junk(i), ingestionTime: T_HONEST - 10_000 + i })),
      { message: canonicalJson(B), ingestionTime: T_HONEST },
    ]);
    expect(await ledger.readStream(RUN_B)).toMatchObject({ record: B, events: 6 });
    expect(trace.filter((t) => t === `logs:get ${INSTANCE}/${RUN_B}`)).toHaveLength(7);
  });

  it("returns no record and no issue for a stream that does not exist or holds only junk", async () => {
    const { ledger, group } = rig();
    expect(await ledger.readStream(RUN_B)).toEqual({
      record: null,
      rewritten: false,
      refused: null,
      events: 0,
      ingested_at: null,
    });
    seed(group, RUN_B, [{ message: junk(1), ingestionTime: T_HONEST }]);
    expect(await ledger.readStream(RUN_B)).toMatchObject({ record: null, refused: null, events: 1 });
  });

  it("recordFor gives the record readStream chose, and null for a refused stream", async () => {
    const { ledger, group } = rig();
    const forged = ledgerFor(RUN_B, A.chain_hash, {}, SHA_A);
    seed(group, RUN_B, [
      { message: canonicalJson(B), ingestionTime: T_HONEST },
      { message: canonicalJson(forged), timestamp: T_HONEST - HOUR, ingestionTime: T_HONEST + 10_000 },
    ]);
    expect(await ledger.recordFor(RUN_B)).toEqual(B);
    const decade = ledgerFor(RUN_C, B.chain_hash, { finished: "2036-09-08T06:20:00Z" });
    seed(group, RUN_C, [{ message: canonicalJson(decade), ingestionTime: T_HONEST }]);
    expect(await ledger.recordFor(RUN_C)).toBeNull();
  });

  it("reports the ingestion time of the event it chose", async () => {
    const { ledger, group } = rig();
    seed(group, RUN_B, [{ message: canonicalJson(B), timestamp: 5, ingestionTime: T_HONEST }]);
    expect(await ledger.readStream(RUN_B)).toMatchObject({ ingested_at: T_HONEST });
  });
});

describe("Ledger.readStream: the flood cap (F6)", () => {
  function flood(total: number): Seeded[] {
    const events: Seeded[] = [{ message: canonicalJson(C), ingestionTime: T_HONEST }];
    for (let i = 1; i < total; i++) events.push({ message: junk(i), ingestionTime: T_HONEST + i });
    return events;
  }

  it("reads a stream of exactly the cap", async () => {
    const { ledger, group } = rig();
    seed(group, RUN_C, flood(MAX_RUN_STREAM_EVENTS));
    expect(MAX_RUN_STREAM_EVENTS).toBe(100);
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: C, refused: null, events: 100 });
  });

  it("refuses a stream of 101 events whole: LEDGER_STREAM_FLOODED, no record, and the head is the run before", async () => {
    const { ledger, group, trace } = rig();
    seedCwl(group, A, B);
    seed(group, RUN_C, flood(MAX_RUN_STREAM_EVENTS + 1));
    group.pageSize = 7;
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: null, refused: "flooded", events: 101 });
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ head: B, prev_chain_hash: B.chain_hash });
    expect(heads.issues).toEqual([{ code: "LEDGER_STREAM_FLOODED", reason: "flooded", run_id: RUN_C }]);
    // It stops once the cap is passed: 101 events in pages of 7 is 15 pages, never the whole stream of a bigger flood.
    trace.length = 0;
    seed(group, RUN_C, flood(1000));
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: null, refused: "flooded" });
    expect(trace.filter((t) => t === `logs:get ${INSTANCE}/${RUN_C}`).length).toBeLessThanOrEqual(15);
  });

  it("refuses a stream the service will not finish within the page cap", async () => {
    // A service that keeps handing back new tokens over empty pages: the read gives up, as it does on a flood. The
    // cap still leaves room for a real flood of 101 events of 256 KiB at 1 MB a page (26 pages and the last).
    expect(MAX_RUN_STREAM_PAGES).toBeGreaterThanOrEqual(27);
    const { ledger, group } = rig();
    let n = 0;
    group.client.send = (async () => ({
      events: [],
      nextForwardToken: `f/${++n}`,
    })) as unknown as typeof group.client.send;
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: null, refused: "flooded", events: 0 });
    expect(n).toBe(MAX_RUN_STREAM_PAGES);
  });

  it("will not append into a flooded stream, nor beside a record it refused", async () => {
    const { ledger, group, trace } = rig();
    const junkOnly: Seeded[] = [];
    for (let i = 0; i <= MAX_RUN_STREAM_EVENTS; i++) junkOnly.push({ message: junk(i), ingestionTime: T_HONEST + i });
    seed(group, RUN_C, junkOnly);
    expect(await ledger.writeRecord(C)).toMatchObject({ status: "MISMATCH" });
    expect(trace).not.toContain(`logs:put ${INSTANCE}/${RUN_C}`);
    const future = ledgerFor(RUN_C, B.chain_hash, { finished: "2036-09-08T06:20:00Z" });
    seed(group, RUN_C, [{ message: canonicalJson(future), ingestionTime: T_HONEST }]);
    expect(await ledger.writeRecord(C)).toMatchObject({ status: "MISMATCH" });
    expect(trace).not.toContain(`logs:put ${INSTANCE}/${RUN_C}`);
  });

  it("appends into a stream that holds only a little junk: the record is then the first one ingested", async () => {
    const { ledger, group } = rig();
    seed(group, RUN_C, [{ message: junk(1), ingestionTime: T_HONEST }]);
    expect(await ledger.writeRecord(C)).toMatchObject({ status: "WRITTEN" });
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: C, rewritten: false });
  });
});

describe("future run ids and future `finished` (F7, F8)", () => {
  const PIN: RunId = "7ZZZZZZZZZZZZZZZZZZZZZZZZZ";

  it("keeps later digits out of the head lookup but still refuses a directly read future record", async () => {
    const { ledger, group, trace, seedCwl } = rig();
    seedCwl(B);
    group.streams.set(ledger.streamFor(PIN), [canonicalJson(ledgerFor(PIN, B.chain_hash))]);
    expect(await ledger.latestCwlRecord()).toMatchObject({ record: B, issues: [] });
    expect(trace).not.toContain(`logs:describe ${INSTANCE}/7`);
    expect(trace).not.toContain(`logs:get ${INSTANCE}/${PIN}`);
    expect((await ledger.readStream(PIN)).refused).toBe("future_run_id");
  });

  it("raises RUN_RECORD_INVALID without reading a future name in the current digit", async () => {
    const { ledger, group, store, trace } = rig(7 * 2 ** 45);
    seedCwl(group, A, B);
    group.streams.set(`${INSTANCE}/${PIN}`, [canonicalJson(ledgerFor(PIN, B.chain_hash))]);
    await store.putLedgerHead(B);
    trace.length = 0;
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ status: "OK", head: B, prev_chain_hash: B.chain_hash });
    expect(heads.issues).toEqual([{ code: "RUN_RECORD_INVALID", reason: "future_run_id", run_id: PIN }]);
    expect(trace).not.toContain(`logs:get ${INSTANCE}/${PIN}`);
  });

  it("refuses a record whose run id is ahead of its own ingestionTime even when a wrong node clock lets the stream through", async () => {
    const { group, store } = rig();
    // The node clock reads a year ahead, so the stream-name check passes a run id two months ahead.
    const ledger = new Ledger({
      logs: group.client,
      store,
      instance_id: INSTANCE,
      clock: () => new Date(T_HONEST + 365 * 24 * HOUR),
      log: silentLog,
    });
    const ahead = runAt(T_HONEST + 60 * 24 * HOUR);
    seedCwl(group, A, B);
    seed(group, ahead, [{ message: canonicalJson(ledgerFor(ahead, B.chain_hash)), ingestionTime: T_HONEST }]);
    expect(await ledger.readStream(ahead)).toMatchObject({ record: null, refused: "future_run_id" });
    const heads = await ledger.readHeads();
    expect(heads.head).toEqual(B);
    expect(heads.issues).toEqual([{ code: "RUN_RECORD_INVALID", reason: "future_run_id", run_id: ahead }]);
  });

  it("holds a run id up to five minutes ahead of its ingestionTime, and refuses one millisecond more", async () => {
    expect(FUTURE_TOLERANCE_MS).toBe(5 * 60_000);
    const { ledger, group } = rig();
    const edge = runAt(T_HONEST + FUTURE_TOLERANCE_MS);
    const over = runAt(T_HONEST + FUTURE_TOLERANCE_MS + 1);
    seed(group, edge, [{ message: canonicalJson(ledgerFor(edge, B.chain_hash)), ingestionTime: T_HONEST }]);
    seed(group, over, [{ message: canonicalJson(ledgerFor(over, B.chain_hash)), ingestionTime: T_HONEST }]);
    expect(await ledger.readStream(edge)).toMatchObject({ refused: null });
    expect((await ledger.readStream(edge)).record?.run_id).toBe(edge);
    expect(await ledger.readStream(over)).toMatchObject({ record: null, refused: "future_run_id" });
  });

  it("refuses a record whose `finished` is ten years ahead: never a head, raised as RUN_RECORD_INVALID", async () => {
    const { ledger, group, store } = rig();
    seedCwl(group, A, B);
    const decade = ledgerFor(RUN_C, B.chain_hash, { finished: "2036-09-08T06:20:00Z" });
    seed(group, RUN_C, [{ message: canonicalJson(decade), ingestionTime: T_HONEST }]);
    await store.putLedgerHead(B);
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: null, refused: "future_finished", events: 1 });
    const heads = await ledger.readHeads();
    expect(heads).toMatchObject({ status: "OK", head: B });
    expect(heads.issues).toEqual([{ code: "RUN_RECORD_INVALID", reason: "future_finished", run_id: RUN_C }]);
  });

  it("holds `finished` up to five minutes after ingestionTime, and refuses one millisecond more", async () => {
    const { ledger, group } = rig();
    const at = (ms: number) => ledgerFor(RUN_C, B.chain_hash, { finished: new Date(ms).toISOString() });
    seed(group, RUN_C, [{ message: canonicalJson(at(T_HONEST + FUTURE_TOLERANCE_MS)), ingestionTime: T_HONEST }]);
    expect(await ledger.readStream(RUN_C)).toMatchObject({ refused: null });
    seed(group, RUN_C, [{ message: canonicalJson(at(T_HONEST + FUTURE_TOLERANCE_MS + 1)), ingestionTime: T_HONEST }]);
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: null, refused: "future_finished" });
  });

  it("does not let a later honest-looking record stand in for a refused first one", async () => {
    const { ledger, group } = rig();
    const decade = ledgerFor(RUN_C, B.chain_hash, { finished: "2036-09-08T06:20:00Z" });
    seed(group, RUN_C, [
      { message: canonicalJson(decade), ingestionTime: T_HONEST },
      { message: canonicalJson(C), ingestionTime: T_HONEST + 1_000 },
    ]);
    expect(await ledger.readStream(RUN_C)).toMatchObject({ record: null, refused: "future_finished", rewritten: true });
  });

  it("takes the trusted time from the Date header of the DescribeLogStreams answer, not from the node clock", async () => {
    // A real client over a recorded transport, so the header reaches the ledger the way the service sends it.
    const ahead = runAt(Date.parse("2026-12-01T00:00:00Z"));
    const served = servedLogs("Tue, 08 Sep 2026 06:25:00 GMT", {
      [`${INSTANCE}/${RUN_B}`]: [{ message: canonicalJson(B), timestamp: T_HONEST, ingestionTime: T_HONEST }],
      [`${INSTANCE}/${ahead}`]: [
        { message: canonicalJson(ledgerFor(ahead, B.chain_hash)), timestamp: T_HONEST, ingestionTime: T_HONEST },
      ],
    });
    const { store } = rig();
    const ledger = new Ledger({
      logs: served.client,
      store,
      instance_id: INSTANCE,
      clock: () => new Date("2030-01-01T00:00:00Z"),
      log: silentLog,
    });
    const heads = await ledger.readHeads();
    expect(heads.head).toEqual(B);
    expect(heads.issues).toEqual([{ code: "RUN_RECORD_INVALID", reason: "future_run_id", run_id: ahead }]);
    expect(served.calls).not.toContain(`GetLogEvents ${INSTANCE}/${ahead}`);
    expect(served.calls).toContain(`GetLogEvents ${INSTANCE}/${RUN_B}`);
  });

  it("falls back to the node clock when the answer carries no Date header", async () => {
    const ahead = runAt(Date.parse("2026-12-01T00:00:00Z"));
    const served = servedLogs(undefined, {
      [`${INSTANCE}/${RUN_B}`]: [{ message: canonicalJson(B), timestamp: T_HONEST, ingestionTime: T_HONEST }],
      [`${INSTANCE}/${ahead}`]: [
        { message: canonicalJson(ledgerFor(ahead, B.chain_hash)), timestamp: T_HONEST, ingestionTime: T_HONEST },
      ],
    });
    const { store } = rig();
    const ledger = new Ledger({
      logs: served.client,
      store,
      instance_id: INSTANCE,
      clock: () => new Date("2030-01-01T00:00:00Z"),
      log: silentLog,
    });
    // The stream passes the name check on the node's clock, and its own ingestionTime refuses it.
    const heads = await ledger.readHeads();
    expect(heads.head).toEqual(B);
    expect(heads.issues).toEqual([{ code: "RUN_RECORD_INVALID", reason: "future_run_id", run_id: ahead }]);
    expect(served.calls).toContain(`GetLogEvents ${INSTANCE}/${ahead}`);
  });
});

function seedCwl(group: ReturnType<typeof fakeLogGroup>, ...records: RunLedgerRecord[]): void {
  for (const r of records) group.streams.set(`${INSTANCE}/${r.run_id}`, [canonicalJson(r)]);
}

// A CloudWatch Logs client whose transport answers DescribeLogStreams and GetLogEvents from `streams`, every answer
// carrying the Date header given, or none. Nothing leaves the process.
function servedLogs(
  date: string | undefined,
  streams: Record<string, { message: string; timestamp: number; ingestionTime: number }[]>,
): { client: CloudWatchLogsClient; calls: string[] } {
  const calls: string[] = [];
  const answer = (target: string, input: Record<string, unknown>): unknown => {
    if (target.endsWith("DescribeLogStreams")) {
      calls.push(`DescribeLogStreams ${String(input.logStreamNamePrefix)}`);
      const names = Object.keys(streams)
        .filter((n) => n.startsWith(String(input.logStreamNamePrefix)))
        .sort()
        .reverse();
      return { logStreams: names.map((logStreamName) => ({ logStreamName })) };
    }
    if (target.endsWith("GetLogEvents")) {
      const name = String(input.logStreamName);
      calls.push(`GetLogEvents ${name}`);
      const events = streams[name] ?? [];
      const start = typeof input.nextToken === "string" ? Number(input.nextToken.slice(2)) : 0;
      return { events: events.slice(start), nextForwardToken: `f/${events.length}`, nextBackwardToken: "b/0" };
    }
    throw new Error(`unexpected call ${target}`);
  };
  const client = new CloudWatchLogsClient({
    region: "us-east-1",
    credentials: { accessKeyId: "x", secretAccessKey: "y" },
    maxAttempts: 1,
    requestHandler: {
      handle: (request: { headers: Record<string, string>; body?: unknown }) => {
        const target = request.headers["x-amz-target"] ?? "";
        const out = answer(target, JSON.parse(String(request.body)) as Record<string, unknown>);
        return Promise.resolve({
          response: {
            statusCode: 200,
            headers: { ...(date === undefined ? {} : { date }), "content-type": "application/x-amz-json-1.1" },
            body: Readable.from([Buffer.from(JSON.stringify(out))]),
          },
        });
      },
    } as unknown as never,
  });
  return { client, calls };
}

function bigMap(): Record<string, string> {
  const out: Record<string, string> = {};
  const count = Math.ceil(MAX_LEDGER_EVENT_BYTES / 80);
  for (let i = 0; i < count; i++) out[String(100000000000 + i)] = SHA_A;
  return out;
}
