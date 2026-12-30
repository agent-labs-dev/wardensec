import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { type GetObjectCommand, ListObjectsV2Command, type S3Client } from "@aws-sdk/client-s3";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { type Finding, findingIdFor } from "../model/finding.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import { V046 } from "../rules/vulns/V-046.js";
import { VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { ALICE, consoleHarness, HIGH } from "./__fixtures__/signing.js";
import type { VulnPageModel, VulnReadState, VulnUnmatchedReason } from "./model/vulns.js";
import { applyFilters, downloadRows, vulnsBody } from "./pages/vulns.js";
import { liveStatus, nextFullScanAt } from "./routes/read.js";
import {
  advisoryStatusReader,
  unmatchedReason,
  vulnDetailReader,
  vulnPageReaderOf,
  vulnReaders,
  vulnStateReader,
} from "./vulns-readers.js";
import { plainViolations } from "./words/plain.js";
import { VULN_STATE_WORDS, vulnStateSentence } from "./words/vuln-state.js";
import { CARD_WORDS } from "./words/vulns.js";
import { dateTimeWords } from "./words/when.js";

// The newest full scan's vulnerability match, read as one state that never throws. A fresh install's first full scan
// runs before the first signature, so no release is adopted and the scan stands on no advisory knowledge: that is a
// state of the scan, said with its reason, its time and the next step, never "could not be read".

const RUN = "01JB0000000000000000000000";
const FINISHED = "2026-11-12T15:50:00.000Z";
// The scan started 12 minutes before it finished: it is named by its start, as Runs lists it.
const STARTED = "2026-11-12T15:38:00.000Z";
const NOW = Date.parse("2026-11-12T16:10:00.000Z");
const NEXT = Date.parse("2026-11-13T06:00:00.000Z");
const GENESIS = "d".repeat(64);

const none = (reason: NonNullable<KnowledgeRecord["none_reason"]>): KnowledgeRecord => ({
  source: "none",
  watermark: null,
  none_reason: reason,
  fallback: null,
  inventory: { resources: 9, identities: 12 },
  records: 0,
  matches: 0,
  held: 0,
});

const FEED: KnowledgeRecord = {
  source: "feed",
  watermark: {
    feed_seq: 99,
    head_sha256: "a".repeat(64),
    delegation_serial: 1,
    issued: "2026-11-06T18:00:00.000Z",
    baseline_release: null,
    source: "feed",
    age_ms: 0,
  },
  fallback: null,
  inventory: { resources: 9, identities: 12 },
  records: 4,
  matches: 0,
  held: 0,
};

interface Fake {
  head?: () => unknown;
  knowledge?: KnowledgeRecord | undefined;
  genesis?: string | null | undefined;
  manifest?: "missing" | "present";
  partial?: boolean;
  view?: boolean | VulnViewDoc;
  inventory?: VulnInventoryDoc;
}

const VIEW: VulnViewDoc = {
  v: 1,
  run_id: RUN,
  at: FINISHED,
  matches_sha256: "c".repeat(64),
  view: { items: [], code: [], cells: [] },
};

function store(f: Fake) {
  // Each answer is a promise, as the bucket's are; a throw in `head` is a rejected read.
  const later = <T>(answer: () => T): Promise<T> => Promise.resolve().then(answer);
  return {
    scope: "wardensec" as never,
    getLedgerHead: () =>
      later(() =>
        f.head !== undefined
          ? (f.head() as never)
          : ({
              run_id: RUN,
              report_hash: GENESIS,
              ...(f.genesis === undefined ? {} : { authority: { genesis_hash: f.genesis } }),
            } as never),
      ),
    getManifest: () =>
      later(() =>
        f.manifest === "missing"
          ? null
          : ({
              run_id: RUN,
              instance_id: "wardensec",
              report_hash: GENESIS,
              state: f.partial ? "PARTIAL" : "COMPLETE",
              started: STARTED,
              finished: FINISHED,
              ...(f.knowledge === undefined ? {} : { knowledge: f.knowledge }),
            } as never),
      ),
    // The run's own view and inventory when the fake holds them.
    getJson: (schema: unknown) =>
      later(() =>
        f.view !== undefined && f.view !== false && schema === VulnViewDoc
          ? ((f.view === true ? VIEW : f.view) as never)
          : schema === VulnInventoryDoc
            ? ((f.inventory as never) ?? null)
            : null,
      ),
  };
}

function logs() {
  const lines: { level: string; event: string; fields: Record<string, unknown> }[] = [];
  const target: LogTarget = {
    debug: (o, m) => lines.push({ level: "debug", event: m, fields: o as Record<string, unknown> }),
    info: (o, m) => lines.push({ level: "info", event: m, fields: o as Record<string, unknown> }),
    warn: (o, m) => lines.push({ level: "warn", event: m, fields: o as Record<string, unknown> }),
    error: (o, m) => lines.push({ level: "error", event: m, fields: o as Record<string, unknown> }),
    fatal: (o, m) => lines.push({ level: "fatal", event: m, fields: o as Record<string, unknown> }),
    child: () => target,
  };
  return { log: obsLog(target), lines };
}

const read = (f: Fake, now = () => NOW) => vulnStateReader(store(f), () => "live", now)();

describe("the newest full scan's vulnerability state", () => {
  it("keeps the run's source receipts when matching was unavailable", async () => {
    const receipt = {
      source: "inspector",
      scope: { account: "123456789012", region: "eu-west-1" },
      state: "not_enabled",
      read_complete: true,
      resources_seen: 0,
      resources_with_list: {},
      gaps: [],
    } as const;
    const inventory = VulnInventoryDoc.parse({
      v: 1,
      run_id: RUN,
      at: FINISHED,
      release_sha256: null,
      inventory: [],
      receipts: {
        v: 1,
        run_id: RUN,
        receipts: [receipt],
        watermark: { feed_seq: null, head_sha256: null, delegation_serial: null, baseline_release: null },
      },
    });
    const read = await vulnStateReader(
      store({ knowledge: none("no_feed"), inventory }),
      () => "live",
      () => NOW,
    )();
    expect(read).toMatchObject({ kind: "unmatched", source_reads: { at: FINISHED, receipts: [receipt] } });
  });
  it("a fresh install's first full scan, before the first signature: matched nothing, with its reason, its time and the next scan's", async () => {
    const s = await vulnStateReader(
      store({ knowledge: none("no_root"), genesis: null }),
      () => "live",
      () => NOW,
      undefined,
      () => Promise.resolve(NEXT),
    )();
    expect(s).toEqual({
      kind: "unmatched",
      reason: "before_first_signature",
      scan_ms: Date.parse(STARTED),
      next_scan_ms: NEXT,
    });
    const line = vulnStateSentence(s, NOW) ?? "";
    expect(line).toContain("not a clean result");
    expect(line).toContain("The newest full scan, of 12 Nov 2026, 15:38 UTC, ran before your first signature");
    expect(line).not.toContain("15:50");
    expect(line).toContain("before your first signature");
    expect(line).toContain(
      "After that signature Warden matches what this scan recorded within minutes, and every full scan matches again; the next one starts at 06:00 UTC tomorrow.",
    );
    expect(line).not.toContain("could not be read");
    // a schedule that cannot be read leaves the time out and says the rest.
    const blind = await vulnStateReader(
      store({ knowledge: none("no_root"), genesis: null }),
      () => "live",
      () => NOW,
      undefined,
      () => Promise.reject(new Error("forbidden")),
    )();
    expect(blind).toMatchObject({ kind: "unmatched", next_scan_ms: null });
    expect(vulnStateSentence(blind, NOW)).toContain(
      "After that signature Warden matches what this scan recorded within minutes, and every full scan matches again.",
    );
  });

  it("after the first signature, matching is said to be under way for an hour, and only while that signature stands", async () => {
    const inventory = VulnInventoryDoc.parse({
      v: 1,
      run_id: RUN,
      at: FINISHED,
      release_sha256: null,
      inventory: [],
    });
    const readAfter = async (
      fold: unknown,
      reason: NonNullable<KnowledgeRecord["none_reason"]> = "no_root",
      held: Pick<Fake, "inventory"> = { inventory },
    ) =>
      await vulnStateReader(
        store({ knowledge: none(reason), genesis: null, ...held }),
        () => "live",
        () => NOW,
        undefined,
        () => Promise.resolve(NEXT),
        () => (fold instanceof Error ? Promise.reject(fold) : Promise.resolve(fold as FoldState)),
      )();
    const signed = (ago_ms: number, o = {}) => ({
      status: "folded",
      degraded: null,
      install: { genesis_lm: NOW - ago_ms },
      ...o,
    });
    const now = await readAfter(signed(3 * 60_000));
    expect(now).toMatchObject({ kind: "unmatched", reason: "matching_now", scan_ms: Date.parse(STARTED) });
    const line = vulnStateSentence(now, NOW) ?? "";
    expect(line).toContain("not a clean result");
    expect(line).toContain("Warden is matching it now");
    expect(line).toContain("within minutes");
    expect(plainViolations(line, { keepers: 1 })).toEqual([]);
    // A fetch that brings no list is the cause, and is said instead.
    const failing = {
      last_fetch_ms: null,
      source: null,
      delegation_until_ms: null,
      failing_since_ms: NOW - 30 * 60_000,
      last_error: "http",
      last_attempt_ms: NOW - 60_000,
      mode: "live",
    };
    if (now.kind !== "unmatched") throw new Error("unmatched");
    expect(vulnStateSentence({ ...now, fetch: failing as never }, NOW)).not.toContain("Warden is matching it now");
    for (const fold of [
      signed(61 * 60_000),
      signed(3 * 60_000, { degraded: { code: "x" } }),
      { status: "awaiting_genesis", degraded: null },
      new Error("unread"),
    ])
      expect(await readAfter(fold)).toMatchObject({ reason: "before_first_signature" });
    expect(await readAfter(signed(3 * 60_000), "no_feed")).toMatchObject({ reason: "feed_not_fetched" });
    // With no stored inventory, or another scan's, no check can match it: the next full scan does.
    for (const held of [{}, { inventory: { ...inventory, run_id: "01JB0000000000000000000001" } }]) {
      const missing = await readAfter(signed(3 * 60_000), "no_root", held);
      expect(missing).toMatchObject({ kind: "unmatched", reason: "not_matched" });
      expect(vulnStateSentence(missing, NOW)).not.toContain("matching it now");
      expect(vulnStateSentence(missing, NOW)).toContain("The next full scan");
    }
  });

  it("the page's reader reads through the state reader: a throw naming the state its model cannot carry, null before any scan", async () => {
    const pageOf = (f: Fake) =>
      vulnReaders(
        store(f),
        () => "live",
        () => NOW,
      ).vulns();
    await expect(pageOf({ knowledge: none("no_root"), genesis: null })).rejects.toThrow("before_first_signature");
    await expect(pageOf({ manifest: "missing", genesis: GENESIS })).rejects.toThrow("scan_record");
    await expect(pageOf({ head: () => null })).resolves.toBeNull();
    expect((await pageOf({ knowledge: FEED, genesis: GENESIS, view: true }))?.knowledge.stale).toBe(true);
  });

  it("each recorded reason maps to its own state", () => {
    expect(unmatchedReason(none("no_root"), null)).toBe("before_first_signature");
    expect(unmatchedReason(none("no_root"), GENESIS)).toBe("release_unverified");
    // a head that does not say whether the first signature was there is not called "before" it.
    expect(unmatchedReason(none("no_root"), undefined)).toBe("release_unverified");
    expect(unmatchedReason(none("no_feed"), GENESIS)).toBe("feed_not_fetched");
    expect(unmatchedReason(none("rejected"), GENESIS)).toBe("feed_rejected");
    expect(unmatchedReason(none("no_source"), GENESIS)).toBe("feed_unread");
    expect(unmatchedReason(none("unread"), GENESIS)).toBe("feed_unread");
    expect(unmatchedReason(undefined, GENESIS)).toBe("not_matched");
  });

  it("a scan that recorded no match step is unmatched, not unread", async () => {
    expect(await read({ knowledge: undefined, genesis: GENESIS })).toEqual({
      kind: "unmatched",
      reason: "not_matched",
      scan_ms: Date.parse(STARTED),
      next_scan_ms: null,
    });
  });

  it("no full scan yet is the first run", async () => {
    expect(await read({ head: () => null })).toEqual({ kind: "first_run" });
  });

  it("a scan that matched but whose results are not there is unread results, logged at warn with its reason", async () => {
    const { log, lines } = logs();
    const s = await vulnStateReader(
      store({ knowledge: FEED, genesis: GENESIS }),
      () => "live",
      () => NOW,
      log,
    )();
    expect(s).toEqual({ kind: "unread", part: "results", since_ms: NOW });
    const warn = lines.filter((l) => l.level === "warn");
    expect(warn).toHaveLength(1);
    expect(warn[0]?.event).toBe("console.read.failed");
    expect(warn[0]?.fields).toMatchObject({ read: "vulns", part: "results" });
    expect(warn[0]?.fields.error).toBeDefined();
  });

  it("a failed read says what and since the first failure, until a read succeeds", async () => {
    const { log } = logs();
    let t = NOW;
    let fail = true;
    const f: Fake = {
      head: () => {
        if (fail) throw new Error("AccessDenied");
        return { run_id: RUN, report_hash: GENESIS, authority: { genesis_hash: GENESIS } };
      },
      knowledge: none("no_feed"),
    };
    const reader = vulnStateReader(
      store(f),
      () => "live",
      () => t,
      log,
    );
    expect(await reader()).toEqual({ kind: "unread", part: "scan_record", since_ms: NOW });
    t = NOW + 120_000;
    expect(await reader()).toEqual({ kind: "unread", part: "scan_record", since_ms: NOW });
    const line = vulnStateSentence({ kind: "unread", part: "scan_record", since_ms: NOW }, t) ?? "";
    expect(line).toContain("the record of the newest full scan since 16:10 UTC today");
    expect(line).toContain("not a clean result");
    fail = false;
    expect((await reader()).kind).toBe("unmatched");
    fail = true;
    t = NOW + 600_000;
    expect(await reader()).toEqual({ kind: "unread", part: "scan_record", since_ms: NOW + 600_000 });
  });

  it("a missing scan record is unread, not first run", async () => {
    expect(await read({ manifest: "missing", genesis: GENESIS })).toEqual({
      kind: "unread",
      part: "scan_record",
      since_ms: NOW,
    });
  });

  it("a scan that matched on an advisory list six days old reads as a model whose list is out of date", async () => {
    const s = await read({ knowledge: FEED, genesis: GENESIS, view: true });
    expect(s.kind).toBe("model");
    if (s.kind !== "model") return;
    // The head's expiry, six hours after its issue, is when the list went out of date.
    expect(s.model.knowledge).toEqual({
      as_of_ms: Date.parse("2026-11-06T18:00:00.000Z"),
      stale: true,
      expired_since_ms: Date.parse("2026-11-07T00:00:00.000Z"),
    });
    expect(vulnStateSentence(s, NOW)).toBe(VULN_STATE_WORDS.out_of_date("7 Nov 2026, 00:00 UTC"));
    expect(vulnStateSentence(s, NOW)).toContain("out of date since 7 Nov 2026, 00:00 UTC");
  });

  it("an advisory list past its allowed age says it is out of date since its newest entry", () => {
    const model = {
      knowledge: { as_of_ms: Date.parse("2026-11-06T18:00:00.000Z"), stale: true },
    } as unknown as VulnPageModel;
    const line = vulnStateSentence({ kind: "model", model }, NOW) ?? "";
    expect(line).toContain("out of date");
    expect(line).toContain("6 Nov 2026, 18:00 UTC");
    const fresh = { knowledge: { as_of_ms: NOW - 3_600_000, stale: false } } as unknown as VulnPageModel;
    expect(vulnStateSentence({ kind: "model", model: fresh }, NOW)).toBeNull();
  });

  it("every sentence is plain words, names no maker word and never reads as a clean result", () => {
    const states: VulnReadState[] = [
      ...(Object.keys(VULN_STATE_WORDS.unmatched) as (keyof typeof VULN_STATE_WORDS.unmatched)[]).flatMap((reason) => [
        { kind: "unmatched" as const, reason, scan_ms: NOW - 600_000, next_scan_ms: NEXT },
        { kind: "unmatched" as const, reason, scan_ms: null, next_scan_ms: null },
      ]),
      { kind: "unread", part: "scan_record", since_ms: NOW },
      { kind: "unread", part: "results", since_ms: NOW },
    ];
    for (const s of states) {
      const line = vulnStateSentence(s, NOW) ?? "";
      expect(line, JSON.stringify(s)).toContain("not a clean result");
      expect(plainViolations(line, { keepers: 1 }), line).toEqual([]);
      expect(line).not.toMatch(/\bautomatic|undefined|NaN|null\b|unknown time/i);
      // Said on Now and Health as well as on the page: no sentence speaks of "this page".
      expect(line).not.toMatch(/this page/i);
      // Settings shows the last download only, never an attempt or its error: no sentence sends anyone there for one.
      expect(line).not.toMatch(/Settings/);
    }
  });

  it("a match step that did not finish is said as that, and a release not confirmed is not called unverified", () => {
    const at = (reason: VulnUnmatchedReason) =>
      vulnStateSentence({ kind: "unmatched", reason, scan_ms: NOW, next_scan_ms: null }, NOW) ?? "";
    expect(at("feed_unread")).toContain("did not finish matching your software against the advisory list");
    expect(at("feed_unread")).not.toContain("could not read");
    expect(at("release_unverified")).toContain("could not confirm which Warden release you approved");
    expect(at("feed_not_fetched")).toContain("once Warden has downloaded it");
  });

  it("a model that cannot be built from what the scan wrote is unread results, logged once at warn", async () => {
    const { log, lines } = logs();
    const broken = { ...VIEW, view: undefined } as unknown as VulnViewDoc;
    const s = await vulnStateReader(
      store({ knowledge: FEED, genesis: GENESIS, view: broken }),
      () => "live",
      () => NOW,
      log,
    )();
    expect(s).toEqual({ kind: "unread", part: "results", since_ms: NOW });
    expect(lines.filter((l) => l.level === "warn" && l.event === "console.read.failed")).toHaveLength(1);
  });

  it("distinguishes the first fetch still pending from a denied status read", async () => {
    const read = (name: string) =>
      advisoryStatusReader(
        statusBucket(() => Promise.reject(Object.assign(new Error(name), { name }))),
        "advisories",
        "111111111111",
        store({ head: () => null }) as never,
      )();
    await expect(read("NoSuchKey")).resolves.toBeNull();
    await expect(read("AccessDenied")).rejects.toThrow("AccessDenied");
  });

  it("the fetch status says since when fetches fail and why, not only that none succeeded", async () => {
    const status = {
      v: 1,
      mode: "live",
      last_success: null,
      failing_since: "2026-11-12T15:30:00.000Z",
      failed: [{ source: "r2", error: "http_status", status: 503 }],
      last_error: "http_status",
    };
    const body = JSON.stringify(status);
    const s3 = statusBucket(async () => ({ ContentLength: body.length, Body: Readable.from([body]) }));
    const read = await advisoryStatusReader(s3, "advisories", "111111111111", store({ head: () => null }) as never)();
    expect(read).toMatchObject({
      last_fetch_ms: null,
      source: null,
      failing_since_ms: Date.parse("2026-11-12T15:30:00.000Z"),
      last_error: "http_status",
      last_attempt_ms: null,
      head_issued_ms: null,
      head_expired_since_ms: null,
    });
  });

  it("the fetch status says when it last ran and since when the head it holds is out of date", async () => {
    const status = {
      v: 1,
      mode: "live",
      last_success: "2026-11-06T18:05:00.000Z",
      failing_since: null,
      failed: [],
      last_error: null,
      last_attempt: "2026-11-12T16:00:00.000Z",
      head: { seq: 99, issued: "2026-11-06T17:51:25Z", expired_since: "2026-11-06T23:51:25.000Z" },
    };
    const body = JSON.stringify(status);
    const s3 = statusBucket(async () => ({ ContentLength: body.length, Body: Readable.from([body]) }));
    const read = await advisoryStatusReader(s3, "advisories", "111111111111", store({ head: () => null }) as never)();
    // The function fetched at 16:00 and kept its head: that is the last fetch, though the head it kept is out of date.
    expect(read).toMatchObject({
      last_fetch_ms: Date.parse("2026-11-12T16:00:00.000Z"),
      source: "wardensec_ai",
      last_attempt_ms: Date.parse("2026-11-12T16:00:00.000Z"),
      head_issued_ms: Date.parse("2026-11-06T17:51:25Z"),
      head_expired_since_ms: Date.parse("2026-11-06T23:51:25.000Z"),
      failing_since_ms: null,
      last_error: null,
    });
  });
});

function statusBucket(
  get: (command: GetObjectCommand) => Promise<unknown>,
  list: () => Promise<unknown> = async () => ({ Contents: [{ Key: "status/fetch" }] }),
) {
  return {
    send: (command: GetObjectCommand | ListObjectsV2Command) => {
      if (!(command instanceof ListObjectsV2Command)) return get(command);
      expect(command.input).toEqual({
        Bucket: "advisories",
        ExpectedBucketOwner: "111111111111",
        Prefix: "status/fetch",
        MaxKeys: 1,
      });
      return list();
    },
  } as unknown as S3Client;
}

describe("advisory fetch status objects", () => {
  const read = (send: (command: GetObjectCommand) => Promise<unknown>) =>
    advisoryStatusReader(statusBucket(send), "advisories", "111111111111", store({ head: () => null }) as never)();

  it("distinguishes an absent status from a failed list or read", async () => {
    const denied = () => Promise.reject(new Error("AccessDenied"));
    const probe = (list: () => Promise<unknown>) =>
      advisoryStatusReader(
        statusBucket(denied, list),
        "advisories",
        "111111111111",
        store({ head: () => null }) as never,
      )();
    await expect(probe(async () => ({ Contents: [{ Key: "status/fetch.old" }] }))).resolves.toBeNull();
    await expect(probe(denied)).rejects.toThrow("AccessDenied");
    await expect(read(denied)).rejects.toThrow("AccessDenied");
  });

  it("ignores missing bodies, invalid JSON and invalid status records", async () => {
    await expect(read(async () => ({}))).resolves.toBeNull();
    for (const text of ["{", "null", "{}"]) {
      await expect(read(async () => ({ Body: Readable.from([text]) }))).resolves.toBeNull();
    }
  });

  it("accepts a full status up to the byte cap without a declared length", async () => {
    const status = JSON.stringify({
      v: 1,
      mode: "live",
      last_success: null,
      failing_since: null,
      failed: [],
      last_error: null,
    });
    const result = await read(({ input }) => {
      expect(input).toEqual({
        Bucket: "advisories",
        Key: "status/fetch",
        ExpectedBucketOwner: "111111111111",
        Range: "bytes=0-16384",
      });
      return Promise.resolve({ Body: Readable.from([status, " ".repeat(16384 - status.length)]) });
    });
    expect(result).toMatchObject({ last_fetch_ms: null, last_error: null });
  });

  it.each([16385, undefined, 1])("closes an oversized status stream with declared length %s", async (ContentLength) => {
    const Body = Readable.from([Buffer.alloc(16384), Buffer.from("x")], { autoDestroy: false });
    await expect(read(async () => ({ ContentLength, Body }))).resolves.toBeNull();
    expect(Body.destroyed).toBe(true);
    expect(Body.readableDidRead).toBe(ContentLength !== 16385);
  });
});

describe("an install whose only fetches took an out-of-date head", () => {
  const statusOf = (o: Record<string, unknown>) => {
    const body = JSON.stringify({
      v: 1,
      mode: "live",
      last_success: null,
      failing_since: null,
      failed: [],
      last_error: null,
      ...o,
    });
    return statusBucket(async () => ({ ContentLength: body.length, Body: Readable.from([body]) }));
  };
  const expired = { seq: 99, issued: "2026-11-06T17:51:25Z", expired_since: "2026-11-06T23:51:25.000Z" };

  it("does not read as never fetched: it names the last fetch and the source the head came from", async () => {
    const s3 = statusOf({ last_attempt: "2026-11-12T16:00:00.000Z", head: expired });
    const read = await advisoryStatusReader(s3, "advisories", "111111111111", store({ head: () => null }) as never)();
    expect(read).toMatchObject({
      last_fetch_ms: Date.parse("2026-11-12T16:00:00.000Z"),
      source: "wardensec_ai",
      head_expired_since_ms: Date.parse("2026-11-06T23:51:25.000Z"),
    });
  });

  it("a run that failed after an earlier one kept a head names that earlier fetch, not the failed attempt", async () => {
    const s3 = statusOf({
      last_success: "2026-11-06T18:05:00.000Z",
      failing_since: "2026-11-12T15:00:00.000Z",
      last_error: "http_status",
      failed: [{ source: "r2", error: "http_status", status: 503 }],
      last_attempt: "2026-11-12T16:00:00.000Z",
      head: expired,
    });
    const read = await advisoryStatusReader(s3, "advisories", "111111111111", store({ head: () => null }) as never)();
    expect(read).toMatchObject({ last_fetch_ms: Date.parse("2026-11-06T18:05:00.000Z"), source: null });
  });

  it("a list inside its lifetime names no expiry", async () => {
    const s = await read({
      knowledge: {
        ...FEED,
        watermark: {
          ...(FEED.watermark as NonNullable<KnowledgeRecord["watermark"]>),
          issued: "2026-11-12T15:00:00.000Z",
        },
      },
      genesis: GENESIS,
      view: true,
    });
    expect(s.kind === "model" && s.model.knowledge.expired_since_ms).toBeNull();
  });
});

describe("one read for the page and Now", () => {
  async function wired(f: Fake) {
    const { log, lines } = logs();
    const h = await consoleHarness(undefined, { log });
    const r = vulnReaders(
      store(f),
      () => "live",
      () => h.clock.now.getTime(),
      log,
    );
    let calls = 0;
    h.deps.vulnsState = () => {
      calls++;
      return r.vulnsState();
    };
    h.deps.vulns = vulnPageReaderOf(h.deps.vulnsState);
    const warns = () => lines.filter((l) => l.level === "warn" && l.event === "console.read.failed").length;
    const debugs = () =>
      lines.filter((l) => l.level === "debug" && l.event === "console.read.failed" && l.fields.read === "vulns").length;
    return { h, warns, debugs, calls: () => calls };
  }

  // Home says one sentence and reads no vulnerability state; the page reads it once, and logs a failed read once.
  it("a read that fails is logged once at warn for each page that reads it, and Home adds no quiet second log", async () => {
    const w = await wired({
      head: () => {
        throw new Error("AccessDenied");
      },
    });
    expect((await w.h.get(ALICE, "/")).status).toBe(200);
    expect(w.calls()).toBe(0);
    expect(w.warns()).toBe(0);
    expect((await w.h.get(ALICE, "/vulnerabilities")).status).toBe(200);
    expect(w.calls()).toBe(1);
    expect(w.warns()).toBe(1);
    expect(w.debugs()).toBe(0);
  });

  it("a scan that matched nothing is a recorded state, not a failed read: no warn", async () => {
    const w = await wired({ knowledge: none("no_root"), genesis: null });
    await w.h.get(ALICE, "/");
    await w.h.get(ALICE, "/vulnerabilities");
    expect(w.calls()).toBe(1);
    expect(w.warns()).toBe(0);
  });
});

describe("when the next full scan starts", () => {
  it("is the time Now and Health say, and none while the schedule is suspended", async () => {
    const h = await consoleHarness();
    let suspend = false;
    h.deps.kube = {
      cronJob: () => Promise.resolve({ schedule: "*/5 * * * *", suspend, lastScheduleTime: null }),
      activeJobs: () => Promise.resolve([]),
    };
    const ctx = { deps: h.deps, now: h.clock.now };
    const at = await nextFullScanAt(ctx);
    expect(at).not.toBeNull();
    expect(dateTimeWords(at ?? Number.NaN)).toBe((await liveStatus(ctx, null)).nextAt);
    suspend = true;
    expect(await nextFullScanAt(ctx)).toBeNull();
    expect((await liveStatus(ctx, null)).nextAt).toBeNull();
    h.deps.kube = { cronJob: () => Promise.resolve(null), activeJobs: () => Promise.resolve([]) };
    expect(await nextFullScanAt(ctx)).toBeNull();
  });
});

describe("the scan behind the vulnerability list and resource", () => {
  const resource = "arn:aws:lambda:eu-west-1:123456789012:function:worker";
  const item = VulnViewDoc.parse({
    ...VIEW,
    view: {
      ...VIEW.view,
      items: [
        {
          eid: "e/111111111111",
          group: "CVE-2026-1111",
          first_in_feed: FINISHED,
          held: false,
          corroborated: true,
          fix_available: true,
          match: {
            kind: "vuln.match",
            resource,
            advisory: "CVE-2026-1111",
            identity: "lib",
            target: "package",
            status: "affected",
            confidence: "confirmed",
            basis: "ecosystem_advisory",
            reported_by: "scanner",
            source: "inspector",
            citations: [{ file_sha256: GENESIS, index: 0 }],
            receipt: "receipt",
          },
          facts: {
            exploited: "wild",
            strength: "kev",
            exposure: "internet",
            power: "little",
            impact: "takeover",
            running: "running",
            network_vector: true,
            epss: 0,
            malicious: null,
            here: [],
            path: [],
          },
        },
      ],
    },
  }).view.items[0];
  if (!item) throw new Error("missing test match");
  const handle = item.eid;
  function packageFinding(identity: string): Finding {
    const row: Finding = {
      ...HIGH,
      rule_id: "V-046",
      state: "NEW",
      account: "123456789012",
      evidence: [{ ref: handle, fields: [], ahash_at_eval: GENESIS }],
      facts: {
        check: "PACKAGE_VULNERABLE",
        advisory: "CVE-2026-1111",
        identity_h: createHash("sha256").update(identity).digest("hex").slice(0, 32),
      },
    };
    const fingerprint = V046.fingerprint(row);
    return { ...row, fingerprint, finding_id: findingIdFor(fingerprint) };
  }
  const finding = packageFinding(item.match.identity);
  const view = { ...VIEW, view: { ...VIEW.view, items: [item] } };
  const exception = {
    kind: "suppress",
    seq: 1,
    author: "k_1",
    signers: ["k_1"],
    reason_code: "compensating_control",
    target: { rule_id: finding.rule_id, finding_id: finding.finding_id.slice(2), fingerprint: finding.fingerprint },
    expires_ms: NOW + 1000,
  };
  const ledger = {
    status: "folded",
    degraded: null,
    roster: { keepers: [{ keeper_id: "k_1", display: "Maya" }] },
    exceptions: [exception],
  };
  async function project(
    response: unknown,
    folded: unknown = ledger,
    scan: VulnViewDoc = view,
    partial = false,
    selected = handle,
  ) {
    const state = {
      ...store({ view: scan, knowledge: FEED, partial }),
      getFindings: () => (response instanceof Error ? Promise.reject(response) : Promise.resolve(response as never)),
    };
    const fold = () => (folded instanceof Error ? Promise.reject(folded) : Promise.resolve(folded as FoldState));
    const model = await vulnReaders(
      state,
      () => "live",
      () => NOW,
      undefined,
      undefined,
      fold,
    ).vulns();
    const detail = await vulnDetailReader(state, () => NOW, fold).resource(selected);
    return { model, detail, link: model?.units[0]?.matches[0]?.finding };
  }
  const board = { run_id: RUN, instance_id: "wardensec", report_hash: GENESIS, findings: [finding] };
  it("links the finding and its current exception through the primary evidence and advisory", async () => {
    const { model, detail, link } = await project(board);
    expect(link).toBe(finding.finding_id);
    expect(model?.accepted).toEqual([
      expect.objectContaining({ handle: item.eid, advisory: item.match.advisory, signer: "Maya" }),
    ]);
    expect(detail?.exceptions).toEqual(model?.accepted);
    expect(detail?.exceptions_unread).toBe(false);
    const expired = await project(board, { ...ledger, exceptions: [{ ...exception, expires_ms: NOW }] });
    expect(expired.model?.accepted).toEqual([]);
    expect(expired.detail?.exceptions).toEqual([]);
    expect(expired.detail?.exceptions_unread).toBe(false);
  });
  it("keeps a class exception to the verified findings named in its signed list", async () => {
    const pass = {
      ...exception,
      kind: "accept_class",
      target: undefined,
      accept: { rule_id: finding.rule_id, facts: finding.facts, max_severity: "high" },
      quiets: [exception.target.finding_id],
    };
    const result = await project(board, { ...ledger, exceptions: [pass] });
    expect(result.detail?.exceptions).toHaveLength(1);
    expect(result.detail?.exceptions).toEqual(result.model?.accepted);
    expect((await project(board, { ...ledger, exceptions: [{ ...pass, quiets: [] }] })).detail?.exceptions).toEqual([]);
  });

  it("distinguishes components sharing an evidence record and advisory", async () => {
    const other = packageFinding("another-library");
    const result = await project({ ...board, findings: [other] });
    expect(result.link).toBeNull();
    expect(result.detail?.exceptions).toEqual([]);
  });

  it.each(["suppress", "accept_class"])(
    "does not report an unread %s exception after the affected package was patched",
    async (kind) => {
      const active =
        kind === "suppress"
          ? exception
          : {
              ...exception,
              kind,
              target: undefined,
              accept: { rule_id: finding.rule_id, facts: finding.facts, max_severity: "high" },
              quiets: [exception.target.finding_id],
            };
      for (const findings of [[], [{ ...finding, state: "RESOLVED", resolved_at: FINISHED }]]) {
        const result = await project({ ...board, findings }, { ...ledger, exceptions: [active] });
        expect(result.model?.accepted).toEqual([]);
        expect(result.detail?.exceptions).toEqual([]);
        expect(result.model?.exceptions_unread).toBe(false);
        expect(result.detail?.exceptions_unread).toBe(false);
      }
    },
  );

  it("scopes an unobserved exception to the affected record on a partial scan", async () => {
    const unrelated = { ...item, eid: "e/222222222222", match: { ...item.match, resource: resource + "-other" } };
    const scan = { ...view, view: { ...view.view, items: [item, unrelated] } };
    const incomplete = { ...board, findings: [{ ...finding, state: "UNOBSERVED" }] };
    const affected = await project(incomplete, ledger, scan, true);
    expect(affected.model?.exceptions_unread).toBe(true);
    expect(affected.detail?.exceptions_unread).toBe(true);
    expect(affected.link).toBeUndefined();
    const other = await project(incomplete, ledger, scan, true, unrelated.eid);
    expect(other.detail?.exceptions_unread).toBe(false);
  });

  it.each(["held", "not_affected"] as const)("shows no finding for a %s match on a complete scan", async (kind) => {
    const match = kind === "held" ? { ...item, held: true } : { ...item, match: { ...item.match, status: kind } };
    const result = await project(
      { ...board, findings: [] },
      { ...ledger, exceptions: [] },
      { ...view, view: { ...view.view, items: [match] } },
    );
    expect(result.link).toBeNull();
    const model = result.model;
    if (!model) throw new Error("missing match model");
    const html = vulnsBody(
      { kind: "model", model },
      { now_ms: NOW, unit: model.units[0]?.id ?? null, filters: {}, keeper: true },
    );
    expect(html).toContain(CARD_WORDS.no_finding);
    expect(html).not.toContain(CARD_WORDS.finding_unread);
    expect(html).not.toContain("#decide");
  });

  it("distinguishes a missing link from a complete scan without a finding", async () => {
    for (const response of [null, new Error(), { ...board, run_id: "other" }, { ...board, report_hash: "other" }]) {
      const result = await project(response);
      expect(result.link).toBeUndefined();
      expect(result.detail?.exceptions_unread).toBe(true);
    }
    for (const other of [
      { ...finding, evidence: [{ ref: "e/222222222222" }, ...finding.evidence] },
      { ...finding, facts: { ...finding.facts, advisory: "CVE-2026-2222" } },
    ]) {
      const result = await project({ ...board, findings: [other] });
      expect(result.link).toBeNull();
      expect(result.detail?.exceptions).toEqual([]);
    }
    for (const failed of [null, new Error(), { ...ledger, degraded: "unread" }]) {
      const result = await project(board, failed);
      expect(result.link).toBe(finding.finding_id);
      expect(result.model?.exceptions_unread).toBe(true);
      expect(result.detail?.exceptions_unread).toBe(true);
    }
  });
  it("keeps every linked unit reachable in its own band and filters only the lower-priority inventory", async () => {
    const items = [
      ...Array.from({ length: 11 }, () => item.facts),
      ...Array.from({ length: 101 }, () => ({ ...item.facts, exposure: "inside" as const })),
      ...Array.from({ length: 101 }, () => ({
        ...item.facts,
        exposure: "inside" as const,
        exploited: "public" as const,
      })),
      { ...item.facts, exposure: "inside" as const, exploited: "none" as const },
    ].map((facts, i) => ({
      ...item,
      facts,
      match: { ...item.match, resource: `${resource}-${i}`, advisory: `CVE-2026-${2000 + i}` },
      group: `CVE-2026-${2000 + i}`,
    }));
    const inventory: VulnInventoryDoc = {
      v: 1,
      run_id: RUN,
      at: FINISHED,
      release_sha256: null,
      inventory: items.map((i) => ({ resource: i.match.resource, receipt: "receipt", packages: [], platforms: [] })),
    };
    const state = await read({ view: { ...view, view: { ...view.view, items } }, knowledge: FEED, inventory });
    if (state.kind !== "model") throw new Error(state.kind);
    const { model } = state;
    expect(model.long_tail).toHaveLength(1);
    const account = model.long_tail[0]?.account;
    expect(account).toMatch(/^acct-[a-f0-9]{8}$/);
    expect(applyFilters(model.long_tail, { account })).toHaveLength(1);
    const list = vulnsBody({ kind: "model", model }, { now_ms: NOW, unit: null, filters: { account }, keeper: false });
    expect(list).toContain(`<option value="${account}" selected>1234…9012`);
    expect(list).toContain('<td data-label="Account">1234…9012');
    const detail = await vulnDetailReader(
      store({
        view,
        knowledge: FEED,
        inventory: { ...inventory, inventory: [{ resource, receipt: "receipt", packages: [], platforms: [] }] },
      }),
      () => NOW,
    ).resource(handle);
    expect(detail?.account).toContain("1234…9012");
    expect(JSON.stringify(downloadRows(model.long_tail, false))).not.toContain("123456789012");
    for (const band of ["fix_now", "this_week", "plan"]) {
      const units = model.units.filter((u) => u.band === band);
      expect(units).toHaveLength(band === "fix_now" ? 11 : 101);
      const id = units.at(-1)?.id ?? "";
      const html = vulnsBody({ kind: "model", model }, { now_ms: NOW, unit: id, filters: {}, keeper: true });
      expect(html).toContain(`href="/vulnerabilities?unit=${id}#u-${id}"`);
      expect(html).toContain(`id="u-${id}"`);
      expect(html).toContain("Finding link unavailable");
    }
  });
});
