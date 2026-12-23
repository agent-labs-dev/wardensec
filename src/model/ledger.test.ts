import { describe, expect, it } from "vitest";
import { ledgerRecord, llmCache, RUN_ID, SHA_A } from "./__fixtures__/samples.js";
import { LlmCacheEntry, ledgerStreamName, PushStatus, RunLedgerRecord } from "./ledger.js";
import { chainHash } from "./manifest.js";

describe("RunLedgerRecord", () => {
  it("parses a valid first-run record", () => {
    expect(RunLedgerRecord.parse(ledgerRecord())).toEqual(ledgerRecord());
    expect(ledgerStreamName("wardensec", RUN_ID)).toBe(`wardensec/${RUN_ID}`);
  });

  it("chains from a head when the predecessor left no baseline, and only genesis has none", () => {
    // A run whose predecessor was degraded selects no baseline but still continues the chain; conflating the two
    // refused every record after a degraded run (Appendix B LEDGER-01). The first record is the one with no
    // baseline to select.
    const base = ledgerRecord();
    const continued = {
      ...base,
      prev_chain_hash: SHA_A,
      baseline_status: "NONE" as const,
      chain_hash: chainHash(SHA_A, base.report_hash, base.run_id),
    };
    expect(RunLedgerRecord.safeParse(continued).success).toBe(true);
    const firstWithBaseline = { ...base, baseline_status: "OK" as const };
    expect(RunLedgerRecord.safeParse(firstWithBaseline).success).toBe(false);
  });

  it("accepts every push_status shape the dead-man filter distinguishes", () => {
    for (const s of [200, "pending", 429, "SINK_UNREACHABLE"]) expect(PushStatus.safeParse(s).success).toBe(true);
    expect(PushStatus.safeParse("ok").success).toBe(false);
    expect(PushStatus.safeParse(42).success).toBe(false);
  });

  it("rejects a broken chain, a first run off genesis and a payload in the record", () => {
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), chain_hash: SHA_A }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), prev_chain_hash: SHA_A }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), digest: "raw slack payload" }).success).toBe(false);
    const partial = { ...ledgerRecord(), counts: { ...ledgerRecord().counts, by_severity: { high: 1 } } };
    expect(RunLedgerRecord.safeParse(partial).success).toBe(false);
  });
});

describe("LlmCacheEntry", () => {
  it("parses an entry inside the 30-day TTL and rejects one outside it", () => {
    expect(LlmCacheEntry.parse(llmCache())).toEqual(llmCache());
    expect(LlmCacheEntry.safeParse({ ...llmCache(), expires: "2026-10-09T06:00:00Z" }).success).toBe(false);
    expect(LlmCacheEntry.safeParse({ ...llmCache(), expires: "2026-09-08T05:00:00Z" }).success).toBe(false);
  });
});

describe("ledger stream names by run profile", () => {
  it("keeps the full run's streams bare and the log run's under wardensec/log/", () => {
    expect(ledgerStreamName("wardensec", RUN_ID)).toBe(`wardensec/${RUN_ID}`);
    expect(ledgerStreamName("wardensec", RUN_ID, "log")).toBe(`wardensec/log/${RUN_ID}`);
  });
});

// The run record's `authority` and `license` blocks: the fold's head, state hash and alarm, beside the counts block.
// Optional, so every record written before them parses unchanged; neither moves `chain_hash`.
describe("RunLedgerRecord authority and license blocks", () => {
  const authority = {
    generation: 1,
    genesis_hash: SHA_A,
    epoch: 1,
    head_seq: 12,
    head_hash: SHA_A,
    state_sha256: SHA_A,
    applied: 9,
    refused: 1,
    strays: 0,
    degraded: null,
    alarm: false,
    lkg: "kept",
    keepers: 2,
    credentials_by_state: { live: 3, frozen: 1, revoked: 0, distrusted: 0 },
    pending: { access: 0, root: 1, defend: 0 },
    active_quiet: 2,
    nearest_quiet_expiry: "2026-10-12T09:00:00Z",
    refused_new: 1,
    frozen: 1,
    seen_through: "2026-10-09T08:59:51Z",
  };
  const license = {
    state: "valid",
    license_id: "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30",
    kid: "wd-2026-1",
    expires_at: "2027-01-01T00:00:00Z",
  };

  it("accepts both blocks and keeps a record without them exactly as it was", () => {
    const r = { ...ledgerRecord(), authority, license };
    expect(RunLedgerRecord.parse(r)).toEqual(r);
    expect(RunLedgerRecord.parse(ledgerRecord())).toEqual(ledgerRecord());
    const awaiting = {
      ...authority,
      genesis_hash: null,
      head_seq: null,
      head_hash: null,
      degraded: "unread",
      alarm: true,
    };
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), authority: awaiting }).success).toBe(true);
    expect(
      RunLedgerRecord.safeParse({ ...ledgerRecord(), license: { state: "invalid", reason: "bad_signature" } }).success,
    ).toBe(true);
  });

  it("refuses a field it does not know, a word outside its set and a negative count", () => {
    for (const bad of [
      { ...authority, note: "x" },
      { ...authority, degraded: "broken" },
      { ...authority, keepers: -1 },
      { ...authority, pending: { access: 0, root: 0 } },
      { ...authority, credentials_by_state: { ...authority.credentials_by_state, lost: 1 } },
      { ...authority, nearest_quiet_expiry: "soon" },
      { ...authority, seen_through: "after the fold" },
      { ...authority, lkg: "borrowed" },
    ]) {
      expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), authority: bad }).success, JSON.stringify(bad)).toBe(false);
    }
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), license: { state: "great" } }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), license: { ...license, licensee: "x" } }).success).toBe(
      false,
    );
  });
});

// The run record's `obs` block (.1): integers and closed words CloudWatch turns into metrics. Optional, so every record
// written before it parses unchanged; it does not move `chain_hash`. Unknown numbers are -1, so every filter's `>= 0`
// or `> 0` guard skips them.
describe("RunLedgerRecord obs block (observability 3.7.1)", () => {
  const obs = {
    v: 1,
    health_integrity: "healthy",
    coverage_pct: 96,
    receipts_ok: 48,
    receipts_wanted: 50,
    died_runs: 0,
    self_critical_new: 1,
    notice_new: 2,
    undelivered_new: 1,
    log_override: false,
    gap: false,
    prev_after_sha256: null,
  };
  const unknown = {
    ...obs,
    health_integrity: "unknown",
    coverage_pct: -1,
    receipts_ok: -1,
    receipts_wanted: -1,
    died_runs: -1,
    gap: true,
  };

  it("accepts the block, its unknown form, and a record without it exactly as it was", () => {
    for (const block of [obs, unknown, { ...obs, prev_after_sha256: SHA_A }]) {
      const r = { ...ledgerRecord(), obs: block };
      expect(RunLedgerRecord.parse(r), JSON.stringify(block)).toEqual(r);
    }
    expect(RunLedgerRecord.parse(ledgerRecord())).toEqual(ledgerRecord());
    // The block is inside the record's body, never in the chain hash.
    const r = { ...ledgerRecord(), obs };
    expect(r.chain_hash).toBe(chainHash(r.prev_chain_hash, r.report_hash, r.run_id));
  });

  it("refuses an unknown field, a word outside its set, a version it does not know, and a number below -1", () => {
    for (const bad of [
      { ...obs, note: "x" },
      { ...obs, v: 2 },
      { ...obs, health_integrity: "fine" },
      { ...obs, coverage_pct: -2 },
      { ...obs, coverage_pct: 101 },
      { ...obs, receipts_ok: 1.5 },
      { ...obs, died_runs: -2 },
      { ...obs, self_critical_new: -2 },
      { ...obs, notice_new: -2 },
      { ...obs, undelivered_new: -2 },
      { ...obs, log_override: "yes" },
      { ...obs, prev_after_sha256: "abc" },
      // The block carries no field the run's own filters key on: a `state` or `profile` here would be a second
      // source for RanFilter and LogRanFilter.
      { ...obs, state: "COMPLETE" },
      { ...obs, profile: "full" },
    ]) {
      expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), obs: bad }).success, JSON.stringify(bad)).toBe(false);
    }
  });

  it("holds coverage_pct to the receipts it is the floor of, and -1 to an unknown count", () => {
    const parses = (block: object) =>
      RunLedgerRecord.safeParse({ ...ledgerRecord(), obs: { ...obs, ...block } }).success;
    // floor(100 x 48 / 50) = 96; floor(100 x 2 / 3) = 66, never 67.
    expect(parses({ receipts_ok: 2, receipts_wanted: 3, coverage_pct: 66 })).toBe(true);
    expect(parses({ receipts_ok: 2, receipts_wanted: 3, coverage_pct: 67 })).toBe(false);
    expect(parses({ receipts_ok: 50, receipts_wanted: 50, coverage_pct: 100 })).toBe(true);
    expect(parses({ coverage_pct: 95 })).toBe(false);
    // More reads than were wanted, a known share of an unknown count, and an unknown share of a known one.
    expect(parses({ receipts_ok: 51, receipts_wanted: 50, coverage_pct: 100 })).toBe(false);
    expect(parses({ receipts_ok: -1, receipts_wanted: 50, coverage_pct: 96 })).toBe(false);
    expect(parses({ receipts_ok: 48, receipts_wanted: 50, coverage_pct: -1 })).toBe(false);
    // Nothing wanted is no share at all: unknown, as the health check reads it.
    expect(parses({ receipts_ok: 0, receipts_wanted: 0, coverage_pct: -1 })).toBe(true);
    expect(parses({ receipts_ok: 0, receipts_wanted: 0, coverage_pct: 100 })).toBe(false);
  });
});
