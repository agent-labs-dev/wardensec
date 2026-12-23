import { describe, expect, it } from "vitest";
import { finding } from "../model/__fixtures__/samples.js";
import type { Finding } from "../model/finding.js";
import { ObsBlock } from "../model/ledger.js";
import type { AccountId } from "../model/primitives.js";
import { DeliveryRound, deliverySignals, freshBook } from "../notify/delivery.js";
import { baseDraft } from "../obs/__fixtures__/telemetry.js";
import { buildTelemetry, type RunTelemetry } from "../obs/telemetry.js";
import { NOTICE_CODES } from "../obs/thresholds.js";
import { CELL_STATUSES } from "../rules/coverage/cells.js";
import { obsBlock } from "./obs-block.js";

// The ledger record's `obs` block, built from what the run knows (.1). A number the run cannot prove is -1 and a
// verdict it cannot read is "unknown": the block says less rather than guess.

const selfCode = (code: string, state: Finding["state"], assigned: Finding["severity"]["assigned"]): Finding => ({
  ...finding(),
  rule_id: "V-025",
  mode: "meta",
  evidence: [],
  state,
  severity: { floor: assigned, ceiling: assigned, assigned, reasons: [] },
  facts: { code, subject: "s" },
});

const telemetry = (status: Partial<Record<(typeof CELL_STATUSES)[number], number>>): RunTelemetry => {
  const t = buildTelemetry(baseDraft(), { scopeSize: 0 });
  const zero = Object.fromEntries(CELL_STATUSES.map((s) => [s, 0])) as Record<(typeof CELL_STATUSES)[number], number>;
  return {
    ...t,
    collect: { ...t.collect, status: { ...zero, ...status } },
    health_integrity: { ...t.health_integrity, verdict: "attention" },
  };
};

const WRITTEN = { counters: true, telemetry: true } as const;
const base = { findings: [], telemetry: null, written: WRITTEN, logOverride: false } as const;

describe("obsBlock", () => {
  it("is a valid block, version 1, with no after-list until the tail lands", () => {
    const b = obsBlock(base);
    expect(ObsBlock.parse(b)).toEqual(b);
    expect(b.v).toBe(1);
    expect(b.prev_after_sha256).toBeNull();
  });

  it("says unknown for every number it cannot prove when the run has no telemetry record", () => {
    expect(obsBlock(base)).toMatchObject({
      health_integrity: "unknown",
      coverage_pct: -1,
      receipts_ok: -1,
      receipts_wanted: -1,
      // Known from the board even without telemetry: no stopped run was found.
      died_runs: 0,
    });
  });

  it("reads the integrity verdict and the wanted-read share off the telemetry record, as the health check does", () => {
    const b = obsBlock({ ...base, telemetry: telemetry({ OK: 2, FAILED: 1, EXCLUDED: 5 }) });
    // Excluded cells are not wanted; floor(100 x 2 / 3) = 66.
    expect(b).toMatchObject({ health_integrity: "attention", receipts_ok: 2, receipts_wanted: 3, coverage_pct: 66 });
    // Nothing wanted is no share at all.
    expect(obsBlock({ ...base, telemetry: telemetry({ EXCLUDED: 4 }) })).toMatchObject({
      receipts_ok: 0,
      receipts_wanted: 0,
      coverage_pct: -1,
    });
    expect(obsBlock({ ...base, telemetry: telemetry({ OK: 7 }) }).coverage_pct).toBe(100);
  });

  it("counts critical self codes first raised in this run, and never a standing one", () => {
    const findings = [
      selfCode("STATE_OVERWRITE_REFUSED", "NEW", "critical"),
      selfCode("LEDGER_REWRITE", "REOPENED", "critical"),
      selfCode("LEDGER_MISMATCH", "BASELINE", "critical"),
      // Standing, lower, or not a self code at all: none counts.
      selfCode("SELF_DRIFT", "PERSISTING", "critical"),
      selfCode("SELF_DRIFT", "NEW", "high"),
      { ...finding(), state: "NEW" as const },
    ];
    expect(obsBlock({ ...base, findings }).self_critical_new).toBe(3);
  });

  it("counts notice codes first raised in this run, and stopped runs found in it", () => {
    const findings = [
      selfCode("TELEMETRY_MISSING", "NEW", "medium"),
      selfCode("RUN_STOPPED", "NEW", "high"),
      selfCode("RUN_STOPPED", "NEW", "high"),
      selfCode("SPEND_DAY_HIGH", "PERSISTING", "low"),
      selfCode("SELF_DRIFT", "NEW", "medium"),
    ];
    const b = obsBlock({ ...base, findings });
    expect(b.notice_new).toBe(3);
    expect(b.died_runs).toBe(2);
    expect(NOTICE_CODES).toContain("RUN_STOPPED");
  });

  // Every delivery channel silenced or failing raises these per target, and they ride the page channel, which is one
  // of those channels; this count is what the hub's pager alarm reads instead.
  it("counts delivery codes first raised in this run, and no other", () => {
    const findings = [
      selfCode("REPORT_UNDELIVERED", "NEW", "high"),
      selfCode("REPORT_UNDELIVERED", "REOPENED", "high"),
      selfCode("REPORT_WITHHELD", "NEW", "high"),
      selfCode("REPORT_UNDELIVERED", "PERSISTING", "high"),
      selfCode("TELEMETRY_MISSING", "NEW", "medium"),
    ];
    const b = obsBlock({ ...base, findings });
    expect(b.undelivered_new).toBe(3);
    expect(b.notice_new).toBe(1);
    expect(b.self_critical_new).toBe(0);
    expect(obsBlock(base).undelivered_new).toBe(0);
  });

  // Principle 6, end to end on the scanner's side: every channel failing for a day raises a delivery code per target,
  // and each one, first raised, is counted where the hub's pager alarm reads it.
  it("counts one for every target when every delivery channel has failed for a day", () => {
    const HOUR = 3_600_000;
    const t0 = Date.parse("2026-10-20T08:00:00Z");
    const targets = ["C-0000000a", "C-0000000b", "C-0000000c"];
    let book = freshBook(t0, null);
    for (let h = 0; h <= 24; h++) {
      const r = new DeliveryRound(book, t0 + h * HOUR);
      for (const target_id of targets)
        r.record(
          {
            v: 1,
            delivery_id: "D-AAAAAAAAAAAAAAAAAAAA",
            channel_kind: "webhook",
            outcome: "failed",
            reason: "network",
            message: "run",
            attempts: 3,
            withheld: false,
            target_id,
          },
          null,
        );
      book = r.book;
    }
    const signals = deliverySignals(book, t0 + 24 * HOUR, "111122223333" as AccountId);
    expect(signals.filter((x) => x.code === "REPORT_UNDELIVERED").map((x) => x.subject)).toEqual(targets);
    const findings = signals.map((x) => selfCode(x.code, "NEW", "high"));
    expect(obsBlock({ ...base, findings }).undelivered_new).toBe(signals.length);
    expect(signals.length).toBeGreaterThanOrEqual(targets.length);
  });

  it("refuses a self code a finding names but the catalog does not, rather than count it", () => {
    const b = obsBlock({ ...base, findings: [selfCode("NOT_A_CODE", "NEW", "critical")] });
    expect(b.self_critical_new).toBe(0);
    expect(b.notice_new).toBe(0);
    expect(b.undelivered_new).toBe(0);
  });

  it("marks a gap whenever the counters or the telemetry record were not written", () => {
    expect(obsBlock(base).gap).toBe(false);
    expect(obsBlock({ ...base, written: { counters: false, telemetry: true } }).gap).toBe(true);
    expect(obsBlock({ ...base, written: { counters: true, telemetry: false } }).gap).toBe(true);
  });

  it("carries the break-glass log level as it was detected", () => {
    expect(obsBlock(base).log_override).toBe(false);
    expect(obsBlock({ ...base, logOverride: true }).log_override).toBe(true);
  });
});

// (W18): the block carries the sha256 of the telemetry object the run wrote, so a reader can check that the record it
// fetched is the one this run sealed; nothing written, no hash.
describe("obsBlock's telemetry hash", () => {
  const SHA = "ab".repeat(32);
  it("carries the written object's sha256 and validates", () => {
    const b = obsBlock({ ...base, telemetry: telemetry({ OK: 1 }), written: { ...WRITTEN, telemetry_sha256: SHA } });
    expect(b.telemetry_sha256).toBe(SHA);
    expect(ObsBlock.parse(b)).toEqual(b);
  });
  it("is null when the record did not land, whatever hash was offered", () => {
    const b = obsBlock({
      ...base,
      telemetry: telemetry({ OK: 1 }),
      written: { counters: true, telemetry: false, telemetry_sha256: SHA },
    });
    expect(b.telemetry_sha256).toBeNull();
    expect(b.gap).toBe(true);
  });
});
