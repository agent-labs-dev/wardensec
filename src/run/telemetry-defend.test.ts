import { describe, expect, it } from "vitest";
import { RunTelemetry } from "../obs/telemetry.js";
import { defendIntegrityOf, defendUnreadOf } from "./telemetry-record.js";

// remainder, filled: the run record's `integrity.defend` carries the undo ledger's numbers from this run's Defend
// anchor block, and nothing at all when any of them was not read.

const anchor = {
  head_seq: 41,
  head_hash: "a".repeat(64),
  live: 2,
  applied_24h: 3,
  reverted_24h: 1,
  refused_24h: 4,
  revert_overdue: 0,
  paused: false,
  tick_age_s: 60,
};
const run = (a: typeof anchor | null) => ({ defend: a === null ? null : ({ anchor: a } as never) });

describe("the run record's integrity.defend (DF-S52)", () => {
  it("copies the anchor's numbers", () => {
    expect(defendIntegrityOf(run(anchor))).toEqual({
      seq: 41,
      live: 2,
      applied_24h: 3,
      reverted_24h: 1,
      refused_24h: 4,
      paused: false,
      tick_age_s: 60,
    });
    const shape = RunTelemetry.shape.integrity.shape.defend;
    expect(() => shape.parse(defendIntegrityOf(run(anchor)))).not.toThrow();
  });

  it("is null while Defend is off, and when a number was not read: never a zero for an unread ledger", () => {
    expect(defendIntegrityOf(run(null))).toBeNull();
    expect(defendIntegrityOf({ defend: { anchor: null } as never })).toBeNull();
    expect(defendIntegrityOf(run({ ...anchor, live: null as never }))).toBeNull();
    expect(defendIntegrityOf(run({ ...anchor, tick_age_s: null as never }))).toBeNull();
    // A ledger read and empty has no head yet: seq 0.
    expect(defendIntegrityOf(run({ ...anchor, head_seq: null as never }))?.seq).toBe(0);
  });
});

describe("the run record's integrity.defend_unread", () => {
  it("names the read Defend's numbers could not make, or the checks Defend on skipped, and is absent otherwise", () => {
    const unread = { read: "ledger", reason: "AccessDenied" } as const;
    const skipped = { read: "ledger", reason: "BudgetExhausted" } as const;
    expect(defendUnreadOf({ defend: { anchor, unread } as never, defendSkipped: null })).toEqual({
      defend_unread: unread,
    });
    expect(() => RunTelemetry.shape.integrity.shape.defend_unread.parse(unread)).not.toThrow();
    expect(defendUnreadOf({ defend: { anchor, unread: null } as never, defendSkipped: null })).toEqual({});
    expect(defendUnreadOf({ defend: null, defendSkipped: null })).toEqual({});
    expect(defendUnreadOf({ defend: null, defendSkipped: skipped })).toEqual({ defend_unread: skipped });
    expect(() => RunTelemetry.shape.integrity.shape.defend_unread.parse(skipped)).not.toThrow();
  });
});
