import { describe, expect, it } from "vitest";
import { isSelfCode } from "../rules/selfcodes/index.js";
import { LEDGER_CODES_WINDOW_MS, ledgerCodes, ROUTED_CODES } from "./ledger-codes.js";

// (open item; (3)): what the verifier recorded in the undo ledger reaches V-025 as self signals, so the notifier
// delivers it on every channel, night watch's webhook among them. Counts and code references only.

const HUB = "111122223333";
const NOW = Date.parse("2026-10-20T08:00:00Z");
const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const ORDER = "ab".repeat(32);
const ev = { account: "444455556666", region: "us-east-1", event_id: "00000000-0000-4000-8000-000000000001" };

const e = (kind: string, extra: Record<string, unknown> = {}, ms = NOW - 3_600_000) =>
  ({ kind, at: at(ms), drill: false, seq: 0, ...extra }) as never;

describe("the verifier's recorded codes, routed to V-025", () => {
  it("raises night watch per order with its counts, held firings and caps, never a name", () => {
    const r = ledgerCodes(
      [
        e("standing_fired", { order: ORDER, event: ev, act_hash: "c".repeat(64), firing: {} }),
        e("standing_fired", { order: ORDER, event: ev, act_hash: "d".repeat(64), firing: {} }),
        e("standing_fired", { order: ORDER, event: ev, act_hash: "1".repeat(64), firing: {} }),
        e("standing_fired", { order: ORDER, event: ev, act_hash: "2".repeat(64), firing: {} }),
        e("compensated", { act_hash: "1".repeat(64) }),
        e("read_back_ok", { act_hash: "c".repeat(64) }),
        e("read_back_failed", { act_hash: "d".repeat(64) }),
        e("held_firing", { order: ORDER, event: ev, hold: "origin" }),
        e("held_firing", { order: ORDER, event: ev, hold: "budget" }),
        e("refused", { act_hash: "e".repeat(64), refusal: "rate_limited" }),
        // A rehearsal pages nothing, and a firing older than the window has been raised already.
        e("rehearsal_match", { order: ORDER, event: ev }),
        e(
          "standing_fired",
          { order: ORDER, event: ev, act_hash: "f".repeat(64), firing: {} },
          NOW - LEDGER_CODES_WINDOW_MS - 1,
        ),
      ],
      null,
      NOW,
      HUB,
    );
    expect(r.signals).toEqual([
      {
        code: "NIGHT_WATCH_FIRED",
        account: HUB,
        subject: "order:o-abababab",
        facts: { frozen: 1, failed: 1, pending: 1, unverified: 1, held: 2 },
      },
      { code: "DEFEND_ORDER_HELD", account: HUB, subject: "order:o-abababab", facts: { held: 2 } },
      { code: "DEFEND_CAP_HIT", account: HUB, subject: "defend.caps", facts: { count: 2 } },
    ]);
    expect(JSON.stringify(r.signals)).not.toContain("444455556666");
    expect(r.receipts.every((x) => x.status === "complete")).toBe(true);
  });

  it("raises each act's undo, contest, held revert, deviation and voided confirmation once", () => {
    const a = "1".repeat(64);
    const r = ledgerCodes(
      [
        e("undone_externally", { act_hash: a }),
        e("undone_externally", { act_hash: a }),
        e("held_contested", { act_hash: a }),
        e("revert_held", { act_hash: a }),
        e("deviation", { act_hash: a }),
        e("refused", { act_hash: a, refusal: "confirm_failed" }),
        // A drill's entries are never containment and raise nothing.
        e("undone_externally", { act_hash: "2".repeat(64), drill: true }),
      ],
      { by: "tamper" },
      NOW,
      HUB,
    );
    expect(r.signals.map((s) => [s.code, s.subject])).toEqual([
      ["DEFEND_UNDONE", "act:111111111111"],
      ["DEFEND_HOLD_UNDONE", "act:111111111111"],
      ["DEFEND_REVERT_HELD", "act:111111111111"],
      ["DEFEND_DEVIATION", "act:111111111111"],
      ["DEFEND_CONFIRM_FAILED", "act:111111111111"],
      ["DEFEND_PAUSED", "defend.pause"],
      ["DEFEND_LEDGER_TAMPERED", "defend.ledger"],
    ]);
  });

  it("raises an undo given up on, or late and still tried, as stuck and never as held", () => {
    const [failed, late, held] = ["3", "4", "5"].map((c) => c.repeat(64));
    const r = ledgerCodes(
      [
        e("revert_failed", { act_hash: failed }),
        e("revert_held", { act_hash: late, call: { outcome: "UndoDeferred" } }),
        e("revert_held", { act_hash: held, call: { outcome: "TargetIdentityUnread" } }),
      ],
      null,
      NOW,
      HUB,
    );
    expect(r.signals.map((s) => [s.code, s.subject])).toEqual([
      ["DEFEND_REVERT_STUCK", "act:333333333333"],
      ["DEFEND_REVERT_STUCK", "act:444444444444"],
      ["DEFEND_REVERT_HELD", "act:555555555555"],
    ]);
  });

  it("says each routed code was not observed when the ledger was not read", () => {
    const r = ledgerCodes(null, null, NOW, HUB);
    expect(r.signals).toEqual([]);
    expect(r.receipts.map((x) => x.code)).toEqual([...ROUTED_CODES]);
    expect(r.receipts.every((x) => x.status === "unobserved" && x.sentence !== null)).toBe(true);
    for (const c of ROUTED_CODES) expect(isSelfCode(c), c).toBe(true);
  });
});
