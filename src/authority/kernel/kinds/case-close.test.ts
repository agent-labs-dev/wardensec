import { describe, expect, it } from "vitest";
import { caseDecisionsOf } from "../../../intel/status.js";
import { HOUR, keeperId, Ledger, MIN, newKey, type Placed } from "../../../testing/authority-ledger.js";
import { bodyText, facts } from "../../__fixtures__/warrant.js";
import { KIND_CLASSES } from "../body.js";
import { describeWarrant } from "../describe.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../fold.js";
import type { Json } from "../strictjson.js";
import { CASE_CLOSE_REASONS, CASE_DOWNGRADE_REASONS, readCaseDecision } from "./case-close.js";
import { lockRowFor } from "./index.js";
import type { JsonObject } from "./read.js";

// A case leaves active_attack only by containment or a keeper's signed `case.close` or `case.downgrade`. Each is a
// kernel kind bound to one case, the case record the keeper saw (its hash) and the instant it was seen through; it is
// quiet (it lowers an alarm), so it needs the quiet quorum and waits the quiet lock, and a revoke or the removal of its
// author takes its effect away.

const K1 = keeperId(1);
const CASE = "c".repeat(64);
const SEEN = "d".repeat(64);
const created = Date.parse("2026-10-20T10:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const body = (over: Record<string, Json> = {}): JsonObject => ({
  case_id: CASE,
  case_sha256: SEEN,
  through: iso(created - 5 * MIN),
  reason: "false_positive",
  ...over,
});

describe("readCaseDecision", () => {
  it("reads a close and a downgrade bound to one case, its hash and the instant seen through", () => {
    expect(readCaseDecision("case.close", body(), created)).toEqual({
      kind: "close",
      case_id: CASE,
      case_sha256: SEEN,
      through: iso(created - 5 * MIN),
      through_ms: created - 5 * MIN,
      reason: "false_positive",
    });
    expect(readCaseDecision("case.downgrade", body({ reason: "authorised" }), created)?.kind).toBe("downgrade");
  });

  it("refuses anything out of shape, never throwing", () => {
    const bad: Record<string, Json>[] = [
      { case_id: "C".repeat(64) },
      { case_id: "c".repeat(63) },
      { case_sha256: 7 },
      { through: iso(created + 1000) },
      { through: "2026-10-20T09:55:00.123Z" },
      { through: "yesterday" },
      { reason: "because" },
      { reason: "x".repeat(300) },
      { extra: true },
    ];
    for (const over of bad)
      expect(readCaseDecision("case.close", body(over), created), JSON.stringify(over)).toBeNull();
    const { reason: _r, ...noReason } = body();
    expect(readCaseDecision("case.close", noReason, created)).toBeNull();
    // A close reason is not a downgrade reason.
    expect(readCaseDecision("case.downgrade", body({ reason: "resolved" }), created)).toBeNull();
    expect(CASE_CLOSE_REASONS).toContain("resolved");
    expect(CASE_DOWNGRADE_REASONS).not.toContain("resolved");
  });
});

describe("case.close and case.downgrade in the kernel", () => {
  const run = (L: Ledger): FoldState => {
    const s = fold(L.input(), L.now());
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  };
  const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
  const solo = () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    return { L, a };
  };
  const fields = (L: Ledger, over: Record<string, Json> = {}): Record<string, Json> => ({
    case_id: CASE,
    case_sha256: SEEN,
    through: iso(Math.floor(L.t / 1000) * 1000 - 5 * MIN),
    reason: "resolved",
    ...over,
  });

  it("are quiet kinds that wait the quiet lock", () => {
    expect(KIND_CLASSES["case.close"]).toEqual(["quiet"]);
    expect(KIND_CLASSES["case.downgrade"]).toEqual(["quiet"]);
    expect(lockRowFor("case.close", "quiet")).toBe("quiet");
    expect(lockRowFor("case.downgrade", "quiet")).toBe("quiet");
  });

  it("applies after the lock and is listed with when it took effect; a revoke takes it away", () => {
    const { L, a } = solo();
    const f = fields(L);
    const p = L.put("case.close", K1, f, { key: a });
    expect(decisionOf(run(L), p)).toMatchObject({ cls: "quiet", status: "locked" });
    expect(run(L).case_records.decisions).toEqual([]);
    L.wait(12 * HOUR + 10 * MIN);
    const s = run(L);
    const d = decisionOf(s, p);
    expect(d?.status).toBe("applied");
    expect(s.case_records.decisions).toHaveLength(1);
    expect(s.case_records.decisions[0]).toMatchObject({
      kind: "close",
      case_id: CASE,
      effective_at_ms: d?.effective_at,
    });
    expect(caseDecisionsOf(s.case_records.decisions, CASE)).toEqual([
      { kind: "close", through: f.through, effective_at: new Date(d?.effective_at as number).toISOString() },
    ]);
    expect(caseDecisionsOf(s.case_records.decisions, "e".repeat(64))).toEqual([]);
    L.put("revoke", K1, Ledger.ref(p), { key: a, link: "anchor" });
    expect(run(L).case_records.decisions).toEqual([]);
  });

  it("refuses a body out of shape", () => {
    const { L, a } = solo();
    const p = L.put("case.downgrade", K1, fields(L, { reason: "resolved" }), { key: a, refused: true });
    expect(run(L).refused.find((r) => r.body_sha256 === p.body_sha256)?.reason).toBe("bad_body");
  });

  it("renders a warrant that names the case and what the keeper saw", () => {
    const text = bodyText("case.close", {
      case_id: CASE,
      case_sha256: SEEN,
      through: "2026-10-03T11:55:00Z",
      reason: "resolved",
    });
    const r = describeWarrant(text, facts("quiet", { lock_row: "quiet" }));
    if (!r.ok) throw new Error(`refused: ${r.reason}`);
    expect(r.warrant.sentence).toContain("Close case");
    expect(r.warrant.rows.map((x) => x.label)).toEqual(
      expect.arrayContaining(["Case", "Case record seen (hash)", "Seen through", "Reason"]),
    );
  });
});
