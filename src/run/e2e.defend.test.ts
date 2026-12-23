import { describe, expect, it } from "vitest";
import { defendIntegrity, SILENT_TICK_AGE_S } from "../defend/integrity.js";
import { baseDraft, iso, T0, ulid, witnessView } from "../obs/__fixtures__/telemetry.js";
import { type HealthInput, healthOf, recentRunOf } from "../obs/health.js";
import { buildTelemetry, type RunTelemetry } from "../obs/telemetry.js";
import {
  DEFEND_FORGED,
  DEFEND_SOLO_CANCELLED,
  DEFEND_SOLO_CRITICAL,
  type DefendScenario,
  replayDefend,
} from "../replay/defend.js";
import type { TrustedTime } from "../time/trusted.js";
import { EMPTY_STATE } from "../verifier/ledger.js";

// (defend 12, Phase K; 4.3, 6.2): Defend end to end, offline. A keeper's act is signed as the console files it, judged,
// confirmed by mail, held and announced, cancelled or run by the hands on a fake account, written to the undo ledger
// and undone at its end (src/replay/defend.ts). Then the scanner's side: its audit reads the trail the account recorded
// and the ledger as stored, and the run record carries the ledger's numbers into the health verdict a reader outside
// the console sees.

const FINISH = T0 + 600_000;
const NOW_MS = FINISH + 600_000;
const HOUR = 3600;

function trusted(ms: number): TrustedTime {
  return { local_ms: ms, aws_ms: ms, skew_ms: 0, now: { early: ms, late: ms }, skewed: false, slow_readings: 0 };
}

/** A complete full run whose record carries this Defend integrity, judged by the product's health. */
function runRecord(defend: RunTelemetry["integrity"]["defend"]) {
  const d = baseDraft();
  d.integrity.defend = defend;
  const full = buildTelemetry(d, { scopeSize: 50 });
  const log = buildTelemetry({ ...baseDraft(), profile: "log", run_id: ulid(2) }, { scopeSize: 50 });
  const w = witnessView();
  w.at = iso(FINISH + 300_000);
  w.heads = { full: full.run_id, log: log.run_id };
  const head = (t: RunTelemetry) => ({
    run_id: t.run_id,
    state: "COMPLETE" as const,
    finished_at: iso(FINISH),
    ingested_at: iso(FINISH + 5_000),
  });
  const input: HealthInput = {
    telemetry: { full, log, orders: null },
    heads: { full: head(full), log: head(log), orders: null },
    recent_full: [recentRunOf(full)],
    orders_on: false,
    witness: w,
    witness_prev: w,
    witness_absent: false,
    intervals_s: { full: 6 * HOUR, log: HOUR },
    exports: [],
    scrape: null,
    projection_at: null,
    filters: "match",
    rollups: { missing: 0, unsealed: 0 },
    now: trusted(NOW_MS),
  };
  const check = (id: string) => healthOf(input, "full").checks.find((c) => c.id === id);
  return { full, check };
}

async function endToEnd(s: DefendScenario) {
  const r = await replayDefend(s);
  return { r, record: runRecord(r.integrity) };
}

describe("Defend end to end (DF-S57)", () => {
  it("one keeper contains a role: confirmed, held, announced, run, undone; the run record and health agree", async () => {
    const { r, record } = await endToEnd(DEFEND_SOLO_CRITICAL);
    // The keeper read, in order: the act to sign, the words to type, the hold, what changed, and that it was undone.
    expect(r.mails).toEqual(["SIGN", "CONFIRM", "HOLD", "APPROVED", "ACTED", "REVERTED"]);
    expect(r.mail_texts.filter((text) => /^(APPROVED|ACTED)\n/.test(text)).map((text) => text.split("\n")[1])).toEqual([
      "This action was approved. Warden is applying it.",
      "Warden changed your environment. Warden checked the result for one item.",
    ]);
    // The hold kept the role untouched until it ran; the box's end took the containment off.
    expect(r.attached_live).toEqual(["arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-DenyAll"]);
    expect(r.attached).toEqual([]);
    // The scanner sees the verifier's own writes as its own: nothing raised, pass.
    expect(r.audit.signals).toEqual([]);
    expect(r.audit.c10.status).toBe("PASS");
    expect(r.audit.c11.status).toBe("PASS");
    // The run record carries the ledger's numbers, and the health verdict reads Defend as sweeping.
    expect(record.full.integrity.defend).toEqual(r.integrity);
    expect(record.check("defend.sweep")).toMatchObject({ status: "pass", value: 60 });
  });

  it("a canceled act leaves no write in the account, the ledger or the audit", async () => {
    const { r, record } = await endToEnd(DEFEND_SOLO_CANCELLED);
    expect(r.ledger).toEqual(["refused"]);
    expect(r.attached_live).toEqual([]);
    expect(r.audit.c10).toMatchObject({ status: "PASS", writes: 0, matched: 0 });
    expect(record.full.integrity.defend).toMatchObject({ seq: 1, live: 0, applied_24h: 0 });
    expect(record.check("defend.sweep")?.status).toBe("pass");
  });

  it("a silenced verifier and a forged Defend write are loud on both sides: the audit and the health verdict", async () => {
    const { r, record } = await endToEnd(DEFEND_FORGED);
    expect(r.audit.signals.map((s) => s.code).sort()).toEqual([
      "DEFEND_IDENTITY_SPOOFED",
      "DEFEND_UNLEDGERED_WRITE",
      "DEFEND_VERIFIER_SILENT",
    ]);
    // Thirty minutes without a healthy tick: the run record says so, and health fails Defend's sweep.
    expect(record.full.integrity.defend?.tick_age_s).toBe(1800);
    expect(record.check("defend.sweep")).toMatchObject({ status: "fail", value: 1800 });
  });

  it("with no tick ever, the run record reads silence, never a fresh verifier", () => {
    const i = defendIntegrity({ state: EMPTY_STATE, entries: [], last_healthy_tick_ms: null, now: NOW_MS });
    expect(i).toEqual({
      seq: 0,
      live: 0,
      applied_24h: 0,
      reverted_24h: 0,
      // refusals in the same 24 hours.
      refused_24h: 0,
      paused: false,
      tick_age_s: SILENT_TICK_AGE_S,
    });
    expect(runRecord(i).check("defend.sweep")?.status).toBe("fail");
  });
});
