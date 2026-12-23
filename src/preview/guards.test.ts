import { describe, expect, it } from "vitest";
import { cycleHourPath, cycleId, receiptKey, serialiseReceipt } from "../lane/receipt.js";
import { PREVIEW_LANE_AGE_BUDGET_S, type PreviewGuardReads, previewGuards } from "./guards.js";

// what holds a preview back is read from the records that already say it: the run ledger's attack mode and the lane's
// newest receipt. A guard that cannot be read answers null, which the job treats as a wait.

const PREFIX = "wardensec/wardensec";
const NOW = Date.parse("2026-10-22T06:30:00Z");

function receiptAt(startMs: number, endMs: number, age: number): { key: string; body: Uint8Array } {
  const id = cycleId(startMs, "0000beef");
  const iso = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;
  const body = serialiseReceipt({
    cycle_id: id,
    started: iso(startMs),
    ended: iso(endMs),
    received: 0,
    persisted: 0,
    deleted: 0,
    rejected: 0,
    oldest_age_s: age,
    newest_event_time: null,
    per_scope: [],
    hits_by_rule: {},
    cases_seeded: 0,
    plans_requested: 0,
    budget_stops: 0,
  });
  return { key: `${PREFIX}/${receiptKey(id)}`, body: new TextEncoder().encode(body) };
}

function reads(over: {
  on?: boolean | null;
  receipts?: { key: string; body: Uint8Array }[];
  complete?: boolean;
}): PreviewGuardReads {
  const objects = new Map((over.receipts ?? []).map((r) => [r.key, r.body]));
  return {
    prefix: PREFIX,
    getLedgerHead: () =>
      Promise.resolve(over.on === null ? null : { agents: { attack_mode: { on: over.on === true } } }),
    listKeys: (dir) =>
      Promise.resolve({
        keys: [...objects.keys()].filter((k) => k.startsWith(dir)).sort(),
        complete: over.complete !== false,
      }),
    getBytes: (k) => Promise.resolve(objects.get(k) ?? null),
  };
}

describe("the preview job's guards", () => {
  it("is under attack exactly when the newest run's ledger record says attack mode is on", async () => {
    expect(await previewGuards(reads({ on: true }), () => NOW).underAttack()).toBe(true);
    expect(await previewGuards(reads({ on: false }), () => NOW).underAttack()).toBe(false);
    expect(await previewGuards(reads({ on: null }), () => NOW).underAttack()).toBe(false);
  });

  it("finds the lane behind when its newest receipt reports an old message, is silent, or there is none", async () => {
    const fresh = receiptAt(NOW - 6 * 60_000, NOW - 60_000, 5);
    const old = receiptAt(NOW - 6 * 60_000, NOW - 60_000, PREVIEW_LANE_AGE_BUDGET_S + 1);
    const silent = receiptAt(NOW - 50 * 60_000, NOW - 40 * 60_000, 5);
    expect(await previewGuards(reads({ receipts: [fresh] }), () => NOW).laneBehind()).toBe(false);
    expect(await previewGuards(reads({ receipts: [old] }), () => NOW).laneBehind()).toBe(true);
    expect(await previewGuards(reads({ receipts: [silent] }), () => NOW).laneBehind()).toBe(true);
    expect(await previewGuards(reads({ receipts: [] }), () => NOW).laneBehind()).toBe(true);
    // The newest of the two hours counts, not the first one listed.
    expect(await previewGuards(reads({ receipts: [silent, fresh] }), () => NOW).laneBehind()).toBe(false);
  });

  it("answers null, not a guess, when a listing is cut short or a receipt is not one", async () => {
    const fresh = receiptAt(NOW - 6 * 60_000, NOW - 60_000, 5);
    expect(await previewGuards(reads({ receipts: [fresh], complete: false }), () => NOW).laneBehind()).toBeNull();
    const bad = { key: fresh.key, body: new TextEncoder().encode("{}") };
    expect(await previewGuards(reads({ receipts: [bad] }), () => NOW).laneBehind()).toBeNull();
    expect(cycleHourPath(cycleId(NOW, "0000beef"))).toMatch(/^\d{4}\/\d{2}\/\d{2}\/\d{2}$/);
  });
});
