import { describe, expect, it } from "vitest";
import { AUTHORITY_CLASSES } from "./body.js";
import { isPairClass, LOCK_ROWS, lockRow, timing } from "./classes.js";
import { fromLastModified } from "./clock.js";
import { lockState } from "./locks.js";
import { censusDropUnavailableUntil, soloLockSeconds, soloNotBefore, soloUnavailable } from "./solo.js";

// As properties over seeded random inputs: a solo lock never ends before its notice plus its length, a later notice
// never brings it forward, a signed length never escapes its row's bounds, a withdraw before effect always ends it, and
// the census-drop window is exactly seven days.

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}
const R = rng(0x50_10);
const int = (lo: number, hi: number): number => lo + Math.floor(R() * (hi - lo + 1));
const T0 = Date.UTC(2026, 9, 1);
const S = 1000;
const N = 2000;

describe("solo lock timing", () => {
  it("never ends before the notice plus the lock, and a later notice never brings it forward", () => {
    for (let i = 0; i < N; i += 1) {
      const active = T0 + int(0, 10 * 86_400) * S;
      const lock = int(0, 7 * 86_400);
      const notice = active + int(-86_400, 86_400) * S;
      const later = notice + int(0, 86_400) * S;
      const nb = soloNotBefore(active, lock, notice) as number;
      expect(nb).toBe(Math.max(active, notice) + lock * S);
      expect(nb).toBeGreaterThanOrEqual(active + lock * S);
      expect(soloNotBefore(active, lock, later) as number).toBeGreaterThanOrEqual(nb);
    }
  });

  it("holds through lockState: effective no earlier than the notice plus the lock, and a withdraw before it wins", () => {
    for (let i = 0; i < N; i += 1) {
      const created = T0 + int(0, 86_400) * S;
      const lock = [3_600, 43_200, 86_400, 259_200][int(0, 3)] as number;
      const notice = created + int(0, 2 * 86_400) * S;
      const nb = soloNotBefore(created, lock, notice) as number;
      const withdrawAt = created + int(0, 6 * 86_400) * S;
      const now = fromLastModified(created + int(0, 8 * 86_400) * S);
      const s = lockState(
        {
          kind: "policy.change",
          cls: "quiet",
          lock_s: lock,
          created_ms: created,
          active_ms: created,
          vetoes: [],
          withdrawals: [withdrawAt],
          interference_ms: [],
          not_before_ms: nb,
          degraded: false,
        },
        { early: now, late: now },
      );
      if (withdrawAt < nb) expect(s.state).toBe("withdrawn");
      else {
        expect(s.state === "locked" || s.state === "applied").toBe(true);
        if (s.state === "applied" || s.state === "locked") expect(s.effective_at).toBeGreaterThanOrEqual(nb);
        if (s.state === "applied") expect(now).toBeGreaterThanOrEqual(nb + timing("settle_s") * S);
      }
    }
  });
});

describe("signed solo lock lengths", () => {
  it("never escape their row's bounds, and are taken exactly when inside them", () => {
    for (const row of LOCK_ROWS) {
      const r = lockRow(row);
      for (let i = 0; i < 200; i += 1) {
        const v = int(-10, 2 * 604_800);
        const got = soloLockSeconds(row, { [row]: v });
        const inside = v >= r.min_s && v <= r.max_s;
        expect(got).toBe(inside ? v : r.solo_lock_s);
        expect(got >= r.min_s && got <= Math.max(r.max_s, r.solo_lock_s)).toBe(true);
      }
    }
  });
});

describe("the census-drop window", () => {
  it("refuses exactly the solo two-keeper records inside seven days of a drop", () => {
    const week = timing("census_drop_unavailable_s") * S;
    for (let i = 0; i < N; i += 1) {
      const drops = Array.from({ length: int(0, 3) }, () => T0 + int(0, 30 * 86_400) * S);
      const at = T0 + int(-86_400, 40 * 86_400) * S;
      const cls = AUTHORITY_CLASSES[int(0, AUTHORITY_CLASSES.length - 1)] as (typeof AUTHORITY_CLASSES)[number];
      const solo = R() < 0.7;
      const inside = drops.some((t) => at >= t && at < censusDropUnavailableUntil(t));
      expect(censusDropUnavailableUntil(T0) - T0).toBe(week);
      const want = solo && isPairClass(cls) && inside ? "census_drop_unavailable" : null;
      expect(soloUnavailable(cls, solo, fromLastModified(at), drops)).toBe(want);
    }
  });
});
