import { describe, expect, it, vi } from "vitest";
import {
  DAY,
  HOUR,
  hex,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../../testing/authority-ledger.js";
import { lockRow, lowerIsStricter, parseFloors } from "./classes.js";
import { fromLastModified } from "./clock.js";
import floorsFile from "./data/floors.json" with { type: "json" };
import { type FoldState, fold } from "./fold.js";
import { lockRowFor } from "./kinds/index.js";
import { evaluateChange } from "./policykeys.js";
import {
  awayAdmit,
  awayClass,
  awayHoldUntil,
  awayNow,
  countsAsWaiting,
  GUARD_ALARMS,
  mayLowerBelowFloor,
  pendingCapReached,
  SOLO_GUARD_REFUSALS,
} from "./sologuards.js";
import type { Json } from "./strictjson.js";

// Policy writes need a licence the test ledger cannot mint; the fold's licence gate is licstate.test.ts's subject.
vi.mock("./licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./licstate.js")>();
  return {
    ...real,
    licenseAdmits: (need: Parameters<typeof real.licenseAdmits>[0], st: Parameters<typeof real.licenseAdmits>[1]) =>
      need === "license" ? { ok: true } : real.licenseAdmits(need, st),
  };
});

// Solo guards: at most five waiting records per keeper and Cancel all waiting, away mode and its 12-hour end, bounds on
// stricter rows, and a below-floor key lowering a floor only when no live key meets it.

const K1 = keeperId(1);
const S = 1000;
const T = Date.UTC(2026, 9, 5, 12);

describe("the guards' numbers", () => {
  it("live in floors.json, checked whole", () => {
    expect(floorsFile.solo_guards).toEqual({ pending_cap: 5, away_max_ahead_s: 2_592_000, away_hold_after_s: 43_200 });
    expect(lockRow("assurance.away_end")).toEqual({
      lock_s: 43_200,
      solo_lock_s: 43_200,
      min_s: 43_200,
      max_s: 86_400,
    });
    const bad = (f: (g: Record<string, Json>) => void): string | null => {
      const r = structuredClone(floorsFile) as unknown as Record<string, Record<string, Json>>;
      f(r.solo_guards as Record<string, Json>);
      const p = parseFloors(r);
      return p.ok ? null : p.at;
    };
    expect(bad(() => undefined)).toBeNull();
    expect(bad((g) => (g.pending_cap = 0))).toBe("solo_guards.pending_cap");
    expect(bad((g) => (g.away_max_ahead_s = 2_592_001))).toBe("solo_guards.away_max_ahead_s");
    expect(bad((g) => (g.away_hold_after_s = 0))).toBe("solo_guards.away_hold_after_s");
    expect(bad((g) => (g.extra = 1))).toBe("solo_guards");
    // A larger cap or a longer away window is looser; a longer hold after away is stricter.
    expect(lowerIsStricter("solo_guards.pending_cap")).toBe(true);
    expect(lowerIsStricter("solo_guards.away_max_ahead_s")).toBe(true);
    expect(lowerIsStricter("solo_guards.away_hold_after_s")).toBe(false);
  });

  it("names its refusal and its alarm", () => {
    expect(SOLO_GUARD_REFUSALS).toEqual(["pending_cap"]);
    expect(GUARD_ALARMS).toEqual({ AUTHORITY_AWAY: "info" });
  });
});

describe("the waiting cap", () => {
  it("refuses a sixth waiting non-restraint record", () => {
    expect(pendingCapReached(4)).toBe(false);
    expect(pendingCapReached(5)).toBe(true);
    // Restraint and stand-downs take power away: never counted, never refused.
    for (const c of ["restraint", "standdown", "countermand", "special"] as const)
      expect(countsAsWaiting(c)).toBe(false);
    for (const c of ["loud", "quiet", "quiet.narrow", "access", "root", "defend"] as const) {
      expect(countsAsWaiting(c)).toBe(true);
    }
  });
});

describe("away mode", () => {
  const at = (ms: number) => iso(ms);

  it("is restraint to set or extend, and a 12-hour root record to end early", () => {
    expect(awayClass(null, at(T + DAY))).toBe("restraint");
    expect(awayClass(at(T + DAY), at(T + 2 * DAY))).toBe("restraint");
    expect(awayClass(at(T + DAY), at(T + DAY))).toBe("restraint");
    expect(awayClass(at(T + 2 * DAY), at(T + DAY))).toBe("end");
    expect(awayClass(at(T + 2 * DAY), null)).toBe("end");
    expect(lockRowFor("policy.change", "root", { away_end: true })).toBe("assurance.away_end");
  });

  it("is at most 30 days ahead of the record that sets it, and never in its past", () => {
    const t = fromLastModified(T);
    expect(awayAdmit(at(T + 30 * DAY), t)).toBeNull();
    expect(awayAdmit(at(T + 30 * DAY + S), t)).toBe("row_out_of_bounds");
    expect(awayAdmit(at(T), t)).toBe("row_out_of_bounds");
    expect(awayAdmit(null, t)).toBeNull();
    expect(awayAdmit("tomorrow", t)).toBe("row_out_of_bounds");
    // Without the record's time the row refuses.
    const blind = evaluateChange({ key: "assurance.away_until", op: "set", value: at(T + DAY) }, null);
    expect(blind).toEqual({ ok: false, reason: "row_out_of_bounds" });
  });

  it("holds every solo lock until 12 hours after the keeper is back", () => {
    expect(awayHoldUntil(at(T))).toBe(T + 12 * HOUR);
    expect(awayHoldUntil(null)).toBeNull();
    expect(awayHoldUntil("not a time")).toBeNull();
    expect(awayNow(at(T), { early: T - S, late: T - S })).toBe(true);
    expect(awayNow(at(T), { early: T, late: T })).toBe(false);
  });

  it("evaluates as a policy row with the record's time", () => {
    const set = evaluateChange({ key: "assurance.away_until", op: "set", value: at(T + DAY) }, null, {
      at_ms: fromLastModified(T),
    });
    expect(set.ok && set.class).toBe("restraint");
    const far = evaluateChange({ key: "assurance.away_until", op: "set", value: at(T + 31 * DAY) }, null, {
      at_ms: fromLastModified(T),
    });
    expect(far).toEqual({ ok: false, reason: "row_out_of_bounds" });
    const end = evaluateChange({ key: "assurance.away_until", op: "set", value: null }, at(T + DAY), {
      at_ms: fromLastModified(T),
    });
    expect(end.ok && [end.class, end.away_end, end.long]).toEqual(["root", true, false]);
  });
});

describe("a below-floor key", () => {
  it("may sign a looser row only when no live keeper holds a key at the floor", () => {
    expect(mayLowerBelowFloor(0)).toBe(true);
    expect(mayLowerBelowFloor(1)).toBe(false);
  });
});

// In the fold.

const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;

function change(L: Ledger, by: Key, raw: Json, before: Json, refused = false): Placed {
  // The meetable rule is the fold's to judge; here the keeper holds a device-bound key.
  const v = evaluateChange(raw, before, {
    at_ms: fromLastModified(L.t + MIN),
    assurance: {
      keepers: [{ confirmed: true, live: ["device_bound"], frozen: [] }],
      floor_authority: "synced",
    },
  });
  if (!v.ok) throw new Error(v.reason);
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: raw,
      effect: {
        class: v.class,
        before_sha256: v.before_sha256,
        after_sha256: v.after_sha256,
        ...(v.class === "quiet" ? { basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64) } } : {}),
      },
      reason: "Tune.",
      ...(v.class === "quiet" ? { expires: iso(L.t + 7 * DAY) } : {}),
    },
    { key: by, link: v.class === "restraint" ? "anchor" : "prev", refused },
  );
}

// Raising shadow days is quiet: with one keeper it waits its 12-hour solo lock.
const quiet = (L: Ledger, k: Key, to: number, refused = false, from = 7) =>
  change(L, k, { key: "rules.shadow_days", op: "set", value: to }, from, refused);

describe("the waiting cap in the fold", () => {
  it("refuses a sixth waiting record, never restraint, and admits again once one takes effect", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const five = [8, 9, 10, 11, 12].map((d) => quiet(L, k, d));
    const sixth = quiet(L, k, 13, true);
    const calm = change(L, k, { key: "assurance.unlocked_caps", op: "set", subject: "authority", value: 10 }, {});
    let s = fold(L.input(), L.now());
    expect(five.map((p) => decisionOf(s, p)?.status)).toEqual(["locked", "locked", "locked", "locked", "locked"]);
    expect(reasonOf(s, sixth)).toBe("pending_cap");
    expect(decisionOf(s, calm)?.status).toBe("applied");
    L.wait(13 * HOUR);
    const later = quiet(L, k, 14, false, 12);
    s = fold(L.input(), L.now());
    expect(decisionOf(s, later)?.status).toBe("locked");
  });

  it("ends every waiting record of the keeper with one Cancel all waiting", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const done = change(L, k, { key: "rules.shadow_days", op: "set", value: 6 }, 7);
    expect(done).toBeDefined();
    L.wait(HOUR);
    const waiting = [8, 9, 10].map((d) => quiet(L, k, d, false, 6));
    const all = L.put("withdraw", K1, { all_waiting: true }, { key: k, link: "anchor" });
    const s = fold(L.input(), L.now());
    expect(reasonOf(s, all)).toBeUndefined();
    expect(waiting.map((p) => decisionOf(s, p)?.status)).toEqual(["withdrawn", "withdrawn", "withdrawn"]);
    expect(decisionOf(s, done)?.status).toBe("applied");
    // A body naming a record and all_waiting at once is refused.
    const both = L.put(
      "withdraw",
      K1,
      { ...Ledger.ref(waiting[0] as Placed), all_waiting: true },
      { key: k, link: "anchor", refused: true },
    );
    expect(reasonOf(fold(L.input(), L.now()), both)).toBe("bad_body");
  });
});

describe("away mode in the fold", () => {
  it("holds a solo record past its lock until 12 hours after away ends, and reports the away", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const back = L.t + 3 * DAY;
    const away = change(L, k, { key: "assurance.away_until", op: "set", value: iso(back) }, null);
    const q = quiet(L, k, 8);
    let s = fold(L.input(), L.now());
    expect(decisionOf(s, away)?.status).toBe("applied");
    expect(s.alarms.filter((a) => a.code === "AUTHORITY_AWAY").map((a) => a.severity)).toEqual(["info"]);
    L.wait(DAY);
    s = fold(L.input(), L.now());
    expect(decisionOf(s, q)?.status).toBe("locked");
    expect(decisionOf(s, q)?.effective_at).toBe(back + 12 * HOUR);
    L.wait(2 * DAY + 12 * HOUR + 10 * MIN);
    s = fold(L.input(), L.now());
    expect(decisionOf(s, q)?.status).toBe("applied");
    expect(s.alarms.some((a) => a.code === "AUTHORITY_AWAY")).toBe(false);
  });

  it("ends early only 12 hours after the end is signed", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const back = L.t + 20 * DAY;
    change(L, k, { key: "assurance.away_until", op: "set", value: iso(back) }, null);
    const q = quiet(L, k, 8);
    L.wait(DAY);
    const end = change(L, k, { key: "assurance.away_until", op: "set", value: null }, iso(back));
    let s = fold(L.input(), L.now());
    expect(decisionOf(s, end)).toMatchObject({ status: "locked", lock_s: 43_200 });
    expect(decisionOf(s, q)?.status).toBe("locked");
    L.wait(12 * HOUR + 10 * MIN);
    s = fold(L.input(), L.now());
    expect(decisionOf(s, end)?.status).toBe("applied");
    expect(decisionOf(s, q)?.status).toBe("applied");
  });
});

describe("lowering a floor with a key below it", () => {
  it("is refused while a live key meets the floor, and admitted when none does", () => {
    const L = new Ledger();
    const strong = newKey(K1);
    const synced = newKey(K1, true);
    L.genesis([strong, synced]);
    const raise = change(
      L,
      strong,
      { key: "assurance.key_floor.authority", op: "set", value: "device_bound" },
      "synced",
    );
    const lower = { key: "assurance.key_floor.authority", op: "set", value: "synced" };
    const early = change(L, synced, lower, "device_bound", true);
    let s = fold(L.input(), L.now());
    expect(decisionOf(s, raise)?.status).toBe("applied");
    expect(reasonOf(s, early)).toBe("below_floor");
    // The strong key is revoked by its own keeper (restraint); now no live key meets the floor.
    L.put(
      "credential.revoke",
      K1,
      { credential_id: strong.credential_id, spki_sha256: fingerprintOf(strong), reason: "Lost on a train." },
      { key: strong, link: "anchor" },
    );
    const late = change(L, synced, lower, "device_bound");
    s = fold(L.input(), L.now());
    expect(reasonOf(s, late)).toBeUndefined();
    expect(decisionOf(s, late)).toMatchObject({ status: "locked", lock_s: lockRow("root.long").solo_lock_s });
  });

  it("is refused after the below-floor key freezes the key that meets the floor", () => {
    const L = new Ledger();
    const strong = newKey(K1);
    const synced = newKey(K1, true);
    L.genesis([strong, synced]);
    const raise = change(
      L,
      strong,
      { key: "assurance.key_floor.authority", op: "set", value: "device_bound" },
      "synced",
    );
    // The synced key freezes the hardware key (restraint, instant); a frozen key still meets the floor.
    const frz = L.put(
      "credential.freeze",
      K1,
      { credential_id: strong.credential_id, reason: "lost" },
      { key: synced, link: "anchor" },
    );
    const lower = change(
      L,
      synced,
      { key: "assurance.key_floor.authority", op: "set", value: "synced" },
      "device_bound",
      true,
    );
    const s = fold(L.input(), L.now());
    expect(decisionOf(s, raise)?.status).toBe("applied");
    expect(reasonOf(s, frz)).toBeUndefined();
    expect(reasonOf(s, lower)).toBe("below_floor");
  });
});

function fingerprintOf(k: Key): string {
  return hex(Buffer.from(k.spki, "base64url"));
}
