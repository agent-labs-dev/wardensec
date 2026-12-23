import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import type { Now } from "./clock.js";
import { type LockInput, lockState, mayWithdraw, vetoCounts } from "./locks.js";

// Locks, veto, lapse, settle window and interference.
//
// A record is active at its last required approval and, if its class has a lock, effective at that approval's
// LastModified plus the lock. It is applied by the first fold whose early reading is at or past effective_at + 300 s,
// provided no veto (or withdraw by its author) with a LastModified before effective_at exists. A pending record that
// gathers no quorum in 7 days lapses. A stray, extra version or delete marker inside the lock window moves
// effective_at to 24 hours after the last one, and voids a regenesis claim. A lock never matures in a degraded fold.

const S = 1000;
const H = 3600 * S;
const D = 24 * H;
const T0 = 1_800_000_000_000;

const now = (early: number, late = early): Now => ({ early, late });

function input(over: Partial<LockInput> = {}): LockInput {
  return {
    kind: "policy.change",
    cls: "quiet",
    lock_s: 3600,
    created_ms: T0,
    active_ms: T0,
    vetoes: [],
    withdrawals: [],
    interference_ms: [],
    degraded: false,
    ...over,
  };
}

describe("lockState: the lock and the settle window", () => {
  it("waits the lock, then the settle window, and applies at effective_at + 300 s on the early reading", () => {
    const i = input();
    const eff = T0 + H;
    expect(lockState(i, now(eff - S))).toMatchObject({ state: "locked", effective_at: eff, apply_at: eff + 300 * S });
    expect(lockState(i, now(eff))).toMatchObject({ state: "locked", effective_at: eff });
    expect(lockState(i, now(eff + 300 * S - S))).toMatchObject({ state: "locked" });
    expect(lockState(i, now(eff + 300 * S))).toMatchObject({ state: "applied", effective_at: eff });
  });

  it("matures on the early reading: a clock forged forward cannot bring it forward, and the skew is named", () => {
    const eff = T0 + H + 300 * S;
    const r = lockState(input(), now(eff - S, eff + 10 * H));
    expect(r.state).toBe("locked");
    expect(r.skew).toEqual(["lock_matured"]);
    expect(lockState(input(), now(eff, eff)).skew).toEqual([]);
  });

  it("a class with no lock is applied at its position, with no settle window", () => {
    const r = lockState(input({ cls: "loud", lock_s: 0 }), now(T0));
    expect(r).toMatchObject({ state: "applied", effective_at: T0 });
  });

  it("never matures in a degraded fold", () => {
    const r = lockState(input({ degraded: true }), now(T0 + 30 * D));
    expect(r).toMatchObject({ state: "locked", held_by: "degraded" });
  });

  it("refuses a lock length that is not whole seconds, or a lock on a class that has none", () => {
    expect(() => lockState(input({ lock_s: -1 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ lock_s: 1.5 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ cls: "restraint", lock_s: 60 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ active_ms: T0 - 1 }), now(T0))).toThrow(RangeError);
  });
});

describe("lockState: veto", () => {
  it("a veto written before effective_at stops the record for good, even inside the settle window", () => {
    const eff = T0 + H;
    const r = lockState(input({ vetoes: [eff - S] }), now(eff + 300 * S));
    expect(r).toMatchObject({ state: "vetoed", at: eff - S });
  });

  it("a veto at or after effective_at is too late and is ignored", () => {
    const eff = T0 + H;
    expect(lockState(input({ vetoes: [eff] }), now(eff + 300 * S)).state).toBe("applied");
  });

  it("a veto while the record still waits for approvals stops it", () => {
    expect(lockState(input({ active_ms: null, vetoes: [T0 + S] }), now(T0 + H)).state).toBe("vetoed");
  });

  it("vetoes count only against classes that have a veto", () => {
    expect(() => lockState(input({ cls: "loud", lock_s: 0, vetoes: [T0] }), now(T0))).toThrow(RangeError);
  });

  it("a veto by the subject of a removal, or by a key the target revokes, is ignored", () => {
    const rm = { kind: "keeper.remove", cls: "root" } as const;
    expect(vetoCounts({ ...rm, signer_keeper: "b", signer_credential: "b1", subject: "b", revokes: [] })).toBe(false);
    expect(vetoCounts({ ...rm, signer_keeper: "c", signer_credential: "c1", subject: "b", revokes: ["c1"] })).toBe(
      false,
    );
    expect(vetoCounts({ ...rm, signer_keeper: "c", signer_credential: "c1", subject: "b", revokes: ["c2"] })).toBe(
      true,
    );
    const pc = { kind: "policy.change", subject: null, revokes: [] } as const;
    expect(vetoCounts({ ...pc, cls: "quiet", signer_keeper: "a", signer_credential: "a1" })).toBe(true);
    expect(vetoCounts({ ...pc, cls: "loud", signer_keeper: "a", signer_credential: "a1" })).toBe(false);
  });

  it("the keeper whose key is revoked may veto with another live key; only the revoked key itself is ignored", () => {
    // K = 2: A revokes B's b1 (root, subject excluded, a solo lock). B must be able to stop it with b2.
    const rv = { kind: "credential.revoke", cls: "root", signer_keeper: "b", subject: "b", revokes: ["b1"] } as const;
    expect(vetoCounts({ ...rv, signer_credential: "b2" })).toBe(true);
    expect(vetoCounts({ ...rv, signer_credential: "b1" })).toBe(false);
  });

  it("a regenesis veto counts by any key (the caller has checked it is a current-epoch keeper's key)", () => {
    const v = {
      kind: "regenesis",
      cls: "special",
      signer_keeper: "a",
      signer_credential: "a1",
      subject: null,
    } as const;
    expect(vetoCounts({ ...v, revokes: [] })).toBe(true);
    // The claim revokes every earlier credential when it takes effect; that must not silence the vetoes against it.
    expect(vetoCounts({ ...v, revokes: ["a1"] })).toBe(true);
  });

  it("a veto's kind and class must be a pair a record can have", () => {
    const v = { signer_keeper: "a", signer_credential: "a1", subject: null, revokes: [] } as const;
    expect(() => vetoCounts({ ...v, kind: "regenesis", cls: "root" })).toThrow(RangeError);
    expect(() => vetoCounts({ ...v, kind: "keeper.remove", cls: "special" })).toThrow(RangeError);
  });
});

describe("lockState: a countermanded veto relocks (3.7, stand-downs)", () => {
  it("applies no earlier than countermand + 1 h + 300 s, and a veto inside that hour still counts", () => {
    // Locked 1 h from T0, vetoed at T0 + 30 min, countermanded two days later: the fold drops the veto and passes the
    // relock as not_before_ms.
    const cm = T0 + 2 * D;
    const nb = cm + H;
    const i = input({ not_before_ms: nb });
    expect(lockState(i, now(cm + S))).toMatchObject({ state: "locked", effective_at: nb, apply_at: nb + 300 * S });
    expect(lockState(i, now(nb + 300 * S - S)).state).toBe("locked");
    expect(lockState(i, now(nb + 300 * S))).toMatchObject({ state: "applied", effective_at: nb });
    expect(lockState(input({ not_before_ms: nb, vetoes: [cm + 30 * 60 * S] }), now(nb + D)).state).toBe("vetoed");
    expect(lockState(input({ not_before_ms: nb, withdrawals: [nb - S] }), now(nb + D)).state).toBe("withdrawn");
    expect(lockState(input({ not_before_ms: nb, vetoes: [nb] }), now(nb + D)).state).toBe("applied");
  });

  it("never brings effective_at earlier, holds a record with no lock until not_before, and refuses a bad time", () => {
    expect(lockState(input({ not_before_ms: T0 }), now(T0 + 2 * H))).toMatchObject({ effective_at: T0 + H });
    const loud = input({ cls: "loud", lock_s: 0, not_before_ms: T0 + H });
    expect(lockState(loud, now(T0 + S))).toMatchObject({ state: "locked", effective_at: T0 + H });
    expect(lockState(loud, now(T0 + H + 300 * S)).state).toBe("applied");
    expect(lockState(input({ cls: "loud", lock_s: 0, not_before_ms: T0 }), now(T0)).state).toBe("applied");
    expect(lockState(input({ not_before_ms: T0 + 3 * H }), now(T0 + 30 * D)).state).toBe("applied");
    expect(lockState(input({ not_before_ms: T0 + 3 * H, degraded: true }), now(T0 + 30 * D)).state).toBe("locked");
    expect(() => lockState(input({ not_before_ms: -1 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ not_before_ms: 1.5 }), now(T0))).toThrow(RangeError);
  });

  it("interference inside the relocked window extends it", () => {
    const nb = T0 + 2 * D;
    const r = lockState(input({ not_before_ms: nb, interference_ms: [nb - H] }), now(nb));
    expect(r).toMatchObject({ state: "locked", effective_at: nb - H + D, extended: true });
  });
});

describe("lockState: withdraw (any key of the author keeper, before effective)", () => {
  it("a withdraw before effective_at ends the record", () => {
    const eff = T0 + H;
    expect(lockState(input({ withdrawals: [eff - S] }), now(eff + 300 * S))).toMatchObject({
      state: "withdrawn",
      at: eff - S,
    });
  });

  it("a withdraw at or after effective_at is too late", () => {
    const eff = T0 + H;
    expect(lockState(input({ withdrawals: [eff] }), now(eff + 300 * S)).state).toBe("applied");
  });

  it("only the author keeper may withdraw, with any of their keys", () => {
    expect(mayWithdraw({ author: "a", signer_keeper: "a" })).toBe(true);
    expect(mayWithdraw({ author: "a", signer_keeper: "b" })).toBe(false);
  });

  it("the earliest of a veto and a withdraw is the one reported", () => {
    const r = lockState(input({ vetoes: [T0 + 20 * S], withdrawals: [T0 + 10 * S] }), now(T0 + 2 * H));
    expect(r).toMatchObject({ state: "withdrawn", at: T0 + 10 * S });
  });
});

describe("lockState: lapse", () => {
  it("a pending record lapses 7 days after it was written, on the late reading", () => {
    const i = input({ active_ms: null });
    expect(lockState(i, now(T0 + 7 * D - S)).state).toBe("pending");
    expect(lockState(i, now(T0 + 7 * D))).toMatchObject({ state: "lapsed" });
    const skew = lockState(i, now(T0 + 7 * D - S, T0 + 7 * D));
    expect(skew.state).toBe("lapsed");
    expect(skew.skew).toEqual(["pending_ended"]);
  });

  it("an approval that lands 7 days or more after the record does not revive it", () => {
    expect(lockState(input({ active_ms: T0 + 7 * D }), now(T0 + 9 * D)).state).toBe("lapsed");
    expect(lockState(input({ active_ms: T0 + 7 * D - S }), now(T0 + 9 * D)).state).toBe("applied");
  });
});

describe("lockState: interference", () => {
  it("a stray inside the lock window moves effective_at to 24 hours after it", () => {
    const stray = T0 + 30 * 60 * S;
    const r = lockState(input({ interference_ms: [stray] }), now(T0 + 2 * H));
    expect(r).toMatchObject({ state: "locked", effective_at: stray + D, extended: true });
  });

  it("a later stray inside the extended window extends it again; one outside the window does nothing", () => {
    const a = T0 + 30 * 60 * S;
    const b = a + 20 * H;
    const r = lockState(input({ interference_ms: [b, a] }), now(T0));
    expect(r).toMatchObject({ effective_at: b + D });
    expect(lockState(input({ interference_ms: [T0 - S, T0 + 2 * H] }), now(T0))).toMatchObject({
      effective_at: T0 + H,
      extended: false,
    });
  });

  it("a veto written before the extended effective_at stops the record", () => {
    const stray = T0 + 30 * 60 * S;
    const r = lockState(input({ interference_ms: [stray], vetoes: [T0 + 5 * H] }), now(T0 + 3 * D));
    expect(r.state).toBe("vetoed");
  });

  it("voids a regenesis claim (class special, its own lock_days)", () => {
    const i = input({ kind: "regenesis", cls: "special", lock_s: 7 * 86_400, interference_ms: [T0 + D] });
    expect(lockState(i, now(T0 + 30 * D))).toMatchObject({ state: "void" });
    expect(lockState({ ...i, interference_ms: [] }, now(T0 + 30 * D)).state).toBe("applied");
    expect(lockState({ ...i, interference_ms: [], vetoes: [T0 + 6 * D] }, now(T0 + 30 * D)).state).toBe("vetoed");
  });

  it("a regenesis waits a signed lock of 7 to 30 days, and a kind never takes a class it cannot have", () => {
    const r = { kind: "regenesis", cls: "special" } as const;
    expect(lockState(input({ ...r, lock_s: 30 * 86_400 }), now(T0 + 29 * D)).state).toBe("locked");
    expect(() => lockState(input({ ...r, lock_s: 7 * 86_400 - 1 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ ...r, lock_s: 0 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ ...r, lock_s: 30 * 86_400 + 1 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ kind: "regenesis", cls: "root", lock_s: 7 * 86_400 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ kind: "genesis", cls: "special", lock_s: 60 }), now(T0))).toThrow(RangeError);
    expect(() => lockState(input({ cls: "special" }), now(T0))).toThrow(RangeError);
    expect(lockState(input({ kind: "genesis", cls: "special", lock_s: 0 }), now(T0)).state).toBe("applied");
  });

  it("does not touch a record with no lock", () => {
    const r = lockState(input({ cls: "loud", lock_s: 0, interference_ms: [T0] }), now(T0));
    expect(r).toMatchObject({ state: "applied", effective_at: T0 });
  });
});

describe("lockState: properties (P6, locks hold)", () => {
  it("never applies before effective_at + settle on the early reading, and a pre-maturity veto always wins", () => {
    property({ seed: 909, runs: 2000 }, (rand) => {
      const lock_s = rand.pick([0, 3600, 43_200, 86_400, 259_200]);
      const cls = lock_s === 0 ? "loud" : "quiet";
      const active = rand.chance(0.85) ? T0 + rand.int(0, 8 * 86_400) * S : null;
      const strays: number[] = [];
      for (let i = rand.int(0, 3); i > 0; i -= 1) strays.push(T0 + rand.int(0, 12 * 86_400) * S);
      const vetoes: number[] = [];
      if (lock_s > 0) for (let i = rand.int(0, 2); i > 0; i -= 1) vetoes.push(T0 + rand.int(0, 12 * 86_400) * S);
      const early = T0 + rand.int(0, 20 * 86_400) * S;
      const late = early + rand.int(0, 3600) * S;
      const i = input({ cls, lock_s, active_ms: active, interference_ms: strays, vetoes });
      const r = lockState(i, now(early, late));
      if (r.state === "applied") {
        expect(active).not.toBeNull();
        // A record with no lock applies at its own position, which is not a clock question.
        if (lock_s > 0) expect(early).toBeGreaterThanOrEqual(r.effective_at + 300 * S);
        expect(r.effective_at).toBeGreaterThanOrEqual((active as number) + lock_s * S);
        for (const v of vetoes) expect(v).toBeGreaterThanOrEqual(r.effective_at);
        // Adding strays never makes a record apply sooner.
        const without = lockState({ ...i, interference_ms: [] }, now(early, late));
        if (without.state === "applied") expect(r.effective_at).toBeGreaterThanOrEqual(without.effective_at);
      }
      if (r.state === "locked" && lock_s > 0 && !i.degraded) {
        expect(early).toBeLessThan(r.apply_at);
      }
    });
  });
});
