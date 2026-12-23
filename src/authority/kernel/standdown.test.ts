import { describe, expect, it } from "vitest";
import type { Now } from "./clock.js";
import {
  checkStanddownRepeat,
  countermandRestores,
  countermandWindowOpen,
  defendStanddownState,
  judgeCountermand,
  judgeStanddownSigner,
  relockEffectiveAt,
  type StanddownRecord,
} from "./standdown.js";

// Stand-downs and countermand.
//
// A stand-down takes effect at its own position, at once. Any other keeper, including one confirmed after it, may
// countermand it once within 24 hours of its LastModified, unless it carries a second keeper's cosig. A countermanded
// stand-down signed again cannot be countermanded: restraint wins ties. A frozen key can never sign a stand-down. A
// regenesis veto is restraint and never countermandable. On Defend, a single-keeper stand-down lapses after 60 minutes
// unless cosigned; with one keeper it becomes durable after a 60-minute solo lock, and a withdraw inside that hour
// ends it. One keeper may sign at most two consecutive stand-downs on the same subject in 24 hours.

const S = 1000;
const H = 3600 * S;
const D = 24 * H;
const T0 = 1_800_000_000_000;
const now = (early: number, late = early): Now => ({ early, late });

const pause: StanddownRecord = {
  kind: "defend.pause",
  cls: "standdown",
  author: "a",
  lm: T0,
  cosigned: false,
  repeat_of_countermanded: false,
  target: "defend",
};

describe("judgeCountermand", () => {
  it("another keeper may countermand once, within 24 hours", () => {
    expect(judgeCountermand(pause, { signer_keeper: "b", lm: T0 + D - S }, false)).toEqual({ ok: true });
    expect(judgeCountermand(pause, { signer_keeper: "b", lm: T0 + D }, false)).toEqual({
      ok: false,
      reason: "window_closed",
    });
  });

  it("a keeper confirmed after the stand-down may countermand it", () => {
    // Nothing about the countermander's own confirm time is asked: only that they are not the author.
    expect(judgeCountermand(pause, { signer_keeper: "late-keeper", lm: T0 + H }, false)).toEqual({ ok: true });
  });

  it("refuses the author, a cosigned stand-down, a second countermand and a repeated stand-down", () => {
    expect(judgeCountermand(pause, { signer_keeper: "a", lm: T0 + H }, false)).toEqual({
      ok: false,
      reason: "own_standdown",
    });
    expect(judgeCountermand({ ...pause, cosigned: true }, { signer_keeper: "b", lm: T0 + H }, false)).toEqual({
      ok: false,
      reason: "cosigned",
    });
    expect(judgeCountermand(pause, { signer_keeper: "b", lm: T0 + H }, true)).toEqual({
      ok: false,
      reason: "already_countermanded",
    });
    expect(
      judgeCountermand({ ...pause, repeat_of_countermanded: true }, { signer_keeper: "b", lm: T0 + H }, false),
    ).toEqual({ ok: false, reason: "repeat_not_countermandable" });
  });

  it("a regenesis veto is restraint and never countermandable; nor is a freeze of one's own key", () => {
    const veto: StanddownRecord = { ...pause, kind: "veto", cls: "restraint", target: "regenesis-hash" };
    expect(judgeCountermand(veto, { signer_keeper: "b", lm: T0 + H }, false)).toEqual({
      ok: false,
      reason: "not_a_standdown",
    });
    const ownFreeze: StanddownRecord = { ...pause, kind: "credential.freeze", cls: "restraint", target: "a1" };
    expect(judgeCountermand(ownFreeze, { signer_keeper: "b", lm: T0 + H }, false)).toEqual({
      ok: false,
      reason: "not_a_standdown",
    });
  });

  it("refuses a countermand written before its stand-down", () => {
    expect(judgeCountermand(pause, { signer_keeper: "b", lm: T0 - S }, false)).toEqual({
      ok: false,
      reason: "window_closed",
    });
  });
});

describe("countermandWindowOpen", () => {
  it("closes 24 hours after the stand-down on the early reading, so a forged clock cannot close it early", () => {
    expect(countermandWindowOpen(pause, now(T0 + D - S))).toEqual({ open: true, decisive: false });
    expect(countermandWindowOpen(pause, now(T0 + D))).toEqual({ open: false, decisive: false });
    expect(countermandWindowOpen(pause, now(T0 + D - S, T0 + 2 * D))).toEqual({ open: true, decisive: true });
  });
});

describe("countermandRestores", () => {
  it("restores what each stand-down ended", () => {
    expect(countermandRestores(pause, T0 + H)).toEqual({ restore: "defend_resumes" });
    expect(countermandRestores({ ...pause, kind: "defend.order_end", target: "order-hash" }, T0 + H)).toEqual({
      restore: "order_live",
      order: "order-hash",
    });
    expect(countermandRestores({ ...pause, kind: "credential.freeze", target: "b1" }, T0 + H)).toEqual({
      restore: "freeze_lifts",
      credential_id: "b1",
    });
    expect(countermandRestores({ ...pause, kind: "veto", target: "target-hash" }, T0 + H)).toEqual({
      restore: "relock",
      target: "target-hash",
      not_before_ms: T0 + 2 * H,
    });
  });

  it("a vetoed record's lock restarts at max(original, countermand + 1 h)", () => {
    expect(relockEffectiveAt(T0 + 5 * H, T0 + H)).toBe(T0 + 5 * H);
    expect(relockEffectiveAt(T0 + H, T0 + 3 * H)).toBe(T0 + 4 * H);
  });
});

describe("judgeStanddownSigner", () => {
  it("a frozen key can never stand down; a live key can", () => {
    expect(judgeStanddownSigner("frozen")).toEqual({ ok: false, reason: "credential_frozen" });
    expect(judgeStanddownSigner("live")).toEqual({ ok: true });
    expect(judgeStanddownSigner("revoked")).toEqual({ ok: false, reason: "credential_revoked" });
    expect(judgeStanddownSigner("distrusted")).toEqual({ ok: false, reason: "credential_distrusted" });
  });
});

describe("checkStanddownRepeat", () => {
  const prior = [
    { author: "a", kind: "defend.pause" as const, target: "defend", lm: T0 },
    { author: "a", kind: "defend.pause" as const, target: "defend", lm: T0 + 2 * H },
  ];

  it("one keeper may sign at most two consecutive stand-downs on the same subject in 24 hours", () => {
    const next = { author: "a", kind: "defend.pause" as const, target: "defend", lm: T0 + 4 * H };
    expect(checkStanddownRepeat(prior, next)).toEqual({ ok: false, reason: "standdown_repeat" });
    expect(checkStanddownRepeat(prior, { ...next, lm: T0 + D })).toEqual({ ok: true });
    expect(checkStanddownRepeat(prior, { ...next, author: "b" })).toEqual({ ok: true });
    expect(checkStanddownRepeat(prior, { ...next, kind: "defend.order_end", target: "o1" })).toEqual({ ok: true });
  });

  it("another keeper's stand-down on the same subject breaks the run", () => {
    const between = [...prior, { author: "b", kind: "defend.pause" as const, target: "defend", lm: T0 + 3 * H }];
    expect(
      checkStanddownRepeat(between, { author: "a", kind: "defend.pause", target: "defend", lm: T0 + 4 * H }),
    ).toEqual({ ok: true });
  });
});

describe("defendStanddownState", () => {
  // The input names its kind, whose lapse floors.json carries per kind.
  const base = {
    kind: "defend.pause" as const,
    lm: T0,
    cosigned: false,
    solo: false,
    withdrawals: [],
    countermanded_at: null,
  };

  it("takes effect at once", () => {
    expect(defendStanddownState(base, now(T0))).toMatchObject({ state: "standing" });
  });

  it("with two or more keepers, a stand-down without a cosig lapses after 60 minutes (early reading)", () => {
    expect(defendStanddownState(base, now(T0 + H - S))).toMatchObject({ state: "standing", durable: false });
    expect(defendStanddownState(base, now(T0 + H))).toMatchObject({ state: "lapsed" });
    const skew = defendStanddownState(base, now(T0 + H - S, T0 + 2 * H));
    expect(skew).toMatchObject({ state: "standing", skew: ["lock_matured"] });
  });

  it("a cosigned stand-down lasts", () => {
    expect(defendStanddownState({ ...base, cosigned: true }, now(T0 + 30 * D))).toMatchObject({
      state: "standing",
      durable: true,
    });
  });

  it("with one keeper it becomes durable after the 60-minute solo lock and does not lapse", () => {
    const solo = { ...base, solo: true };
    expect(defendStanddownState(solo, now(T0 + 30 * 60 * S))).toMatchObject({ state: "standing", durable: false });
    expect(defendStanddownState(solo, now(T0 + H))).toMatchObject({ state: "standing", durable: true });
    expect(defendStanddownState(solo, now(T0 + 30 * D))).toMatchObject({ state: "standing", durable: true });
  });

  it("a solo withdraw inside the hour ends it; after the hour it is durable and the withdraw is ignored", () => {
    const solo = { ...base, solo: true };
    expect(defendStanddownState({ ...solo, withdrawals: [T0 + H - S] }, now(T0 + 2 * H))).toMatchObject({
      state: "withdrawn",
      at: T0 + H - S,
    });
    expect(defendStanddownState({ ...solo, withdrawals: [T0 + H] }, now(T0 + 2 * H))).toMatchObject({
      state: "standing",
      durable: true,
    });
  });

  it("a countermand ends it", () => {
    expect(
      defendStanddownState({ ...base, cosigned: false, countermanded_at: T0 + 10 * S }, now(T0 + 20 * S)),
    ).toMatchObject({ state: "countermanded", at: T0 + 10 * S });
  });

  it("refuses malformed input", () => {
    expect(() => defendStanddownState({ ...base, countermanded_at: T0 - 1 }, now(T0))).toThrow(RangeError);
    expect(() => defendStanddownState({ ...base, lm: -1 }, now(T0))).toThrow(RangeError);
  });
});
