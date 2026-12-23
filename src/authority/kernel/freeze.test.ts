import { describe, expect, it } from "vitest";
import { admitDecision } from "./change-waits.js";
import { fromLastModified, type Now } from "./clock.js";
import { checkFreezeRepeat, credentialStateAt, freezeClass, freezeInForce, frozenMaySign } from "./freeze.js";
import { census, countQuorum, type KeeperView, quorumNeed } from "./quorum.js";

// Freeze.
//
// Freezing another keeper's credential is a stand-down; freezing your own is restraint. A freeze lapses 72 hours after
// its position (on the early reading: restraint lasts) or when a countermand lifts it. A keeper may freeze a given
// credential at most once per 7 days. A frozen credential may sign only `credential.revoke` of itself, `revoke` of a
// quieting decision, `withdraw`, `license.install` and a regenesis veto. A freeze does not shrink the census.

const S = 1000;
const H = 3600 * S;
const D = 24 * H;
const T0 = 1_800_000_000_000;
const now = (early: number, late = early): Now => ({ early, late });

describe("freezeClass", () => {
  it("own key is restraint, another keeper's is a stand-down", () => {
    expect(freezeClass({ signer_keeper: "a", owner_keeper: "a" })).toBe("restraint");
    expect(freezeClass({ signer_keeper: "a", owner_keeper: "b" })).toBe("standdown");
  });
});

describe("freezeInForce", () => {
  it("lasts 72 hours from its position, judged on the early reading", () => {
    const f = { lm: T0, lifted_at: null };
    expect(freezeInForce(f, now(T0))).toEqual({ in_force: true, decisive: false });
    expect(freezeInForce(f, now(T0 + 3 * D - S))).toEqual({ in_force: true, decisive: false });
    expect(freezeInForce(f, now(T0 + 3 * D))).toEqual({ in_force: false, decisive: false });
    // A clock forged forward cannot end a freeze early.
    expect(freezeInForce(f, now(T0 + 3 * D - S, T0 + 10 * D))).toEqual({ in_force: true, decisive: true });
  });

  it("ends when a countermand lifts it", () => {
    expect(freezeInForce({ lm: T0, lifted_at: T0 + H }, now(T0 + 2 * H)).in_force).toBe(false);
    expect(() => freezeInForce({ lm: T0, lifted_at: T0 - 1 }, now(T0))).toThrow(RangeError);
  });
});

describe("checkFreezeRepeat", () => {
  const prior = [{ signer_keeper: "a", credential_id: "b1", lm: T0 }];

  it("one keeper may freeze a given credential at most once per 7 days", () => {
    expect(checkFreezeRepeat(prior, { signer_keeper: "a", credential_id: "b1", lm: T0 + 7 * D - S })).toEqual({
      ok: false,
      reason: "freeze_repeat",
    });
    expect(checkFreezeRepeat(prior, { signer_keeper: "a", credential_id: "b1", lm: T0 + 7 * D })).toEqual({ ok: true });
  });

  it("another keeper, or another credential, is not a repeat", () => {
    expect(checkFreezeRepeat(prior, { signer_keeper: "c", credential_id: "b1", lm: T0 + H })).toEqual({ ok: true });
    expect(checkFreezeRepeat(prior, { signer_keeper: "a", credential_id: "b2", lm: T0 + H })).toEqual({ ok: true });
  });
});

describe("frozenMaySign", () => {
  it("admits a frozen key for restraint only with the required target facts", () => {
    const base = {
      cls: "restraint",
      author: "a",
      subject: null,
      signer: { keeper_id: "a", credential_id: "a1" },
      views: [
        {
          keeper_id: "a",
          state: "confirmed",
          credentials: [{ credential_id: "a1", state: "frozen", key_class: "synced" }],
        },
      ],
      quorums: { quiet: 1, access: 1, root: 1, defend: 1 },
      floor: "synced",
      at: fromLastModified(T0),
      censusDrops: [],
    } as const;
    expect(admitDecision({ ...base, kind: "revoke", target_quieting: true }).ok).toBe(true);
    expect(admitDecision({ ...base, kind: "revoke" })).toEqual({ ok: false, reason: "credential_frozen" });
    expect(admitDecision({ ...base, kind: "credential.revoke", subject: "a", own_credential: true }).ok).toBe(true);
    expect(admitDecision({ ...base, kind: "credential.revoke", subject: "a", own_credential: false }).ok).toBe(false);
    expect(admitDecision({ ...base, kind: "license.install" }).ok).toBe(true);
  });

  it("allows exactly the five restraint acts the design lists", () => {
    expect(frozenMaySign({ kind: "credential.revoke", own_credential: true })).toBe(true);
    expect(frozenMaySign({ kind: "revoke", target_quieting: true })).toBe(true);
    expect(frozenMaySign({ kind: "withdraw" })).toBe(true);
    expect(frozenMaySign({ kind: "license.install" })).toBe(true);
    expect(frozenMaySign({ kind: "veto", target_regenesis: true })).toBe(true);
  });

  it("refuses everything else, including every stand-down and countermand", () => {
    expect(frozenMaySign({ kind: "credential.revoke", own_credential: false })).toBe(false);
    expect(frozenMaySign({ kind: "credential.revoke" })).toBe(false);
    expect(frozenMaySign({ kind: "revoke", target_quieting: false })).toBe(false);
    expect(frozenMaySign({ kind: "veto" })).toBe(false);
    expect(frozenMaySign({ kind: "veto", target_regenesis: false })).toBe(false);
    for (const kind of [
      "defend.pause",
      "defend.order_end",
      "countermand",
      "credential.freeze",
      "approve",
      "policy.change",
      "suppress",
      "keeper.confirm",
      "quorum.set",
    ] as const) {
      expect(frozenMaySign({ kind }), kind).toBe(false);
    }
  });
});

describe("credentialStateAt", () => {
  it("a live credential under a freeze in force is frozen; revoked and distrusted stay so", () => {
    const freezes = [{ lm: T0, lifted_at: null }];
    expect(credentialStateAt("live", freezes, now(T0 + H))).toBe("frozen");
    expect(credentialStateAt("live", freezes, now(T0 + 3 * D))).toBe("live");
    expect(credentialStateAt("live", [], now(T0))).toBe("live");
    expect(credentialStateAt("revoked", freezes, now(T0 + H))).toBe("revoked");
    expect(credentialStateAt("distrusted", freezes, now(T0 + H))).toBe("distrusted");
  });
});

describe("a freeze does not shrink the census", () => {
  const a: KeeperView = { keeper_id: "a", state: "confirmed", credentials: [{ credential_id: "a1", state: "live" }] };
  const bFrozen: KeeperView = {
    keeper_id: "b",
    state: "confirmed",
    credentials: [
      { credential_id: "b1", state: credentialStateAt("live", [{ lm: T0, lifted_at: null }], now(T0 + H)) },
    ],
  };

  it("freezing the other keeper keeps K at two, so the pair classes still need both and never go solo", () => {
    expect(census([a, bFrozen])).toBe(2);
    expect(quorumNeed("policy.change", "quiet", census([a, bFrozen]))).toEqual({
      available: true,
      need: 2,
      solo: false,
      census: 2,
    });
    const r = countQuorum({
      kind: "policy.change",
      cls: "quiet",
      author: "a",
      subject: null,
      signers: [{ keeper_id: "a", credential_id: "a1" }],
      keepers: [a, bFrozen],
      frozen_may_sign: false,
    });
    expect(r.met).toBe(false);
  });

  it("the frozen keeper's key cannot approve a pair-class record", () => {
    const r = countQuorum({
      kind: "approve",
      cls: "quiet",
      author: "a",
      subject: null,
      signers: [
        { keeper_id: "a", credential_id: "a1" },
        { keeper_id: "b", credential_id: "b1" },
      ],
      keepers: [a, bFrozen],
      frozen_may_sign: frozenMaySign({ kind: "approve" }),
    });
    expect(r.refused).toEqual([{ index: 1, reason: "credential_frozen" }]);
    expect(r.met).toBe(false);
  });
});
