import { describe, expect, it } from "vitest";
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
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { lockRow, timing } from "./classes.js";
import { fromLastModified } from "./clock.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { valueSha256 } from "./policykeys.js";
import { censusDropUnavailableUntil, soloLockSeconds, soloLockStart, soloNotBefore, soloUnavailable } from "./solo.js";

// The solo rule: solo locks counted from the sent notice, their signed lengths, withdraw before effective, a later
// keeper's veto, and the seven days after a census drop.

const K1 = keeperId(1);
const K2 = keeperId(2);
const S = 1000;

describe("solo lock length", () => {
  it("is the row's own unless the estate signed one inside the row's bounds", () => {
    const quiet = lockRow("quiet");
    expect(soloLockSeconds("quiet", {})).toBe(quiet.solo_lock_s);
    expect(soloLockSeconds("quiet", { quiet: quiet.max_s })).toBe(quiet.max_s);
    expect(soloLockSeconds("quiet", { quiet: quiet.min_s })).toBe(quiet.min_s);
    expect(soloLockSeconds("quiet", { quiet: quiet.min_s - 1 })).toBe(quiet.solo_lock_s);
    expect(soloLockSeconds("quiet", { quiet: quiet.max_s + 1 })).toBe(quiet.solo_lock_s);
    expect(soloLockSeconds("quiet", { access: 1 })).toBe(quiet.solo_lock_s);
    expect(soloLockSeconds("quiet", null)).toBe(quiet.solo_lock_s);
  });

  it("keeps a viewer under a longer signed access lock until the viewer row is signed itself", () => {
    const viewer = lockRow("access.viewer");
    expect(soloLockSeconds("access.viewer", {})).toBe(viewer.solo_lock_s);
    expect(soloLockSeconds("access.viewer", { access: 7_200 })).toBe(7_200);
    expect(soloLockSeconds("access.viewer", { access: 7_200, "access.viewer": 1_800 })).toBe(1_800);
    expect(soloLockSeconds("access.viewer", { access: lockRow("access").solo_lock_s })).toBe(viewer.solo_lock_s);
  });
});

describe("solo lock start", () => {
  it("is the later of activation and the Witness's sent notice, and has not started without one", () => {
    expect(soloLockStart(1_000, 5_000)).toBe(5_000);
    expect(soloLockStart(9_000, 5_000)).toBe(9_000);
    expect(soloLockStart(9_000, null)).toBeNull();
    expect(soloNotBefore(1_000, 60, 5_000)).toBe(65_000);
    expect(soloNotBefore(1_000, 60, null)).toBeNull();
    expect(() => soloLockStart(-1, 0)).toThrow(RangeError);
    expect(() => soloNotBefore(0, -1, 0)).toThrow(RangeError);
  });
});

describe("after a census drop", () => {
  const t = 1_000_000;
  it("keeps every two-keeper class unavailable to one keeper for seven days", () => {
    const until = censusDropUnavailableUntil(t);
    expect(until - t).toBe(timing("census_drop_unavailable_s") * S);
    for (const cls of ["quiet", "access", "root", "defend"] as const) {
      expect(soloUnavailable(cls, true, fromLastModified(t), [t])).toBe("census_drop_unavailable");
      expect(soloUnavailable(cls, true, fromLastModified(until - 1), [t])).toBe("census_drop_unavailable");
      expect(soloUnavailable(cls, true, fromLastModified(until), [t])).toBeNull();
      expect(soloUnavailable(cls, false, fromLastModified(t), [t])).toBeNull();
      expect(soloUnavailable(cls, true, fromLastModified(t - 1), [t])).toBeNull();
    }
  });

  it("never touches a class that needs one keeper anyway", () => {
    for (const cls of ["restraint", "standdown", "loud", "quiet.narrow", "countermand", "special"] as const) {
      expect(soloUnavailable(cls, true, fromLastModified(t), [t])).toBeNull();
    }
  });
});

// The fold.

const run = (L: Ledger, now = L.now()): FoldState => {
  const s = fold(L.input(), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
};
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const fingerprint = (k: Key): string => hex(Buffer.from(k.spki, "base64url"));
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

function invite(L: Ledger, by: Key, who: string): Placed {
  return L.put("keeper.invite", by.keeper, { person: person(who), expires: iso(L.t + 6 * DAY) }, { key: by });
}

function bindFields(L: Ledger) {
  return {
    account_id: WITNESS_ACCOUNT,
    region: "eu-west-1",
    checkpoint_spki: L.witnessSpki(),
    notice_policy_sha256: "d".repeat(64),
    // witness.bind carries the resilience extension.
    ...L.witnessKeys(),
  };
}

describe("the solo rule in the fold", () => {
  it("counts a solo lock from the Witness's notice, reports it waiting, and never matures it unnoticed", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    L.put("witness.bind", K1, bindFields(L), { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const inv = invite(L, a, K2);
    const late = inv.lm + 6 * HOUR;

    // No notice yet: held, and reported as waiting.
    L.signCheckpoint();
    let s = run(L, L.now(inv.lm + 2 * DAY - L.t));
    expect(decisionOf(s, inv)?.status).toBe("locked");
    expect(s.solo_pending).toBe(1);
    expect(s.alarms.filter((x) => x.code === "AUTHORITY_SOLO_PENDING").map((x) => [x.severity, x.seq])).toEqual([
      ["info", inv.seq],
    ]);

    // A notice sent six hours late moves the end of the 1-hour lock with it.
    L.signCheckpoint({ notices: [{ record_hash: inv.hash, sent_at: iso(late) }] });
    s = run(L, L.now(late + 30 * MIN - L.t));
    expect(decisionOf(s, inv)?.status).toBe("locked");
    s = run(L, L.now(late + HOUR + 10 * MIN - L.t));
    expect(decisionOf(s, inv)?.status).toBe("applied");
    expect(s.solo_pending).toBe(0);
    expect(s.alarms.some((x) => x.code === "AUTHORITY_SOLO_PENDING")).toBe(false);
  });

  it("lets any key of the author withdraw a solo record until it takes effect", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const spare = newKey(K1);
    L.genesis([a, spare]);
    const inv = invite(L, a, K2);
    const w = L.put("withdraw", K1, { ...Ledger.ref(inv) }, { key: spare, link: "anchor" });
    const s = run(L, L.now(inv.lm + 2 * DAY - L.t));
    expect(reasonOf(s, w)).toBeUndefined();
    expect(decisionOf(s, inv)?.status).toBe("withdrawn");
  });

  it("keeps a record's solo path when a second keeper is confirmed during its lock, and lets that keeper veto it", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const inv = invite(L, a, K2);
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    // Signed while K = 1, before the confirm lands: a 24-hour solo lock that outlasts the confirm's own.
    const bind = L.put("witness.bind", K1, bindFields(L), { key: a });
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b)] }, { key: a });
    let s = run(L);
    expect(decisionOf(s, bind)?.status).toBe("locked");
    const veto = L.put("veto", K2, { ...Ledger.ref(bind), reason: "No." }, { key: b, link: "anchor" });
    s = run(L, L.now(bind.lm + 2 * DAY - L.t));
    expect(reasonOf(s, veto)).toBeUndefined();
    expect(decisionOf(s, bind)?.status).toBe("vetoed");
  });

  it("keeps the two-keeper classes from the one keeper left for seven days after a census drop", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const inv = invite(L, a, K2);
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b)] }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const rm = L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    let s = run(L);
    expect(decisionOf(s, rm)?.status).toBe("applied");
    const early = L.put(
      "keeper.invite",
      K1,
      { person: person(keeperId(3)), expires: iso(L.t + 6 * DAY) },
      {
        key: a,
        refused: true,
      },
    );
    s = run(L);
    expect(reasonOf(s, early)).toBe("census_drop_unavailable");
    L.wait(7 * DAY);
    const later = L.put(
      "keeper.invite",
      K1,
      { person: person(keeperId(3)), expires: iso(L.t + 6 * DAY) },
      {
        key: a,
      },
    );
    s = run(L);
    expect(reasonOf(s, later)).toBeUndefined();
  });

  it("judges a census drop at the effective floor: revoking a keeper's only at-floor key is a drop", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const inv = invite(L, a, K2);
    L.wait(DAY + 10 * MIN);
    const bStrong = newKey(K2);
    const bSynced = newKey(K2, true);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [bStrong, bSynced]);
    L.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(acc), spki_sha256: [fingerprint(bStrong), fingerprint(bSynced)] },
      { key: a },
    );
    L.wait(3 * DAY + 10 * MIN);
    const raise = L.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.key_floor.authority", op: "set", value: "device_bound" },
        effect: { class: "restraint", before_sha256: valueSha256("synced"), after_sha256: valueSha256("device_bound") },
        reason: "Stricter keys.",
      },
      { key: a, link: "anchor" },
    );
    L.wait(10 * MIN);
    expect(decisionOf(run(L), raise)?.status).toBe("applied");
    // One stolen key revokes the other keeper's only device-bound key; the synced key it keeps is below the floor.
    const rv = L.put(
      "credential.revoke",
      K1,
      { credential_id: bStrong.credential_id, spki_sha256: fingerprint(bStrong), reason: "Lost on a train." },
      { key: a },
    );
    let s = run(L);
    expect(decisionOf(s, rv)).toMatchObject({ solo: true, lock_s: lockRow("census.drop").solo_lock_s });
    L.wait(3 * DAY + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, rv)?.status).toBe("applied");
    const early = L.put(
      "keeper.invite",
      K1,
      { person: person(keeperId(3)), expires: iso(L.t + 6 * DAY) },
      { key: a, refused: true },
    );
    s = run(L);
    expect(reasonOf(s, early)).toBe("census_drop_unavailable");
  });
});

// History is never re-judged (612 H3, 611 M1): until the ledger itself carries a declared rule set, a record's
// verdict cannot depend on which kernel folds it. One ledger holding a last-credential revoke by a passkey with
// no attestation must fold to the same verdicts under every running kernel: the one genesis adopted, a later
// one, and one that names no release at all. (An equality gate on the adopted kernel failed exactly this.)
describe("a ledger folds the same under every running kernel", () => {
  const GENESIS_KERNEL = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
  const LATER_KERNEL = { release_sha256: "f".repeat(64), kernel_sha256: "e".repeat(64) };
  const runAs = (
    L: Ledger,
    release: { release_sha256: string; kernel_sha256: string } | undefined,
    now = L.now(),
  ): FoldState => {
    const s = fold(L.input({ trust: { models: [], ...(release === undefined ? {} : { release }) } }), now);
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  };

  it("gives a last-credential revoke and an unattested enrolment the old verdict under both kernels and neither", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const rv = L.put(
      "credential.revoke",
      K1,
      { credential_id: a.credential_id, spki_sha256: fingerprint(a), reason: "Stolen." },
      { key: a, link: "anchor" },
    );
    const now = L.now(10 * DAY);
    const verdicts = [GENESIS_KERNEL, LATER_KERNEL, undefined].map((release) => {
      const s = runAs(L, release, now);
      return {
        reason: reasonOf(s, rv),
        status: decisionOf(s, rv)?.status,
        state: s.roster.keepers[0]?.credentials[0]?.state,
        key_class: s.roster.keepers[0]?.credentials[0]?.key_class,
        decisions: s.decisions.map((d) => [d.body_sha256, d.status]),
        refused: s.refused.map((r) => [r.body_sha256, r.reason]),
      };
    });
    expect(verdicts[0]).toEqual({
      reason: undefined,
      status: "applied",
      state: "revoked",
      key_class: "device_bound",
      decisions: verdicts[0]?.decisions,
      refused: [],
    });
    expect(verdicts[1]).toEqual(verdicts[0]);
    expect(verdicts[2]).toEqual(verdicts[0]);
  });
});
