import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { AUTHORITY_CLASSES, type AuthorityClass, type AuthorityKind } from "./body.js";
import {
  type CountInput,
  type CredentialState,
  census,
  checkQuorumSet,
  countQuorum,
  DEFAULT_QUORUMS,
  type KeeperView,
  quorumNeed,
  type Signer,
} from "./quorum.js";

// Quorum and distinct keepers.
//
// K is the census of confirmed keepers with a live or frozen credential. A class that wanted two keepers needs
// min(2, K), and with K = 1 waits a solo lock; K = 0 makes it unavailable. Configured quorums only raise and never
// exceed K. Each keeper counts once, self-approval is refused, and the subject of a removal never counts.

const keeper = (id: string, ...creds: CredentialState[]): KeeperView => ({
  keeper_id: id,
  state: "confirmed",
  credentials: creds.map((state, i) => ({ credential_id: `${id}-c${i}`, state })),
});
const sig = (id: string, i = 0): Signer => ({ keeper_id: id, credential_id: `${id}-c${i}` });

const A = keeper("a", "live", "live");
const B = keeper("b", "live");
const C = keeper("c", "live");

function count(over: Partial<CountInput> & Pick<CountInput, "signers" | "keepers">) {
  return countQuorum({
    kind: "policy.change",
    cls: "quiet",
    author: over.signers[0]?.keeper_id ?? "a",
    subject: null,
    frozen_may_sign: false,
    ...over,
  });
}

describe("census", () => {
  it("counts confirmed approvers with a live or frozen credential, once each", () => {
    expect(census([A, B, C])).toBe(3);
    expect(census([keeper("a", "frozen"), B])).toBe(2);
    expect(census([keeper("a", "revoked"), B])).toBe(1);
    expect(census([keeper("a", "distrusted", "revoked"), B])).toBe(1);
    expect(census([keeper("a"), B])).toBe(1);
    expect(census([{ ...A, state: "pending_confirm" }, B])).toBe(1);
    expect(census([{ ...A, state: "removed" }, B])).toBe(1);
    expect(census([])).toBe(0);
  });

  it("leaves out the subject of a kind that acts on one approver", () => {
    expect(census([A, B], "b")).toBe(1);
    expect(census([A, B], "z")).toBe(2);
  });

  it("a freeze does not shrink the census: freezing the other approver never makes an environment solo", () => {
    const k = census([A, keeper("b", "frozen")]);
    expect(k).toBe(2);
    expect(quorumNeed("policy.change", "quiet", k)).toEqual({ available: true, need: 2, solo: false, census: 2 });
  });
});

describe("quorumNeed", () => {
  const pair: AuthorityClass[] = ["quiet", "access", "root", "defend"];
  const one: AuthorityClass[] = ["restraint", "standdown", "loud", "quiet.narrow", "countermand"];
  const kindFor: Record<AuthorityClass, AuthorityKind> = {
    restraint: "withdraw",
    standdown: "defend.pause",
    loud: "policy.change",
    "quiet.narrow": "suppress",
    quiet: "policy.change",
    access: "secret.stage",
    root: "trust.restrict",
    defend: "defend.order",
    countermand: "countermand",
  };

  it("a pair class needs min(2, K): unavailable at 0, solo at 1, two from 2 up", () => {
    for (const cls of pair) {
      expect(quorumNeed(kindFor[cls], cls, 0)).toEqual({ available: false, reason: "no_keepers", census: 0 });
      expect(quorumNeed(kindFor[cls], cls, 1)).toEqual({ available: true, need: 1, solo: true, census: 1 });
      for (const k of [2, 3, 5]) {
        expect(quorumNeed(kindFor[cls], cls, k)).toEqual({ available: true, need: 2, solo: false, census: k });
      }
    }
  });

  it("a one-keeper class needs one approver and is never solo", () => {
    for (const cls of one) {
      for (const k of [1, 2, 5]) {
        expect(quorumNeed(kindFor[cls], cls, k, { quiet: 3, access: 3, root: 3, defend: 3 })).toEqual({
          available: true,
          need: 1,
          solo: false,
          census: k,
        });
      }
    }
  });

  it("configured quorums only raise, and never past K", () => {
    const conf = { quiet: 3, access: 4, root: 1, defend: 2 };
    expect(quorumNeed("policy.change", "quiet", 5, conf)).toMatchObject({ need: 3 });
    expect(quorumNeed("secret.stage", "access", 3, conf)).toMatchObject({ need: 3 });
    expect(quorumNeed("trust.restrict", "root", 5, conf)).toMatchObject({ need: 2 });
    expect(quorumNeed("defend.order", "defend", 1, conf)).toMatchObject({ need: 1, solo: true });
  });

  it("keeper.confirm is one approver other than the invitee, whatever is configured", () => {
    expect(quorumNeed("keeper.confirm", "root", 3, { quiet: 1, access: 1, root: 3, defend: 1 })).toEqual({
      available: true,
      need: 1,
      solo: false,
      census: 3,
    });
  });

  it("default configured quorums are one, so first signature proposes nothing above the floors", () => {
    expect(DEFAULT_QUORUMS).toEqual({ quiet: 1, access: 1, root: 1, defend: 1 });
  });

  it("refuses malformed inputs", () => {
    expect(() => quorumNeed("policy.change", "quiet", -1)).toThrow(RangeError);
    expect(() => quorumNeed("policy.change", "quiet", 1.5)).toThrow(RangeError);
    expect(() => quorumNeed("policy.change", "quiet", 2, { quiet: 0, access: 1, root: 1, defend: 1 })).toThrow(
      RangeError,
    );
  });
});

describe("countQuorum: distinct approvers", () => {
  it("two approvers meet a pair class", () => {
    const r = count({ signers: [sig("a"), sig("b")], keepers: [A, B] });
    expect(r).toMatchObject({ counted: ["a", "b"], refused: [], met: true });
  });

  it("one approver with two keys counts once", () => {
    const r = count({ signers: [sig("a", 0), sig("a", 1)], keepers: [A, B] });
    expect(r.counted).toEqual(["a"]);
    expect(r.refused).toEqual([{ index: 1, reason: "self_approval" }]);
    expect(r.met).toBe(false);
  });

  it("an approver approving twice counts once", () => {
    const r = count({ signers: [sig("a"), sig("b"), sig("b")], keepers: [A, B, C] });
    expect(r.counted).toEqual(["a", "b"]);
    expect(r.refused).toEqual([{ index: 2, reason: "same_keeper" }]);
  });

  it("one approver alone meets a pair class only when the census is one, and then it is solo", () => {
    const r = count({ signers: [sig("a")], keepers: [A] });
    expect(r.met).toBe(true);
    expect(r.need).toEqual({ available: true, need: 1, solo: true, census: 1 });
    expect(count({ signers: [sig("a")], keepers: [A, B] }).met).toBe(false);
  });

  it("the subject of a removal never counts, and is not in the census", () => {
    const r = countQuorum({
      kind: "keeper.remove",
      cls: "root",
      author: "a",
      subject: "b",
      signers: [sig("a"), sig("b")],
      keepers: [A, B],
      frozen_may_sign: false,
    });
    expect(r.refused).toEqual([{ index: 1, reason: "subject_excluded" }]);
    expect(r.need).toEqual({ available: true, need: 1, solo: true, census: 1 });
    expect(r.met).toBe(true);
  });

  it("a subject is given exactly for the kinds that act on one approver", () => {
    expect(() =>
      countQuorum({
        kind: "keeper.remove",
        cls: "root",
        author: "a",
        subject: null,
        signers: [sig("a")],
        keepers: [A, B],
        frozen_may_sign: false,
      }),
    ).toThrow(RangeError);
    expect(() => count({ signers: [sig("a")], keepers: [A, B], subject: "b" })).toThrow(RangeError);
  });

  it("an approver freezes or revokes their own key alone: the own-key form is restraint and excludes nobody", () => {
    for (const keepers of [[A], [A, B]]) {
      const freeze = countQuorum({
        kind: "credential.freeze",
        cls: "restraint",
        author: "a",
        subject: "a",
        signers: [sig("a")],
        keepers,
        frozen_may_sign: false,
      });
      expect(freeze.refused).toEqual([]);
      expect(freeze.need).toMatchObject({ available: true, need: 1, census: keepers.length });
      expect(freeze.met).toBe(true);
      // The frozen key itself signs its own revoke (a frozen key may sign credential.revoke of itself).
      const frozenA: KeeperView = {
        ...A,
        credentials: [
          { credential_id: "a-c0", state: "live" },
          { credential_id: "a-c1", state: "frozen" },
        ],
      };
      const revoke = countQuorum({
        kind: "credential.revoke",
        cls: "restraint",
        author: "a",
        subject: "a",
        signers: [sig("a", 1)],
        keepers: keepers.length === 1 ? [frozenA] : [frozenA, B],
        frozen_may_sign: true,
      });
      expect(revoke.refused).toEqual([]);
      expect(revoke.met).toBe(true);
    }
  });

  it("the other-keeper form of a revoke or freeze excludes the subject, and the own-key form must name the author", () => {
    const other = countQuorum({
      kind: "credential.revoke",
      cls: "root",
      author: "a",
      subject: "b",
      signers: [sig("a"), sig("b")],
      keepers: [A, B, C],
      frozen_may_sign: false,
    });
    expect(other.refused).toEqual([{ index: 1, reason: "subject_excluded" }]);
    expect(other.need).toMatchObject({ census: 2, need: 2 });
    expect(other.met).toBe(false);
    const base = { author: "a", signers: [sig("a")], keepers: [A, B], frozen_may_sign: false };
    // A restraint revoke of another keeper's key, or a root revoke of one's own, is a wrong class from the caller.
    expect(() => countQuorum({ ...base, kind: "credential.revoke", cls: "restraint", subject: "b" })).toThrow(
      RangeError,
    );
    expect(() => countQuorum({ ...base, kind: "credential.revoke", cls: "root", subject: "a" })).toThrow(RangeError);
    expect(() => countQuorum({ ...base, kind: "credential.freeze", cls: "standdown", subject: "a" })).toThrow(
      RangeError,
    );
  });

  it("refuses signers who are not confirmed approvers or whose key is not live", () => {
    const keepers: KeeperView[] = [
      A,
      { ...keeper("p", "live"), state: "pending_confirm" },
      { ...keeper("r", "live"), state: "removed" },
      keeper("v", "revoked"),
      keeper("d", "distrusted"),
      keeper("f", "frozen"),
      B,
    ];
    const r = count({
      signers: [
        sig("a"),
        sig("p"),
        sig("r"),
        sig("x"),
        sig("v"),
        sig("d"),
        sig("f"),
        { keeper_id: "b", credential_id: "a-c0" },
      ],
      keepers,
    });
    expect(r.refused.map((x) => x.reason)).toEqual([
      "keeper_not_confirmed",
      "not_a_keeper",
      "not_a_keeper",
      "credential_revoked",
      "credential_distrusted",
      "credential_frozen",
      "unknown_credential",
    ]);
    expect(r.counted).toEqual(["a"]);
    expect(r.met).toBe(false);
  });

  it("a frozen key counts only for what a frozen key may sign", () => {
    const keepers = [keeper("a", "frozen"), B];
    expect(count({ kind: "withdraw", cls: "restraint", signers: [sig("a")], keepers }).met).toBe(false);
    expect(count({ kind: "withdraw", cls: "restraint", signers: [sig("a")], keepers, frozen_may_sign: true }).met).toBe(
      true,
    );
  });

  it("a record its own author did not validly sign is not met, whatever else signed it", () => {
    const r = count({ signers: [sig("a"), sig("b"), sig("c")], keepers: [keeper("a", "revoked"), B, C] });
    expect(r.counted).toEqual(["b", "c"]);
    expect(r.met).toBe(false);
  });

  it("refuses an input that is not a record", () => {
    expect(() => count({ signers: [], keepers: [A] })).toThrow(RangeError);
    expect(() => count({ author: "b", signers: [sig("a")], keepers: [A, B] })).toThrow(RangeError);
    expect(() => count({ signers: [sig("a")], keepers: [A, A] })).toThrow(RangeError);
  });

  it("property: what counts is distinct, confirmed, live, never the subject, and met means at least the need", () => {
    const states: CredentialState[] = ["live", "frozen", "revoked", "distrusted"];
    property({ seed: 808, runs: 2000 }, (rand) => {
      const n = rand.int(1, 5);
      const keepers: KeeperView[] = [];
      for (let i = 0; i < n; i += 1) {
        const creds: CredentialState[] = [];
        const nc = rand.int(0, 3);
        for (let j = 0; j < nc; j += 1) creds.push(rand.pick(states));
        keepers.push({ ...keeper(`k${i}`, ...creds), state: rand.pick(["confirmed", "confirmed", "pending_confirm"]) });
      }
      const ids = keepers.map((k) => k.keeper_id);
      const remove = rand.chance(0.3);
      const author = rand.pick(ids);
      const subject = remove ? rand.pick(ids) : null;
      const signers: Signer[] = [{ keeper_id: author, credential_id: `${author}-c${rand.int(0, 3)}` }];
      const extra = rand.int(0, 6);
      for (let i = 0; i < extra; i += 1) {
        const who = rand.pick([...ids, "stranger"]);
        signers.push({ keeper_id: who, credential_id: `${rand.pick([...ids])}-c${rand.int(0, 3)}` });
      }
      const cls: AuthorityClass = remove ? "root" : rand.pick([...AUTHORITY_CLASSES]);
      const kind: AuthorityKind = remove ? "keeper.remove" : cls === "standdown" ? "veto" : "policy.change";
      const fixedCls =
        kind === "policy.change" && !["restraint", "loud", "quiet", "access", "root"].includes(cls) ? "quiet" : cls;
      const frozen = rand.chance(0.5);
      const r = countQuorum({ kind, cls: fixedCls, author, subject, signers, keepers, frozen_may_sign: frozen });
      expect(new Set(r.counted).size).toBe(r.counted.length);
      for (const id of r.counted) {
        const k = keepers.find((x) => x.keeper_id === id);
        expect(k?.state).toBe("confirmed");
        expect(id).not.toBe(subject);
      }
      expect(r.counted.length + r.refused.length).toBe(signers.length);
      if (r.met) {
        expect(r.need.available).toBe(true);
        if (r.need.available) expect(r.counted.length).toBeGreaterThanOrEqual(r.need.need);
        expect(r.counted).toContain(author);
      }
    });
  });

  it("never lets one passkey count as two approvers: a credential listed under two approvers is refused outright", () => {
    const shared: KeeperView = { ...keeper("b", "live"), credentials: [{ credential_id: "a-c0", state: "live" }] };
    expect(() =>
      count({ signers: [sig("a"), { keeper_id: "b", credential_id: "a-c0" }], keepers: [A, shared] }),
    ).toThrow(RangeError);
    expect(() => count({ signers: [sig("a")], keepers: [A, shared] })).toThrow(/one approver/);
  });
});

describe("checkQuorumSet", () => {
  const cur = { quiet: 1, access: 1, root: 2, defend: 1 };

  it("refuses a value above the census", () => {
    expect(checkQuorumSet({ quiet: 3, access: 1, root: 2, defend: 1 }, cur, 2)).toEqual({
      ok: false,
      reason: "quorum_exceeds_keepers",
    });
  });

  it("raising waits the plain root lock; lowering any value waits the root.long one", () => {
    expect(checkQuorumSet({ quiet: 2, access: 2, root: 2, defend: 2 }, cur, 2)).toEqual({ ok: true, lowers: false });
    expect(checkQuorumSet({ quiet: 2, access: 2, root: 1, defend: 2 }, cur, 2)).toEqual({ ok: true, lowers: true });
  });

  it("refuses a value that is not a whole number from one, or a missing or extra class", () => {
    expect(checkQuorumSet({ quiet: 0, access: 1, root: 1, defend: 1 }, cur, 2)).toEqual({
      ok: false,
      reason: "bad_quorum",
    });
    expect(checkQuorumSet({ quiet: 1.5, access: 1, root: 1, defend: 1 }, cur, 2)).toEqual({
      ok: false,
      reason: "bad_quorum",
    });
    expect(checkQuorumSet({ quiet: 1, access: 1, root: 1 } as never, cur, 2)).toEqual({
      ok: false,
      reason: "bad_quorum",
    });
    expect(checkQuorumSet({ quiet: 1, access: 1, root: 1, defend: 1, loud: 1 } as never, cur, 2)).toEqual({
      ok: false,
      reason: "bad_quorum",
    });
  });
});
