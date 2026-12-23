import { describe, expect, it } from "vitest";
import { DAY, hex, type Key, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { lockRowFor } from "./kinds/index.js";
import {
  RECOVERY_DOMAIN,
  RECOVERY_DOORS,
  REGENESIS_REFUSALS,
  recoveryCommitment,
  recoveryDoors,
  resumeAfterRecovery,
} from "./regenesis.js";

// Regenesis (one credential is enough). A claim needs the recovery code committed on the hub role (and in a fresh
// Witness checkpoint once a Witness is bound), a code never used, and good ceremonies; it waits its lock_days, any
// current-epoch key may veto it (restraint, never countermanded), interference voids it, and when it takes effect it
// opens epoch n + 1 rooted at the claim with one keeper at the floors.

const K1 = keeperId(1);
const K2 = keeperId(2);
const K9 = keeperId(9);
const CODE = "QRSTUVWXYZ234567ABCDEFGH";
const OTHER = "ZZZZZZZZZZZZZZZZZZZZZZZZ";

function run(L: Ledger, now = L.now()): FoldState {
  const s = fold(L.input(), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const codes = (s: FoldState) => s.alarms.map((a) => a.code);

const SIGNED = recoveryCommitment(CODE) as string;
const ONE = { quiet: 1, access: 1, root: 1, defend: 1 };
/** Genesis signs the recovery commitment; the hub tag repeats it. */
const SIGN = { recovery: { lock_days: 7, commitment: SIGNED } };

function lost(noticeHold = false) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], ONE, { ...SIGN, signing: { notice_hold: noticeHold } });
  L.recovery = recoveryCommitment(CODE);
  return { L, a };
}

describe("the recovery code", () => {
  it("hashes under its own domain", () => {
    expect(recoveryCommitment(CODE)).toBe(hex(`${RECOVERY_DOMAIN}${CODE}`));
    expect(recoveryCommitment("short")).toBeNull();
    for (const w of REGENESIS_REFUSALS) expect(FOLD_REFUSALS).toContain(w);
  });

  it("refuses a claim without the hub commitment, with another code, or with the tag unread", () => {
    const { L } = lost();
    L.recovery = null;
    const none = L.regenesis(CODE, [newKey(K9)], "policy", { refused: true });
    expect(reasonOf(run(L), none)).toBe("no_recovery_commitment");
    L.recovery = recoveryCommitment(OTHER);
    expect(reasonOf(run(L), none)).toBe("recovery_mismatch");
    const unread = fold({ ...L.input(), commitments: { ...L.input().commitments, recovery: "unread" } }, L.now());
    expect(reasonOf(unread, none)).toBe("recovery_unread");
  });
});

describe("a claim that waits and takes effect", () => {
  it("waits lock_days, then opens a new epoch with one keeper at the floors", () => {
    const { L, a } = lost();
    const n = newKey(K9);
    const claim = L.regenesis(CODE, [n]);
    let s = run(L);
    expect(decisionOf(s, claim)).toMatchObject({
      kind: "regenesis",
      cls: "special",
      status: "locked",
      lock_s: 7 * 86_400,
    });
    expect(codes(s)).toContain("AUTHORITY_RECOVERY_PENDING");
    L.wait(7 * DAY + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, claim)?.status).toBe("applied");
    expect(s.epoch).toBe(2);
    expect(s.epoch_root).toBe(claim.hash);
    expect(codes(s)).toContain("AUTHORITY_RECOVERED");
    expect(s.roster.keepers.map((k) => [k.keeper_id, k.state])).toEqual([
      [K1, "removed"],
      [K9, "confirmed"],
    ]);
    expect(s.roster.keepers[0]?.credentials[0]?.state).toBe("revoked");
    expect(s.roster.tombstoned_ids).toContain(a.credential_id);
    expect(s.quorums).toEqual({ quiet: 1, access: 1, root: 1, defend: 1 });
    // The old epoch is closed; the new keeper signs in the new one.
    const old = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "lost" },
      {
        key: a,
        link: "anchor",
        refused: true,
      },
    );
    L.epoch = 2;
    L.epochRoot = claim.hash;
    const fresh = L.put(
      "credential.freeze",
      K9,
      { credential_id: n.credential_id, reason: "lost" },
      {
        key: n,
        link: "anchor",
      },
    );
    s = run(L);
    expect(reasonOf(s, old)).toBe("wrong_epoch");
    expect(decisionOf(s, fresh)?.status).toBe("applied");
  });

  it("voids every other waiting record when it takes effect", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], ONE, SIGN);
    L.recovery = recoveryCommitment(CODE);
    // A second keeper, so a root record by one waits for the other.
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
    const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    L.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(b.spki, "base64url"))] },
      { key: a },
    );
    L.wait(3 * DAY + 10 * MIN);
    const claim = L.regenesis(CODE, [newKey(K9)]);
    L.wait(DAY);
    const p3 = { keeper_id: keeperId(3), email_hmac: "c".repeat(64), display: "EF" };
    const expires3 = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const waiting = L.put("keeper.invite", K1, { person: p3, expires: expires3 }, { key: a });
    expect(decisionOf(run(L), waiting)?.status).toBe("pending");
    L.wait(6 * DAY + 10 * MIN);
    const s = run(L);
    expect(decisionOf(s, claim)?.status).toBe("applied");
    expect(decisionOf(s, waiting)?.status).toBe("ended");
  });
});

describe("stopping a claim", () => {
  it.each([
    ["at the deadline", 0, false],
    ["during settlement", MIN, true],
    ["after settlement", 10 * MIN, false],
    ["after settlement in the mailbox", 10 * MIN, true],
  ] as const)("refuses a recovery veto %s even when the hub tag is missing", (_, offset, mailbox) => {
    const { L, a } = lost();
    L.recovery = null;
    const claim = L.regenesis(CODE, [newKey(K9)], "policy", { lm: L.t + MIN + 321 });
    const deadline = claim.lm + 7 * DAY;
    const veto = L.put(
      "veto",
      K1,
      { ...Ledger.ref(claim), reason: "Stop recovery." },
      {
        key: a,
        link: "anchor",
        mailbox,
        lm: deadline + offset,
        refused: true,
      },
    );
    L.wait(10 * MIN);
    const held = run(L);
    expect(reasonOf(held, claim)).toBe("no_recovery_commitment");
    expect(decisionOf(held, claim)).toMatchObject({ status: "locked", effective_at: deadline });
    expect(reasonOf(held, veto)).toBe("target_not_pending");
    expect(held.head?.hash).toBe(claim.hash);
    expect(held.standdowns).toEqual([]);
    expect(held.epoch).toBe(1);
    L.recovery = SIGNED;
    const restored = run(L);
    expect(decisionOf(restored, claim)?.status).toBe("applied");
    expect(restored.standdowns).toEqual([]);
    expect(codes(restored)).not.toContain("AUTHORITY_RECOVERY_VETOED");
  });

  it("honours a recovery veto one millisecond before the deadline even when the tag returns later", () => {
    const { L, a } = lost();
    L.recovery = null;
    const claim = L.regenesis(CODE, [newKey(K9)]);
    const veto = L.put(
      "veto",
      K1,
      { ...Ledger.ref(claim), reason: "Stop recovery." },
      {
        key: a,
        mailbox: true,
        lm: claim.lm + 7 * DAY - 1,
      },
    );
    L.wait(10 * MIN);
    const held = run(L);
    expect(reasonOf(held, veto)).toBeUndefined();
    expect(decisionOf(held, claim)?.status).toBe("vetoed");
    L.recovery = SIGNED;
    const restored = run(L);
    expect(codes(restored)).toContain("AUTHORITY_RECOVERY_VETOED");
    expect(restored.epoch).toBe(1);
  });

  it("any current key vetoes it, even a frozen one; the veto is restraint and cannot be countermanded", () => {
    const a = newKey(K1);
    const spare = newKey(K1);
    const L2 = new Ledger();
    L2.genesis([a, spare], ONE, SIGN);
    L2.recovery = recoveryCommitment(CODE);
    L2.put("credential.freeze", K1, { credential_id: a.credential_id, reason: "lost" }, { key: spare, link: "anchor" });
    const claim = L2.regenesis(CODE, [newKey(K9)]);
    const veto = L2.put("veto", K1, { ...Ledger.ref(claim), reason: "That is not us." }, { key: a, mailbox: true });
    const cm = L2.put("countermand", K1, Ledger.ref(veto), { key: spare, link: "anchor", refused: true });
    let s = run(L2);
    expect(decisionOf(s, claim)?.status).toBe("vetoed");
    expect(reasonOf(s, cm)).toBe("not_a_standdown");
    expect(codes(s)).toContain("AUTHORITY_RECOVERY_VETOED");
    expect(codes(s)).not.toContain("AUTHORITY_RECOVERY_PENDING");
    // The code is burned: a second claim with it is refused.
    const again = L2.regenesis(CODE, [newKey(K9)], "policy", { refused: true });
    s = run(L2);
    expect(reasonOf(s, again)).toBe("code_used");
    // The alarm stays until the owner clears the commitment.
    L2.recovery = null;
    expect(codes(run(L2))).not.toContain("AUTHORITY_RECOVERY_VETOED");
  });

  it("interference inside the lock window voids the claim", () => {
    const { L } = lost();
    const claim = L.regenesis(CODE, [newKey(K9)]);
    const g0 = L.hub[0];
    if (g0 === undefined) throw new Error("no genesis");
    L.hub.push({ ...g0, key: "junk.txt", version_id: "j", lm: claim.lm + 2 * DAY });
    L.wait(8 * DAY);
    const s = run(L);
    expect(decisionOf(s, claim)?.status).toBe("void");
    expect(s.epoch).toBe(1);
  });

  it("refuses a claim whose credential was ever held", () => {
    const { L, a } = lost();
    const reused = { ...a, keeper: K9 } as Key;
    const claim = L.regenesis(CODE, [reused], "policy", { refused: true });
    expect(reasonOf(run(L), claim)).toBe("credential_in_use");
  });
});

describe("with a Witness bound", () => {
  function bound(noticeHold = false) {
    const { L, a } = lost(noticeHold);
    L.put(
      "witness.bind",
      K1,
      {
        account_id: "444455556666",
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        // witness.bind carries the resilience extension.
        ...L.witnessKeys(),
      },
      { key: a },
    );
    L.wait(3 * DAY + 10 * MIN);
    return { L, a };
  }

  it("keeps recovery vetoable past the nominal deadline while a required notice is outstanding", () => {
    const { L, a } = bound(true);
    const claim = L.regenesis(CODE, [newKey(K9)]);
    L.wait(7 * DAY + 10 * MIN);
    expect(decisionOf(run(L), claim)).toMatchObject({ status: "locked", notice_held: true });
    const veto = L.put("veto", K1, { ...Ledger.ref(claim), reason: "Stop recovery." }, { key: a, mailbox: true });
    const held = run(L);
    expect(reasonOf(held, veto)).toBeUndefined();
    expect(decisionOf(held, claim)?.status).toBe("vetoed");
    L.wait(MIN);
    L.signCheckpoint({
      recovery_commitment: SIGNED,
      notices: [{ record_hash: claim.hash, sent_at: new Date(L.t).toISOString().replace(".000Z", "Z") }],
    });
    L.wait(8 * DAY);
    expect(decisionOf(run(L), claim)?.status).toBe("vetoed");
  });

  it("still needs a verified checkpoint for this commitment when the lock matures", () => {
    const { L } = bound();
    const claim = L.regenesis(CODE, [newKey(K9)]);
    L.wait(7 * DAY + 5 * MIN);
    expect(reasonOf(run(L), claim)).toBe("witness_checkpoint_missing");
    L.signCheckpoint({ recovery_commitment: recoveryCommitment(OTHER) });
    expect(reasonOf(run(L), claim)).toBe("witness_commitment_mismatch");
    expect(run(L).epoch).toBe(1);
    L.signCheckpoint({ recovery_commitment: SIGNED, genesis_hash: "f".repeat(64) });
    expect(reasonOf(run(L), claim)).toBe("witness_checkpoint_missing");
    L.signCheckpoint({ recovery_commitment: SIGNED, head_hash: "e".repeat(64) });
    expect(reasonOf(run(L), claim)).toBe("witness_checkpoint_missing");
    L.signCheckpoint({ recovery_commitment: SIGNED });
    expect(run(L).epoch).toBe(2);
    L.signCheckpoint({
      recovery_commitment: SIGNED,
      head_seq: (claim.seq ?? 0) + 1,
      head_hash: "e".repeat(64),
      notices: [{ record_hash: claim.hash, sent_at: new Date(claim.lm).toISOString().replace(".000Z", "Z") }],
    });
    expect(run(L).epoch).toBe(2);
  });

  it("needs a checkpoint no older than 24 hours carrying the same commitment", () => {
    const { L } = bound();
    expect(run(L).witness?.account_id).toBe("444455556666");
    const none = L.regenesis(CODE, [newKey(K9)]);
    expect(reasonOf(run(L), none)).toBe("witness_checkpoint_missing");
    L.signCheckpoint({ recovery_commitment: recoveryCommitment(OTHER) });
    expect(reasonOf(run(L), none)).toBe("witness_commitment_mismatch");
    L.signCheckpoint({ recovery_commitment: recoveryCommitment(CODE) });
    const s = run(L);
    expect(s.refused).toEqual([]);
    expect(decisionOf(s, none)?.status).toBe("locked");
  });
});

describe("the signed commitment, judged on every fold", () => {
  it("never accepts a claim with another code once it is old enough (review v1-03, critical)", () => {
    const { L } = lost();
    const claim = L.regenesis(OTHER, [newKey(K9)], "policy", { refused: true });
    let s = run(L);
    expect(reasonOf(s, claim)).toBe("recovery_signed_mismatch");
    expect(codes(s)).toContain("AUTHORITY_RECOVERY_REFUSED");
    L.wait(7 * DAY + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, claim)).toBeUndefined();
    expect(reasonOf(s, claim)).toBe("recovery_signed_mismatch");
    expect(s.epoch).toBe(1);
    expect(s.roster.keepers.map((k) => [k.keeper_id, k.state])).toEqual([[K1, "confirmed"]]);
    expect(codes(s)).not.toContain("AUTHORITY_RECOVERED");
  });

  it("refuses a claim whose code only the hub tag carries, fresh and after its lock", () => {
    const { L } = lost();
    L.recovery = recoveryCommitment(OTHER);
    const claim = L.regenesis(OTHER, [newKey(K9)], "policy", { refused: true });
    expect(reasonOf(run(L), claim)).toBe("recovery_signed_mismatch");
    L.wait(31 * DAY);
    const s = run(L);
    expect(reasonOf(s, claim)).toBe("recovery_signed_mismatch");
    expect(s.epoch).toBe(1);
    // The alarm covers the longest wait a claim could ask for, then ages out.
    expect(codes(s)).not.toContain("AUTHORITY_RECOVERY_REFUSED");
  });

  it("refuses every claim when no commitment was ever signed", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    L.recovery = recoveryCommitment(CODE);
    const claim = L.regenesis(CODE, [newKey(K9)], "policy", { refused: true });
    expect(reasonOf(run(L), claim)).toBe("recovery_not_signed");
    L.wait(7 * DAY + 10 * MIN);
    expect(reasonOf(run(L), claim)).toBe("recovery_not_signed");
    expect(run(L).epoch).toBe(1);
  });

  it("recovery.set signs a commitment once it matures; a claim before that is refused", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    L.recovery = recoveryCommitment(CODE);
    const bad = L.put("recovery.set", K1, { lock_days: 7, commitment: "X".repeat(64) }, { key: a, refused: true });
    expect(reasonOf(run(L), bad)).toBe("bad_body");
    L.put("recovery.set", K1, { lock_days: 7, commitment: SIGNED }, { key: a });
    const early = L.regenesis(CODE, [newKey(K9)], "policy", { refused: true });
    expect(reasonOf(run(L), early)).toBe("recovery_not_signed");
    L.wait(3 * DAY + 10 * MIN);
    expect(run(L).recovery_commitment).toBe(SIGNED);
    const claim = L.regenesis(CODE, [newKey(K9)]);
    expect(decisionOf(run(L), claim)?.status).toBe("locked");
  });

  it("requires the hub tag at settlement and consumes the signed commitment only on success", () => {
    const { L } = lost();
    const claim = L.regenesis(CODE, [newKey(K9)]);
    L.wait(7 * DAY + 5 * MIN);
    for (const [recovery, reason] of [
      [null, "no_recovery_commitment"],
      ["unread", "recovery_unread"],
      [recoveryCommitment(OTHER), "recovery_mismatch"],
    ] as const) {
      const input = L.input({ commitments: { ...L.input().commitments, recovery } });
      for (const now of [L.now(), L.now(30 * DAY)]) {
        const blocked = fold(input, now);
        expect(reasonOf(blocked, claim)).toBe(reason);
        expect(decisionOf(blocked, claim)?.status).toBe("locked");
        expect(decisionOf(blocked, claim)?.notice_held).toBeUndefined();
        expect(blocked.epoch).toBe(1);
        expect(blocked.recovery_commitment).toBe(SIGNED);
      }
    }
    const s = run(L);
    expect(decisionOf(s, claim)?.status).toBe("applied");
    expect(s.epoch).toBe(2);
    expect(s.recovery_commitment).toBeNull();
  });
});

// A re-tag of the hub role (or a new Witness commitment) inside a claim's wait refuses the claim and nothing else: the
// claim keeps its place in the chain, so every record linked after it (vetoes, freezes of one's own key) still links
// and applies (P11, P12).

describe("a claim refused during its wait keeps its place in the chain", () => {
  function twoKeys() {
    const a = newKey(K1);
    const spare = newKey(K1);
    const L = new Ledger();
    L.genesis([a, spare], ONE, SIGN);
    L.recovery = SIGNED;
    return { L, a, spare };
  }

  it("a claim, a veto, a freeze of one's own key, then a re-tag inside the wait: nothing after the claim is lost", () => {
    const { L, a, spare } = twoKeys();
    const claim = L.regenesis(CODE, [newKey(K9)]);
    const veto = L.put("veto", K1, { ...Ledger.ref(claim), reason: "That is not us." }, { key: a, link: "anchor" });
    const freeze = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "lost" },
      { key: spare, link: "anchor" },
    );
    const before = run(L);
    expect(before.head?.seq).toBe(freeze.seq);
    expect(decisionOf(before, claim)?.status).toBe("vetoed");
    for (const tag of [recoveryCommitment(OTHER), null]) {
      L.recovery = tag;
      const s = run(L);
      expect(s.head).toEqual(before.head);
      expect(reasonOf(s, veto)).toBeUndefined();
      expect(reasonOf(s, freeze)).toBeUndefined();
      expect(s.refused).toEqual([]);
      expect(decisionOf(s, claim)?.status).toBe("vetoed");
      expect(s.freezes.map((f) => f.credential_id)).toContain(a.credential_id);
      expect(s.standdowns.map((d) => d.kind)).toContain("veto");
      expect(codes(s)).not.toContain("AUTHORITY_RECOVERY_REFUSED");
    }
  });

  it("a live claim refused by a re-tag keeps its place: later records link, a veto still lands, the code is spent", () => {
    const { L, a, spare } = twoKeys();
    const claim = L.regenesis(CODE, [newKey(K9)]);
    L.recovery = recoveryCommitment(OTHER);
    const freeze = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "lost" },
      { key: spare, link: "anchor" },
    );
    let s = run(L);
    expect(reasonOf(s, claim)).toBe("recovery_mismatch");
    expect(s.refused.map((r) => r.body_sha256)).toEqual([claim.body_sha256]);
    expect(s.head?.seq).toBe(freeze.seq);
    expect(reasonOf(s, freeze)).toBeUndefined();
    expect(s.freezes.map((f) => f.credential_id)).toContain(a.credential_id);
    // Still a claim that would take effect at the end of its wait: both alarms page.
    expect(decisionOf(s, claim)?.status).toBe("locked");
    expect(codes(s)).toContain("AUTHORITY_RECOVERY_REFUSED");
    expect(codes(s)).toContain("AUTHORITY_RECOVERY_PENDING");
    // A second claim with the same code is refused: the first one holds its place.
    const again = L.regenesis(CODE, [newKey(K9)], "policy", { refused: true });
    expect(reasonOf(run(L), again)).toBe("code_used");
    // A keeper's veto lands on the refused claim and ends it.
    const veto = L.put("veto", K1, { ...Ledger.ref(claim), reason: "No." }, { key: spare, mailbox: true });
    s = run(L);
    expect(reasonOf(s, veto)).toBeUndefined();
    expect(decisionOf(s, claim)?.status).toBe("vetoed");
    expect(reasonOf(s, claim)).toBeUndefined();
    L.wait(7 * DAY + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, claim)?.status).toBe("vetoed");
    expect(s.epoch).toBe(1);
  });

  it("a matching tag during the wait does not excuse a different tag at maturity", () => {
    const { L } = twoKeys();
    const claim = L.regenesis(CODE, [newKey(K9)]);
    L.wait(DAY);
    L.recovery = recoveryCommitment(OTHER);
    expect(reasonOf(run(L), claim)).toBe("recovery_mismatch");
    L.recovery = SIGNED;
    let s = run(L);
    expect(s.refused).toEqual([]);
    expect(decisionOf(s, claim)?.status).toBe("locked");
    L.recovery = recoveryCommitment(OTHER);
    L.wait(6 * DAY + 10 * MIN);
    s = run(L);
    expect(reasonOf(s, claim)).toBe("recovery_mismatch");
    expect(decisionOf(s, claim)?.status).toBe("locked");
    expect(s.epoch).toBe(1);
  });

  it("a claim with another code, a used code or a bad ceremony still has no place in the chain", () => {
    const { L, a } = twoKeys();
    const bad = L.regenesis(OTHER, [newKey(K9)], "policy", { refused: true });
    const reused = L.regenesis(CODE, [{ ...a, keeper: K9 } as Key], "policy", { refused: true });
    const s = run(L);
    expect(reasonOf(s, bad)).toBe("recovery_signed_mismatch");
    expect(reasonOf(s, reused)).toBe("credential_in_use");
    expect(decisionOf(s, bad)).toBeUndefined();
    expect(decisionOf(s, reused)).toBeUndefined();
    expect(s.head?.seq).not.toBe(bad.seq);
    expect(s.head?.seq).not.toBe(reused.seq);
  });
});

// The resume rule after a recovery and the recovery rows.

describe("the resume rule after a recovery", () => {
  it("pauses Defend when a regenesis takes effect, and a resume waits the after-recovery row", () => {
    const { L } = lost();
    expect(run(L).defend_paused_by_recovery).toBe(false);
    L.regenesis(CODE, [newKey(K9)]);
    let s = run(L);
    expect(s.defend_paused_by_recovery).toBe(false);
    expect(resumeAfterRecovery(s)).toBe(false);
    L.wait(7 * DAY + 10 * MIN);
    s = run(L);
    expect(codes(s)).toContain("AUTHORITY_RECOVERED");
    expect(s.defend_paused_by_recovery).toBe(true);
    expect(resumeAfterRecovery(s)).toBe(true);
    expect(lockRowFor("defend.resume", "defend", { after_recovery: resumeAfterRecovery(s) })).toBe(
      "defend.resume.after_recovery",
    );
  });
});

describe("the recovery rows", () => {
  const facts = {
    hub_account_id: "111122223333",
    witness_account_id: null,
    max_live_keys: 1,
    recovery_committed: false,
  };
  const ids = (f: Parameters<typeof recoveryDoors>[0], v1 = true) => recoveryDoors(f, v1).map((d) => d.id);

  it("lists the five doors of 4.6, regenesis not offered in v1.0", () => {
    expect(RECOVERY_DOORS.map((d) => d.id)).toEqual([
      "spare_revokes_lost",
      "spare_revokes_copy",
      "regenesis",
      "new_generation",
      "new_generation_with_witness_holder",
    ]);
    expect(RECOVERY_DOORS.filter((d) => !d.offered_v1).map((d) => d.id)).toEqual(["regenesis"]);
  });

  it("opens the doors this estate has", () => {
    expect(ids(facts)).toEqual(["new_generation"]);
    expect(ids({ ...facts, max_live_keys: 2 })).toEqual(["spare_revokes_lost", "spare_revokes_copy", "new_generation"]);
    expect(ids({ ...facts, witness_account_id: "111122223333" })).toEqual(["new_generation"]);
    expect(ids({ ...facts, witness_account_id: "444455556666" })).toEqual(["new_generation_with_witness_holder"]);
    expect(ids({ ...facts, recovery_committed: true })).toEqual(["new_generation"]);
    expect(ids({ ...facts, recovery_committed: true }, false)).toEqual(["regenesis", "new_generation"]);
  });
});
