import { describe, expect, it } from "vitest";
import { FLOOR_ROWS } from "../../authority/kernel/assurance.js";
import { K1, K2, Ledger, MIN, newKey, run, twoKeepers } from "../pages/__fixtures__/authority.js";
import { attackViolations, claimViolations, plainViolations, remnantViolations } from "../words/plain.js";
import {
  activeFreezes,
  afterChangeLine,
  type FloorPolicyKey,
  floorPrecheckSummary,
  isFloorPolicyKey,
  type PeoplePrecheckAction,
  precheckPeopleChange,
} from "./people-prechecks.js";

function soleKeeper(synced = true) {
  const L = new Ledger();
  const a = newKey(K1, synced);
  L.genesis([a]);
  return { L, a, state: run(L) };
}

function soleKeeperTwoKeys() {
  const L = new Ledger();
  const a1 = newKey(K1, true);
  const a2 = newKey(K1, true);
  L.genesis([a1, a2]);
  return { L, a1, a2, state: run(L) };
}

function twoKeepersWithBFrozen() {
  const t = twoKeepers();
  t.L.put("credential.freeze", K1, { credential_id: t.b.credential_id, reason: "lost" }, { key: t.a, link: "anchor" });
  t.L.wait(MIN);
  const state = run(t.L);
  expect(state.freezes.some((f) => f.credential_id === t.b.credential_id && f.in_force)).toBe(true);
  return { ...t, state };
}

describe("precheckPeopleChange", () => {
  it("refuses sole-approver lockout across credential.revoke and keeper.remove", () => {
    const { L, a, state } = soleKeeper(true);
    const cases: readonly {
      readonly label: string;
      readonly action: PeoplePrecheckAction;
      readonly code: "last_credential" | "last_approver";
    }[] = [
      {
        label: "credential.revoke of only passkey",
        action: { kind: "credential.revoke", credential_id: a.credential_id },
        code: "last_credential",
      },
      {
        label: "keeper.remove of sole approver",
        action: { kind: "keeper.remove", keeper_id: K1 },
        code: "last_approver",
      },
    ];
    for (const c of cases) {
      const res = precheckPeopleChange(state, c.action, L.t);
      expect(res.allowed, c.label).toBe(false);
      if (res.allowed) throw new Error("expected refusal");
      expect(res.code, c.label).toBe(c.code);
      expect(res.remainingApprovers, c.label).toEqual([]);
      expect(res.whatToAddFirst, c.label).toContain("Add a spare passkey or confirm a second approver first.");
      expect(res.whatToAddFirst, c.label).toContain("nobody");
      expect(afterChangeLine(res.remainingApprovers), c.label).toContain("nobody");
    }
  });

  it("allows sole approver with 2 live passkeys to revoke or freeze 1, reporting 1 live key remaining", () => {
    const { L, a1, state } = soleKeeperTwoKeys();
    for (const kind of ["credential.revoke", "credential.freeze"] as const) {
      const res = precheckPeopleChange(state, { kind, credential_id: a1.credential_id }, L.t);
      expect(res.allowed, kind).toBe(true);
      if (!res.allowed) throw new Error("expected allowed");
      expect(res.remainingApprovers).toEqual([{ keeper_id: K1, display: "AB" }]);
      expect(res.remainingCredentialsForSubject).toBe(1);
      expect(afterChangeLine(res.remainingApprovers)).toBe("After this change: AB (1 approver) can still approve.");
    }
  });

  // A freeze lapses 72 hours after its position on its own, so freezing the last approving passkey stays
  // draftable with a plain warning; the permanent forms refuse.
  it("allows freezing the only passkey with a warning that approvals stop until it lapses", () => {
    const { L, a, state } = soleKeeper(true);
    const res = precheckPeopleChange(state, { kind: "credential.freeze", credential_id: a.credential_id }, L.t);
    expect(res.allowed).toBe(true);
    if (!res.allowed) throw new Error("expected allowed");
    expect(res.remainingApprovers).toEqual([]);
    expect(res.warning).toContain("72 hours");
    expect(res.warning).toContain("ends by itself");
  });

  it("reads a freeze in force at part of a second as at the second it falls in", () => {
    const { state, a, b, L } = twoKeepersWithBFrozen();
    expect([...activeFreezes(state, L.t + 437)]).toEqual([b.credential_id]);
    const freeze = { kind: "credential.freeze", credential_id: a.credential_id } as const;
    expect(precheckPeopleChange(state, freeze, L.t + 437)).toEqual(precheckPeopleChange(state, freeze, L.t));
  });

  it("refuses revoking approver A's only key when approver B's only key is already frozen, and warns on its freeze", () => {
    const { L, a, state } = twoKeepersWithBFrozen();
    const revoke = precheckPeopleChange(state, { kind: "credential.revoke", credential_id: a.credential_id }, L.t);
    expect(revoke.allowed).toBe(false);
    if (revoke.allowed) throw new Error("expected refusal");
    expect(revoke.code).toBe("last_credential");
    expect(revoke.remainingApprovers).toEqual([]);
    expect(revoke.whatToAddFirst).toContain("Add a spare passkey or confirm a second approver first.");
    const freeze = precheckPeopleChange(state, { kind: "credential.freeze", credential_id: a.credential_id }, L.t);
    expect(freeze.allowed).toBe(true);
    if (!freeze.allowed) throw new Error("expected allowed");
    expect(freeze.warning).toContain("72 hours");
  });

  it("refuses a trust.restrict that would distrust every verified approving passkey", () => {
    const { L, a, state } = soleKeeper(true);
    const model = "00000000-0000-0000-0000-000000000001";
    // The shared fixture enrols with no attestation; stand a verified attestation on the folded roster to
    // exercise the same simulation the kernel's restrict applies.
    const verified = {
      ...state,
      roster: {
        ...state.roster,
        keepers: state.roster.keepers.map((k) => ({
          ...k,
          credentials: k.credentials.map((c) => ({ ...c, attestation: { status: "verified", model } as const })),
        })),
      },
    } as typeof state;
    const refused = precheckPeopleChange(verified, { kind: "trust.restrict", deny_aaguids: [model] }, L.t);
    expect(refused.allowed).toBe(false);
    if (refused.allowed) throw new Error("expected refusal");
    expect(refused.code).toBe("last_credential");
    // The same AAGUID only claimed (no verified attestation) distrusts nothing, as the kernel reads it.
    const claimed = precheckPeopleChange(state, { kind: "trust.restrict", deny_aaguids: [model] }, L.t);
    expect(claimed.allowed).toBe(true);
    void a;
  });

  it("allows removing or freezing one of two live approvers and names who can still approve", () => {
    const t = twoKeepers();
    const state = run(t.L);
    const remove = precheckPeopleChange(state, { kind: "keeper.remove", keeper_id: K2 }, t.L.t);
    expect(remove.allowed).toBe(true);
    expect(remove.remainingApprovers).toEqual([{ keeper_id: K1, display: "AB" }]);
    expect(afterChangeLine(remove.remainingApprovers)).toBe("After this change: AB (1 approver) can still approve.");

    const revoke = precheckPeopleChange(state, { kind: "credential.revoke", credential_id: t.a.credential_id }, t.L.t);
    expect(revoke.allowed).toBe(true);
    if (!revoke.allowed) throw new Error("expected allowed");
    expect(revoke.remainingApprovers).toEqual([{ keeper_id: K2, display: "Bea" }]);
    expect(revoke.remainingCredentialsForSubject).toBe(0);
  });

  it("refuses quorum.set above live keepers and allows counts within the census", () => {
    const { L, state } = soleKeeper(true);
    const tooHigh = precheckPeopleChange(
      state,
      { kind: "quorum.set", quorums: { quiet: 1, access: 1, root: 2, defend: 1 } },
      L.t,
    );
    expect(tooHigh.allowed).toBe(false);
    if (tooHigh.allowed) throw new Error("expected refusal");
    expect(tooHigh.code).toBe("quorum_exceeds_keepers");
    expect(tooHigh.whatToAddFirst).toContain("Confirm at least 2 approvers");
    expect(tooHigh.remainingApprovers).toEqual([{ keeper_id: K1, display: "AB" }]);

    const two = twoKeepers();
    const okTwo = precheckPeopleChange(
      run(two.L),
      { kind: "quorum.set", quorums: { quiet: 1, access: 1, root: 2, defend: 1 } },
      two.L.t,
    );
    expect(okTwo.allowed).toBe(true);
    expect(okTwo.remainingApprovers).toEqual([
      { keeper_id: K1, display: "AB" },
      { keeper_id: K2, display: "Bea" },
    ]);
  });

  it("refuses raising every assurance.key_floor.* row when live passkeys cannot meet it", () => {
    const { L, state } = soleKeeper(true);
    for (const row of FLOOR_ROWS) {
      const key: FloorPolicyKey = `assurance.key_floor.${row}`;
      expect(isFloorPolicyKey(key)).toBe(true);
      const res = precheckPeopleChange(state, { kind: "policy.change", key, value: "attested_hardware" }, L.t);
      expect(res.allowed, key).toBe(false);
      if (res.allowed) throw new Error("expected refusal");
      expect(res.code, key).toBe("floor_unmeetable");
      expect(res.remainingApprovers, key).toEqual([]);
      expect(res.whatToAddFirst, key).toContain("At least 1 approver must hold a hardware key");

      const summary = floorPrecheckSummary(state, key, L.t);
      expect(summary.anyAllowed, key).toBe(false);
      expect(
        summary.blocked.map((b) => b.value),
        key,
      ).toEqual(["device_bound", "attested_hardware"]);
    }
    expect(isFloorPolicyKey("assurance.away_until")).toBe(false);
  });

  it("requires 2 qualifying approvers when 2 approvers exist and allows device_bound when held", () => {
    const L = new Ledger();
    const a = newKey(K1, false);
    L.genesis([a]);
    const state = run(L);
    const allowed = precheckPeopleChange(
      state,
      { kind: "policy.change", key: "assurance.key_floor.authority", value: "device_bound" },
      L.t,
    );
    expect(allowed.allowed).toBe(true);
    expect(allowed.remainingApprovers).toEqual([{ keeper_id: K1, display: "AB" }]);

    const summary = floorPrecheckSummary(state, "assurance.key_floor.authority", L.t);
    expect(summary.anyAllowed).toBe(true);
    expect(summary.blocked.map((b) => b.value)).toEqual(["attested_hardware"]);

    const two = twoKeepers();
    const hwBlocked = precheckPeopleChange(
      run(two.L),
      { kind: "policy.change", key: "assurance.key_floor.authority", value: "attested_hardware" },
      two.L.t,
    );
    expect(hwBlocked.allowed).toBe(false);
    if (hwBlocked.allowed) throw new Error("expected refusal");
    expect(hwBlocked.whatToAddFirst).toContain("At least 2 approvers must hold a hardware key");
  });

  it("produces only plain-word screen messages across every refusal code", () => {
    const { L, a, state } = soleKeeper(true);
    const outputs = [
      precheckPeopleChange(state, { kind: "credential.revoke", credential_id: a.credential_id }, L.t),
      precheckPeopleChange(state, { kind: "keeper.remove", keeper_id: K1 }, L.t),
      precheckPeopleChange(state, { kind: "quorum.set", quorums: { quiet: 1, access: 1, root: 2, defend: 1 } }, L.t),
      precheckPeopleChange(
        state,
        { kind: "policy.change", key: "assurance.key_floor.authority", value: "attested_hardware" },
        L.t,
      ),
    ];
    for (const out of outputs) {
      if (out.allowed) throw new Error("expected refusal");
      for (const line of [out.whatToAddFirst, afterChangeLine(out.remainingApprovers)]) {
        expect(plainViolations(line, { keepers: 1 }), line).toEqual([]);
        expect(remnantViolations(line), line).toEqual([]);
        expect(claimViolations(line), line).toEqual([]);
        expect(attackViolations(`<p>${line}</p>`), line).toEqual([]);
      }
    }
  });
});
