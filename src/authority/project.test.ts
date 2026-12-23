import { describe, expect, it, vi } from "vitest";
import { DAY, hex, type Key, keeperId, Ledger, MIN, newKey, type Placed, T0 } from "../testing/authority-ledger.js";
import { estate, foldNow, removalInForceFold } from "../testing/defend-authority.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { type DecisionView, type FoldState, fold } from "./kernel/fold.js";
import { authorityCounts, defendView, operatorsView, policyView } from "./project.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The projection (3.9 step 7): pure views of a fold, and the authority counts block the run record carries: keepers,
// credentials by state, pending access, root and defend records, active quiet records, the nearest quiet expiry,
// refused records new since the last run, and frozen keys.

const K1 = keeperId(1);
const K2 = keeperId(2);
const K3 = keeperId(3);
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });
const fingerprint = (k: Key): string => hex(Buffer.from(k.spki, "base64url"));

function invite(L: Ledger, by: Key, who: string, refused = false): Placed {
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  return L.put("keeper.invite", by.keeper, { person: person(who), expires }, { key: by, refused });
}

// Reference history A: genesis with one keeper and two keys.
function historyA() {
  const L = new Ledger();
  const a = newKey(K1);
  const a2 = newKey(K1);
  L.genesis([a, a2]);
  return { L, a, a2 };
}

// Reference history B: two keepers; key frozen; an invite of waiting out its lock; one refused record.
function historyB() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const inv = invite(L, a, K2);
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b)] }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  const mid = L.head?.seq ?? 0;
  const pending = invite(L, a, K3);
  L.put("credential.freeze", K1, { credential_id: b.credential_id, reason: "suspect" }, { key: a, link: "anchor" });
  const refused = invite(L, b, keeperId(5), true);
  return { L, a, b, pending, refused, mid };
}

describe("authorityCounts on the reference histories", () => {
  it("awaiting genesis: all zero, no expiry", () => {
    const L = new Ledger();
    const s = fold(L.input(), L.now());
    expect(authorityCounts(s, L.now(), null)).toEqual({
      keepers: 0,
      credentials_by_state: { live: 0, frozen: 0, revoked: 0, distrusted: 0 },
      pending: { access: 0, root: 0, defend: 0 },
      active_quiet: 0,
      nearest_quiet_expiry: null,
      refused_new: 0,
      frozen: 0,
    });
  });

  it("history A: one keeper, two live keys, nothing pending", () => {
    const { L } = historyA();
    const c = authorityCounts(fold(L.input(), L.now()), L.now(), null);
    expect(c.keepers).toBe(1);
    expect(c.credentials_by_state).toEqual({ live: 2, frozen: 0, revoked: 0, distrusted: 0 });
    expect(c.pending).toEqual({ access: 0, root: 0, defend: 0 });
    expect(c.frozen).toBe(0);
  });

  it("history B: two keepers, a frozen key, a root record in its lock, and refused records new since a head", () => {
    const { L, pending, refused, mid } = historyB();
    const s = fold(L.input(), L.now());
    expect(s.decisions.find((d) => d.body_sha256 === pending.body_sha256)?.cls).toBe("root");
    const c = authorityCounts(s, L.now(), null);
    expect(c.keepers).toBe(2);
    expect(c.credentials_by_state).toEqual({ live: 1, frozen: 1, revoked: 0, distrusted: 0 });
    expect(c.frozen).toBe(1);
    expect(c.pending).toEqual({ access: 0, root: 1, defend: 0 });
    expect(c.refused_new).toBe(s.refused.length);
    expect(s.refused.some((r) => r.body_sha256 === refused.body_sha256)).toBe(true);
    // Since the head the last run saw: only refusals after it are new.
    expect(authorityCounts(s, L.now(), { head_seq: refused.seq as number, at_ms: L.t }).refused_new).toBe(0);
    expect(authorityCounts(s, L.now(), { head_seq: mid, at_ms: T0 }).refused_new).toBe(
      s.refused.filter((r) => r.seq !== null && r.seq > mid).length,
    );
    // The invite needs approval, and only key is frozen: two days on it is still pending.
    L.wait(2 * DAY);
    expect(authorityCounts(fold(L.input(), L.now()), L.now(), null).pending.root).toBe(1);
  });

  it("counts quiet records still in force and the nearest expiry, judged on the late reading", () => {
    const { L } = historyA();
    const s = fold(L.input(), L.now());
    const now = { early: T0 + DAY, late: T0 + DAY + MIN };
    const quiet = (over: Partial<DecisionView>): DecisionView =>
      ({
        ...(s.decisions[0] as DecisionView),
        cls: "quiet",
        kind: "policy.change",
        status: "applied",
        ...over,
      }) as DecisionView;
    const withQuiet: FoldState = {
      ...s,
      decisions: [
        quiet({ expires_ms: T0 + 3 * DAY }),
        quiet({ expires_ms: T0 + 2 * DAY }),
        quiet({ cls: "quiet.narrow" }),
        quiet({ expires_ms: T0 + DAY + 30_000 }),
        quiet({ status: "locked", expires_ms: T0 + DAY + 5 * MIN }),
        quiet({ status: "ended", expires_ms: T0 + 4 * DAY }),
      ],
    };
    const c = authorityCounts(withQuiet, now, null);
    expect(c.active_quiet).toBe(3);
    expect(c.nearest_quiet_expiry).toBe("2026-10-07T12:00:00Z");
  });
});

describe("the views", () => {
  it("operatorsView lists each keeper with the state and class of every key, frozen ones marked, no key bytes", () => {
    const { L, b } = historyB();
    const v = operatorsView(fold(L.input(), L.now()));
    expect(v.map((k) => k.keeper_id)).toEqual([K1, K2]);
    const k2 = v.find((k) => k.keeper_id === K2);
    expect(k2?.credentials).toEqual([
      expect.objectContaining({ credential_id: b.credential_id, state: "frozen", key_class: expect.any(String) }),
    ]);
    expect(JSON.stringify(v)).not.toContain(b.spki);
    expect(k2?.can_sign).toBe(false);
    expect(v.find((k) => k.keeper_id === K1)?.can_sign).toBe(true);
  });

  it("policyView is the ledger's values on a clean fold and the adopted defaults on a degraded one", () => {
    const { L } = historyA();
    const clean = policyView(fold(L.input(), L.now()));
    expect(clean.source).toBe("ledger");
    expect(clean.values).toEqual({});
    const degraded = policyView(fold({ ...L.input(), hub: null }, L.now()));
    expect(degraded).toEqual({ source: "defaults", values: {}, degraded: "unread" });
  });

  it("defendView: never enabled by this kernel, paused while a pause stands, license entitlement as folded", () => {
    const { L } = historyA();
    const v = defendView(fold(L.input(), L.now()), L.now());
    expect(v).toEqual({ enabled: false, paused: false, witness_bound: false, licensed: false, degraded: null });
  });

  it("defendView: paused while a signed removal is in force, as the verifier reads it", () => {
    const { L } = estate(true);
    const removal = removalInForceFold();
    expect(defendView(foldNow(L), L.now())).toMatchObject({ enabled: true, paused: false });
    expect(defendView(removal.state, removal.L.now())).toMatchObject({ enabled: true, paused: true });
  });

  // a Defend choice genesis carried is enabled once the Witness has read genesis back.
  it("defendView: enabled by a genesis Defend choice only once the Witness has read genesis back", () => {
    const withDefend = (witness: boolean) => {
      const L = new Ledger();
      const account = "111122223333";
      L.genesis([newKey(keeperId(1))], undefined, {
        ...(witness
          ? {
              witness: {
                account_id: account,
                region: "eu-west-1",
                checkpoint_spki: L.witnessSpki(),
                notice_policy_sha256: "d".repeat(64),
              },
            }
          : {}),
        license: defendTestLicense(account, L.t - DAY),
        defend: {
          classes: ["identity"],
          scope: { accounts: [account], clusters: [] },
          hold: [{ account_id: account, mode: "account" }],
          release_keyset_sha256: "9".repeat(64),
          settings: {},
        },
      });
      return defendView(fold(L.input(), L.now()), L.now());
    };
    expect(withDefend(true)).toMatchObject({ enabled: true, witness_bound: true });
    expect(withDefend(false)).toMatchObject({ enabled: false, witness_bound: false });
  });
});
