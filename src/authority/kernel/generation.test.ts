import { describe, expect, it, vi } from "vitest";
import { ACCOUNT, DAY, type Key, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { decodeLkg, encodeLkg, foldLkg, lkgOf, stateSha256, verifiedLkg } from "../lkg.js";
import { canon } from "./canon.js";
import { MAX_UTC_MS } from "./clock.js";
import { type FoldInput, type FoldState, fold } from "./fold.js";
import { readGenerationCarry } from "./generation.js";
import { readGenesis } from "./genesis.js";
import { valueSha256 } from "./policykeys.js";
import type { Json } from "./strictjson.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A new generation: the new genesis carries the old generation's effective policy by its head hash, `carry:
// {generation, head_sha256}`, and nothing the old head does not contain; Defend carried in the new genesis is effective
// as in the first; AUTHORITY_NEW_GENERATION (high) names the carried head.

const K1 = keeperId(1);
const codes = (s: FoldState) => s.alarms.map((a) => a.code);

function change(L: Ledger, by: Key, key: string, before: Json, after: Json, cls: "restraint" | "root"): Placed {
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: { key, op: "set", value: after },
      effect: { class: cls, before_sha256: valueSha256(before), after_sha256: valueSha256(after) },
      reason: "Test change.",
    },
    { key: by, link: cls === "restraint" ? "anchor" : "prev" },
  );
}

/** Generation 1: a stricter floor and a longer countdown, both applied; the head is the countdown. */
function oldGeneration(licensed = false) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, { license: licensed ? defendTestLicense(ACCOUNT, L.t - DAY) : null });
  const floor = change(L, a, "assurance.key_floor.authority", "synced", "device_bound", "restraint");
  const hold = change(L, a, "assurance.critical_hold", 900, 1200, "restraint");
  const head = L.head as Placed;
  return { L, a, floor, hold, head };
}

function newGeneration(
  old: Ledger,
  carry: Json,
  over: Record<string, Json> = {},
  previous: FoldInput | null = old.input(),
) {
  const L = new Ledger();
  L.generation = old.generation + 1;
  L.t = old.t + DAY;
  const g = L.genesis([newKey(K1)], undefined, { carry, ...over });
  const run = (now = L.now()) => fold(L.input({ previous }), now);
  return { L, g, run };
}

describe("a new generation carries the old effective policy by its head hash", () => {
  it("carries what was effective at the head, and names the head", () => {
    const o = oldGeneration();
    const before = fold(o.L.input(), o.L.now());
    expect(before.policy["assurance.key_floor.authority"]).toBe("device_bound");
    expect(before.head?.hash).toBe(o.head.hash);
    const { run } = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash });
    const s = run();
    expect(s.degraded).toBeNull();
    expect(s.install?.generation).toBe(2);
    expect(s.policy["assurance.key_floor.authority"]).toBe("device_bound");
    expect(s.policy["assurance.critical_hold"]).toBe(1200);
    expect(s.carried_head).toBe(o.head.hash);
    expect(s.alarms.filter((a) => a.code === "AUTHORITY_NEW_GENERATION")).toEqual([
      { code: "AUTHORITY_NEW_GENERATION", severity: "high", seq: 0, head: o.head.hash },
    ]);
    expect(s.alarms.find((a) => a.code === "AUTHORITY_GENESIS")?.carried).toEqual(["carry"]);
    expect(s.decisions).toEqual([]);
  });

  it("replays the kept cuts of generations two and three with the old buckets unavailable", () => {
    const o = oldGeneration();
    const second = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash });
    o.L.wait(DAY);
    change(o.L, o.a, "assurance.critical_hold", 1200, 1800, "restraint");
    const input2 = second.L.input({ previous: o.L.input() });
    const third = newGeneration(second.L, { generation: 2, head_sha256: second.g.hash }, {}, input2);
    for (const [L, previous] of [
      [second.L, o.L.input()],
      [third.L, input2],
    ] as const) {
      const input = L.input({ previous });
      const state = fold(input, L.now());
      const kept = lkgOf(input, state, L.now());
      if (!kept) throw new Error("expected a saved fold");
      expect(kept.previous?.length).toBe(L.generation - 1);
      expect(kept.previous?.at(-1)?.hub).toHaveLength(o.L.hub.length - 1);
      const saved = decodeLkg(encodeLkg(kept), kept);
      if (!saved) throw new Error("expected a decoded fold");
      expect(saved).toEqual(kept);
      const unread = L.input({ previous: null, hub: null, mailbox: null });
      expect(verifiedLkg(saved, unread)?.policy).toEqual(state.policy);
      const held = foldLkg(saved, unread, L.now(DAY));
      expect(held.degraded).toBeNull();
      expect(held.policy["assurance.critical_hold"]).toBe(1200);
      expect(stateSha256(held)).toBe(kept.state_sha256);
    }
  });

  it("preserves unread mailboxes, bounds a subsecond cut and rejects out-of-range head times", () => {
    const o = oldGeneration();
    const carry = { generation: 1, head_sha256: o.head.hash };
    const unread = newGeneration(o.L, carry, {}, o.L.input({ mailbox: null })).run();
    expect(unread.degraded).toBe("unread");
    expect(unread.carried_head).toBeNull();
    const at = (lm: number) =>
      newGeneration(
        o.L,
        carry,
        {},
        o.L.input({
          hub: o.L.hub.map((v) => (v.lm === o.head.lm ? { ...v, lm } : v)),
        }),
      ).run();
    expect(at(o.head.lm + 321).policy["assurance.critical_hold"]).toBe(1200);
    expect(at(MAX_UTC_MS + 1).degraded).toBe("genesis_mismatch");
  });

  it("keeps interference at the cut, including in a saved fold, and drops later strays", () => {
    const o = oldGeneration(true);
    const lower = change(o.L, o.a, "assurance.critical_hold", 1200, 1050, "root");
    o.L.wait(DAY + 10 * MIN);
    const head = change(o.L, o.a, "assurance.enrol_min", "synced", "device_bound", "restraint");
    const carry = { generation: 1, head_sha256: head.hash };
    const { L, run } = newGeneration(o.L, carry);
    expect(fold(o.L.input(), o.L.now()).refused).toEqual([]);
    expect(run().policy["assurance.critical_hold"]).toBe(1050);
    const first = o.L.hub[0];
    if (!first) throw new Error("missing genesis");
    o.L.hub.push({ ...first, key: "before", bytes: null, lm: lower.lm + DAY - MIN });
    o.L.hub.push({ ...first, key: "after", bytes: null, lm: head.lm + MIN });
    const state = run();
    expect(state.policy["assurance.critical_hold"]).toBe(1200);
    const kept = lkgOf(L.input({ previous: o.L.input() }), state, L.now());
    if (!kept) throw new Error("expected a saved fold");
    const decoded = decodeLkg(encodeLkg(kept), kept);
    if (!decoded) throw new Error("expected a decoded fold");
    const keys = decoded.previous?.[0]?.hub.map((v) => v.key);
    expect(keys).toContain("before");
    expect(keys).not.toContain("after");
    expect(verifiedLkg(decoded, L.input())?.policy["assurance.critical_hold"]).toBe(1200);
  });

  it("carries nothing the old head does not contain", () => {
    const o = oldGeneration();
    // Records written to the old bucket and its mailbox after the head are not carried.
    o.L.wait(DAY);
    change(o.L, o.a, "assurance.critical_hold", 1200, 1800, "restraint");
    change(o.L, o.a, "assurance.enrol_min", "synced", "device_bound", "restraint");
    o.L.put("withdraw", K1, { ...Ledger.ref(o.hold) }, { key: o.a, mailbox: true, refused: true });
    expect(fold(o.L.input(), o.L.now()).policy["assurance.critical_hold"]).toBe(1800);
    const { run } = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash });
    const s = run();
    expect(s.degraded).toBeNull();
    expect(s.policy["assurance.critical_hold"]).toBe(1200);
    expect(s.policy["assurance.enrol_min"]).toBeUndefined();
    expect(s.policy_changes["assurance.key_floor.authority"]).toHaveLength(1);
    expect(s.policy_changes["assurance.critical_hold"]).toHaveLength(1);
    // A carried change sits at this generation's position 0 and keeps the position it had in the old one.
    const old = fold(o.L.input(), o.L.now()).policy_changes["assurance.critical_hold"]?.[0];
    expect(old?.seq).toBeGreaterThan(0);
    expect(s.policy_changes["assurance.critical_hold"]?.[0]).toMatchObject({ seq: 0, carried_seq: old?.seq });
  });

  it("refuses a head the old bucket does not hold, and is unread without the old bucket", () => {
    const o = oldGeneration();
    const wrong = newGeneration(o.L, { generation: 1, head_sha256: "f".repeat(64) }).run();
    expect(wrong.degraded).toBe("genesis_mismatch");
    expect(codes(wrong)).toContain("AUTHORITY_GENESIS_MISMATCH");
    expect(codes(wrong)).not.toContain("AUTHORITY_NEW_GENERATION");
    const missing = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash }, {}, null).run();
    expect(missing.degraded).toBe("unread");
    expect(missing.carried_head).toBeNull();
    const unlisted = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash }, {}, { ...o.L.input(), hub: null });
    expect(unlisted.run().degraded).toBe("unread");
    // An old chain that does not verify carries nothing.
    const tampered = o.L.input();
    const broken = { ...tampered, hub: tampered.hub?.filter((v) => v.key !== "r/000000000001.json") ?? null };
    expect(newGeneration(o.L, { generation: 1, head_sha256: o.head.hash }, {}, broken).run().degraded).toBe(
      "genesis_mismatch",
    );
  });

  it("reads the carry field exactly, naming the generation just before", () => {
    expect(readGenerationCarry({ generation: 1, head_sha256: "a".repeat(64) }, 2)).toEqual({
      generation: 1,
      head_sha256: "a".repeat(64),
    });
    for (const v of [
      { generation: 2, head_sha256: "a".repeat(64) },
      { generation: 0, head_sha256: "a".repeat(64) },
      { generation: 1, head_sha256: "A".repeat(64) },
      { generation: 1, head_sha256: "a".repeat(64), extra: 1 },
      "policy",
    ] as Json[]) {
      expect(readGenerationCarry(v, 2)).toBeNull();
    }
    const o = oldGeneration();
    const { L, g } = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash });
    const facts = fold(L.input({ previous: o.L.input() }), L.now()).genesis;
    expect(facts?.carry).toEqual({ generation: 1, head_sha256: o.head.hash });
    const wrong = { ...g.body, carry: { generation: 2, head_sha256: o.head.hash } };
    expect(readGenesis(canon(wrong))).toEqual({ ok: false, reason: "bad_genesis" });
  });

  it("chains: generation 3 carries what generation 2 carried", () => {
    const o = oldGeneration();
    const two = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash });
    const twoHead = two.L.head as Placed;
    const three = newGeneration(
      two.L,
      { generation: 2, head_sha256: twoHead.hash },
      {},
      two.L.input({ previous: o.L.input() }),
    );
    const s = three.run();
    expect(s.degraded).toBeNull();
    expect(s.policy["assurance.key_floor.authority"]).toBe("device_bound");
  });
});

describe("Defend carried in the new genesis", () => {
  it("is effective as in the first", () => {
    const o = oldGeneration();
    const { L } = newGeneration(o.L, { generation: 1, head_sha256: o.head.hash });
    const n = new Ledger();
    n.generation = 2;
    n.t = L.t;
    n.genesis([newKey(K1)], undefined, {
      carry: { generation: 1, head_sha256: o.head.hash },
      witness: {
        account_id: ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: n.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
      },
      license: defendTestLicense(ACCOUNT, n.t - DAY),
      defend: {
        classes: ["identity"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: {},
      },
    });
    const s = fold(n.input({ previous: o.L.input() }), n.now());
    expect(s.degraded).toBeNull();
    expect(s.genesis_defend).toEqual({ classes: ["identity"], effective: true });
    expect(s.defend_paused_by_recovery).toBe(false);
    n.wait(10 * MIN);
    expect(fold(n.input({ previous: o.L.input() }), n.now()).genesis_defend?.effective).toBe(true);
  });
});
