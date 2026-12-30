import { describe, expect, it } from "vitest";
import { DAY, HOUR, hex, iso, keeperId, Ledger, MIN, newKey, type Placed } from "../../../testing/authority-ledger.js";
import { classRule, lockRow } from "../classes.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../fold.js";
import { lockRowFor } from "../kinds/index.js";
import { readAdoptBody, TRUST_PATH_FILES } from "../kinds/release-adopt.js";
import type { Json } from "../strictjson.js";
import { type GuardHashes, ownTrust, trustHashes } from "../trust.js";

// Below-floor adoption and the active and effective lanes. `rollback: true, below_floor: true` lets keepers adopt a
// release below the adopted floor: class root, `min(2, K)` keepers, at once with two and a 1-hour solo lock with one.
// A below-floor adoption that also widens waits the widening row. The folder API names each adoption's lane:
// active once the quorum has signed and while its lock runs, effective once it took effect; a vetoed or unsigned
// adoption is in neither.

const K1 = keeperId(1);
const K2 = keeperId(2);
const G: GuardHashes = { verifier: "3".repeat(64), fence_writer: "4".repeat(64), enclave: "5".repeat(64) };
const GENESIS = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), guards: G };
const HASHES = trustHashes(ownTrust([])) as Record<string, Json>;
const h = (c: string): string => c.repeat(64);
const R1 = h("2");
const R2 = h("3");
const DECLARED = { capabilities_sha256: h("c"), capabilities_defend_sha256: h("d"), detection_sha256: h("e") };
const SCHEMA = { authority: 1, config: 1, ledger: 1, state: 1 };
const CAPS = ["read s3:GetObject wardensec-state"];
const DETECTION = ["rule V-014b 2222"];

const derived = (release: string, over: Record<string, Json> = {}) => ({
  v: 1,
  release_sha256: release,
  capabilities: CAPS,
  detection: DETECTION,
  schema_writes: SCHEMA,
  declared: DECLARED,
  declared_agrees: true,
  ...over,
});

class Folder {
  readonly manifests = new Map<string, Uint8Array>();
  put(d: object): string {
    const bytes = Buffer.from(JSON.stringify(d));
    this.manifests.set(hex(bytes), new Uint8Array(bytes));
    return hex(bytes);
  }
  run(L: Ledger, now = L.now()): FoldState {
    const s = fold(L.input({ trust: { models: [], release: GENESIS, manifests: this.manifests } }), now);
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  }
}

function body(release: string, derivedSha: string, over: Record<string, Json> = {}): Record<string, Json> {
  return {
    version: "1.0.1",
    release_sha256: release,
    kernel_sha256: GENESIS.kernel_sha256,
    guards: G,
    trust: HASHES,
    seq: 2,
    root_serial: 1,
    counted_kids: ["wdr-0123456789abcdef"],
    ...DECLARED,
    params_sha256: h("f"),
    derived_sha256: derivedSha,
    trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, h("1")])),
    capability_delta: [],
    detection_delta: [],
    source_delta_sha256: h("9"),
    from: { version: "1.0.0", seq: 1, release_sha256: GENESIS.release_sha256 },
    rollback: false,
    below_floor: false,
    ...over,
  };
}

const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const laneOf = (s: FoldState, p: Placed) => s.install_records.adoptions.find((a) => a.body_sha256 === p.body_sha256);

/** Genesis with `K1`, then `K2` invited, accepted and confirmed, each past its lock. */
function twoKeepers() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
  const inv = L.put("keeper.invite", K1, { person, expires: iso(L.t + 6 * DAY) }, { key: a });
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(b.spki, "base64url"))] }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  return { L, a, b };
}

/** R1 (seq 2) adopted and effective; `approve` signs each record for `K2` when there are two keepers. */
function withR1(two: boolean) {
  const t = two
    ? twoKeepers()
    : (() => {
        const L = new Ledger();
        const a = newKey(K1);
        L.genesis([a]);
        return { L, a, b: null };
      })();
  const F = new Folder();
  const first = t.L.put("release.adopt", K1, body(R1, F.put(derived(R1))), { key: t.a });
  if (t.b !== null) t.L.put("approve", K2, Ledger.ref(first), { key: t.b });
  t.L.wait(3 * DAY + 10 * MIN);
  expect(F.run(t.L).trust.adopted?.release_sha256).toBe(R1);
  return { ...t, F, first };
}

/** Back from R1 to genesis's release (seq 1), below the adopted floor. */
function belowFloor(t: ReturnType<typeof withR1>, over: Record<string, Json> = {}, d: Record<string, Json> = {}) {
  return t.L.put(
    "release.adopt",
    K1,
    body(GENESIS.release_sha256, t.F.put(derived(GENESIS.release_sha256, d)), {
      version: "1.0.0",
      seq: 1,
      from: { version: "1.0.1", seq: 2, release_sha256: R1 },
      rollback: true,
      below_floor: true,
      ...over,
    }),
    { key: t.a },
  );
}

describe("below-floor adoption", () => {
  it("is root at min(2, K) on its own row: at once with two, 1 hour alone", () => {
    expect(classRule("root").floor).toBe("pair");
    expect(lockRowFor("release.adopt", "root", { below_floor: true })).toBe("release.adopt.below_floor");
    expect(lockRow("release.adopt.below_floor")).toMatchObject({ lock_s: 0, solo_lock_s: 3_600 });
  });

  it("with one keeper waits the 1-hour solo lock, then takes effect", () => {
    const t = withR1(false);
    const p = belowFloor(t);
    let s = t.F.run(t.L);
    expect(decisionOf(s, p)).toMatchObject({ cls: "root", need: 1, solo: true, lock_s: 3_600 });
    expect(decisionOf(s, p)?.status).toBe("locked");
    // A solo act before the hour is up is still waiting, never in force.
    s = t.F.run(t.L, t.L.now(HOUR - MIN));
    expect(decisionOf(s, p)?.status).toBe("locked");
    s = t.F.run(t.L, t.L.now(HOUR + 10 * MIN));
    expect(decisionOf(s, p)?.status).toBe("applied");
    expect(s.trust.adopted?.release_sha256).toBe(GENESIS.release_sha256);
  });

  it("with two keepers needs both, then takes effect at once", () => {
    const t = withR1(true);
    const p = belowFloor(t);
    let s = t.F.run(t.L);
    expect(decisionOf(s, p)).toMatchObject({ need: 2, status: "pending" });
    t.L.put("approve", K2, Ledger.ref(p), { key: t.b as NonNullable<typeof t.b> });
    s = t.F.run(t.L);
    expect(decisionOf(s, p)).toMatchObject({ solo: false, lock_s: 0, status: "applied" });
    s = t.F.run(t.L, t.L.now(DAY + 10 * MIN));
    expect(decisionOf(s, p)?.status).toBe("applied");
    expect(s.trust.adopted?.release_sha256).toBe(GENESIS.release_sha256);
  });

  it("that also widens waits the widening row even with two keepers", () => {
    const t = withR1(true);
    const p = belowFloor(
      t,
      { capability_delta: ["+ write s3:PutObject other"] },
      {
        capabilities: [...CAPS, "write s3:PutObject other"].sort(),
      },
    );
    t.L.put("approve", K2, Ledger.ref(p), { key: t.b as NonNullable<typeof t.b> });
    const s = t.F.run(t.L);
    expect(decisionOf(s, p)).toMatchObject({ lock_s: 3_600, status: "locked" });
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["capability_added"]);
  });

  it("is a kind of rollback: below_floor without rollback, or a below-floor body that is not older, is refused", () => {
    const full = body(GENESIS.release_sha256, h("7"), { rollback: false, below_floor: true });
    expect(readAdoptBody(full)).toBeNull();
    const t = withR1(false);
    const forward = t.L.put(
      "release.adopt",
      K1,
      body(R2, t.F.put(derived(R2)), {
        version: "1.0.2",
        seq: 3,
        from: { version: "1.0.1", seq: 2, release_sha256: R1 },
        rollback: true,
        below_floor: true,
      }),
      { key: t.a, refused: true },
    );
    expect(reasonOf(t.F.run(t.L), forward)).toBe("wrong_class");
  });
});

describe("the active and effective lanes", () => {
  it("genesis's release is effective at position 0", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s = fold(L.input(), L.now());
    expect(s.install_records.adoptions).toEqual([
      expect.objectContaining({
        seq: 0,
        release_sha256: GENESIS.release_sha256,
        version: "1.0.0",
        release_seq: 1,
        lane: "effective",
        rollback: false,
        below_floor: false,
      }),
    ]);
  });

  // A lock is applied five minutes after it ends, and an adoption without one at once.
  it.each([
    [-1, "return"],
    [0, "return"],
    [1, "return"],
    [4, "return"],
    [5, "repair"],
  ] as const)(
    "lists the adoption applied last at the end when one without a lock comes %i minutes after a lock ends",
    (offset, last) => {
      const t = withR1(true);
      const b = t.b as NonNullable<typeof t.b>;
      // The form without the release's own facts waits an hour with two keepers.
      const { release_sha256, kernel_sha256 } = GENESIS;
      const fields = { version: "1.0.0", release_sha256, kernel_sha256, trust: HASHES };
      const back = t.L.put("release.adopt", K1, fields, { key: t.a });
      const from = { version: "1.0.1", seq: 2, release_sha256: R1 };
      const repair = t.L.put("release.adopt", K1, body(R1, t.F.put(derived(R1)), { from }), { key: t.a });
      const approved = t.L.put("approve", K2, Ledger.ref(back), { key: b });
      const lockEnds = approved.lm + HOUR;
      t.L.put("approve", K2, Ledger.ref(repair), { key: b, lm: lockEnds + offset * MIN });
      const hashes = (s: FoldState) => s.install_records.adoptions.map((a) => a.body_sha256);
      const earlier = [null, t.first.body_sha256];
      if (offset < 5) {
        // The return is still active, and the active lane follows the effective one.
        const s = t.F.run(t.L);
        expect(s.trust.adopted?.release_sha256).toBe(R1);
        expect(hashes(s)).toEqual([...earlier, repair.body_sha256, back.body_sha256]);
        expect(laneOf(s, back)).toMatchObject({ lane: "active" });
      }
      t.L.wait(DAY);
      const s = t.F.run(t.L);
      expect(s.refused).toEqual([]);
      expect(decisionOf(s, back)).toMatchObject({ lock_s: 3_600, effective_at: lockEnds });
      expect(decisionOf(s, repair)).toMatchObject({ lock_s: 0, effective_at: lockEnds + offset * MIN });
      const order = last === "return" ? [repair, back] : [back, repair];
      expect(hashes(s)).toEqual([...earlier, ...order.map((p) => p.body_sha256)]);
      expect(s.install_records.adoptions.at(-1)?.release_sha256).toBe(s.trust.adopted?.release_sha256);
    },
  );

  it("an adoption is active while its lock runs and effective after; unsigned or vetoed is in neither", () => {
    const t = twoKeepers();
    const F = new Folder();
    // A widening adoption waits the pair's 1-hour lock, so the active lane is observable with two keepers.
    const widened = derived(R1, { capabilities: [...CAPS, "write s3:PutObject other"].sort() });
    const p = t.L.put(
      "release.adopt",
      K1,
      body(R1, F.put(widened), { capability_delta: ["+ write s3:PutObject other"] }),
      { key: t.a },
    );
    let s = F.run(t.L);
    expect(laneOf(s, p)).toBeUndefined();
    t.L.put("approve", K2, Ledger.ref(p), { key: t.b });
    s = F.run(t.L);
    expect(laneOf(s, p)).toMatchObject({ lane: "active", release_sha256: R1, release_seq: 2, effective_at: null });
    expect(laneOf(s, p)?.active_ms).toEqual(expect.any(Number));
    // The ledger's adopted release is still genesis's while the lock runs.
    expect(s.trust.adopted?.release_sha256).toBe(GENESIS.release_sha256);
    t.L.wait(3 * DAY + 10 * MIN);
    s = F.run(t.L);
    expect(laneOf(s, p)).toMatchObject({ lane: "effective", effective_at: expect.any(Number) });
    expect(s.install_records.adoptions.map((a) => a.lane)).toEqual(["effective", "effective"]);

    // A second widening step keeps an observable active lane under the pair's 1-hour lock.
    const vCaps = [...CAPS, "write s3:PutObject elsewhere", "write s3:PutObject other"].sort();
    const v = t.L.put(
      "release.adopt",
      K1,
      body(R2, F.put(derived(R2, { capabilities: vCaps })), {
        version: "1.0.2",
        seq: 3,
        from: { version: "1.0.1", seq: 2, release_sha256: R1 },
        capability_delta: ["+ write s3:PutObject elsewhere"],
      }),
      { key: t.a },
    );
    // Unsigned: in neither lane.
    expect(laneOf(F.run(t.L), v)).toBeUndefined();
    t.L.put("approve", K2, Ledger.ref(v), { key: t.b });
    expect(laneOf(F.run(t.L), v)?.lane).toBe("active");
    t.L.put("veto", K2, { ...Ledger.ref(v), reason: "Not now" }, { key: t.b, link: "anchor" });
    expect(laneOf(F.run(t.L), v)).toBeUndefined();
  });

  it("names a below-floor rollback as such", () => {
    const t = withR1(false);
    const p = belowFloor(t);
    expect(laneOf(t.F.run(t.L), p)).toMatchObject({
      lane: "active",
      rollback: true,
      below_floor: true,
      release_seq: 1,
    });
  });
});
