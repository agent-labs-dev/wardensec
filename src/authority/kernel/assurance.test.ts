import { describe, expect, it } from "vitest";
import { DAY, type Key, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { type AssuranceKeeper, censusAtFloor, effectiveFloor, enrolMin, floorRowFor, meetable } from "./assurance.js";
import { FLOORS, lockRow, unlockedCapMin } from "./classes.js";
import { type FoldState, fold } from "./fold.js";
import { evaluateChange, POLICY_DEFAULTS, type PolicyContext, policyLicenseNeed, valueSha256 } from "./policykeys.js";
import { census, countQuorum, type KeeperView } from "./quorum.js";
import type { Json } from "./strictjson.js";
import type { KeyClass } from "./webauthn.js";

// Assurance rows, effective floors, `enrol_min`, the meetable rule, the census that counts frozen keepers at the class
// floor, and restraint never floored.

const K1 = keeperId(1);
const K2 = keeperId(2);

const keeper = (live: KeyClass[], frozen: KeyClass[] = [], confirmed = true): AssuranceKeeper => ({
  confirmed,
  live,
  frozen,
});
const ctx = (keepers: AssuranceKeeper[], floor_authority: KeyClass = "synced"): PolicyContext => ({
  assurance: { keepers, floor_authority },
});

function classOf(change: Record<string, unknown>, c: PolicyContext = {}, before?: Json): string {
  const b = before ?? (POLICY_DEFAULTS[change.key as string] as Json);
  const v = evaluateChange(change, b, c);
  return v.ok ? (v.long ? `${v.class}+long` : v.class) : `refused:${v.reason}`;
}

describe("which floor binds a decision", () => {
  it("never floors restraint, withdraw, countermand, license.install or a regenesis veto", () => {
    expect(floorRowFor("policy.change", "restraint")).toBeNull();
    expect(floorRowFor("credential.freeze", "restraint")).toBeNull();
    expect(floorRowFor("withdraw", "restraint")).toBeNull();
    expect(floorRowFor("countermand", "countermand")).toBeNull();
    expect(floorRowFor("license.install", "loud")).toBeNull();
    expect(floorRowFor("veto", "restraint")).toBeNull();
    expect(floorRowFor("keeper.accept", "special")).toBeNull();
  });

  it("binds authority records and stand-downs to the authority row, Defend's to the defend row", () => {
    for (const c of ["loud", "quiet.narrow", "quiet", "access", "root"] as const) {
      expect(floorRowFor("policy.change", c)).toBe("authority");
    }
    expect(floorRowFor("veto", "standdown")).toBe("authority");
    expect(floorRowFor("credential.freeze", "standdown")).toBe("authority");
    expect(floorRowFor("defend.order", "defend")).toBe("defend");
    expect(floorRowFor("defend.pause", "standdown")).toBe("defend");
    expect(floorRowFor("defend.order_end", "standdown")).toBe("defend");
  });

  it("takes the maximum of the row and key_floor.authority", () => {
    const read = (vals: Record<string, Json>) => (k: string) => vals[k] ?? (POLICY_DEFAULTS[k] as Json);
    expect(effectiveFloor(null, read({ "assurance.key_floor.authority": "attested_hardware" }))).toBe("synced");
    expect(effectiveFloor("defend", read({ "assurance.key_floor.authority": "device_bound" }))).toBe("device_bound");
    expect(
      effectiveFloor(
        "defend",
        read({ "assurance.key_floor.authority": "device_bound", "assurance.key_floor.defend": "attested_hardware" }),
      ),
    ).toBe("attested_hardware");
    expect(effectiveFloor("authority", read({}))).toBe("synced");
    expect(enrolMin(read({ "assurance.enrol_min": "device_bound" }))).toBe("device_bound");
    expect(enrolMin(read({}))).toBe("synced");
  });
});

describe("assurance rows: stricter is restraint, looser is root.long", () => {
  const two = ctx([keeper(["attested_hardware"]), keeper(["attested_hardware"])]);
  it.each([
    [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }, "restraint"],
    [{ key: "assurance.key_floor.defend", op: "set", value: "attested_hardware" }, "restraint"],
    [{ key: "assurance.key_floor.defend_critical", op: "set", value: "device_bound" }, "restraint"],
    [{ key: "assurance.enrol_min", op: "set", value: "attested_hardware" }, "restraint"],
    [{ key: "assurance.second_path_classes", op: "add", value: "root" }, "restraint"],
    [{ key: "assurance.second_path_classes", op: "remove", value: "defend_critical" }, "root+long"],
    [{ key: "assurance.solo_locks", op: "set", subject: "quiet", value: 86_400 }, "refused:row_out_of_bounds"],
    [{ key: "assurance.solo_locks", op: "set", subject: "quiet", value: 3_600 }, "restraint"],
    [{ key: "assurance.solo_locks", op: "set", subject: "quiet", value: 3_599 }, "root+long"],
    [{ key: "assurance.solo_locks", op: "set", subject: "quiet", value: 86_401 }, "refused:row_out_of_bounds"],
    [{ key: "assurance.solo_locks", op: "set", subject: "none", value: 60 }, "refused:bad_subject"],
    [{ key: "assurance.solo_locks", op: "set", subject: "access.viewer", value: 1_800 }, "restraint"],
    [{ key: "assurance.solo_locks", op: "set", subject: "access.viewer", value: 899 }, "refused:row_out_of_bounds"],
    [{ key: "assurance.unlocked_caps", op: "set", subject: "quiet_narrow", value: 3 }, "restraint"],
    [{ key: "assurance.unlocked_caps", op: "set", subject: "quiet_narrow", value: 2 }, "refused:row_out_of_bounds"],
    [{ key: "assurance.unlocked_caps", op: "set", subject: "quiet_narrow", value: 30 }, "root+long"],
    [{ key: "assurance.unlocked_caps", op: "set", subject: "quiet_narrow", value: 31 }, "refused:row_out_of_bounds"],
    [{ key: "assurance.critical_hold", op: "set", value: 2_700 }, "restraint"],
    [{ key: "assurance.critical_hold", op: "set", value: 300 }, "root+long"],
    [{ key: "assurance.critical_hold", op: "set", value: 299 }, "refused:bad_value"],
  ])("%j is %s", (change, want) => {
    expect(classOf(change, two)).toBe(want);
  });

  it.each([
    [{ key: "assurance.key_floor.authority", op: "set", value: "synced" }, "device_bound"],
    [{ key: "assurance.enrol_min", op: "set", value: "device_bound" }, "attested_hardware"],
    [{ key: "assurance.unlocked_caps", op: "unset", subject: "authority" }, { authority: 5 }],
    [{ key: "assurance.solo_locks", op: "unset", subject: "quiet" }, { quiet: 86_400 }],
    [{ key: "assurance.solo_locks", op: "set", subject: "access.viewer", value: 900 }, { access: 7_200 }],
  ] as const)("%j from %j is root.long", (change, before) => {
    expect(classOf(change, two, before as Json)).toBe("root+long");
  });

  it("defaults admit every passkey", () => {
    expect(POLICY_DEFAULTS["assurance.key_floor.authority"]).toBe("synced");
    expect(POLICY_DEFAULTS["assurance.enrol_min"]).toBe("synced");
    expect(POLICY_DEFAULTS["assurance.second_path"]).toBe("mail");
    expect(POLICY_DEFAULTS["assurance.second_path_classes"]).toEqual(["defend_critical"]);
    expect(POLICY_DEFAULTS["assurance.critical_hold"]).toBe(FLOORS.assurance.critical_hold.default_s);
  });

  it("needs no licence to make anything stricter", () => {
    const v = evaluateChange(
      { key: "assurance.enrol_min", op: "set", value: "device_bound" },
      "synced",
      ctx([keeper(["synced"])]),
    );
    expect(v.ok && policyLicenseNeed(v.row, v.class)).toBe("none");
  });

  it("bounds solo locks and caps by floors.json", () => {
    expect(lockRow("quiet").min_s).toBe(0);
    expect(unlockedCapMin("quiet_narrow")).toBe(3);
    expect(unlockedCapMin("bridge_renewal")).toBe(1);
  });
});

describe("the meetable rule", () => {
  it("refuses a raise no quorum of keepers holds a key for yet", () => {
    const change = { key: "assurance.key_floor.authority", op: "set", value: "device_bound" };
    expect(classOf(change, ctx([keeper(["device_bound"]), keeper(["synced"])]))).toBe("refused:floor_unmeetable");
    expect(classOf(change, ctx([keeper(["device_bound"]), keeper(["synced", "device_bound"])]))).toBe("restraint");
    expect(classOf(change, ctx([keeper(["device_bound"])]))).toBe("restraint");
    expect(classOf(change, ctx([keeper(["synced"])]))).toBe("refused:floor_unmeetable");
  });

  it("counts a frozen keeper in K_before but needs live keys to meet the raise", () => {
    const change = { key: "assurance.key_floor.authority", op: "set", value: "device_bound" };
    // Freezing the other keeper does not turn a two-keeper estate into one keeper who may raise alone.
    expect(classOf(change, ctx([keeper(["device_bound"]), keeper([], ["device_bound"])]))).toBe(
      "refused:floor_unmeetable",
    );
  });

  it("judges a row against its effective floor, the maximum with key_floor.authority", () => {
    const change = { key: "assurance.key_floor.defend", op: "set", value: "device_bound" };
    // Authority is already device_bound and only one keeper meets it: K_before is 1, so one keeper suffices.
    expect(classOf(change, ctx([keeper(["device_bound"]), keeper(["synced"])], "device_bound"))).toBe("restraint");
  });

  it("refuses a raise when the fold passes no keepers, and a second path the release does not offer", () => {
    expect(classOf({ key: "assurance.key_floor.authority", op: "set", value: "device_bound" })).toBe(
      "refused:floor_unmeetable",
    );
    expect(classOf({ key: "assurance.second_path", op: "set", value: "terminal" }, ctx([keeper(["synced"])]))).toBe(
      "refused:bad_value",
    );
  });

  it("never refuses a lowering", () => {
    expect(meetable([], "attested_hardware", "synced")).toBe(true);
  });
});

describe("the census at a floor", () => {
  const views: KeeperView[] = [
    { keeper_id: K1, state: "confirmed", credentials: [{ credential_id: "a", state: "live", key_class: "synced" }] },
    {
      keeper_id: K2,
      state: "confirmed",
      credentials: [{ credential_id: "b", state: "frozen", key_class: "device_bound" }],
    },
  ];

  it("counts frozen keepers, and only keepers at the floor", () => {
    expect(census(views)).toBe(2);
    expect(census(views, null, "device_bound")).toBe(1);
    expect(census(views, null, "attested_hardware")).toBe(0);
    expect(censusAtFloor([keeper(["synced"]), keeper([], ["device_bound"])], "device_bound")).toBe(1);
    expect(censusAtFloor([keeper(["device_bound"], [], false)], "synced")).toBe(0);
  });

  it("refuses a signature below the floor and counts the quorum at the floor", () => {
    const q = countQuorum({
      kind: "policy.change",
      cls: "access",
      author: K1,
      subject: null,
      signers: [{ keeper_id: K1, credential_id: "a" }],
      keepers: views,
      frozen_may_sign: false,
      floor: "device_bound",
    });
    expect(q.refused).toEqual([{ index: 0, reason: "below_floor" }]);
    expect(q.need).toEqual({ available: true, need: 1, solo: true, census: 1 });
  });
});

// The fold reads the floors and enrol_min from the effective policy at each record's position.

const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

function invite(L: Ledger, by: Key, who: string, refused = false): Placed {
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  return L.put("keeper.invite", by.keeper, { person: person(who), expires }, { key: by, refused });
}

function raise(L: Ledger, by: Key, key: string, before: Json, after: Json, refused = false): Placed {
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: { key, op: "set", value: after },
      effect: { class: "restraint", before_sha256: valueSha256(before), after_sha256: valueSha256(after) },
      reason: "Stricter keys.",
    },
    { key: by, link: "anchor", refused },
  );
}

describe("assurance in the fold", () => {
  it("applies a meetable raise at once, then refuses a signature below the new floor", () => {
    const L = new Ledger();
    const strong = newKey(K1);
    const synced = newKey(K1, true);
    L.genesis([strong, synced]);
    const r = raise(L, strong, "assurance.key_floor.authority", "synced", "device_bound");
    const weak = invite(L, synced, K2, true);
    const ok = invite(L, strong, K2);
    const s = fold(L.input(), L.now());
    expect(decisionOf(s, r)?.status).toBe("applied");
    expect(s.policy["assurance.key_floor.authority"]).toBe("device_bound");
    expect(reasonOf(s, weak)).toBe("below_floor");
    expect(reasonOf(s, ok)).toBeUndefined();
  });

  it("refuses a raise the only keeper's synced key cannot meet", () => {
    const L = new Ledger();
    const a = newKey(K1, true);
    L.genesis([a]);
    const r = raise(L, a, "assurance.key_floor.authority", "synced", "device_bound", true);
    expect(reasonOf(fold(L.input(), L.now()), r)).toBe("floor_unmeetable");
  });

  it("refuses an enrolment below a signed enrol_min", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    raise(L, a, "assurance.enrol_min", "synced", "device_bound");
    const inv = invite(L, a, K2);
    L.wait(DAY + 10 * MIN);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [newKey(K2, true)]);
    const s = fold(L.input(), L.now());
    expect(reasonOf(s, acc)).toBe("below_enrol_min");
  });

  it("does not floor restraint: a synced key still freezes itself under a raised floor", () => {
    const L = new Ledger();
    const strong = newKey(K1);
    const synced = newKey(K1, true);
    L.genesis([strong, synced]);
    raise(L, strong, "assurance.key_floor.authority", "synced", "device_bound");
    const own = L.put(
      "credential.freeze",
      K1,
      { credential_id: synced.credential_id, reason: "lost" },
      { key: synced, link: "anchor" },
    );
    const s = fold(L.input(), L.now());
    expect(reasonOf(s, own)).toBeUndefined();
    expect(decisionOf(s, own)?.cls).toBe("restraint");
  });
});
