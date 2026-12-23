import { describe, expect, it } from "vitest";
import { DAY, HOUR, hex, iso, keeperId, Ledger, MIN, newKey, type Placed } from "../../../testing/authority-ledger.js";
import { KIND_CLASSES } from "../body.js";
import { classRule, FLOORS, lockRow } from "../classes.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../fold.js";
import type { Json } from "../strictjson.js";
import { lockRowFor } from "./index.js";
import { decommissionStatus, decommissionWindow, readInstallDecommission } from "./install-decommission.js";

// `install.decommission`: root at `min(2, K)` keepers, at once with two keepers and a 1-hour solo lock with one. It
// is in force from the later of `not_before` and taking effect, for at most 72 hours, and never after `expires`.

const K1 = keeperId(1);
const K2 = keeperId(2);
const RELEASE = "a".repeat(64);
const S = 1000;

const run = (L: Ledger, now = L.now()): FoldState => {
  const s = fold(L.input(), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
};
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const viewOf = (s: FoldState, p: Placed) =>
  s.install_records.decommissions.find((d) => d.body_sha256 === p.body_sha256);

function fields(notBefore: number, expires: number, over: Record<string, Json> = {}): Record<string, Json> {
  return { release_sha256: RELEASE, reason: "retire", not_before: iso(notBefore), expires: iso(expires), ...over };
}

function solo() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return { L, a };
}

/** Genesis with `K1`, then `K2` invited, accepted and confirmed, each past its lock. */
function twoKeepers() {
  const { L, a } = solo();
  const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
  const inv = L.put("keeper.invite", K1, { person, expires: iso(L.t + 6 * DAY) }, { key: a });
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(b.spki, "base64url"))] }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  return { L, a, b };
}

describe("the kind", () => {
  it("is root at min(2, K), waiting its own row: at once with two, 1 hour alone", () => {
    expect(KIND_CLASSES["install.decommission"]).toEqual(["root"]);
    expect(classRule("root").floor).toBe("pair");
    expect(lockRowFor("install.decommission", "root")).toBe("install.decommission");
    expect(lockRowFor("install.decommission", "root", { long: true })).toBe("install.decommission");
    expect(lockRow("install.decommission")).toMatchObject({ lock_s: 0, solo_lock_s: 3_600 });
    expect(FLOORS.install.decommission_effect_max_s).toBe(259_200);
  });

  it("reads exactly its fields; expires must be after not_before", () => {
    const t = Date.UTC(2026, 9, 20, 9);
    const good = fields(t, t + DAY);
    expect(readInstallDecommission(good)).toMatchObject({ release_sha256: RELEASE, reason: "retire" });
    for (const reason of ["replace", "retire", "compromised"]) {
      expect(readInstallDecommission({ ...good, reason })).not.toBeNull();
    }
    expect(readInstallDecommission({ ...good, reason: "bored" })).toBeNull();
    expect(readInstallDecommission(fields(t, t))).toBeNull();
    expect(readInstallDecommission(fields(t, t - S))).toBeNull();
    expect(readInstallDecommission({ ...good, extra: 1 })).toBeNull();
    expect(readInstallDecommission({ ...good, not_before: "2026-10-20" })).toBeNull();
    expect(readInstallDecommission({ ...good, release_sha256: "A".repeat(64) })).toBeNull();
  });

  it("is in force from the later of not_before and effect, for at most 72 hours, and never after expires", () => {
    const d = readInstallDecommission(fields(10 * DAY, 30 * DAY));
    if (d === null) throw new Error("unreadable");
    expect(decommissionWindow(d, DAY, 259_200)).toEqual({ from_ms: 10 * DAY, until_ms: 13 * DAY });
    expect(decommissionWindow(d, 20 * DAY, 259_200)).toEqual({ from_ms: 20 * DAY, until_ms: 23 * DAY });
    expect(decommissionWindow(d, 29 * DAY, 259_200)).toEqual({ from_ms: 29 * DAY, until_ms: 30 * DAY });
    // Took effect after expires: an empty window, never in force.
    const late = decommissionWindow(d, 31 * DAY, 259_200);
    expect(decommissionStatus(late, { early: 31 * DAY, late: 31 * DAY })).toBe("ended");
    const w = { from_ms: 10 * DAY, until_ms: 13 * DAY };
    expect(decommissionStatus(null, { early: 0, late: 0 })).toBe("waiting");
    expect(decommissionStatus(w, { early: 10 * DAY - 1, late: 10 * DAY + 1 })).toBe("scheduled");
    expect(decommissionStatus(w, { early: 10 * DAY, late: 10 * DAY })).toBe("in_force");
    // Clock doubt ends it early: the late reading has reached the end.
    expect(decommissionStatus(w, { early: 13 * DAY - 1, late: 13 * DAY })).toBe("ended");
  });
});

describe("in the fold", () => {
  it("one keeper: a 1-hour solo lock, then in force for its window, then ended", () => {
    const { L, a } = solo();
    const nb = L.t + 4 * DAY;
    const p = L.put("install.decommission", K1, fields(nb, nb + 2 * DAY), { key: a });
    let s = run(L);
    expect(decisionOf(s, p)).toMatchObject({ cls: "root", solo: true, lock_s: 3_600, status: "locked" });
    expect(viewOf(s, p)).toMatchObject({ status: "waiting", release_sha256: RELEASE, reason: "retire", from_ms: null });
    // A solo act before the hour is up is still waiting, never in force.
    s = run(L, L.now(HOUR - MIN));
    expect(decisionOf(s, p)?.status).toBe("locked");
    expect(viewOf(s, p)?.status).toBe("waiting");
    s = run(L, L.now(HOUR + 10 * MIN));
    expect(decisionOf(s, p)?.status).toBe("applied");
    expect(viewOf(s, p)).toMatchObject({ status: "scheduled", from_ms: nb, until_ms: nb + 2 * DAY });
    s = run(L, L.now(nb - L.t + HOUR));
    expect(viewOf(s, p)?.status).toBe("in_force");
    s = run(L, L.now(nb - L.t + 2 * DAY));
    expect(viewOf(s, p)?.status).toBe("ended");
  });

  it("is not in force after expires, whatever not_before said", () => {
    const { L, a } = solo();
    // It takes effect after an hour, but expires after two days.
    const p = L.put("install.decommission", K1, fields(L.t, L.t + 2 * DAY), { key: a });
    const s = run(L, L.now(3 * DAY + 10 * MIN));
    expect(decisionOf(s, p)?.status).toBe("applied");
    expect(viewOf(s, p)?.status).toBe("ended");
  });

  it("two keepers: the second signs, and it takes effect at once", () => {
    const { L, a, b } = twoKeepers();
    const p = L.put("install.decommission", K1, fields(L.t, L.t + 10 * DAY), { key: a });
    let s = run(L);
    expect(decisionOf(s, p)).toMatchObject({ need: 2, status: "pending" });
    L.wait(4 * DAY);
    expect(decisionOf(run(L), p)?.status).toBe("pending");
    expect(viewOf(run(L), p)?.status).toBe("waiting");
    L.put("approve", K2, Ledger.ref(p), { key: b });
    s = run(L);
    expect(decisionOf(s, p)).toMatchObject({ solo: false, lock_s: 0, status: "applied" });
    s = run(L, L.now(DAY + 10 * MIN));
    const effective = decisionOf(s, p)?.effective_at as number;
    expect(decisionOf(s, p)?.status).toBe("applied");
    // In force from taking effect, for 72 hours: earlier than its expires.
    expect(viewOf(s, p)).toMatchObject({ status: "in_force", from_ms: effective, until_ms: effective + 3 * DAY });
  });

  it("a veto stops it, and it is no longer listed", () => {
    const { L, a, b } = twoKeepers();
    const p = L.put("install.decommission", K1, fields(L.t, L.t + 5 * DAY), { key: a });
    L.put("veto", K2, { ...Ledger.ref(p), reason: "Not now" }, { key: b, link: "anchor" });
    const s = run(L);
    expect(decisionOf(s, p)?.status).toBe("vetoed");
    expect(viewOf(s, p)).toBeUndefined();
  });

  it("refuses a release the ledger never adopted, and a malformed body", () => {
    const { L, a } = solo();
    const other = L.put("install.decommission", K1, fields(L.t, L.t + DAY, { release_sha256: "9".repeat(64) }), {
      key: a,
      refused: true,
    });
    const bad = L.put("install.decommission", K1, fields(L.t, L.t), { key: a, refused: true });
    const s = run(L);
    expect(reasonOf(s, other)).toBe("release_not_adopted");
    expect(reasonOf(s, bad)).toBe("bad_body");
  });
});
