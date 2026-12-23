import { describe, expect, it } from "vitest";
import { DAY, iso, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { fold } from "./kernel/fold.js";
import { viewersWaiting } from "./viewers-waiting.js";

// A viewer on their way in is named with the time they read from, or as short of approvals; once the record applies,
// or for anything but a viewer, nobody is waiting.

const K1 = keeperId(1);
const K2 = keeperId(2);
const CAM = "c".repeat(64);

describe("viewersWaiting", () => {
  it("names an approved viewer with when they read, then nobody once the hold ends", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const add = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    const s = fold(L.input(), L.now());
    const view = s.decisions.find((d) => d.body_sha256 === add.body_sha256);
    expect(viewersWaiting(s)).toEqual([
      {
        email_hmac: CAM,
        display: "Cam",
        body_sha256: add.body_sha256,
        status: "locked",
        apply_at: view?.apply_at,
        effective_at: view?.effective_at,
        counted: 1,
        need: 1,
      },
    ]);
    L.wait(DAY + 20 * MIN);
    expect(viewersWaiting(fold(L.input(), L.now()))).toEqual([]);
  });

  it("names a viewer short of approvals with no lock end and no apply time", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    const locked = fold(L.input(), L.now()).decisions;
    // The same record before its approvals: the fold would hold no lock times; a stray one is never read.
    const pending = locked.map((d) => ({ ...d, status: "pending" as const, apply_at: undefined }));
    const [w] = viewersWaiting({ decisions: pending });
    expect(w?.status).toBe("pending");
    expect(w?.apply_at).toBeNull();
    expect(w?.effective_at).toBeNull();
  });

  it("never names an approver invite, nor anyone in a fold with no decisions", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const person = { keeper_id: K2, email_hmac: "d".repeat(64), display: "DE" };
    L.put("keeper.invite", K1, { person, expires: iso(L.t + 6 * DAY) }, { key: a });
    expect(viewersWaiting(fold(L.input(), L.now()))).toEqual([]);
    expect(viewersWaiting({ decisions: [] })).toEqual([]);
  });
});
