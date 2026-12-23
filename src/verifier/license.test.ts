import { describe, expect, it, vi } from "vitest";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import { DEFEND_LICENSE_OPS, defendLicenseGate, LICENSE_FREE_OPS } from "./license.js";

// (principle 8). Acts and firings are refused unlicensed; a renewal of a live containment is admitted for 72 hours
// after the license turns expired; reverts, expiry, pause and disable never read the license at all (the status reader
// is a spy that must not be called).

const H = 3_600_000;
const EXPIRES = Date.UTC(2026, 9, 1, 0, 0, 0);
const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const at = (ms: number) => ({ early: ms, late: ms + 2000 });

const summary = {
  license_id: "lic-1",
  kid: "k1",
  plan: "defend",
  hub_account_id: "111122223333",
  issued_at: iso(EXPIRES - 300 * 24 * H),
  not_before: iso(EXPIRES - 300 * 24 * H),
  expires_at: iso(EXPIRES),
};
const VALID: LicenseStatus = { state: "valid", license: summary, features: ["defend"] };
const NO_DEFEND: LicenseStatus = { state: "valid", license: summary, features: [] };
const EXPIRED: LicenseStatus = { state: "expired", license: summary, features: ["defend"] };
const UNLICENSED: LicenseStatus = { state: "unlicensed" };
const INVALID: LicenseStatus = { state: "invalid", reason: "bad_signature" as never };

describe("verifier license gate", () => {
  it("names every operation exactly once, and the four that never read the license", () => {
    expect([...DEFEND_LICENSE_OPS].sort()).toEqual(["act", "disable", "expiry", "firing", "pause", "renew", "revert"]);
    expect([...LICENSE_FREE_OPS].sort()).toEqual(["disable", "expiry", "pause", "revert"]);
  });

  it("admits acts and firings only with a license that carries defend", () => {
    for (const op of ["act", "firing"] as const) {
      expect(defendLicenseGate(op, () => VALID, at(EXPIRES - H)).ok).toBe(true);
      expect(defendLicenseGate(op, () => ({ ...VALID, state: "expiring" }), at(EXPIRES - H)).ok).toBe(true);
      for (const s of [NO_DEFEND, EXPIRED, UNLICENSED, INVALID]) {
        expect(defendLicenseGate(op, () => s, at(EXPIRES + H))).toEqual({ ok: false, reason: "unlicensed" });
      }
    }
  });

  it("admits a renewal within 72 hours of expiry, on the early clock, and never after", () => {
    expect(defendLicenseGate("renew", () => VALID, at(EXPIRES - H)).ok).toBe(true);
    expect(defendLicenseGate("renew", () => EXPIRED, at(EXPIRES + 71 * H)).ok).toBe(true);
    expect(defendLicenseGate("renew", () => EXPIRED, at(EXPIRES + 72 * H)).ok).toBe(false);
    // A late reading past the grace does not end it: the grace is read on the early clock.
    expect(defendLicenseGate("renew", () => EXPIRED, { early: EXPIRES + 71 * H, late: EXPIRES + 80 * H }).ok).toBe(
      true,
    );
    expect(defendLicenseGate("renew", () => ({ ...EXPIRED, features: [] }), at(EXPIRES + H)).ok).toBe(false);
    expect(defendLicenseGate("renew", () => UNLICENSED, at(EXPIRES + H)).ok).toBe(false);
    expect(defendLicenseGate("renew", () => INVALID, at(EXPIRES + H)).ok).toBe(false);
  });

  it("never consults the license for reverts, expiry, pause or disable", () => {
    for (const op of LICENSE_FREE_OPS) {
      const read = vi.fn(() => UNLICENSED);
      expect(defendLicenseGate(op, read, at(EXPIRES + 1000 * H))).toEqual({ ok: true });
      expect(read).not.toHaveBeenCalled();
    }
  });

  it("reads the status once for the operations that need it", () => {
    for (const op of ["act", "firing", "renew"] as const) {
      const read = vi.fn(() => VALID);
      defendLicenseGate(op, read, at(EXPIRES - H));
      expect(read).toHaveBeenCalledTimes(1);
    }
  });

  it("throws on an operation outside the closed list", () => {
    expect(() => defendLicenseGate("drill" as never, () => VALID, at(EXPIRES))).toThrow(RangeError);
  });
});
