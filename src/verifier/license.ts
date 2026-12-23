// The verifier's license gate (principle 8). One closed list of what Defend does, and for each whether the license is
// read:
//
//   act, firing   a new containment, by keepers or a standing order: the license must carry `defend` now.
//   renew         a live containment: the kernel's renewal grace (72 hours after `expires_at`, on the early clock), so
//                 a billing lapse never cuts a containment short.
//   revert, expiry, pause, disable
//                 never read the license. Taking power away and ending a box on schedule work in every state.
//
// The status is passed as a reader, not a value, so "never reads" is a property a test can hold (a spy that must not
// be called), and a fault in loading the license file can never reach the four free operations.

import type { Now } from "../authority/kernel/clock.js";
import {
  type LicenseGate,
  type LicenseStatus,
  licenseAdmits,
  licenseAdmitsRenewal,
} from "../authority/kernel/licstate.js";

export const DEFEND_LICENSE_OPS = Object.freeze([
  "act",
  "firing",
  "renew",
  "revert",
  "expiry",
  "pause",
  "disable",
] as const);
export type DefendLicenseOp = (typeof DEFEND_LICENSE_OPS)[number];
export const LICENSE_FREE_OPS = Object.freeze(["revert", "expiry", "pause", "disable"] as const);

const FREE: LicenseGate = Object.freeze({ ok: true });

export function defendLicenseGate(op: DefendLicenseOp, status: () => LicenseStatus, now: Now): LicenseGate {
  if (!(DEFEND_LICENSE_OPS as readonly string[]).includes(op)) throw new RangeError("not a Defend license operation");
  if ((LICENSE_FREE_OPS as readonly string[]).includes(op)) return FREE;
  if (op === "renew") return licenseAdmitsRenewal(status(), now);
  return licenseAdmits("defend", status());
}

export function standingFireHold(status: LicenseStatus | undefined, ms: number): "unlicensed" | null {
  return status && defendLicenseGate("firing", () => status, { early: ms, late: ms }).ok ? null : "unlicensed";
}
