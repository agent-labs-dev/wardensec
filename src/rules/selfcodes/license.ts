import type { DeclaredSelfCodeSpec } from "./index.js";

// The license area: the license state and what each state allows.
export const LICENSE_CODES = {
  // The installed license did not verify (any WDL1 failure but expiry), names another account, or this release's own
  // key list cannot be used.
  LICENSE_INVALID: {
    band: ["high", "high"],
    degrades: true,
    title: "The installed license is not valid: changes and Defend are off, the watch goes on",
    runbook: "R-01",
    channel: "page",
  },
  // The license shown is near its expiry (warnDays).
  LICENSE_EXPIRING: {
    band: ["low", "low"],
    degrades: false,
    title: "The license expires soon; renew it to keep changes on",
    runbook: "R-01",
    channel: "notice",
  },
  // This release's license key horizon is 90 days away or less: a license issued after it cannot be verified by this
  // release, so renewing needs an upgrade first.
  LICENSE_KEYS_HORIZON: {
    band: ["low", "low"],
    degrades: false,
    title: "This release can verify new licenses for 90 days or less; upgrade before renewing",
    runbook: "R-01",
    channel: "notice",
  },
} as const satisfies Record<string, DeclaredSelfCodeSpec>;
