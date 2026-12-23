import { dayInWords } from "../defend/words.js";

export { dayInWords } from "../defend/words.js";

// The license line every report carries when the license is not `valid` ("Where the state is shown"): one line of fixed
// words, dates in words, in the digest, the e-mail and the webhook. The licensee and the estate are never in a status,
// so they cannot be in a line.

import type { Now } from "../authority/kernel/clock.js";
import { PRODUCT_LICENSE_FAILURES, WDL1_FAILURES } from "../authority/kernel/license.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";

const DAY_MS = 86_400_000;
// Short names for the report line, where 80 characters is the whole line.
const REPORT_PLAN_NAMES: Readonly<Record<string, string>> = Object.freeze(
  Object.assign(Object.create(null) as Record<string, string>, {
    watch: "Watch",
    community: "Watch",
    "defend-early": "Defend early access",
    defend: "Defend",
  }),
);

/** The plan in closed words: the table's name for a known id, else Defend or Watch by the features the kernel read. */
export function reportPlanName(status: LicenseStatus): string {
  const id = status.license?.plan;
  if (id !== undefined && Object.hasOwn(REPORT_PLAN_NAMES, id)) return REPORT_PLAN_NAMES[id] as string;
  return (status.features ?? []).includes("defend") ? "Defend" : "Watch";
}

const REASONS: ReadonlySet<string> = new Set<string>([...WDL1_FAILURES, ...PRODUCT_LICENSE_FAILURES]);

/** Whole days left at `now.early`, at least 1 while the license has not expired. */
export function daysLeft(status: LicenseStatus, now: Now): number | null {
  const expires = Date.parse(status.license?.expires_at ?? "");
  if (!Number.isFinite(expires)) return null;
  return Math.max(1, Math.ceil((expires - now.early) / DAY_MS));
}

const WATCHING = "watching only; changes need a license.";

/** The one report line for a license state, or null when there is nothing to say (`valid`). */
export function licenseReportLine(status: LicenseStatus, now: Now): string | null {
  const expires = Date.parse(status.license?.expires_at ?? "");
  switch (status.state) {
    case "valid":
      return null;
    case "expiring": {
      const days = daysLeft(status, now) ?? 1;
      return `License: ${reportPlanName(status)} expires in ${days} ${days === 1 ? "day" : "days"}, on ${dayInWords(expires)}.`;
    }
    case "expired":
      return `License expired on ${dayInWords(expires)}: ${WATCHING}`;
    case "unlicensed":
      return `No license installed: ${WATCHING}`;
    case "invalid": {
      const reason = status.reason !== undefined && REASONS.has(status.reason) ? status.reason : "malformed";
      return `License not valid (${reason}): ${WATCHING}`;
    }
  }
}

/** The lines a notification carries for this state: none when valid or not known, else exactly one. */
export function licenseLines(status: LicenseStatus | null | undefined, now: Now | null | undefined): string[] {
  if (status === null || status === undefined || now === null || now === undefined) return [];
  const line = licenseReportLine(status, now);
  return line === null ? [] : [line];
}
