import type { AdvisoriesFetchMode } from "../model/config.js";
import type { FileKind, RejectCheck } from "./format.js";

// ADVISORIES_STALE by fetch mode. Matching never waits for the vendor: it always uses the newest verified knowledge and
// states its age.

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

/** The thresholds, by mode: medium after `medium` ms, high after `high` ms (never, for the modes a keeper slowed). */
export const STALE_AFTER: Readonly<Record<AdvisoriesFetchMode, { medium: number; high: number | null }>> = {
  live: { medium: DAY, high: 7 * DAY },
  hourly: { medium: 3 * DAY, high: null },
  daily: { medium: 30 * DAY, high: null },
  on_request: { medium: 30 * DAY, high: null },
};

/** The closed causes a failed fetch reports: which check, never what the hosts sent. */
export const FETCH_ERRORS = [
  "dns",
  "connect",
  "tls",
  "timeout",
  "http_status",
  "too_large",
  "signature",
  "delegation_lapsed",
  "rejected",
  "write",
] as const;
export type FetchError = (typeof FETCH_ERRORS)[number];

export const FEED_SOURCE_NAMES = ["r2"] as const;
export type FeedSourceName = (typeof FEED_SOURCE_NAMES)[number];

/** The head the install holds after a fetch; `expired_since` is its `expires` once passed, else null. */
export interface HeldHead {
  seq: number;
  issued: string;
  expired_since: string | null;
}

/** What the fetch function records after every run (the bucket's `status/fetch`), and the run reads. */
export interface FetchStatus {
  v: 1;
  mode: AdvisoriesFetchMode;
  /** The last run that left the install on a head inside its lifetime, ISO: an expired head is no success. */
  last_success: string | null;
  // When this run ran, and the head it left: absent in a status an older fetch function wrote.
  last_attempt?: string;
  head?: HeldHead | null;
  /** The first failure since the last success, ISO; null while fetches succeed. */
  failing_since: string | null;
  /** The sources the last run could not read, and why, in source order. */
  failed: { source: FeedSourceName; error: FetchError; status?: number }[];
  last_error: FetchError | null;
  /** The refusal standing until a verified fetch settles it; absent with none, or in an older function's status. */
  rejected?: FetchRejection | null;
}

export interface FetchRejection {
  kind: FileKind;
  check: RejectCheck;
  since: string;
}

export interface StaleInput {
  mode: AdvisoriesFetchMode;
  now: number;
  /** When the install first ran (ms); a fresh install counts its thresholds from here. */
  installed_at: number;
  /** The last successful fetch (ms), or null when there has never been one. */
  last_success: number | null;
  /** When the release baseline in use was issued (ms), or null. */
  baseline_issued: number | null;
  /** When the feed head in use expired (ms): past it, the age counts from here, whenever the last fetch ran. */
  head_expired_at?: number | null;
  status: FetchStatus | null;
}

export interface StaleSignal {
  code: "ADVISORIES_STALE";
  severity: "info" | "medium" | "high";
  facts: {
    mode: AdvisoriesFetchMode;
    hours: number;
    failed: string[];
    last_error: FetchError | null;
    since: string | null;
    expired_since: string | null;
  };
}

/** The signal a run raises for its knowledge's age, or null when the knowledge is fresh for its mode. */
export function advisoriesStale(i: StaleInput): StaleSignal | null {
  const t = STALE_AFTER[i.mode];
  // A head past its expiry: the knowledge is out of date from that moment, however recently a fetch found it again.
  const expiredAt = i.head_expired_at ?? null;
  const expired = expiredAt !== null && expiredAt < i.now ? expiredAt : null;
  // Never a successful fetch: the release baseline only, counted from the install.
  const fresh = expired === null && i.last_success === null && i.now - i.installed_at < DAY;
  const fetched = i.last_success ?? i.installed_at;
  const known =
    expired !== null
      ? expired
      : i.mode === "live" || i.baseline_issued === null
        ? fetched
        : Math.max(fetched, i.baseline_issued);
  const age = i.now - known;
  const facts = {
    mode: i.mode,
    hours: Math.max(0, Math.floor(age / HOUR)),
    failed: (i.status?.failed ?? []).map((f) =>
      f.status === undefined ? `${f.source}:${f.error}` : `${f.source}:${f.error}:${f.status}`,
    ),
    last_error: i.status?.last_error ?? null,
    since: i.status?.failing_since ?? null,
    expired_since: expired === null ? null : new Date(expired).toISOString(),
  };
  if (fresh) return { code: "ADVISORIES_STALE", severity: "info", facts };
  if (t.high !== null && age >= t.high) return { code: "ADVISORIES_STALE", severity: "high", facts };
  if (age >= t.medium) return { code: "ADVISORIES_STALE", severity: "medium", facts };
  return null;
}
