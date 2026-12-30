// What the Vulnerabilities page draws.

import type { FileKind, RejectCheck } from "../../advisories/format.js";
import type { FetchError } from "../../advisories/stale.js";
import type { EnableOptionId } from "../../footprint/list-prices.js";
import type { AdvisoriesFetchMode } from "../../model/config.js";
import type { NewTodayRow } from "../../vulns/newtoday.js";
import type { Band, Severity } from "../../vulns/rank.js";
import type { VulnReceipt } from "../../vulns/receipts.js";
import type { UnitKind } from "../../vulns/units.js";

export const WHY_EXPOSURE_REASONS = ["graph_incomplete", "network_unread", "targets_unread"] as const;
export type WhyExposureReason = (typeof WHY_EXPOSURE_REASONS)[number];

/** One plain-words reason a unit is where it is. At most three are drawn, in this order of kind. */
export type WhyFact =
  | { readonly kind: "kev"; readonly since: string }
  | { readonly kind: "wild" }
  | { readonly kind: "here" }
  | { readonly kind: "public_exploit" }
  | { readonly kind: "malicious_artefact" }
  | { readonly kind: "internet"; readonly via: string; readonly version_unread?: true }
  | { readonly kind: "admin_steps"; readonly steps: number }
  | { readonly kind: "exposure_unknown"; readonly reason: WhyExposureReason };

export const WHY_ORDER: readonly WhyFact["kind"][] = [
  "here",
  "kev",
  "wild",
  "malicious_artefact",
  "public_exploit",
  "internet",
  "admin_steps",
  "exposure_unknown",
];

/** The fix: the lowest version no other advisory affects, how many sources name it, and how old the release is. */
export interface FixView {
  readonly to_version: string | null;
  readonly single_source: string | null;
  /** Hours since the registry published the fix; null when the registry gave no time ("fix age unknown"). */
  readonly age_hours: number | null;
}

export interface UnitMatchView {
  /** The advisory's id (grammar-checked). */
  readonly advisory: string;
  readonly handle: string;
  /** The resource, as the estate wrote it. */
  readonly name?: string;
  readonly confidence: "confirmed" | "likely" | "unconfirmed" | "name_only";
  /** Null below the finding line, absent when the scan could not establish the link. */
  readonly finding?: string | null;
  /** Matched by a check between full scans, which file the findings: the next full scan gives it one. */
  readonly finding_next_scan?: true;
  readonly group?: string;
}

export interface VulnUnitView {
  /** A short stable id for anchors and links: eight hex digits of the unit key's hash. */
  readonly id: string;
  readonly band: Band;
  readonly severity: Severity;
  readonly kind: UnitKind;
  /** The handle of the thing to change, as an untrusted string. */
  readonly subject: string;
  readonly running: number;
  readonly fixes: number;
  readonly exploited: number;
  readonly why: readonly WhyFact[];
  readonly fix: FixView;
  /** What the change closes: advisories, and resources that run it. */
  readonly closes: { readonly advisories: number; readonly resources: number };
  /** The code-rendered sentence about signs of use, or null where none was asked. */
  readonly signs_of_use: string | null;
  readonly matches: readonly UnitMatchView[];
}

export const LONG_TAIL_EXPLOITED = ["here", "wild", "public", "none"] as const;
export const LONG_TAIL_KINDS = [
  "instance",
  "image",
  "function",
  "container",
  "database",
  "cluster",
  "package",
  "other",
] as const;
export type LongTailKind = (typeof LONG_TAIL_KINDS)[number];

export interface LongTailRow {
  readonly group?: string;
  readonly band: Band;
  readonly advisory: string;
  readonly source: string;
  /** The account's handle or alias; never the number. */
  readonly account: string;
  /** Short account id with the handle, only for the console. */
  readonly account_label?: string;
  readonly region: string;
  readonly kind: LongTailKind;
  /** `res-07`: Warden's own handle. */
  readonly handle: string;
  /** The string the estate wrote. Drawn fenced; in a download only on `raw=1`. */
  readonly name: string;
  readonly exploited: (typeof LONG_TAIL_EXPLOITED)[number];
  readonly internet: boolean;
  readonly confidence: UnitMatchView["confidence"];
  readonly fix_available: boolean;
}

export interface AcceptedRow {
  readonly source: "exception" | "scanner";
  /** The exception's ledger position (`exception` only). */
  readonly seq: number | null;
  readonly reason: string;
  readonly handle: string;
  readonly advisory: string | null;
  readonly signer: string | null;
  readonly ends_ms: number | null;
}

export type EnableOption = EnableOptionId;

/** One thing a keeper could turn on in AWS: where, what it would cover, and how many of those are running. */
export interface EnableRow {
  readonly option: EnableOption;
  /** The account's handle or alias; empty for an install-wide option (the fetch mode, the software list export). */
  readonly account: string;
  /** The region; empty for an install-wide option. */
  readonly region: string;
  /** How many resources it would cover (instances, images, functions); 0 where the option counts none. */
  readonly covers: number;
  /** How many of them are running now; null where that is not known. */
  readonly running: number | null;
}

export interface EcosystemRow {
  /** A purl ecosystem or `os` for the operating system's own packages. */
  readonly ecosystem: string;
  /** The source that can answer for it, as a receipt source word. */
  readonly source: string;
  readonly read: number;
  readonly total: number;
  /** Whether that source can answer "not affected" for it (authoritative), or only say "scanner reports none". */
  readonly authoritative: boolean;
}

export interface VulnPageModel {
  readonly observed_at?: string;
  readonly at_ms: number;
  /** Advisory knowledge: the list's issue time (null: none), whether it is too old, and its expiry once passed. */
  readonly knowledge: {
    readonly as_of_ms: number | null;
    readonly stale: boolean;
    readonly expired_since_ms?: number | null;
  };
  /** "Software read for n of m running things". */
  readonly read: { readonly n: number; readonly m: number };
  readonly units: readonly VulnUnitView[];
  readonly new_today: readonly NewTodayRow[];
  readonly long_tail: readonly LongTailRow[];
  readonly source_reads?: VulnSourceReads;
  readonly exceptions_unread?: boolean;
  readonly accepted: readonly AcceptedRow[];
  readonly runs: readonly EcosystemRow[];
  /** What is not on that would add reads, one row per account, region and option. */
  readonly enable: readonly EnableRow[];
}

/** The advisory fetch function's status as the console reads it (Settings › Watching › Advisory knowledge). */
export interface AdvisoryStatus {
  /** When the function last fetched and kept a head, out of date or not; null when none has. */
  readonly last_fetch_ms: number | null;
  readonly source: "wardensec_ai" | null;
  /** When the delegation the feed's signatures rest on ends, or null when none is recorded. */
  readonly delegation_until_ms: number | null;
  /**
   * Since when every fetch has failed, and why the newest one did, or null while the last fetch succeeded: a function
   * that has never fetched is told apart from one that tries and fails. Absent where nothing reads the status.
   */
  readonly failing_since_ms?: number | null;
  readonly last_error?: FetchError | null;
  readonly last_attempt_ms?: number | null;
  readonly head_issued_ms?: number | null;
  readonly head_expired_since_ms?: number | null;
  readonly mode?: AdvisoriesFetchMode;
  /** While fetches are refused: what refused the feed's files, and since when. */
  readonly rejected?: { readonly kind: FileKind; readonly check: RejectCheck; readonly since_ms: number } | null;
}

// Why the newest full scan matched nothing, a state of that scan and not a failed read (words/vuln-state.ts says each).
export const VULN_UNMATCHED_REASONS = [
  "matching_now",
  "before_first_signature",
  "release_unverified",
  "feed_not_fetched",
  "feed_rejected",
  "feed_unread",
  "not_matched",
] as const;
export type VulnUnmatchedReason = (typeof VULN_UNMATCHED_REASONS)[number];

export const VULN_UNREAD_PARTS = ["scan_record", "results"] as const;
export type VulnUnreadPart = (typeof VULN_UNREAD_PARTS)[number];

export interface VulnSourceReads {
  readonly at: string;
  readonly receipts: readonly VulnReceipt[];
}

/** The newest full scan's vulnerability match as one state; `unread.since_ms` is the first failure since a good read. */
export type VulnReadState =
  | { readonly kind: "model"; readonly model: VulnPageModel; readonly fetch?: AdvisoryStatus | null }
  | { readonly kind: "first_run" }
  | {
      readonly kind: "unmatched";
      readonly reason: VulnUnmatchedReason;
      readonly scan_ms: number | null;
      /** When the next full scan starts, or null when none is due or the schedule could not be read. */
      readonly next_scan_ms: number | null;
      readonly source_reads?: VulnSourceReads;
      readonly fetch?: AdvisoryStatus | null;
    }
  | { readonly kind: "unread"; readonly part: VulnUnreadPart; readonly since_ms: number };
