import { type ReadCause, readFailures } from "./read-failures.js";
// What the advisory fetch did, in the one telling Settings, Vulnerabilities, Now and Install each print: whether a list
// was accepted, what refused the vendor's feed and since when, and what a scan matches against meanwhile.

import type { FileKind, RejectCheck } from "../../advisories/format.js";
import type { FetchError } from "../../advisories/stale.js";
import type { AdvisoriesFetchMode } from "../../model/config.js";

const KIND: Readonly<Record<FileKind, string>> = {
  head: "the newest list",
  delegation: "the vendor's signing authority",
  manifest: "the list's index",
  shard: "a part of the list",
  catchup: "a part of the list",
  delta: "a part of the list",
  epss: "the exploit scores",
};

const TRUST = "it was not signed as the release requires";
// The feed's delegation (the vendor's signing authority for the list) carries signatures this install does not accept:
// the keys that signed it are not among the release keys this install trusts. That is a fact about whose keys signed it,
// not a fault of the vendor's, and a test or scratch release that trusts other keys meets it on the public feed.
const NOT_TRUSTED = "the list's signing authority is not signed by keys this install trusts";
const DELEGATION_TRUST: ReadonlySet<RejectCheck> = new Set(["delegation_signatures"]);
const SHAPE = "it was not in the form a signed list takes";
const CHAIN = "it does not follow on from the last list this install accepted";
// Before any list was accepted the chain runs from the list this release ships with.
const CHAIN_FIRST = "it does not follow on from the list this release ships with";
const CHAIN_CHECKS: ReadonlySet<RejectCheck> = new Set([
  "seq_not_increasing",
  "seq_jump",
  "chain_broken",
  "snapshot_serial",
  "issued_regressed",
]);
const why = (check: RejectCheck, first: boolean): string =>
  first && CHAIN_CHECKS.has(check) ? CHAIN_FIRST : CHECK[check];

const CHECK: Readonly<Record<RejectCheck, string>> = {
  file_bytes: SHAPE,
  file_ascii: SHAPE,
  json: SHAPE,
  schema: SHAPE,
  header: SHAPE,
  line_bytes: SHAPE,
  order: SHAPE,
  identity: SHAPE,
  empty: "the feed served nothing to check",
  signatures_short: "it was not signed by both of the vendor's keys",
  signatures_custody: "it was not signed by both of the vendor's keys",
  delegation_signatures: TRUST,
  delegation_span: "it was signed outside the time the vendor's signing authority covers",
  delegation_key: TRUST,
  delegation_custody: TRUST,
  delegation_unknown: TRUST,
  delegation_lapsed: "the vendor's signing authority for the list has run out",
  issued_future: "it was dated ahead of this install's clock",
  digest: "it did not match what its signed index names",
  size: "it did not match what its signed index names",
  curated: "it carried entries the vendor may not sign",
  manifest_mismatch: "it did not match what its signed index names",
  seq_not_increasing: CHAIN,
  seq_jump: CHAIN,
  chain_broken: CHAIN,
  snapshot_serial: CHAIN,
  split_view: "the feed served two different lists for the same place",
  issued_regressed: CHAIN,
  inflate: "it was too large to read safely",
  memory: "it was too large to read safely",
  delta_gap: "a part of the list was missing",
};

const UNREACHED: Readonly<Record<FetchError, string>> = {
  dns: "the feed's address did not resolve",
  connect: "the feed could not be reached",
  tls: "the feed's secure connection failed",
  timeout: "the feed did not answer in time",
  http_status: "the feed answered with an error",
  too_large: "the feed served more than a list can be",
  signature: "the release this install runs could not be verified, so no list can be",
  delegation_lapsed: "the vendor's signing authority for the list has run out",
  rejected: "what the feed served was refused",
  write: "the list could not be written to Warden's own bucket",
};

const EVERY: Readonly<Record<AdvisoriesFetchMode, string>> = {
  live: "every 15 minutes",
  hourly: "every hour",
  daily: "every day",
  on_request: "when asked",
};

// The clause after "refused": what failed, and why, in words. A delegation signed by keys this install does not trust says
// exactly that; every other refusal names the file that failed a check and the check.
function refusalClause(kind: FileKind | null, check: RejectCheck | null, first: boolean, last = false): string {
  if (kind === null || check === null) return "";
  if (DELEGATION_TRUST.has(check)) return `: ${NOT_TRUSTED}`;
  return `: ${KIND[kind]} failed a check, as ${last ? CHECK[check] : why(check, first)}`;
}

export const ADVISORY_FETCH_WORDS = Object.freeze({
  /** The one try the function has made so far, refused. */
  refusedOnce: (at: string, mode: AdvisoriesFetchMode | null, kind: FileKind | null, check: RejectCheck | null) =>
    `Warden tried to fetch the advisory list once, at ${at}; what the vendor's feed served was refused${refusalClause(kind, check, true)}. Warden tries again ${EVERY[mode ?? "live"]}.`,
  /** The one try the function has made so far, unanswered. */
  unreachedOnce: (at: string, mode: AdvisoriesFetchMode | null, error: FetchError | null) =>
    `Warden tried to fetch the advisory list once, at ${at}: ${UNREACHED[error ?? "connect"]}. Warden tries again ${EVERY[mode ?? "live"]}.`,
  /** What a fetch that brings no current list means for the person, on Install. */
  meansNone:
    "Until a list is accepted, vulnerability findings are not matched against the vendor's list of known flaws. Everything else is unaffected: the rules, findings, cases and alerts that do not depend on that list run as usual.",
  meansHeld: (asOf: string) =>
    `Until a newer list is accepted, vulnerability findings are matched against the list as of ${asOf}, so a flaw published after it is not matched. Everything else is unaffected.`,
  /** What a person can do, said only for a fetch Warden does not repeat by itself. */
  askAgain: "On this install Warden fetches only when asked: Check now, on Advisory knowledge, asks again.",
  refused: (
    since: string,
    mode: AdvisoriesFetchMode | null,
    kind: FileKind | null,
    check: RejectCheck | null,
    first = false,
  ) =>
    `Warden has tried to fetch the advisory list ${EVERY[mode ?? "live"]} since ${since}; each time, what the vendor's feed served was refused${refusalClause(kind, check, first)}. Warden keeps trying.`,
  refusedAfter: (last: string, since: string, kind: FileKind | null, check: RejectCheck | null) =>
    `Warden last accepted an advisory list at ${last}. Since ${since}, what the vendor's feed served has been refused${refusalClause(kind, check, false, true)}. Warden keeps trying.`,
  unreached: (since: string, error: FetchError | null) =>
    `Warden has not been able to fetch the advisory list since ${since}: ${UNREACHED[error ?? "connect"]}. Warden keeps trying.`,
  outOfDate: (at: string, since: string) =>
    `Warden last accepted an advisory list at ${at}, after its checks passed; the newest list the vendor's feed serves is out of date since ${since}. Warden keeps checking for a newer one.`,
  current: (at: string) =>
    `Warden fetched the advisory list at ${at} and accepted it after its checks passed; it is current.`,
  /** What a scan matches against while no list is accepted. */
  meanwhileHeld: (asOf: string) => `Meanwhile Warden matches your software against the list it holds, as of ${asOf}.`,
  meanwhileNone:
    "Until a list is accepted, your software is not matched against known flaws, so no result here is a clean one.",
  neverAccepted: "Never accepted",
  see: "See Advisory knowledge",
  lastTried: (at: string) => `Never accepted; last tried ${at}`,
});

export type AdvisoryFeedState = "current" | "stale" | "not_loaded" | "read_failed";

/**
 * One canonical phrase table for the advisory list's state, consumed identically by Settings,
 * Install, Health, Version, and Vulnerabilities so they never contradict each other.
 */
export const ADVISORY_STATE_PHRASES = Object.freeze({
  current: (at: string | null): string =>
    at === null ? "Advisory list is current." : `Advisory list is current (fetched ${at}).`,
  stale: (at: string | null): string =>
    at === null ? "Advisory list is out of date." : `Advisory list is out of date (last accepted ${at}).`,
  not_loaded: (): string => "Advisory list has not been loaded yet.",
  read_failed: (cause: ReadCause | null = null): string => readFailures.advisory(cause ?? "unavailable"),
} as const satisfies {
  [State in AdvisoryFeedState]: (value: (State extends "read_failed" ? ReadCause : string) | null) => string;
});
