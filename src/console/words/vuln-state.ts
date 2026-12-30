import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// The one sentence the Vulnerabilities page, Now and Health each say about the newest full scan's vulnerability match
// (model/vulns.ts VulnReadState), so the three never disagree: what was not matched or not read, since when, and what
// happens next. A scan that matched nothing is never a clean result, and none of these sentences reads as one.

import { fetchTelling } from "../model/advisory-fetch.js";
import { scanName } from "../model/scan-read.js";
import type { VulnReadState, VulnUnmatchedReason, VulnUnreadPart } from "../model/vulns.js";
import { clockOrDateTimeWords } from "./when.js";

const NOT_CLEAN = "Your software has not been matched against known flaws yet, so this is not a clean result.";

const scanAt = (when: string | null): string =>
  when === null ? "The newest full scan" : `The newest full scan, of ${when},`;

// What the next full scan does, and when it starts when the schedule says so.
const next = (does: string, at: string | null): string =>
  at === null ? `The next full scan ${does}.` : `The next full scan, at ${at}, ${does}.`;

export const VULN_STATE_WORDS = Object.freeze({
  not_clean: NOT_CLEAN,
  unmatched: Object.freeze({
    matching_now: (when: string | null, at: string | null): string =>
      `${NOT_CLEAN} Warden is matching it now: your first signature named the release you approved, and with it the advisory list to trust. ${scanAt(when)} already recorded what runs, so the results show here within minutes. ${next("matches it again", at)}`,
    before_first_signature: (when: string | null, at: string | null): string =>
      `${NOT_CLEAN} ${scanAt(when)} ran before your first signature, and Warden matches software only against the advisory list of the release you approved. After that signature Warden matches what this scan recorded within minutes, and every full scan matches again${at === null ? "" : `; the next one starts at ${at}`}.`,
    release_unverified: (when: string | null, at: string | null): string =>
      `${NOT_CLEAN} ${scanAt(when)} could not confirm which Warden release you approved, and it matches only against that release's advisory list. Install shows the release. ${next("tries again", at)}`,
    feed_not_fetched: (when: string | null, at: string | null): string =>
      `${NOT_CLEAN} ${scanAt(when)} found no advisory list downloaded yet, so it had nothing to match against. ${next("matches against the list once Warden has downloaded it", at)}`,
    feed_rejected: (when: string | null, at: string | null): string =>
      `${NOT_CLEAN} The advisory list Warden downloaded failed a check, so ${lower(scanAt(when))} matched nothing against it. Findings names the check. ${next("tries again", at)}`,
    feed_unread: (when: string | null, at: string | null) =>
      failureCopy`${NOT_CLEAN} ${scanAt(when)} did not finish matching your software against the advisory list. ${next("tries again", at)}`,
    not_matched: (when: string | null, at: string | null): string =>
      `${NOT_CLEAN} ${scanAt(when)} did not match your software against advisories. ${next("does", at)}`,
  } satisfies Record<VulnUnmatchedReason, (when: string | null, at: string | null) => string>),
  unread_part: Object.freeze({
    scan_record: "the record of the newest full scan",
    results: "the vulnerability results of the newest full scan",
  } satisfies Record<VulnUnreadPart, string>),
  unread: readFailures.matchedInventory,
  out_of_date: (since: string): string =>
    `The advisory list Warden matched against is out of date since ${since}: no newer signed list has reached this install. Flaws published since then are not matched yet, so this is not a complete result; Warden keeps checking for a newer list.`,
});

function lower(s: string): string {
  return s.charAt(0).toLowerCase() + s.slice(1);
}

/**
 * The sentence for a state, or null when there is nothing to say beside the match itself (a model on an advisory list
 * that is not out of date, or no full scan yet, which each place already says its own way).
 */
export function vulnStateSentence(s: VulnReadState, now_ms: number): string | null {
  const W = VULN_STATE_WORDS;
  switch (s.kind) {
    case "first_run":
      return null;
    case "unmatched": {
      // A scan that found no list beside a fetch that brings none: what the fetch did, since when, and what that means.
      // A fetch that brings no list is said whatever else kept the scan from matching: the next scan cannot match
      // either until a list is accepted, so "the next full scan does" would not be true.
      const fetch = fetchTelling(s.fetch, now_ms, null);
      if (fetch?.failing === true) return fetch.sentence;
      return W.unmatched[s.reason](
        s.scan_ms === null ? null : scanName({ run: { started: new Date(s.scan_ms).toISOString() } }),
        s.next_scan_ms === null ? null : clockOrDateTimeWords(s.next_scan_ms, now_ms),
      );
    }
    case "unread":
      return W.unread(W.unread_part[s.part], clockOrDateTimeWords(s.since_ms, now_ms));
    case "model": {
      // Out of date since the list's expiry, once passed; a list with no expiry (the release's own) since its issue.
      const k = s.model.knowledge;
      // A fetch that brings no current list is told as Settings and Install tell it, with the list matched meanwhile.
      const fetch = fetchTelling(s.fetch, now_ms, k.as_of_ms);
      if (fetch?.failing === true) return fetch.sentence;
      const since = k.expired_since_ms ?? k.as_of_ms;
      return k.stale && since !== null ? W.out_of_date(clockOrDateTimeWords(since, now_ms)) : null;
    }
  }
}
