import { escHtml } from "../../render/escape.js";
import { displayCause } from "../read-context.js";
import { ADVISORY_STATE_PHRASES, type AdvisoryFeedState, ADVISORY_FETCH_WORDS as W } from "../words/advisory-fetch.js";
import type { ReadCause } from "../words/read-failures.js";
import { clockOrDateTimeWords } from "../words/when.js";
import type { AdvisoryStatus } from "./vulns.js";

export type { AdvisoryFeedState };

export interface CanonicalAdvisoryStatus {
  readonly state: AdvisoryFeedState;
  readonly phrase: string;
  readonly asOfMs: number | null;
  readonly failing: boolean;
  readonly detail: FetchTelling | null;
}

/**
 * Classify the advisory feed status once for Settings, Install, Health, Version, and
 * Vulnerabilities. `readFailed`: true when the advisory status read itself threw.
 */
export function classifyAdvisoryStatus(
  s: AdvisoryStatus | null | undefined,
  nowMs: number,
  options: { readonly readFailed?: boolean; readonly cause?: ReadCause; readonly held?: number | null } = {},
): CanonicalAdvisoryStatus {
  if (options.readFailed === true) {
    return {
      state: "read_failed",
      phrase: ADVISORY_STATE_PHRASES.read_failed(options.cause ?? displayCause("advisoryStatus")),
      asOfMs: null,
      failing: true,
      detail: null,
    };
  }
  const detail = fetchTelling(s, nowMs, options.held);
  if (s == null || (s.last_fetch_ms === null && (s.failing_since_ms ?? null) === null)) {
    return {
      state: "not_loaded",
      phrase: ADVISORY_STATE_PHRASES.not_loaded(),
      asOfMs: null,
      failing: false,
      detail,
    };
  }
  const asOfMs = s.head_issued_ms ?? s.last_fetch_ms ?? null;
  const at = asOfMs === null ? null : clockOrDateTimeWords(asOfMs, nowMs);
  if ((s.failing_since_ms ?? null) !== null || (s.head_expired_since_ms ?? null) !== null) {
    if (s.last_fetch_ms === null) {
      return {
        state: "not_loaded",
        phrase: ADVISORY_STATE_PHRASES.not_loaded(),
        asOfMs: null,
        failing: true,
        detail,
      };
    }
    return {
      state: "stale",
      phrase: ADVISORY_STATE_PHRASES.stale(at),
      asOfMs,
      failing: true,
      detail,
    };
  }
  return {
    state: "current",
    phrase: ADVISORY_STATE_PHRASES.current(at),
    asOfMs,
    failing: false,
    detail,
  };
}

/** Render the one canonical advisory-list status phrase shared across Settings, Install, Health, Version, and Vulnerabilities. */
export function advisoryStatusHtml(status: CanonicalAdvisoryStatus): string {
  return `<p class="${status.failing ? "warn" : "muted"}" data-advisory-state="${status.state}">${escHtml(status.phrase)}</p>`;
}

/**
 * The advisory fetch with no current list: a fact beside the Health tiles, what it means and what a person can do.
 * Warden retries by itself, so it is no row of Needs a person.
 */
export function advisoryFactHtml(fetch: FetchTelling | null): string {
  if (fetch === null || !fetch.failing) return "";
  const rest = [fetch.means, fetch.act].filter((x): x is string => x !== undefined).join(" ");
  return `<p class="fetch-fact" data-check="advisories.fetch">${escHtml(fetch.sentence)}${rest === "" ? ` <a href="/settings#w-knowledge">${escHtml(W.see)}</a>` : ""}</p>${rest === "" ? "" : `<details class="fold"><summary>What this means</summary><p>${escHtml(rest)} <a href="/settings#w-knowledge">${escHtml(W.see)}</a></p></details>`}`;
}

/** What the advisory fetch did, told once for every page that says it. `failing`: no list is being accepted. */
export interface FetchTelling {
  readonly failing: boolean;
  readonly sentence: string;
  /** While failing: what that means for the person's vulnerability findings, and what they can do, when anything. */
  readonly means?: string;
  readonly act?: string;
}

/**
 * The fetch function's status as one telling, or null when it has never run (or was not read). `held` is the issue time
 * of the list the newest scan matched against: null when it matched against none, undefined when that is not known,
 * and then nothing is said about what a scan matches against.
 */
export function fetchTelling(
  s: AdvisoryStatus | null | undefined,
  now_ms: number,
  held?: number | null,
): FetchTelling | null {
  if (s == null) return null;
  const at = (ms: number) => clockOrDateTimeWords(ms, now_ms);
  const since = s.failing_since_ms ?? null;
  const meanwhile = held === undefined ? "" : ` ${held === null ? W.meanwhileNone : W.meanwhileHeld(at(held))}`;
  // What a list that is not accepted means: matched against the list the scan held, or none.
  const kept = s.head_issued_ms ?? s.last_fetch_ms ?? null;
  const asOf = held === undefined ? kept : held;
  const failing = (sentence: string, said = meanwhile): FetchTelling => ({
    failing: true,
    sentence: `${sentence}${said}`,
    means: asOf === null ? W.meansNone : W.meansHeld(at(asOf)),
    ...(s.mode === "on_request" ? { act: W.askAgain } : {}),
  });
  if (since !== null) {
    const r = s.rejected ?? null;
    const mode = s.mode ?? null;
    // The first failed try is the only one when the newest try is that same try.
    const once = s.last_fetch_ms == null && s.last_attempt_ms != null && s.last_attempt_ms === since;
    if (s.last_error === "rejected") {
      if (s.last_fetch_ms != null)
        return failing(W.refusedAfter(at(s.last_fetch_ms), at(since), r?.kind ?? null, r?.check ?? null));
      return failing(
        once
          ? W.refusedOnce(at(since), mode, r?.kind ?? null, r?.check ?? null)
          : W.refused(at(since), mode, r?.kind ?? null, r?.check ?? null, true),
      );
    }
    return failing(
      once ? W.unreachedOnce(at(since), mode, s.last_error ?? null) : W.unreached(at(since), s.last_error ?? null),
    );
  }
  if (s.last_fetch_ms === null) return null;
  const expired = s.head_expired_since_ms ?? null;
  // An out-of-date list is no current knowledge: never OK on Install.
  return expired === null
    ? { failing: false, sentence: W.current(at(s.last_fetch_ms)) }
    : failing(W.outOfDate(at(s.last_fetch_ms), at(expired)), "");
}
