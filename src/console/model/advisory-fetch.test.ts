import { describe, expect, it } from "vitest";
import { escHtml } from "../../render/dashboard.js";
import { fetchFactHtml, HEALTH_NONE, needsPerson, tileRow } from "../pages/health.js";
import { vulnStateSentence } from "../words/vuln-state.js";
import { fetchTelling } from "./advisory-fetch.js";
import type { AdvisoryStatus, VulnReadState } from "./vulns.js";

// The advisory fetch told once: Vulnerabilities (and Now, which prints the same sentence) and Install's Intelligence
// tile and Needs a person say the same thing as Settings, in each state a person meets.

const NOW = Date.parse("2026-11-13T05:35:00Z");
const INSTALLED = Date.parse("2026-11-13T04:05:00Z");
const base: AdvisoryStatus = { last_fetch_ms: null, source: null, delegation_until_ms: null };
const STATES: Readonly<Record<string, AdvisoryStatus>> = {
  refusedSinceInstall: {
    ...base,
    failing_since_ms: INSTALLED,
    last_error: "rejected",
    last_attempt_ms: NOW - 5 * 60_000,
    mode: "live",
    rejected: { kind: "head", check: "delegation_span", since_ms: INSTALLED },
  },
  refusedAfterOne: {
    ...base,
    last_fetch_ms: INSTALLED - 86_400_000,
    source: "wardensec_ai",
    failing_since_ms: INSTALLED,
    last_error: "rejected",
    mode: "live",
    rejected: { kind: "manifest", check: "digest", since_ms: INSTALLED },
  },
  current: {
    ...base,
    last_fetch_ms: NOW - 8 * 60_000,
    source: "wardensec_ai",
    failing_since_ms: null,
    last_error: null,
  },
  unreachable: { ...base, failing_since_ms: INSTALLED, last_error: "timeout", mode: "live" },
};
const unmatched = (fetch: AdvisoryStatus): VulnReadState => ({
  kind: "unmatched",
  reason: "feed_not_fetched",
  scan_ms: NOW - 60 * 60_000,
  next_scan_ms: null,
  fetch,
});

describe("one telling of the advisory fetch", () => {
  it("says the same refusal on Vulnerabilities and Install, and the Intelligence tile is not OK", () => {
    for (const name of ["refusedSinceInstall", "refusedAfterOne", "unreachable"]) {
      const s = STATES[name] as AdvisoryStatus;
      const told = fetchTelling(s, NOW, null);
      expect(told?.failing, name).toBe(true);
      expect(vulnStateSentence(unmatched(s), NOW), name).toBe(told?.sentence);
      expect(vulnStateSentence(unmatched(s), NOW), name).not.toContain("no advisory list downloaded yet");
      // Install: the Intelligence tile names the fact, and the fact is said once beside the tiles, never as a row of
      // Needs a person, since Warden retries by itself.
      const install = tileRow(HEALTH_NONE, "pass", null, true);
      expect(install, name).toMatch(/Intelligence<\/span><span class="tile-state">No current list</);
      expect(install, name).not.toMatch(/Intelligence<\/span><span class="tile-state">Look</);
      expect(fetchFactHtml(fetchTelling(s, NOW)), name).toContain(escHtml(fetchTelling(s, NOW)?.sentence ?? "-"));
      expect(needsPerson(HEALTH_NONE), name).not.toContain("advisory");
    }
    expect(fetchTelling(STATES.refusedSinceInstall, NOW)?.sentence).toBe(
      "Warden has tried to fetch the advisory list every 15 minutes since 04:05 UTC today; each time, what the vendor's feed served was refused: the newest list failed a check, as it was signed outside the time the vendor's signing authority covers. Warden keeps trying.",
    );
    expect(fetchTelling(STATES.unreachable, NOW)?.sentence).toContain("the feed did not answer in time");
  });

  it("keeps the scan's own sentence and an OK tile while the fetch brings a current list", () => {
    const s = STATES.current as AdvisoryStatus;
    expect(fetchTelling(s, NOW)?.failing).toBe(false);
    expect(vulnStateSentence(unmatched(s), NOW)).toContain("no advisory list downloaded yet");
    expect(tileRow(HEALTH_NONE, "pass", null, false)).not.toMatch(/Intelligence<\/span><span class="tile-state">Look</);
    expect(tileRow(HEALTH_NONE, "pass", null, false)).not.toContain("No current list");
    expect(fetchFactHtml(fetchTelling(s, NOW))).toBe("");
    // A function that never ran says nothing in place of what the page already says.
    expect(fetchTelling(base, NOW)).toBeNull();
  });
});

describe("the fetch told on every page, a scan matched against a held list included", () => {
  it("is failing for a list out of date, and Install says it beside the tiles", () => {
    const old: AdvisoryStatus = {
      ...base,
      last_fetch_ms: NOW - 8 * 60_000,
      source: "wardensec_ai",
      failing_since_ms: null,
      last_error: null,
      head_expired_since_ms: Date.parse("2026-11-06T23:51:00Z"),
    };
    const told = fetchTelling(old, NOW);
    expect(told?.failing).toBe(true);
    expect(told?.sentence).toContain("out of date since");
    expect(fetchFactHtml(told)).toContain("advisories.fetch");
    expect(told?.means).toContain("a flaw published after it is not matched");
    // Inverted: a current list is not failing.
    expect(fetchTelling({ ...old, head_expired_since_ms: null }, NOW)?.failing).toBe(false);
  });

  it("tells the refusal and the held list on Vulnerabilities and Now for a scan that matched against a list", () => {
    const s = STATES.refusedSinceInstall as AdvisoryStatus;
    const asOf = Date.parse("2026-11-01T00:00:00Z");
    const model = { kind: "model", model: { knowledge: { as_of_ms: asOf, stale: true } }, fetch: s } as never;
    const said = vulnStateSentence(model, NOW);
    expect(said).toBe(fetchTelling(s, NOW, asOf)?.sentence);
    expect(said).toContain("Meanwhile Warden matches your software against the list it holds, as of");
    // Inverted: no failing fetch beside it keeps the model's own sentence.
    expect(
      vulnStateSentence({ kind: "model", model: { knowledge: { as_of_ms: asOf, stale: false } } } as never, NOW),
    ).toBeNull();
  });

  it("says a list that does not follow on, before any was accepted, does not follow on from the release's own", () => {
    const chain = {
      ...(STATES.refusedSinceInstall as AdvisoryStatus),
      rejected: { kind: "head", check: "seq_jump", since_ms: INSTALLED },
    } as AdvisoryStatus;
    expect(fetchTelling(chain, NOW)?.sentence).toContain("it does not follow on from the list this release ships with");
    // Inverted: after a list was accepted, from the last one accepted.
    expect(fetchTelling({ ...chain, last_fetch_ms: INSTALLED - 86_400_000 }, NOW)?.sentence).toContain(
      "it does not follow on from the last list this install accepted",
    );
  });
});

describe("one try told as one try", () => {
  const once: AdvisoryStatus = {
    ...base,
    source: "wardensec_ai",
    failing_since_ms: INSTALLED,
    last_error: "rejected",
    last_attempt_ms: INSTALLED,
    mode: "live",
    rejected: { kind: "delegation", check: "delegation_key", since_ms: INSTALLED },
  };

  it("says the one refused try at its time, and when Warden tries again", () => {
    expect(fetchTelling(once, INSTALLED + 6 * 60_000)?.sentence).toBe(
      "Warden tried to fetch the advisory list once, at 04:05 UTC today; what the vendor's feed served was refused: the vendor's signing authority failed a check, as it was not signed as the release requires. Warden tries again every 15 minutes.",
    );
    // Inverted: a second try is "every 15 minutes since …; each time".
    expect(fetchTelling({ ...once, last_attempt_ms: INSTALLED + 15 * 60_000 }, NOW)?.sentence).toContain(
      "every 15 minutes since 04:05 UTC today; each time",
    );
  });

  it("says one unreached try at its time too", () => {
    const unreached = { ...once, last_error: "timeout" as const, rejected: null };
    expect(fetchTelling(unreached, INSTALLED + 6 * 60_000)?.sentence).toBe(
      "Warden tried to fetch the advisory list once, at 04:05 UTC today: the feed did not answer in time. Warden tries again every 15 minutes.",
    );
    expect(fetchTelling({ ...unreached, last_attempt_ms: NOW }, NOW)?.sentence).toContain(
      "has not been able to fetch the advisory list since",
    );
  });
});
