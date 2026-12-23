import { describe, expect, it, vi } from "vitest";
import {
  freshPoll,
  POLL_OVERLAP_MS,
  POLL_PAGES_PER_SCOPE,
  pollDegraded,
  pollScope,
} from "../collectors/aws/lookup-poll.js";
import type { LookedUpEvent, LookupFn, LookupQuery } from "../collectors/aws/trail-event.js";
import type { AccountId, RegionOrGlobal } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import {
  degradedWords,
  deliveryProof,
  EMPTY_MODES,
  type LaneModes,
  laneModeOf,
  modeRows,
  nextModes,
  parseModes,
  serialiseModes,
  trailObservationsOf,
  withPolls,
} from "./degraded.js";

// (5.): when a trail stops or a gap is found, that account and region switches to LookupEvents polling until delivery
// resumes, and the Now page says "watching through Event history, slower".

const A = "111122223333";
const B = "444455556666";
const EU = "eu-west-1";
const US = "us-east-1";
const T0 = Date.parse("2026-10-20T08:00:00Z");
const MIN = 60_000;
const ESTATE = [
  { account: A, region: EU },
  { account: A, region: US },
  { account: B, region: EU },
];

const gap = (account: string, region: string): SelfSignal => ({
  code: "LANE_GAP",
  account: account as AccountId,
  region: region as RegionOrGlobal,
  subject: "write_events_missing",
  facts: { sample_missing: 1, integrity_missing: 0 },
});
const tampered = (account: string, region: string): SelfSignal => ({
  code: "FORWARDER_TAMPERED",
  account: account as AccountId,
  region: region as RegionOrGlobal,
  subject: "state",
});

const base = { estate: ESTATE, signals: [], trail: [], proofs: [] };

describe("entering event_history", () => {
  it("switches exactly the account-region a gap names, and says when and why", () => {
    const { modes, changes } = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [gap(A, EU)] });
    expect(laneModeOf(modes, A, EU)).toBe("event_history");
    expect(laneModeOf(modes, A, US)).toBe("lane");
    expect(laneModeOf(modes, B, EU)).toBe("lane");
    expect(changes).toEqual([{ account: A, region: EU, from: "lane", to: "event_history", causes: ["lane_gap"] }]);
    expect(modeRows(modes)).toEqual([
      { account: A, region: EU, mode: "event_history", since: "2026-10-20T08:00:00.000Z", causes: ["lane_gap"] },
    ]);
  });

  it("switches on a tampered forwarder, the lane's delivery path", () => {
    const { modes } = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [tampered(B, EU)] });
    expect(laneModeOf(modes, B, EU)).toBe("event_history");
  });

  it("switches every region of an account whose trail stopped, and only that account", () => {
    const obs = trailObservationsOf([
      {
        eventID: "e1",
        eventTime: "2026-10-20T07:58:00Z",
        eventName: "StopLogging",
        eventSource: "cloudtrail.amazonaws.com",
        awsRegion: EU,
        recipientAccountId: A,
      },
    ]);
    const { modes } = nextModes(EMPTY_MODES, { ...base, now: T0, trail: obs });
    expect(laneModeOf(modes, A, EU)).toBe("event_history");
    expect(laneModeOf(modes, A, US)).toBe("event_history");
    expect(laneModeOf(modes, B, EU)).toBe("lane");
    expect(modeRows(modes)[0]?.causes).toEqual(["trail_stopped"]);
  });

  it("reads trail events closed: a refused stop changes nothing, a changed trail is its own cause, foreign text is dropped", () => {
    const obs = trailObservationsOf([
      {
        eventID: "e1",
        eventTime: "2026-10-20T07:58:00Z",
        eventName: "StopLogging",
        eventSource: "cloudtrail.amazonaws.com",
        awsRegion: EU,
        recipientAccountId: A,
        errorCode: "AccessDenied",
      },
      {
        eventID: "e2",
        eventTime: "2026-10-20T07:59:00Z",
        eventName: "PutEventSelectors",
        eventSource: "cloudtrail.amazonaws.com",
        awsRegion: US,
        recipientAccountId: A,
      },
      {
        eventID: "e3",
        eventTime: "2026-10-20T07:59:00Z",
        eventName: "DeleteTrail",
        eventSource: "cloudtrail.amazonaws.com",
        awsRegion: "<script>",
        recipientAccountId: "x",
      },
      {
        eventID: "e4",
        eventTime: "2026-10-20T07:59:00Z",
        eventName: "StopLogging",
        eventSource: "evil.amazonaws.com",
        awsRegion: EU,
        recipientAccountId: B,
      },
    ]);
    expect(obs).toEqual([{ account: A, region: US, kind: "changed", at: Date.parse("2026-10-20T07:59:00Z") }]);
    const { modes } = nextModes(EMPTY_MODES, { ...base, now: T0, trail: obs });
    expect(modeRows(modes).map((r) => [r.account, r.region, r.causes])).toEqual([[A, US, ["trail_changed"]]]);
  });

  it("ignores signals for scopes outside the estate or of other codes", () => {
    const stalled: SelfSignal = { code: "LANE_STALLED", account: A as AccountId, region: EU as RegionOrGlobal };
    const { modes } = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [stalled, gap("999988887777", EU)] });
    expect(modes.scopes).toEqual([]);
  });
});

describe("staying and resuming", () => {
  const degraded = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [gap(A, EU)] }).modes;
  const proof = (matched: number, laneComplete = true, after = T0 + 30 * MIN) => ({
    account: A,
    region: EU,
    after,
    matched,
    laneComplete,
  });
  const gapClean = { account: A, region: EU, cause: "lane_gap" as const };
  const fwdClean = { account: A, region: EU, cause: "forwarder_tampered" as const };

  // fix: the subject changed. A recorded cause now clears only on a positive clean observation of it, so the resume
  // cases carry the clean gap check the self-check returns.
  it("resumes the lane only on proof: an event after the break carried by both Event history and the lane", () => {
    const later = T0 + 30 * MIN;
    const clean = [gapClean];
    expect(laneModeOf(nextModes(degraded, { ...base, now: later, clean }).modes, A, EU)).toBe("event_history");
    expect(laneModeOf(nextModes(degraded, { ...base, now: later, clean, proofs: [proof(0)] }).modes, A, EU)).toBe(
      "event_history",
    );
    expect(
      laneModeOf(nextModes(degraded, { ...base, now: later, clean, proofs: [proof(3, false)] }).modes, A, EU),
    ).toBe("event_history");
    const back = nextModes(degraded, { ...base, now: later, clean, proofs: [proof(1)] });
    expect(laneModeOf(back.modes, A, EU)).toBe("lane");
    expect(back.changes).toEqual([{ account: A, region: EU, from: "event_history", to: "lane", causes: ["lane_gap"] }]);
  });

  it("stays while a trigger is still present, proof or not", () => {
    const r = nextModes(degraded, { ...base, now: T0 + 30 * MIN, signals: [gap(A, EU)], proofs: [proof(5)] });
    expect(laneModeOf(r.modes, A, EU)).toBe("event_history");
    expect(r.changes).toEqual([]);
    // The first time is kept: the Now page says since when.
    expect(modeRows(r.modes)[0]?.since).toBe("2026-10-20T08:00:00.000Z");
  });

  it("stays while the trail is stopped, until a start newer than the stop, and then still needs proof", () => {
    const stop = { account: A, region: "*", kind: "stopped" as const, at: T0 - MIN };
    let m = nextModes(EMPTY_MODES, { ...base, now: T0, trail: [stop] }).modes;
    m = nextModes(m, { ...base, now: T0 + 10 * MIN, proofs: [proof(4)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("event_history");
    const stale = { account: A, region: "*", kind: "started" as const, at: T0 - 2 * MIN };
    m = nextModes(m, { ...base, now: T0 + 20 * MIN, trail: [stale], proofs: [proof(4)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("event_history");
    const start = { account: A, region: "*", kind: "started" as const, at: T0 + 25 * MIN };
    m = nextModes(m, { ...base, now: T0 + 30 * MIN, trail: [start] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("event_history");
    m = nextModes(m, { ...base, now: T0 + 40 * MIN, proofs: [proof(1)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("lane");
    expect(laneModeOf(m, A, US)).toBe("event_history");
  });

  it("never clears a recorded cause on a cycle that merely lacks its signal (selective silencing)", () => {
    let m = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [tampered(A, EU)] }).modes;
    // The hourly self-check has not run: no signal, yet another principal's write proves delivery.
    m = nextModes(m, { ...base, now: T0 + 5 * MIN, proofs: [proof(1)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("event_history");
    m = nextModes(m, { ...base, now: T0 + 10 * MIN, clean: [gapClean], proofs: [proof(1)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("event_history");
    // The forwarder read back equal to the render: now proof can resume it.
    m = nextModes(m, { ...base, now: T0 + 65 * MIN, clean: [fwdClean], proofs: [proof(1)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("lane");
  });

  it("lets a signal win over a clean observation of the same cause in one cycle", () => {
    const m = nextModes(degraded, {
      ...base,
      now: T0 + 30 * MIN,
      signals: [gap(A, EU)],
      clean: [gapClean],
      proofs: [proof(2)],
    }).modes;
    expect(laneModeOf(m, A, EU)).toBe("event_history");
  });

  it("needs proof from after the newest cause, not after the first degrade", () => {
    const T1 = T0 + 20 * MIN;
    let m = nextModes(degraded, {
      ...base,
      now: T1,
      trail: [{ account: A, region: EU, kind: "changed", at: T1 }],
    }).modes;
    expect(modeRows(m)[0]?.causes).toEqual(["lane_gap", "trail_changed"]);
    const clean = [gapClean, { account: A, region: EU, cause: "trail_changed" as const }];
    // Proof resting on events after the first degrade but before the change does not count.
    const early = nextModes(m, { ...base, now: T1 + 10 * MIN, clean, proofs: [proof(1, true, T0)] }).modes;
    expect(laneModeOf(early, A, EU)).toBe("event_history");
    m = nextModes(m, { ...base, now: T1 + 10 * MIN, clean, proofs: [proof(1, true, T1)] }).modes;
    expect(laneModeOf(m, A, EU)).toBe("lane");
    // deliveryProof records the time its matches are after.
    const refs = [{ account: A, region: EU, eventId: "x", at: T1 - 5 * MIN }];
    const p = deliveryProof({ account: A, region: EU }, refs, new Set([`${A}:x`]), T1 + MIN, T1, true);
    expect(p).toMatchObject({ after: T1, matched: 0 });
  });

  it("adds a new cause to a degraded scope without resetting its time", () => {
    const r = nextModes(degraded, { ...base, now: T0 + 5 * MIN, signals: [tampered(A, EU)] });
    expect(modeRows(r.modes)[0]).toMatchObject({
      since: "2026-10-20T08:00:00.000Z",
      causes: ["lane_gap", "forwarder_tampered"],
    });
  });
});

describe("delivery proof", () => {
  const refs = [
    { account: A, region: EU, eventId: "old", at: T0 - MIN },
    { account: A, region: EU, eventId: "new", at: T0 + 10 * MIN },
    { account: A, region: EU, eventId: "late", at: T0 + 50 * MIN },
    { account: A, region: US, eventId: "other", at: T0 + 10 * MIN },
  ];
  it("counts only events after the break, past the horizon, of the scope, found in the lane", () => {
    const lane = new Set([`${A}:old`, `${A}:new`, `${A}:late`, `${A}:other`]);
    const horizon = T0 + 40 * MIN;
    expect(deliveryProof({ account: A, region: EU }, refs, lane, horizon, T0, true)).toEqual({
      account: A,
      region: EU,
      after: T0,
      matched: 1,
      laneComplete: true,
    });
    expect(deliveryProof({ account: A, region: EU }, refs, new Set(), horizon, T0, true).matched).toBe(0);
  });

  it("counts only the event types the forwarders carry; an event that names no type counts", () => {
    const typed = [
      { account: A, region: EU, eventId: "call", at: T0 + 10 * MIN, eventType: "AwsApiCall" },
      { account: A, region: EU, eventId: "signin", at: T0 + 11 * MIN, eventType: "AwsConsoleSignIn" },
      { account: A, region: EU, eventId: "service", at: T0 + 12 * MIN, eventType: "AwsServiceEvent" },
      { account: A, region: EU, eventId: "untyped", at: T0 + 13 * MIN },
    ];
    const lane = new Set(typed.map((r) => `${A}:${r.eventId}`));
    const proofOf = (refs: typeof typed) =>
      deliveryProof({ account: A, region: EU }, refs, lane, T0 + 40 * MIN, T0, true).matched;
    expect(proofOf(typed)).toBe(3);
    expect(proofOf(typed.filter((r) => r.eventId === "service"))).toBe(0);
    expect(proofOf(typed.filter((r) => r.eventId === "untyped"))).toBe(1);
  });
});

describe("the record kept between ticks", () => {
  it("round-trips canonically and refuses anything else", () => {
    const m = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [gap(A, EU), tampered(B, EU)] }).modes;
    const text = serialiseModes(m);
    expect(parseModes(text)).toEqual(m);
    expect(serialiseModes(parseModes(text) as LaneModes)).toBe(text);
    for (const bad of ["", "{}", "null", text.replace(A, "x"), text.replace("lane_gap", "suppressed"), `${text} `]) {
      expect(parseModes(bad)).toBeNull();
    }
  });
});

describe("the Now page's words", () => {
  it("says watching through Event history, slower, per account-region, with its cause and time", () => {
    const m = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [gap(A, EU)] }).modes;
    const words = degradedWords(m);
    expect(words).toHaveLength(1);
    expect(words[0]).toContain("watching through Event history, slower");
    expect(words[0]).toContain(A);
    expect(words[0]).toContain(EU);
    expect(words[0]).toContain("08:00 UTC");
    expect(degradedWords(EMPTY_MODES)).toEqual([]);
  });
});

// ---- the poll --------------------------------------------------------------------------------------------------

function row(id: string, at: number, account = A, region = EU): LookedUpEvent {
  const time = new Date(at).toISOString();
  return {
    EventId: id,
    EventName: "CreateUser",
    EventTime: time,
    ReadOnly: false,
    Resources: [],
    scrubbed: [],
    CloudTrailEvent: {
      eventID: id,
      eventTime: time,
      eventName: "CreateUser",
      eventSource: "iam.amazonaws.com",
      awsRegion: region,
      recipientAccountId: account,
    },
  };
}

// Event history newest first, paged by 2, over a fixed set of rows.
function history(rows: LookedUpEvent[], opts: { stopAfter?: number } = {}) {
  const queries: LookupQuery[] = [];
  const lookup: LookupFn = vi.fn((q: LookupQuery) => {
    queries.push(q);
    const inWindow = rows
      .filter((r) => {
        const t = Date.parse(r.EventTime);
        return t >= q.start.getTime() && t <= q.end.getTime();
      })
      .sort((a, b) => Date.parse(b.EventTime) - Date.parse(a.EventTime));
    const pageCap = Math.min(q.maxPages ?? Number.POSITIVE_INFINITY, opts.stopAfter ?? Number.POSITIVE_INFINITY);
    const total = Math.ceil(inWindow.length / 2);
    const pages = Math.min(total, pageCap);
    return Promise.resolve({
      events: inWindow.slice(0, pages * 2),
      pages: Math.max(pages, 1),
      exhausted: pages >= total,
    });
  });
  return { lookup, queries };
}

describe("pollScope", () => {
  it("reads write events (ReadOnly=false) of its scope only, from before the break to now", async () => {
    const rows = [row("a", T0 - 5 * MIN), row("b", T0 + MIN), row("c", T0 + 2 * MIN)];
    const { lookup, queries } = history(rows);
    const r = await pollScope(lookup, { account: A, region: EU }, freshPoll(T0), T0 + 3 * MIN, POLL_PAGES_PER_SCOPE);
    expect(queries[0]).toMatchObject({ account: A, region: EU, key: "ReadOnly", value: "false" });
    expect(queries[0]?.start.getTime()).toBe(T0 - POLL_OVERLAP_MS);
    expect(queries[0]?.end.getTime()).toBe(T0 + 3 * MIN);
    expect(r.events.map((e) => e.eventID).sort()).toEqual(["a", "b", "c"]);
    expect(r.refs.map((x) => x.eventId).sort()).toEqual(["a", "b", "c"]);
    expect(r.complete).toBe(true);
    expect(r.state.owed).toEqual([]);
  });

  it("re-reads the overlap for late deliveries and hands no event over twice", async () => {
    const rows = [row("a", T0 + MIN)];
    const h = history(rows);
    const first = await pollScope(h.lookup, { account: A, region: EU }, freshPoll(T0), T0 + 2 * MIN, 10);
    rows.push(row("late", T0 + MIN + 1));
    const second = await pollScope(h.lookup, { account: A, region: EU }, first.state, T0 + 7 * MIN, 10);
    expect(h.queries[1]?.start.getTime()).toBe(T0 + 2 * MIN - POLL_OVERLAP_MS);
    expect(second.events.map((e) => e.eventID)).toEqual(["late"]);
  });

  it("keeps what the page budget did not reach as owed, and reads it on the next poll", async () => {
    const rows = Array.from({ length: 10 }, (_, i) => row(`e${i}`, T0 + i * MIN));
    const h = history(rows);
    const first = await pollScope(h.lookup, { account: A, region: EU }, freshPoll(T0), T0 + 10 * MIN, 2);
    expect(first.complete).toBe(false);
    expect(first.events).toHaveLength(4);
    expect(first.state.owed).toHaveLength(1);
    const second = await pollScope(h.lookup, { account: A, region: EU }, first.state, T0 + 11 * MIN, 10);
    const all = new Set([...first.events, ...second.events].map((e) => e.eventID));
    expect(all.size).toBe(10);
    expect(second.complete).toBe(true);
  });

  it("drops an event whose account or region is not the scope's, and counts an unparsed one", async () => {
    const foreign = row("f", T0 + MIN, B, EU);
    const bare = { ...row("n", T0 + MIN), CloudTrailEvent: null };
    const h = history([foreign, bare, row("ok", T0 + MIN)]);
    const r = await pollScope(h.lookup, { account: A, region: EU }, freshPoll(T0), T0 + 2 * MIN, 10);
    expect(r.events.map((e) => e.eventID)).toEqual(["ok"]);
    expect(r.unparsed).toBe(1);
    expect(r.foreign).toBe(1);
  });

  it("is incomplete when the read stopped, and owes the whole window again", async () => {
    const lookup: LookupFn = () =>
      Promise.resolve({ events: [], pages: 0, exhausted: false, stop: "AccessDenied" as const });
    const r = await pollScope(lookup, { account: A, region: EU }, freshPoll(T0), T0 + MIN, 10);
    expect(r.complete).toBe(false);
    expect(r.state.owed).toEqual([{ from: T0 - POLL_OVERLAP_MS, to: T0 + MIN }]);
  });

  it("refuses a scope that is not AWS-shaped without a call", async () => {
    const h = history([]);
    await expect(pollScope(h.lookup, { account: "x", region: EU }, freshPoll(T0), T0, 10)).rejects.toThrow();
    expect(h.queries).toEqual([]);
  });
});

describe("pollDegraded", () => {
  it("polls only event_history scopes, least recently polled first, under the cycle's page budget", async () => {
    let m = nextModes(EMPTY_MODES, { ...base, now: T0, signals: [gap(A, EU), gap(B, EU)] }).modes;
    const h = history([row("a", T0 + MIN), row("b", T0 + MIN, B, EU)]);
    const out = await pollDegraded(h.lookup, m.scopes, T0 + 2 * MIN, { pagesPerScope: 1, pagesPerCycle: 1 });
    expect(out.results).toHaveLength(1);
    expect(out.skipped).toBe(1);
    m = withPolls(m, out.results);
    const next = await pollDegraded(h.lookup, m.scopes, T0 + 3 * MIN, { pagesPerScope: 1, pagesPerCycle: 1 });
    expect(next.results[0]?.account).not.toBe(out.results[0]?.account);
  });
});
