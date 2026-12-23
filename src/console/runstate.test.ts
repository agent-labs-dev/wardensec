import { describe, expect, it } from "vitest";
import type { RunRequestRecord, RunStart } from "../model/run-request.js";
import type { ScanInterval, ScheduleRead } from "./freshness.js";
import { blockedUntil, type RunRequestInput, runRequestState } from "./runstate.js";

// The button's promise is that the request is recorded and signed. Everything after that is read back from objects
// some other process wrote, and every state below is an observation rather than an assertion. That is the same bar
// freshness.ts keeps: unknown is not healthy, and a thing not yet seen is not a thing that happened.

const NOW = new Date("2026-09-12T12:05:00Z");
const REQUEST_ID = "01M2AQPJA0040G2081040G2081";
const RUN_ID = "01M2AQZZZZ040G2081040G2081";
const EVERY_DAY: ScanInterval = { seconds: 86400, anchor_utc: "06:00", source: "release default" };
const RUNNING: ScheduleRead = { kind: "ok", schedule: "*/2 * * * *", suspended: false, interval: EVERY_DAY };
const SUSPENDED: ScheduleRead = { kind: "ok", schedule: "*/2 * * * *", suspended: true, interval: EVERY_DAY };

const REQUEST = {
  actor: "alice@example.com",
  note: "checking",
  created: "2026-09-12T11:48:00.000Z",
  not_after: "2026-09-12T12:08:00.000Z",
};

function verdictOf(over: Partial<RunRequestRecord> = {}): RunRequestRecord {
  return {
    v: 1,
    request_id: REQUEST_ID,
    instance_id: "wardensec",
    verdict: "accepted",
    decided: "2026-09-12T12:02:00.000Z",
    run_id: RUN_ID,
    ...over,
  } as RunRequestRecord;
}

const START: RunStart = {
  v: 1,
  run_id: RUN_ID,
  instance_id: "wardensec",
  started: "2026-09-12T12:02:00.000Z",
  trigger: "manual",
};

function input(over: Partial<RunRequestInput> = {}): RunRequestInput {
  return {
    request_id: REQUEST_ID,
    request: REQUEST,
    verdict: null,
    start: null,
    manifest: false,
    active: false,
    schedule: RUNNING,
    now: NOW,
    ...over,
  };
}

describe("what became of a request that a scan start now", () => {
  it("says only that it is recorded until a scheduled scan has answered it", () => {
    const view = runRequestState(input());
    expect(view.state).toBe("requested");
    expect(view.sentence).toBe(
      "Recorded and signed. The scanner takes it at its next check, within 5 minutes; it is valid until 12 Sep 2026, 12:08 UTC.",
    );
    // The one thing it must never say before a tick has looked.
    expect(view.sentence).not.toContain("started");
  });

  // A request nothing will ever pick up is the one state the button must refuse rather than accept, and it is also
  // the one a reader would otherwise mistake for progress.
  it("names a suspended schedule rather than letting the request look pending", () => {
    const view = runRequestState(input({ schedule: SUSPENDED }));
    expect(view.state).toBe("suspended");
    expect(view.sentence).toContain("no scheduled scan will fire");
  });

  it("calls a window that closed with no verdict expired, rather than pending for ever", () => {
    const view = runRequestState(input({ now: new Date("2026-09-12T12:30:00Z") }));
    expect(view.state).toBe("expired");
    expect(view.sentence).toContain("Your request from 12 Sep 2026, 11:48 UTC was not taken");
  });

  // The signed not_after is the bound the gate keeps, so the card never says "valid until" a time already past.
  it("calls a request expired from its signed not_after on, and pending up to it", () => {
    expect(runRequestState(input({ now: new Date("2026-09-12T12:07:59Z") })).state).toBe("requested");
    expect(runRequestState(input({ now: new Date("2026-09-12T12:08:00Z") })).state).toBe("expired");
    // A gap still running does not hide that the window closed.
    const late = input({ now: new Date("2026-09-12T12:09:00Z"), blocked_until: Date.parse("2026-09-12T12:40:00Z") });
    expect(runRequestState(late).state).toBe("expired");
  });

  it("reads the scanner's own verdict in the scanner's own words", () => {
    expect(runRequestState(input({ verdict: verdictOf({ verdict: "expired", run_id: undefined }) }))).toMatchObject({
      state: "expired",
      sentence: "Your request from 12 Sep 2026, 11:48 UTC expired before the scanner's next check; sign again.",
    });
    expect(
      runRequestState(input({ request: null, verdict: verdictOf({ verdict: "expired", run_id: undefined }) })).sentence,
    ).toBe("A request expired before the scanner's next check (recorded at 12 Sep 2026, 12:02 UTC); sign again.");
    const refused = runRequestState(
      input({ verdict: verdictOf({ verdict: "refused", run_id: undefined, why: "signature" }) }),
    );
    expect(refused.state).toBe("refused");
    expect(refused.sentence).toContain("its signature did not verify");
  });

  it("walks accepted through starting, running and finished, from three different objects", () => {
    const accepted = verdictOf();
    expect(runRequestState(input({ verdict: accepted }))).toMatchObject({ state: "starting", run_id: RUN_ID });
    expect(runRequestState(input({ verdict: accepted, start: START, active: true }))).toMatchObject({
      state: "running",
    });
    expect(runRequestState(input({ verdict: accepted, start: START, manifest: true }))).toMatchObject({
      state: "finished",
    });
  });

  // The state the console could not express at all before the start marker existed: the marker is there, the cluster
  // says no Job is active, and no board was written.
  it("names a run that stopped without finishing, and never calls it that on an unknown cluster read", () => {
    const stopped = runRequestState(input({ verdict: verdictOf(), start: START, active: false }));
    expect(stopped.state).toBe("stopped");
    expect(stopped.sentence).toContain("stopped without finishing");
    // A console with no Kubernetes reader says what it cannot see rather than guessing at it.
    const blind = runRequestState(input({ verdict: verdictOf(), start: START, active: null }));
    expect(blind.state).toBe("starting");
    expect(blind.sentence).toContain("cannot see the cluster");
  });

  // Before any check reads it, the console works `blocked` out from the newest run: only when the gap outlasts the
  // next check, which will then answer the request rather than leave it to lapse.
  it("says a gap that outlasts the next check holds the request, and when to sign again", () => {
    const view = runRequestState(input({ blocked_until: Date.parse("2026-09-12T12:20:00Z"), min_gap_seconds: 1800 }));
    expect(view.state).toBe("blocked");
    expect(view.sentence).toBe(
      "A scan started less than 30 minutes ago, so this install's minimum gap lasts until 12 Sep 2026, 12:20 UTC, past the scanner's next check at 12 Sep 2026, 12:10 UTC. That check takes this request only if a scheduled scan is due then; otherwise it records it as not taken, and you can sign again after 12 Sep 2026, 12:20 UTC.",
    );
    expect(view.sentence).not.toContain("It is not refused");
    // A gap that ends before the next check leaves an ordinary pending request.
    expect(
      runRequestState(input({ blocked_until: Date.parse("2026-09-12T12:09:00Z"), min_gap_seconds: 1800 })).state,
    ).toBe("requested");
    // And the scanner's own verdict always outranks what the console works out.
    expect(
      runRequestState(
        input({ blocked_until: Date.parse("2026-09-12T12:20:00Z"), min_gap_seconds: 1800, verdict: verdictOf() }),
      ).state,
    ).toBe("starting");
  });

  it("reads the check's answer to a request the limits held, with when to sign again", () => {
    const held = (why: "min_gap" | "daily_limit" | "uncounted", over: Partial<RunRequestInput> = {}) =>
      runRequestState(input({ verdict: verdictOf({ verdict: "refused", run_id: undefined, why }), ...over }));
    const gap = held("min_gap", { blocked_until: Date.parse("2026-09-12T12:20:00Z"), min_gap_seconds: 1800 });
    expect(gap).toMatchObject({
      state: "blocked",
      sentence:
        "Not taken at 12 Sep 2026, 12:02 UTC: a scan had started inside this install's 30-minute minimum gap. You can sign again after 12 Sep 2026, 12:20 UTC.",
    });
    expect(held("min_gap", { min_gap_seconds: 1800 }).sentence).toContain("You can sign again now.");
    expect(held("daily_limit").sentence).toContain("daily limit of manual scans was reached");
    expect(held("uncounted").sentence).toContain("could not count today's manual scans");
  });

  it("says when the scheduled scan answered the request", () => {
    const view = runRequestState(
      input({ verdict: verdictOf({ served_by: "scheduled" }), start: START, manifest: true }),
    );
    expect(view.state).toBe("finished");
    expect(view.sentence).toBe(
      `The check that read this request was starting a scheduled scan, and that scan answers it. Run ${RUN_ID} started at 12 Sep 2026, 12:02 UTC and has written its board.`,
    );
  });

  it("works out when the gap ends, from the gap this install sets", () => {
    const last = Date.parse("2026-09-12T11:50:00Z");
    expect(blockedUntil(last, 1800)).toBe(Date.parse("2026-09-12T12:20:00Z"));
    expect(blockedUntil(null, 1800)).toBeNull();
  });
});
