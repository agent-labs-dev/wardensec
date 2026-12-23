import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import type { Finding } from "../model/finding.js";
import type { IsoDateTime } from "../model/primitives.js";
import { caseStatus, signalsOf } from "./status.js";
import { buildEvidenceStore } from "./store.js";

// A finding keeps its first_seen while it persists under the same fingerprint, so a signal dated at
// first_seen let a repeat tamper hide behind a close signed in between. A signal is dated at the newest event it cites.

const MON = "2026-10-12T09:00:00.000Z";
const MON_CLOSE = "2026-10-12T18:00:00.000Z";
const TUE = "2026-10-13T09:00:00.000Z";
const iso = (s: string) => s as IsoDateTime;

function ev(tid: string, time: string): EventRecord {
  return { ...event(), tid, time, event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging" } as EventRecord;
}
const T1 = "t/00000000-0000-4000-8000-000000000001";
const T2 = "t/00000000-0000-4000-8000-000000000002";

function storeOf(events: readonly EventRecord[], findings: Finding[]) {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-10-13T12:00:00Z",
    horizon: "2026-10-13T12:00:00Z",
    evidence: [],
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
}

const tamper = (refs: readonly string[]): Finding =>
  ({
    ...finding(),
    rule_id: "V-002",
    facts: { check: "ev_trail_stop", keyed_by: "event", target: "trail" },
    first_seen: iso(MON),
    last_seen: iso(TUE),
    evidence: refs.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: finding().evidence[0]?.ahash_at_eval })),
  }) as Finding;

describe("signalsOf: a persisting finding", () => {
  it("dates the signal at the newest cited event, not the first_seen it kept", () => {
    const f = tamper([T1, T2]);
    const store = storeOf([ev(T1, MON), ev(T2, TUE)], [f]);
    const [s] = signalsOf([f], store);
    expect(s?.at).toBe(TUE);
    expect(s?.kind).toBe("tamper");
  });

  it("falls back to first_seen when no cited event is in the store", () => {
    const f = tamper([T1]);
    expect(signalsOf([f], storeOf([], []))[0]?.at).toBe(MON);
  });

  it("a repeat tamper after a signed close reopens the case", () => {
    const f = tamper([T1, T2]);
    const signals = signalsOf([f], storeOf([ev(T1, MON), ev(T2, TUE)], [f]));
    const st = caseStatus({
      now: iso("2026-10-13T12:00:00.000Z"),
      tick_ms: 15 * 60_000,
      seeds: [iso(MON)],
      signals,
      facts: [],
      actors: [],
      holds: [],
      workloads: [],
      decisions: [{ kind: "close", through: iso(MON_CLOSE), effective_at: iso(MON_CLOSE) }],
      coverage: [],
    });
    expect(st.status).not.toBe("closed");
  });
});

describe("signalsOf: which way the cited call went", () => {
  const T3 = "t/00000000-0000-4000-8000-000000000003";
  const call = (tid: string, source: string, name: string, request: EventRecord["request"]): EventRecord =>
    ({ ...ev(tid, TUE), event_source: source, event_name: name, request }) as EventRecord;
  const row = (rule: "V-002" | "V-024" | "V-045", check: string, refs: readonly string[], facts = {}): Finding =>
    ({ ...tamper(refs), rule_id: rule, facts: { ...tamper(refs).facts, check, ...facts } }) as Finding;
  const kinds = (f: Finding, events: EventRecord[]) => signalsOf([f], storeOf(events, [f])).map((s) => s.kind);
  const GD = "guardduty.amazonaws.com";

  it("signals nothing for a call that widened what alerts, and a tamper for the same call narrowing it", () => {
    const cases: [string, string, string, EventRecord["request"], EventRecord["request"]][] = [
      [GD, "CreateFilter", "ev_filter", { action: "NOOP" }, { action: "ARCHIVE" }],
      [GD, "UpdateIPSet", "ev_ipset", { activate: false }, { activate: true }],
    ];
    for (const [source, name, check, on, off] of cases) {
      const f = row("V-002", check, [T3], { target: "detector" });
      expect({ name, on: kinds(f, [call(T3, source, name, on)]) }).toEqual({ name, on: [] });
      expect({ name, off: kinds(f, [call(T3, source, name, off)]) }).toEqual({ name, off: ["tamper"] });
    }
  });

  it("keeps a call whose direction is not carried a signal: a detector or a trail switch turned on", () => {
    const detector = row("V-002", "ev_detector", [T3], { target: "detector" });
    const open: EventRecord["request"][] = [{ enable: true }, { "features.count": 2 }];
    for (const request of open) {
      expect({ request, k: kinds(detector, [call(T3, GD, "UpdateDetector", request)]) }).toEqual({
        request,
        k: ["tamper"],
      });
    }
    const trail = row("V-002", "ev_trail_update", [T3]);
    const validation = call(T3, "cloudtrail.amazonaws.com", "UpdateTrail", { enableLogFileValidation: true });
    expect(kinds(trail, [validation])).toEqual(["tamper"]);
  });

  it("judges an alarm-path cut by its own rule, and an ember touched whichever way the call went", () => {
    const self = row("V-024", "SELF_ALARM_PATH_CUT", [T3]);
    expect(kinds(self, [call(T3, "monitoring.amazonaws.com", "DeleteAlarms", {})])).toEqual(["alert_cut"]);
    const ember = row("V-045", "ember_touched", [T3]);
    expect(kinds(ember, [call(T3, GD, "DeleteIPSet", {})])).toEqual(["ember_touched"]);
  });

  it("keeps a row whose citations are capped a signal, though every call it cites widened", () => {
    // A burst row cites at most so many calls: a cut past the cap is not among them, and the row's own count says so.
    const refs = Array.from({ length: 3 }, (_, i) => `t/00000000-0000-4000-8000-00000000010${i}`);
    const whole = row("V-024", "ALERT_CUT_EVENT", refs, { calls: 3 });
    const capped = row("V-024", "ALERT_CUT_EVENT", refs, { calls: 4 });
    const widened = refs.map((t) => call(t, GD, "DeleteIPSet", {}));
    expect(kinds(whole, widened)).toEqual([]);
    expect(kinds(capped, widened)).toEqual(["alert_cut"]);
  });
});
