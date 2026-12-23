import { describe, expect, it } from "vitest";
import type { Evidence, Case as ShownCase } from "../../console/model/cases.js";
import type { CoverageSource } from "../../intel/coverage-phase.js";
import { buildEvidenceStore } from "../../intel/store.js";
import { ACCOUNT, event, RUN_ID } from "../../model/__fixtures__/samples.js";
import type { CaseIndexEntry } from "../../model/case-index.js";
import type { EventRecord } from "../../model/event.js";
import type { Tid } from "../../model/primitives.js";
import { earlierView, withEarlier } from "../live-snapshot.js";
import { callsReadAgain, earlierViewsOf, inRead, type PriorVerdict, unreadByRun } from "./cases.js";
import type { CaseRecord } from "./common.js";

// Whether a run read again the calls an earlier view of a case showed: a call it holds is read; one older than its
// window is gone from what any read can see; one after the read's end, before where a short read reached, or where
// nothing was read is unread, and the run names its read there.

const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00.000Z") + min * 60_000).toISOString();
const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

function storeOf(events: EventRecord[]) {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "log",
    aws_now: T(120),
    horizon: T(105),
    evidence: [],
    events,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    watching_since: T(0),
    deployment: [],
  });
}

function held(n: number, min: number): EventRecord {
  return JSON.parse(JSON.stringify({ ...event(), tid: `t/${uuid(n)}` as Tid, time: T(min) })) as EventRecord;
}

function ev(n: number, min: number, over: Partial<Evidence> = {}): Evidence {
  return {
    id: `ev/t-${uuid(n)}`,
    at: T(min),
    source: "cloudtrail",
    account: ACCOUNT,
    region: "us-east-1",
    name: "CreateRole",
    event_id: uuid(n),
    says: ["CloudTrail recorded CreateRole."],
    fields: [],
    actor_ids: [],
    ...over,
  } as Evidence;
}

const viewOf = (evidence: Evidence[], over: Partial<ShownCase> = {}) =>
  ({ case_id: "c".repeat(64), status: "suspected", evidence, ...over }) as unknown as ShownCase;

// The home region read from a day before to the read's end: whole, or from where a short read reached.
const read = (from: number, to = 105, region: string | null = "us-east-1"): CoverageSource =>
  ({
    id: `trail:${ACCOUNT}:us-east-1`,
    account: ACCOUNT,
    region,
    read_from: T(from),
    read_through: T(to),
    dark: [],
  }) as CoverageSource;

const WINDOW = T(-1440);

// The run as Runs names it: a change check, by its start.
const CHECK = (min: number) => ({ kind: "change_check", started: T(min) }) as const;

describe("whether a run read a case's calls again", () => {
  it("a call the run holds is read", () => {
    expect(unreadByRun(viewOf([ev(1, 110)]), storeOf([held(1, 110)]), [read(-1440)], WINDOW)).toBe("read");
  });

  it("a call after the read's end is unread, and the run names the read it made there", () => {
    expect(unreadByRun(viewOf([ev(1, 100), ev(2, 110)]), storeOf([held(1, 100)]), [read(-1440)], WINDOW)).toEqual({
      from: T(-1440),
      to: T(105),
    });
  });

  it("a call before where a short read reached, inside the window, is unread", () => {
    expect(unreadByRun(viewOf([ev(1, 30)]), storeOf([]), [read(60)], WINDOW)).toEqual({ from: T(60), to: T(105) });
  });

  it("a call older than the window is gone: no read could see it again", () => {
    expect(unreadByRun(viewOf([ev(1, -1500)]), storeOf([]), [read(-1440)], WINDOW)).toBe("read");
  });

  it("a call inside what the read vouches for that it does not hold is not called unread", () => {
    expect(unreadByRun(viewOf([ev(1, 30)]), storeOf([]), [read(-1440)], WINDOW)).toBe("read");
  });

  it("a call where nothing was read is unread, with no read to name", () => {
    expect(unreadByRun(viewOf([ev(1, 30, { region: "eu-west-1" })]), storeOf([]), [read(-1440)], WINDOW)).toBeNull();
    expect(unreadByRun(viewOf([ev(1, 30)]), storeOf([]), [read(-1440, -1440)], WINDOW)).toBeNull();
  });

  it("a global call is read where the account logs it, and a source of every region covers it", () => {
    const global = viewOf([ev(1, 110, { region: "global" })]);
    expect(unreadByRun(global, storeOf([]), [read(-1440)], WINDOW)).toEqual({ from: T(-1440), to: T(105) });
    expect(unreadByRun(global, storeOf([]), [read(-1440, 120, null)], WINDOW)).toBe("read");
  });

  it("a record that is not a call is no part of the event read", () => {
    const inventory = viewOf([ev(1, 110, { source: "inventory", id: "ev/e-1", event_id: null })]);
    expect(unreadByRun(inventory, storeOf([]), [read(-1440)], WINDOW)).toBe("read");
  });
});

describe("the cases a run keeps as they were shown", () => {
  const id = "c".repeat(64);
  const entry = (status: CaseIndexEntry["status"]): CaseIndexEntry => ({
    case_id: id,
    merged_from: [],
    opened_at: T(100),
    updated_at: T(110),
    seed_fingerprints: [id],
    status,
    phase: "quiet",
    severity: "critical",
    case_sha256: "e".repeat(64),
  });
  const verdict = (e: CaseIndexEntry): PriorVerdict => ({
    entry: e,
    prior: { case_id: e.case_id, merged_from: [], opened_at: e.opened_at, seed_fingerprints: [...e.seed_fingerprints] },
  });
  const decided = [{ case: { case_id: id, merged_from: [] } } as unknown as CaseRecord];
  const keep = (status: CaseIndexEntry["status"], shownStatus: ShownCase["status"] = "suspected") =>
    earlierViewsOf({
      decided,
      carried: [],
      verdicts: [verdict(entry(status))],
      shown: new Map([[id, viewOf([ev(1, 110)], { status: shownStatus })]]),
      store: storeOf([]),
      sources: [read(-1440)],
      from: WINDOW,
      check: CHECK(120),
    });

  it("an open case an earlier run decided, decided again without its calls, keeps its view", () => {
    expect([...keep("suspected").keys()]).toEqual([id]);
  });

  it("a case no open verdict holds, or one shown closed, is this run's own", () => {
    expect(keep("closed").size).toBe(0);
    expect(keep("suspected", "closed").size).toBe(0);
  });

  it("a carried case without its calls keeps its view too", () => {
    const view = viewOf([ev(1, 110)]);
    const out = earlierViewsOf({
      decided: [],
      carried: [{ entry: entry("suspected"), view, status: {} as never }],
      verdicts: [verdict(entry("suspected"))],
      shown: new Map(),
      store: storeOf([]),
      sources: [read(-1440)],
      from: WINDOW,
      check: CHECK(120),
    });
    expect(out.get(id)).toEqual({ view, read: { from: T(-1440), to: T(105) }, check: CHECK(120) });
  });
});

describe("the view of a case kept as it was shown", () => {
  const was = {
    case_id: "c".repeat(64),
    status: "suspected",
    phase: "live",
    severity: { word: "critical", because: ["earlier"], confidence: { level: "partial" } },
    headline: ["Role made: role session ", { estate: "site-admin/admin" }, ""],
    updated_at: T(110),
    actors: [{ actor_id: "a/one", first_seen: T(100), last_seen: T(110), state: "active" }],
    timeline: [{ id: "t/1", at: T(100) }],
    findings: ["f/1"],
    evidence: [ev(1, 110)],
    confidence: { level: "partial", basis: { statements_confirmed: 2 } },
    could_not_check: [["What they can reach was not fully checked."]],
    still_exposed: [],
    response: { state: "ready", contain_plan_id: "p/earlier", secure_plan_id: null, not_suggested: null },
    agent: { investigated: true, turns: 3, dropped: {}, models: [] },
    holds_expire_at: null,
    object_reads_checked: false,
    blast_radius: { basis: "graph", jewels: [], principals_reachable: 0, complete: true, missing: [] },
  } as unknown as ShownCase;
  const next = {
    ...was,
    phase: "quiet",
    severity: { word: "critical", because: ["now"], confidence: { level: "weak" } },
    headline: ["Role made"],
    updated_at: T(105),
    actors: [],
    timeline: [],
    findings: ["f/1"],
    evidence: [],
    confidence: { level: "weak", basis: { statements_confirmed: 0 } },
    could_not_check: [["Warden has not worked out what they can reach."], ["x1 was off from 06:01 to 06:02"]],
    response: { state: "none", contain_plan_id: null, secure_plan_id: null, not_suggested: ["Nothing to suggest."] },
    agent: { investigated: false, turns: 0, dropped: {}, models: [] },
  } as unknown as ShownCase;
  const line = (check: string) =>
    `The change check of ${check} read events from 7 Sep 2026, 06:00 UTC to 8 Sep 2026, 07:45 UTC and did not read this case's calls again, so what is shown is from an earlier check.`;
  const range = { from: T(-1440), to: T(105) };

  it("keeps who, the records, the steps and how sure; takes this run's phase and response; says the read first", () => {
    const v = earlierView(was, next, { read: range, check: CHECK(120) });
    expect([v.headline, v.actors, v.timeline, v.evidence, v.confidence, v.severity]).toEqual([
      was.headline,
      was.actors,
      was.timeline,
      was.evidence,
      was.confidence,
      was.severity,
    ]);
    expect([v.status, v.phase, v.updated_at, v.response, v.agent]).toEqual([
      "suspected",
      "quiet",
      T(110),
      next.response,
      next.agent,
    ]);
    // The read first, then what the earlier view could not check, then this run's gap lines.
    expect(v.could_not_check).toEqual([
      [line("8 Sep 2026, 08:00 UTC")],
      ["What they can reach was not fully checked."],
      ["x1 was off from 06:01 to 06:02"],
    ]);
  });

  it("takes this run's heading when this run named an actor of its own", () => {
    const actor = { actor_id: "a/two", first_seen: T(100), last_seen: T(104), state: "active" };
    const named = { ...next, headline: ["Role made: role session ", { estate: "other/admin" }, ""], actors: [actor] };
    const v = earlierView(was, named as unknown as ShownCase, { read: range, check: CHECK(120) });
    expect(v.headline).toEqual(named.headline);
    expect(v.actors.map((a) => a.actor_id)).toEqual(["a/one", "a/two"]);
  });

  it("a second such run tells only its own read; with nothing read there it says so", () => {
    const twice = earlierView(earlierView(was, next, { read: range, check: CHECK(120) }), next, {
      read: range,
      check: CHECK(180),
    });
    const lines = twice.could_not_check.map((s) => s.join("")).filter((s) => s.endsWith("from an earlier check."));
    expect(lines).toEqual([line("8 Sep 2026, 09:00 UTC")]);
    expect(earlierView(was, next, { read: null, check: CHECK(120) }).could_not_check[0]).toEqual([
      "The change check of 8 Sep 2026, 08:00 UTC read no events where this case's calls were made, so what is shown is from an earlier check.",
    ]);
  });

  it("is laid over only the cases kept, decided or carried", () => {
    const other = { ...next, case_id: "9".repeat(64) } as ShownCase;
    const kept = new Map([[was.case_id, { view: was, read: range, check: CHECK(120) }]]);
    expect(withEarlier([next, other], kept)).toEqual([
      earlierView(was, next, { read: range, check: CHECK(120) }),
      other,
    ]);
    expect(withEarlier([next], undefined)).toEqual([next]);
  });
});

describe("a kept view never lowers or hides what the case was rated and reaches", () => {
  const jewel = (name: string, how: string) => ({
    jewel: { estate: name },
    class: "data",
    how: [how],
    certainty: "allowed",
    since: T(100),
    evidence: [],
  });
  const was = {
    case_id: "c".repeat(64),
    status: "suspected",
    phase: "live",
    severity: { word: "critical", because: ["it reaches a jewel"], confidence: { level: "partial" } },
    headline: ["Role made"],
    updated_at: T(110),
    actors: [{ actor_id: "a/one", first_seen: T(100), last_seen: T(110), state: "active" }],
    timeline: [],
    findings: [],
    evidence: [ev(1, 110)],
    confidence: { level: "partial" },
    could_not_check: [],
    still_exposed: [],
    response: { state: "none" },
    agent: { investigated: false, turns: 0, dropped: {}, models: [] },
    holds_expire_at: null,
    object_reads_checked: false,
    blast_radius: {
      basis: "simulator",
      jewels: [jewel("ledger", "earlier")],
      principals_reachable: 4,
      complete: true,
      missing: [],
    },
    unread: [{ kind: "trail", name: { estate: "trail:old" } }],
    dark: [{ kind: "trail", name: { estate: "trail:old" }, from: T(90), by_case_actor: false, fallback: null }],
  } as unknown as ShownCase;
  const { unread: _u, dark: _d, ...plain } = was;
  const next = {
    ...plain,
    phase: "quiet",
    severity: { word: "high", because: ["no reach read"], confidence: { level: "weak" } },
    actors: [],
    evidence: [],
    blast_radius: {
      basis: "graph",
      jewels: [jewel("ledger", "now"), jewel("payroll", "now")],
      principals_reachable: 2,
      complete: false,
      missing: [["Resource policies were not evaluated."]],
    },
  } as unknown as ShownCase;
  const range = { from: T(-1440), to: T(105) };

  it("keeps the reach-based Critical through a run that did not read the calls; a higher rating of its own replaces it", () => {
    expect(earlierView(was, next, { read: range, check: CHECK(120) }).severity).toEqual(was.severity);
    const higher = { ...was, severity: { ...was.severity, word: "high" } } as ShownCase;
    const raised = { ...next, severity: { ...next.severity, word: "critical" } } as ShownCase;
    expect(earlierView(higher, raised, { read: range, check: CHECK(120) }).severity).toEqual(raised.severity);
  });

  it("shows every jewel either read, this run's entry first, and is complete only when both reads were", () => {
    const r = earlierView(was, next, { read: range, check: CHECK(120) }).blast_radius;
    expect(r.jewels.map((j) => [j.jewel.estate, j.how])).toEqual([
      ["ledger", ["now"]],
      ["payroll", ["now"]],
    ]);
    expect([r.principals_reachable, r.complete, r.missing, r.basis]).toEqual([
      4,
      false,
      next.blast_radius.missing,
      "graph",
    ]);
    const both = { ...next, blast_radius: { ...next.blast_radius, complete: true, missing: [] } } as ShownCase;
    expect(earlierView(was, both, { read: range, check: CHECK(120) }).blast_radius.complete).toBe(true);
    const none = { ...next, blast_radius: { ...was.blast_radius, jewels: [], basis: "tier_only" } } as ShownCase;
    expect(earlierView(was, none, { read: range, check: CHECK(120) }).blast_radius.basis).toBe("simulator");
  });

  it("names the sources this run read dark or not in full, and none it did not", () => {
    const v = earlierView(was, next, { read: range, check: CHECK(120) });
    expect([v.unread, v.dark]).toEqual([undefined, undefined]);
    const dark = { ...next, dark: was.dark, unread: was.unread } as ShownCase;
    expect([
      earlierView(was, dark, { read: range, check: CHECK(120) }).unread,
      earlierView(was, dark, { read: range, check: CHECK(120) }).dark,
    ]).toEqual([was.unread, was.dark]);
  });
});

describe("which sentence a case kept from an earlier view carries", () => {
  const id = "c".repeat(64);
  const entry: CaseIndexEntry = {
    case_id: id,
    merged_from: [],
    opened_at: T(100),
    updated_at: T(110),
    seed_fingerprints: [id],
    status: "suspected",
    phase: "quiet",
    severity: "critical",
    case_sha256: "e".repeat(64),
  };
  const verdicts: PriorVerdict[] = [
    { entry, prior: { case_id: id, merged_from: [], opened_at: T(100), seed_fingerprints: [id] } },
  ];
  const decided = [{ case: { case_id: id, merged_from: [] } } as unknown as CaseRecord];
  const E = (n: number) => `ev/t-${uuid(n)}`;
  // A view whose one step cites the calls the case rests on, and a later call of its actors past the read's end.
  const resting = (calls: Evidence[]) =>
    viewOf([...calls, ev(9, 110)], {
      timeline: [{ id: "t/1", at: T(100), cites: calls.map((c) => c.id) }],
    } as unknown as Partial<ShownCase>);
  const keptOf = (view: ShownCase, store: ReturnType<typeof storeOf>, sources: CoverageSource[]) =>
    earlierViewsOf({
      decided,
      carried: [],
      verdicts,
      shown: new Map([[id, view]]),
      store,
      sources,
      from: WINDOW,
      check: CHECK(120),
    }).get(id);
  const whole = { from: T(-1440), to: T(105) };
  const elsewhere = (from: number, to: number) =>
    ({ ...read(from, to, "eu-west-1"), id: `trail:${ACCOUNT}:eu-west-1` }) as CoverageSource;

  it("calls the run holds, or inside its CloudTrail read, are read again: only the later call is not", () => {
    expect(keptOf(resting([ev(1, 100)]), storeOf([held(1, 100)]), [read(-1440)])).toEqual({
      view: resting([ev(1, 100)]),
      read: whole,
      again: true,
      check: CHECK(120),
    });
    expect(keptOf(resting([ev(1, 100)]), storeOf([]), [read(-1440)])?.again).toBe(true);
    // Held past the read's end, it is read; a cited record that is no call is no part of the event read.
    expect(keptOf(resting([ev(1, 108)]), storeOf([held(1, 108)]), [read(-1440)])?.again).toBe(true);
    const inventory = ev(2, 110, { source: "inventory", id: "ev/e-2", event_id: null });
    expect(keptOf(resting([ev(1, 100), inventory]), storeOf([held(1, 100)]), [read(-1440)])?.again).toBe(true);
  });

  it("a cited call after the read's end, before where a short read reached, or older than the window is not read again", () => {
    expect(keptOf(resting([ev(1, 108)]), storeOf([]), [read(-1440)])).toEqual({
      view: resting([ev(1, 108)]),
      read: whole,
      check: CHECK(120),
    });
    const short = keptOf(resting([ev(1, 30)]), storeOf([]), [read(60)]);
    expect([short?.again, short?.read]).toEqual([undefined, { from: T(60), to: T(105) }]);
    const old = keptOf(resting([ev(1, -1500)]), storeOf([]), [read(-1440)]);
    expect([old?.again, old?.read]).toEqual([undefined, whole]);
  });

  it("a cited call where the read failed or read nothing is not read again, with no read to name", () => {
    const call = ev(1, 100, { region: "eu-west-1" });
    const failed = keptOf(resting([call]), storeOf([]), [read(-1440), elsewhere(-1440, -1440)]);
    expect([failed?.again, failed?.read]).toEqual([undefined, null]);
    const nowhere = keptOf(resting([ev(1, 100, { region: null })]), storeOf([]), [read(-1440)]);
    expect([nowhere?.again, nowhere?.read]).toEqual([undefined, null]);
  });

  it("a span of another source in the same account and region never stands for a CloudTrail read", () => {
    const audit = { ...read(-1440, 120), id: "eks_audit:cluster-1" } as CoverageSource;
    const v = resting([ev(1, 100)]);
    expect(inRead(ev(1, 100), storeOf([]), [audit])).toBe(false);
    expect(callsReadAgain(v, storeOf([]), [audit, read(-1440, 90)])).toEqual({ from: T(-1440), to: T(90) });
    expect(keptOf(v, storeOf([]), [audit, read(-1440, 90)])?.again).toBeUndefined();
  });

  it("with every cited call read and the later call where nothing was read, it says so; a view with no step judges every call", () => {
    const later = viewOf([ev(1, 100), ev(9, 110, { region: "eu-west-1" })], {
      timeline: [{ id: "t/1", at: T(100), cites: [E(1)] }],
    } as unknown as Partial<ShownCase>);
    const none = keptOf(later, storeOf([held(1, 100)]), [read(-1440), elsewhere(-1440, -1440)]);
    expect([none?.again, none?.read]).toEqual([true, null]);
    expect(callsReadAgain(viewOf([ev(1, 100), ev(9, 110)]), storeOf([held(1, 100)]), [read(-1440)])).toEqual(whole);
  });

  it("prints the true sentence for calls read again, and replaces an older line in main's words, never doubles it", () => {
    const old =
      "The check of 8 Sep 2026, 07:51 UTC read events from 7 Sep 2026, 06:00 UTC to 8 Sep 2026, 07:30 UTC and did not read this case's calls again, so what is shown is from an earlier check.";
    const was = {
      ...resting([ev(1, 100)]),
      actors: [],
      findings: [],
      still_exposed: [],
      could_not_check: [[old], ["Other."]],
      severity: { word: "high" },
      blast_radius: { basis: "graph", jewels: [], principals_reachable: 0, complete: true, missing: [] },
    } as unknown as ShownCase;
    const next = { ...was, could_not_check: [] } as unknown as ShownCase;
    const lines = (r: ShownCase["could_not_check"]) => r.map((x) => x.join(""));
    expect(lines(earlierView(was, next, { read: whole, again: true, check: CHECK(120) }).could_not_check)).toEqual([
      "The change check of 8 Sep 2026, 08:00 UTC read this case's calls again; it read events from 7 Sep 2026, 06:00 UTC to 8 Sep 2026, 07:45 UTC, so the case's records from outside that read are from an earlier check.",
      "Other.",
    ]);
    expect(lines(earlierView(was, next, { read: null, again: true, check: CHECK(120) }).could_not_check)[0]).toBe(
      "The change check of 8 Sep 2026, 08:00 UTC read this case's calls again but no events where some of the case's other records were made, so those records are from an earlier check.",
    );
    const full = { kind: "full_scan", started: T(120) } as const;
    expect(lines(earlierView(was, next, { read: whole, check: full }).could_not_check)[0]).toMatch(
      /^The full scan of 8 Sep 2026, 08:00 UTC read events from/u,
    );
  });
});
