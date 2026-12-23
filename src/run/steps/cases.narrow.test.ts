import { describe, expect, it } from "vitest";
import type { Case as ShownCase } from "../../console/model/cases.js";
import { QUIET_CLOSE_MS } from "../../intel/status.js";
import { buildEvidenceStore } from "../../intel/store.js";
import { event, finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import type { CaseIndexEntry } from "../../model/case-index.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import type { Tid } from "../../model/primitives.js";
import { keptView, withKept } from "../live-snapshot.js";
import {
  type CaseNotice,
  type CaseRecord,
  type CasesResult,
  carriedCases,
  narrowedCases,
  type PriorVerdict,
} from "./cases.js";
import { closedCaseIds } from "./persist_post.js";

// A check with a narrower read (the change check a tick starts reads only the lane's last minutes) may add to an open
// case an earlier check decided, and never takes away what it did not read.

const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00.000Z") + min * 60_000).toISOString();
const sha = (c: string): string => c.repeat(64);

function entry(over: Partial<CaseIndexEntry> = {}): CaseIndexEntry {
  return {
    case_id: sha("c"),
    merged_from: [],
    opened_at: T(60),
    updated_at: T(70),
    seed_fingerprints: [sha("d")],
    status: "active_attack",
    phase: "quiet",
    severity: "high",
    case_sha256: sha("e"),
    ...over,
  };
}
const verdict = (e: CaseIndexEntry): PriorVerdict => ({
  entry: e,
  prior: { case_id: e.case_id, merged_from: [...e.merged_from], opened_at: e.opened_at, seed_fingerprints: [] },
});

// What the narrow check decided on the case: its status, severity and phase, and the source it read dark now if any.
function decided(o: {
  id?: string;
  status: CaseIndexEntry["status"];
  severity?: CaseIndexEntry["severity"];
  phase?: CaseIndexEntry["phase"];
  dark?: string[];
  unread?: string[];
  opened?: string;
}): CaseRecord {
  return {
    case: {
      case_id: o.id ?? sha("c"),
      merged_from: [],
      opened_at: o.opened ?? T(150),
      updated_at: T(150),
      seed_fingerprints: [sha("d")],
      status: o.status,
      severity: o.severity ?? "high",
      phase: o.phase ?? "live",
    },
    case_sha256: sha("f"),
    status: { status: o.status, basis: "signal", open_status: o.status, quiet_since: null },
    phase: { phase: o.phase ?? "live", dark: o.dark ?? [], ...(o.unread === undefined ? {} : { unread: o.unread }) },
    plan_request: null,
    active_since: o.status === "active_attack" ? T(150) : null,
  } as unknown as CaseRecord;
}
const notice = (kind: CaseNotice["kind"], id = sha("c")): CaseNotice => ({
  case_id: id as CaseNotice["case_id"],
  kind,
  severity: "high",
  dark: [],
  at: T(150),
  since: T(150),
});
const shownOf = (e: CaseIndexEntry) =>
  new Map([[e.case_id, { case_id: e.case_id, status: e.status, phase: e.phase } as unknown as ShownCase]]);
const narrow = (e: CaseIndexEntry, r: CaseRecord, notices: CaseNotice[] = []): CasesResult =>
  narrowedCases({ cases: [r], notices }, [verdict(e)], shownOf(e));

describe("a narrow check never takes away from an open case what it did not read", () => {
  it("an attack it decides suspected stays an attack: carried with its line and view, and its notices dropped", () => {
    const e = entry();
    const out = narrow(e, decided({ status: "suspected", phase: "blind" }), [notice("blinded")]);
    expect(out.cases).toEqual([]);
    expect(out.notices).toEqual([]);
    expect(out.carried?.map((c) => [c.entry, c.view?.status])).toEqual([[e, "active_attack"]]);
  });

  it("a lower severity, a blind phase from a read that only did not reach back, or a quiet phase is no change", () => {
    for (const r of [
      decided({ status: "active_attack", severity: "medium" }),
      decided({ status: "active_attack", phase: "blind", unread: ["trail:org"] }),
      decided({ status: "active_attack", phase: "quiet" }),
    ]) {
      const e = entry({ phase: "live" });
      const out = narrow(e, r);
      expect(out.cases).toEqual([]);
      expect(out.carried?.[0]?.entry).toEqual(e);
    }
  });

  it("records newly witnessed onset on an unchanged attack without replacing its wider verdict", () => {
    const prior = entry({ phase: "live" });
    const onset = { at: T(61), event: event().tid };
    const read = {
      ...decided({ status: "active_attack", severity: "medium" }),
      episodes: { onset },
      active_since: onset.at,
    };
    const result = narrow(prior, read, [notice("under_attack")]);
    expect(result.cases).toEqual([]);
    expect(result.carried?.[0]?.entry).toEqual({ ...prior, episodes: { onset } });
    expect(result.notices).toEqual([]);
  });

  it("a raise to attack is kept at once, with its notice, its earliest opening, the earlier phase and the earlier view", () => {
    const e = entry({ status: "suspected", phase: "quiet" });
    const out = narrow(e, decided({ status: "active_attack", phase: "blind", unread: ["trail:org"] }), [
      notice("under_attack"),
    ]);
    expect(out.cases.map((r) => [r.case.status, r.case.phase, r.case.opened_at, r.phase.unread])).toEqual([
      ["active_attack", "quiet", e.opened_at, undefined],
    ]);
    expect(out.notices.map((n) => n.kind)).toEqual(["under_attack"]);
    // The earlier line's seeds and merges stay, so the next wider check seeds the case from all of them.
    const wider = narrow(entry({ status: "suspected", seed_fingerprints: [sha("a")], merged_from: [sha("b")] }), {
      ...decided({ status: "active_attack" }),
    });
    expect(wider.cases.map((r) => [r.case.seed_fingerprints, r.case.merged_from])).toEqual([
      [[sha("a"), sha("d")], [sha("b")]],
    ]);
    expect(out.kept?.get(e.case_id)?.status).toBe("suspected");
    expect(out.carried ?? []).toEqual([]);
  });

  it("a raise of severity keeps the earlier status, and a source it read dark now makes the case blind", () => {
    const e = entry();
    const sev = narrow(e, decided({ status: "suspected", severity: "critical" }));
    expect(sev.cases.map((r) => [r.case.status, r.case.severity])).toEqual([["active_attack", "critical"]]);
    const dark = narrow(e, decided({ status: "active_attack", phase: "blind", dark: ["trail:org"] }));
    expect(dark.cases.map((r) => [r.case.phase, r.phase.dark])).toEqual([["blind", ["trail:org"]]]);
  });

  it("a signed close or downgrade it reads moves the status down, with the earlier view kept under it", () => {
    for (const [basis, status] of [
      ["signed_close", "closed"],
      ["signed_downgrade", "suspected"],
    ] as const) {
      const r = decided({ status, phase: "quiet" });
      const out = narrow(entry(), { ...r, status: { ...r.status, basis } } as CaseRecord);
      expect(out.cases.map((x) => x.case.status)).toEqual([status]);
      expect(out.kept?.has(sha("c"))).toBe(true);
    }
  });

  it("an actor it saw now makes a quiet case live; a case no open verdict holds is the check's own", () => {
    const live = narrow(entry({ phase: "quiet" }), decided({ status: "active_attack", phase: "live" }));
    expect(live.cases.map((r) => r.case.phase)).toEqual(["live"]);
    const fresh = decided({ id: sha("9"), status: "suspected", phase: "blind", unread: ["trail:org"] });
    expect(narrow(entry(), fresh).cases).toEqual([fresh]);
    const closed = decided({ status: "suspected" });
    expect(narrow(entry({ status: "closed" }), closed).cases).toEqual([closed]);
  });
});

describe("a narrow check carries what it did not decide without lowering or closing it", () => {
  const stop = {
    ...event(),
    tid: "t/00000000-0000-4000-8000-000000000001" as Tid,
    time: T(30),
    event_name: "StopLogging",
    event_source: "cloudtrail.amazonaws.com",
    read_only: false,
  };
  const fp = fingerprintFor("V-002", 1, ["narrow-1"]);
  const unresolved = {
    ...finding(),
    finding_id: findingIdFor(fp),
    fingerprint: fp,
    rule_id: "V-002",
    mode: "log",
    state: "PERSISTING",
    first_seen: T(30),
    last_seen: T(30),
    evidence: [{ ref: stop.tid, fields: ["event_name"], ahash_at_eval: "a".repeat(64) }],
    facts: { check: "ev_bucket_unresolved", keyed_by: "event", target: "unresolved" },
  } as unknown as Finding;
  const carry = (e: CaseIndexEntry, now: string, narrowRead: boolean) =>
    carriedCases({
      store: buildEvidenceStore({
        run_id: RUN_ID,
        profile: "log",
        aws_now: now,
        horizon: now,
        evidence: [],
        events: [stop as never],
        findings: [unresolved],
        history: { baseline: [], resolved: [] },
        aggregates: null,
        coverage: { receipts: [], controls: [], regions_by_account: {}, clusters: [] },
        watching_since: T(0),
        deployment: [],
      }),
      verdicts: [verdict(e)],
      decided: [],
      decisions: [],
      sources: [{ id: "trail:org", read_from: T(0), read_through: T(20_000), dark: [] } as never],
      tick_ms: 15 * 60_000,
      shown: shownOf(e),
      narrow: narrowRead,
    })[0]?.entry.status;

  it("an attack the board reads a reason to lower is lowered by a full check, not by a narrow one", () => {
    const e = entry({ seed_fingerprints: [fp] });
    expect(carry(e, T(120), false)).toBe("suspected");
    expect(carry(e, T(120), true)).toBe("active_attack");
  });

  it("a suspected case a week quiet closes on a full check's read, never on a narrow one's", () => {
    const e = entry({ status: "suspected" });
    const week = T(70 + QUIET_CLOSE_MS / 60_000);
    expect(carry(e, week, false)).toBe("closed");
    expect(carry(e, week, true)).toBe("suspected");
  });
});

describe("the view a narrow raise lays over the one Now showed", () => {
  const actor = (id: string, first: string, last: string, role: "origin" | "created") =>
    ({ actor_id: id, first_seen: first, last_seen: last, role_in_case: role, state: "active" }) as never;
  const line = (s: string) => [s] as never;
  const was = {
    case_id: sha("c"),
    status: "suspected",
    phase: "quiet",
    headline: line("suspected words"),
    blast_radius: { basis: "simulator", jewels: [], principals_reachable: 0, complete: true, missing: [] },
    severity: { word: "high" },
    opened_at: T(60),
    updated_at: T(70),
    actors: [actor("a/one", T(60), T(70), "origin")],
    timeline: [{ id: "t/1", at: T(60), cites: ["e/1"] }],
    findings: ["f/1"],
    evidence: [{ id: "e/1" }],
    could_not_check: [line("was off from 06:61 to 06:62")],
    still_exposed: [],
  } as unknown as ShownCase;
  const next = {
    ...was,
    status: "active_attack",
    headline: line("attack words"),
    severity: { word: "critical" },
    updated_at: T(150),
    actors: [actor("a/one", T(140), T(150), "created"), actor("a/two", T(145), T(150), "created")],
    timeline: [{ id: "t/2", at: T(145), cites: ["e/2"] }],
    findings: ["f/2"],
    evidence: [{ id: "e/2" }],
    could_not_check: [],
  } as unknown as ShownCase;

  it("keeps every actor at its place and earliest sighting, every step and gap line, and takes the raise", () => {
    const v = keptView(was, next);
    expect([v.status, v.severity.word, v.headline, v.opened_at, v.updated_at]).toEqual([
      "active_attack",
      "critical",
      ["attack words"],
      T(60),
      T(150),
    ]);
    expect(v.actors.map((a) => [a.actor_id, a.role_in_case, a.first_seen, a.last_seen])).toEqual([
      ["a/one", "origin", T(60), T(150)],
      ["a/two", "created", T(145), T(150)],
    ]);
    expect(v.timeline.map((t) => t.id)).toEqual(["t/1", "t/2"]);
    expect([v.findings, v.evidence.map((e) => e.id)]).toEqual([
      ["f/1", "f/2"],
      ["e/1", "e/2"],
    ]);
    expect(v.could_not_check).toEqual([["was off from 06:61 to 06:62"]]);
    // A severity it did not raise keeps the earlier words; a status it did not raise keeps the earlier headline.
    const same = keptView(was, {
      ...next,
      status: "suspected",
      severity: { word: "high", because: ["narrow"] },
    } as never);
    expect([same.severity, same.headline]).toEqual([was.severity, was.headline]);
    // Laid over only the case it was kept for.
    const other = { ...next, case_id: sha("9") } as ShownCase;
    expect(withKept([next, other], new Map([[sha("c"), was]]))).toEqual([v, other]);
    expect(withKept([next], undefined)).toEqual([next]);
    // A line both views hold is told once.
    expect(keptView(was, { ...next, could_not_check: was.could_not_check }).could_not_check).toHaveLength(1);
  });

  it("uses the episode the index established and clears a start the current evidence cannot date", () => {
    const onset = { at: T(100), event: event().tid };
    const attack = { ...was, status: "active_attack", episodes: { onset }, active_since: onset.at } as ShownCase;
    const reopened = { at: T(140), event: "t/00000000-0000-4000-8000-000000000002" };
    const current = { ...next, episodes: { onset, reopened }, active_since: reopened.at };
    expect(keptView(attack, current)).toMatchObject({ episodes: current.episodes, active_since: reopened.at });
    expect(keptView(attack, next).active_since).toBeUndefined();
    expect(keptView(attack, next).episodes).toBeUndefined();
    expect(keptView(attack, { ...next, status: "contained" }).active_since).toBeUndefined();
  });
});

describe("the closes a run records beside an attack page", () => {
  it("names every case the run closed, decided or carried, signed or quiet, and no open one", () => {
    const signed = decided({ id: sha("1"), status: "closed" });
    const open = decided({ id: sha("2"), status: "active_attack" });
    const quiet = { entry: entry({ case_id: sha("3"), status: "closed" }), view: null, status: {} } as never;
    const carriedOpen = { entry: entry({ case_id: sha("4") }), view: null, status: {} } as never;
    expect(closedCaseIds({ cases: [signed, open], notices: [], carried: [quiet, carriedOpen] })).toEqual([
      sha("1"),
      sha("3"),
    ]);
    expect(closedCaseIds(null)).toEqual([]);
  });
});
