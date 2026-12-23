import { describe, expect, it } from "vitest";
import type { Case as ShownCase } from "../../console/model/cases.js";
import { type CoverageSource, heldDarkUnder, type TrailStart } from "../../intel/coverage-phase.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { CaseIndex, type CaseIndexEntry } from "../../model/case-index.js";
import type { AccountId, IsoDateTime } from "../../model/primitives.js";
import { caseIndexOf, mendedView } from "../live-snapshot.js";
import { type CaseRecord, type CasesResult, narrowedCases, type PriorVerdict } from "./cases.js";

// A check with a narrower read that reads a source's start has read enough to say that source logs again: on every open
// case an earlier verdict held dark by it, decided, raised or carried alike. It reads nothing else back.

const T = (min: number): IsoDateTime =>
  new Date(Date.parse("2026-09-08T06:00:00.000Z") + min * 60_000).toISOString() as IsoDateTime;
const sha = (c: string): string => c.repeat(64);
const ACCOUNT = "123456789012" as AccountId;
const EAST = `trail:${ACCOUNT}:us-east-1`;
const WEST = `trail:${ACCOUNT}:us-west-2`;
// The keyed ARNs of the trail whose stop opened the window, and of another trail.
const OURS = "a".repeat(32);
const THEIRS = "b".repeat(32);
const held = (source: string, trails = [OURS]) => ({ source, since: T(100), trails });

// An index line, blind by EAST since its stop at T(100) unless it says otherwise.
function entry(over: Partial<CaseIndexEntry> = {}): CaseIndexEntry {
  const e: CaseIndexEntry = {
    case_id: sha("c"),
    merged_from: [],
    opened_at: T(60),
    updated_at: T(70),
    seed_fingerprints: [sha("d")],
    status: "active_attack",
    phase: "blind",
    severity: "high",
    case_sha256: sha("e"),
    dark: [held(EAST)],
    ...over,
  };
  if (e.phase === "blind") return e;
  const { dark: _none, ...rest } = e;
  return rest;
}
const verdict = (e: CaseIndexEntry): PriorVerdict => ({
  entry: e,
  prior: { case_id: e.case_id, merged_from: [...e.merged_from], opened_at: e.opened_at, seed_fingerprints: [] },
});

// The case as Now last showed it: dark by `dark` since the stop at T(100), its evidence in us-east-1 from T(60) to T(90).
function view(e: CaseIndexEntry, dark: string[], o: { actors?: boolean; region?: string } = {}): ShownCase {
  return {
    case_id: e.case_id,
    status: e.status,
    phase: e.phase,
    actors: o.actors === false ? [] : [{ actor_id: "a/ops", first_seen: T(60), last_seen: T(90) }],
    evidence: [
      { id: "e/1", at: T(60), account: ACCOUNT, region: o.region ?? "us-east-1" },
      { id: "e/2", at: T(90), account: ACCOUNT, region: o.region ?? "us-east-1" },
    ],
    could_not_check: [],
    ...(dark.length === 0
      ? {}
      : {
          dark: dark.map((id) => ({
            kind: "trail",
            name: { estate: id },
            from: T(100),
            by_case_actor: false,
            fallback: null,
          })),
        }),
  } as unknown as ShownCase;
}

// The narrow check's own source of `id`: read from T(140) to T(150), with the starts and windows it read.
// A start given as a time alone is a start of OURS.
const source = (
  id: string,
  o: {
    starts?: (IsoDateTime | TrailStart)[];
    stops?: TrailStart[];
    selectors?: TrailStart[];
    dark?: CoverageSource["dark"];
    stopped?: string[];
  } = {},
): CoverageSource => ({
  id,
  account: ACCOUNT,
  region: (id === WEST ? "us-west-2" : "us-east-1") as CoverageSource["region"],
  read_from: T(140),
  read_through: T(150),
  dark: o.dark ?? [],
  ...(o.stopped === undefined ? {} : { stopped: o.stopped }),
  ...(o.stops === undefined ? {} : { stops: o.stops }),
  ...(o.selectors === undefined ? {} : { selectors: o.selectors }),
  ...(o.starts === undefined
    ? {}
    : { starts: o.starts.map((x) => (typeof x === "string" ? { at: x, trail: OURS } : x)) }),
});
const read = (sources: CoverageSource[]) => ({ sources, now: T(150), horizon: T(150), tick_ms: 15 * 60_000 });

// The intel case a check decided for an index line.
const decidedCase = (e: CaseIndexEntry) => ({
  case_id: e.case_id,
  merged_from: [],
  opened_at: e.opened_at,
  updated_at: T(150),
  seed_fingerprints: [sha("d")],
  status: e.status,
  severity: "high",
  phase: e.phase,
});

// A case the check carried (decided nothing for), with its earlier line and view.
function carriedRun(e: CaseIndexEntry, v: ShownCase, sources: CoverageSource[]): CasesResult {
  const carried = [{ entry: e, view: v, status: { status: e.status, basis: "carried", open_status: e.status } }];
  return narrowedCases(
    { cases: [], notices: [], carried } as unknown as CasesResult,
    [verdict(e)],
    new Map([[e.case_id, v]]),
    read(sources),
  );
}

describe("a check that reads a source's start says it logs again, and reads nothing else back", () => {
  it("the held window closes at the first start read at or after its stop, stays open with none, and a source not read is named", () => {
    const hold = [{ id: EAST, since: T(100), trails: [OURS] }];
    const back = heldDarkUnder([source(EAST, { starts: [T(95), T(142), T(146)] })], hold);
    expect(back.sources[0]?.dark).toEqual([{ from: T(100), to: T(142) }]);
    expect(heldDarkUnder([source(EAST, { starts: [T(95)] })], hold).sources[0]?.dark).toEqual([
      { from: T(100), to: null },
    ]);
    // The check read the stop and the start itself: one window, not two.
    const both = heldDarkUnder([source(EAST, { starts: [T(142)], dark: [{ from: T(100), to: T(142) }] })], hold);
    expect(both.sources[0]?.dark).toEqual([{ from: T(100), to: T(142) }]);
    expect(heldDarkUnder([source(WEST, { starts: [T(142)] })], hold)).toEqual({
      sources: [source(WEST, { starts: [T(142)] })],
      unread: [EAST],
    });
    // A start of a source no earlier verdict held dark opens and closes nothing.
    expect(heldDarkUnder([source(EAST, { starts: [T(142)] })], []).sources[0]?.dark).toEqual([]);
    // Only a start of a trail whose stop opened the window closes it; a window that names no trail never closes here.
    const theirs = source(EAST, { starts: [{ at: T(142), trail: THEIRS }] });
    expect(heldDarkUnder([theirs], hold).sources[0]?.dark).toEqual([{ from: T(100), to: null }]);
    // A start stopped again in the same read, or one from before the window: it stays open.
    const again = source(EAST, { starts: [T(142)], stops: [{ at: T(144), trail: OURS }] });
    expect(heldDarkUnder([again], hold).sources[0]?.dark).toEqual([{ from: T(100), to: null }]);
    expect(heldDarkUnder([source(EAST, { starts: [T(100)] })], hold).sources[0]?.dark).toEqual([
      { from: T(100), to: null },
    ]);
    // A start after the last stop read closes it, at that start.
    const later = source(EAST, { starts: [T(142), T(146)], stops: [{ at: T(144), trail: OURS }] });
    expect(heldDarkUnder([later], hold).sources[0]?.dark).toEqual([{ from: T(100), to: T(146) }]);
    // A selector change of the trail after the window opened, then its start: it stays open; the wider check reads the
    // selectors. One before the window, or of another trail, does not hold it.
    const cut = source(EAST, { starts: [T(143)], selectors: [{ at: T(141), trail: OURS }] });
    expect(heldDarkUnder([cut], hold).sources[0]?.dark).toEqual([{ from: T(100), to: null }]);
    // A selector change at the instant the window opened (the cut that opened it) holds it too.
    const opened = source(EAST, { starts: [T(143)], selectors: [{ at: T(100), trail: OURS }] });
    expect(heldDarkUnder([opened], hold).sources[0]?.dark).toEqual([{ from: T(100), to: null }]);
    const earlier = source(EAST, { starts: [T(143)], selectors: [{ at: T(99), trail: OURS }] });
    expect(heldDarkUnder([earlier], hold).sources[0]?.dark).toEqual([{ from: T(100), to: T(143) }]);
    const others = source(EAST, { starts: [T(143)], selectors: [{ at: T(141), trail: THEIRS }] });
    expect(heldDarkUnder([others], hold).sources[0]?.dark).toEqual([{ from: T(100), to: T(143) }]);
    // Two trails hold one window: a start of either closes it; another trail's stop does not keep it open.
    const two = [{ id: EAST, since: T(100), trails: [OURS, THEIRS] }];
    const theirStart = source(EAST, { starts: [{ at: T(143), trail: THEIRS }], stops: [{ at: T(145), trail: OURS }] });
    expect(heldDarkUnder([theirStart], two).sources[0]?.dark).toEqual([{ from: T(100), to: T(143) }]);
    const unnamed = [{ id: EAST, since: T(100), trails: [] }];
    expect(heldDarkUnder([source(EAST, { starts: [T(142)] })], unnamed).sources[0]?.dark).toEqual([
      { from: T(100), to: null },
    ]);
  });

  it("a carried case blind only by the source it read back is blind no more, with the window as a gap", () => {
    const e = entry();
    const out = carriedRun(e, view(e, [EAST]), [source(EAST, { starts: [T(142)] })]);
    expect(out.carried?.map((c) => c.entry.phase)).toEqual(["quiet"]);
    expect(out.mended?.get(e.case_id)).toEqual({
      phase: "quiet",
      dark: [],
      gaps: [{ id: EAST, from: T(100), to: T(142) }],
      held: [],
    });
    // The status and everything else on the line stay as the earlier verdict held them; no source is held dark.
    const { dark: _was, ...line } = e;
    expect(out.carried?.[0]?.entry).toEqual({ ...line, phase: "quiet" });
  });

  it("a read with no start, a start before the stop, or a start of another region's source clears nothing", () => {
    const e = entry();
    for (const sources of [
      [source(EAST)],
      [source(EAST, { starts: [T(95)] })],
      // A start at the read's own end: the window is not yet behind it.
      [source(EAST, { starts: [T(150)] })],
      [source(EAST), source(WEST, { starts: [T(142)] })],
      [source(WEST, { starts: [T(142)] })],
      // A start of another trail in the same region: the attacker's own.
      [source(EAST, { starts: [{ at: T(142), trail: THEIRS }] })],
    ]) {
      const out = carriedRun(e, view(e, [EAST]), sources);
      expect(out.carried?.[0]?.entry.phase).toBe("blind");
      expect(out.mended?.get(e.case_id)).toBeUndefined();
    }
  });

  it("a case dark by two sources stays blind by the one not read back", () => {
    const e = entry({ dark: [held(EAST), held(WEST)] });
    const v = view(e, [EAST, WEST]);
    const out = carriedRun(e, v, [source(EAST, { starts: [T(142)] }), source(WEST)]);
    const m = out.mended?.get(e.case_id);
    expect(m).toEqual({
      phase: "blind",
      dark: [WEST],
      gaps: [{ id: EAST, from: T(100), to: T(142) }],
      held: [held(WEST)],
    });
    expect(out.carried?.[0]?.entry.phase).toBe("blind");
    expect(out.carried?.[0]?.entry.dark).toEqual([held(WEST)]);
    // Now keeps the source still dark, with its since, and tells the closed window.
    const shown = mendedView(v, m as NonNullable<typeof m>);
    expect(shown.dark?.map((d) => [d.name.estate, d.from])).toEqual([[WEST, T(100)]]);
    expect(JSON.stringify(shown.could_not_check)).toContain("was off from");
    // A view that tells the window already tells it once.
    const again = mendedView(shown, m as NonNullable<typeof m>);
    expect(again.could_not_check).toEqual(shown.could_not_check);
  });

  it("a case it re-decides and raises is mended the same way, and its own blind read of a short reach is no darkness", () => {
    const e = entry({ status: "suspected" });
    const raised = {
      case: {
        case_id: e.case_id,
        merged_from: [],
        opened_at: T(60),
        updated_at: T(150),
        seed_fingerprints: [sha("d")],
        status: "active_attack",
        severity: "high",
        phase: "quiet",
      },
      case_sha256: sha("f"),
      status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: "quiet", dark: [] },
      plan_request: null,
      active_since: T(150),
    } as unknown as CaseRecord;
    const v = view(e, [EAST]);
    const out = narrowedCases({ cases: [raised], notices: [] }, [verdict(e)], new Map([[e.case_id, v]]), {
      ...read([source(EAST, { starts: [T(142)] })]),
    });
    expect(out.cases.map((r) => [r.case.status, r.case.phase, r.phase.gaps])).toEqual([
      ["active_attack", "quiet", [{ id: EAST, from: T(100), to: T(142) }]],
    ]);
    expect(out.mended?.get(e.case_id)?.phase).toBe("quiet");
    expect(out.cases[0]?.held).toBeUndefined();
    // Dark by two sources, one read back: the raise stays blind, holding the other with the trails that hold it.
    const two = entry({ status: "suspected", dark: [held(EAST), held(WEST, [THEIRS])] });
    const both = narrowedCases(
      { cases: [raised], notices: [] },
      [verdict(two)],
      new Map([[e.case_id, view(two, [EAST, WEST])]]),
      {
        ...read([source(EAST, { starts: [T(142)] }), source(WEST)]),
      },
    );
    expect(both.cases.map((r) => [r.case.phase, r.held])).toEqual([["blind", [held(WEST, [THEIRS])]]]);
  });

  it("a closed window the check read reaches a carried case only when the case's line held it", () => {
    const window = [{ from: T(141), to: T(143) }];
    const quiet = entry({ phase: "quiet", status: "suspected" });
    const out = carriedRun(quiet, view(quiet, []), [source(EAST, { starts: [T(143)], dark: window })]);
    expect(out.mended).toBeUndefined();
    expect(out.carried?.[0]?.entry).toEqual(quiet);
  });

  it("an index line written without the trails that hold its sources dark is left blind by any start", () => {
    const { dark: _none, ...older } = entry();
    const out = carriedRun(older, view(older, [EAST]), [source(EAST, { starts: [T(142)] })]);
    expect(out.carried?.[0]?.entry).toEqual(older);
    expect(out.mended).toBeUndefined();
    // A source it reads dark now is not written as the only one holding it: a later start of that one clears nothing.
    const west = source(WEST, { dark: [{ from: T(145), to: null }], stopped: [THEIRS] });
    const v = view(older, [EAST]);
    const wide = { ...v, evidence: [...v.evidence, { ...v.evidence[0], id: "e/3", region: "us-west-2" }] } as ShownCase;
    const line = carriedRun(older, wide, [source(EAST), west]).carried?.[0]?.entry;
    expect([line?.phase, line?.dark]).toEqual(["blind", undefined]);
  });

  it("a case with no actor is never made blind by what the check read, and a case with no view is left as it was", () => {
    const e = entry({ phase: "quiet", status: "suspected" });
    const out = carriedRun(e, view(e, [], { actors: false }), [source(EAST, { dark: [{ from: T(141), to: null }] })]);
    expect(out.carried?.[0]?.entry.phase).toBe("quiet");
    expect(out.mended).toBeUndefined();
    const blind = entry();
    const none = narrowedCases(
      {
        cases: [],
        notices: [],
        carried: [{ entry: blind, view: null, status: { status: blind.status } }],
      } as unknown as CasesResult,
      [verdict(blind)],
      new Map(),
      read([source(EAST, { starts: [T(142)] })]),
    );
    expect(none.carried?.[0]?.entry.phase).toBe("blind");
  });
});

describe("what a narrow check read dark, and what it cannot clear", () => {
  // The case sits in both Regions; EAST held dark by our trail since T(100); WEST read dark now since T(145) by theirs.
  const both = (e: CaseIndexEntry, dark: string[]): ShownCase => {
    const v = view(e, dark);
    return { ...v, evidence: [...v.evidence, { ...v.evidence[0], id: "e/3", region: "us-west-2" }] } as ShownCase;
  };
  const westDark = source(WEST, { dark: [{ from: T(145), to: null }], stopped: [THEIRS] });
  const eastBack = source(EAST, { starts: [T(142)] });
  const westHeld = { source: WEST, since: T(145), trails: [THEIRS] };

  it("one source read back and another read dark now: a carried case is mended by what closed and nothing is added", () => {
    const e = entry();
    const out = carriedRun(e, both(e, [EAST]), [eastBack, westDark]);
    expect(out.mended?.get(e.case_id)).toMatchObject({ phase: "quiet", dark: [], held: [] });
    const { dark: _was, ...line } = e;
    expect(out.carried?.[0]?.entry).toEqual({ ...line, phase: "quiet" });
    expect(out.notices).toEqual([]);
  });

  it("one source read back and another read dark now by its own decision: a raised case stays Blinded and names the second", () => {
    const e = entry({ status: "suspected" });
    const raised = {
      case: { ...decidedCase(e), status: "active_attack", phase: "blind" },
      case_sha256: sha("f"),
      status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: "blind", dark: [WEST] },
      plan_request: null,
      active_since: T(150),
    } as unknown as CaseRecord;
    const out = narrowedCases({ cases: [raised], notices: [] }, [verdict(e)], new Map([[e.case_id, view(e, [EAST])]]), {
      ...read([eastBack, westDark]),
    });
    expect(out.cases.map((r) => [r.case.phase, r.held])).toEqual([["blind", [westHeld]]]);
    const shown = mendedView(view(e, [EAST]), out.mended?.get(e.case_id) as never);
    expect(shown.dark?.map((d) => [d.name.estate, d.from])).toEqual([[WEST, T(145)]]);
  });

  it("a stop the carrying check reads opens nothing on a case it did not decide", () => {
    const quiet = entry({ phase: "quiet", status: "suspected" });
    const out = carriedRun(quiet, both(quiet, []), [source(EAST), westDark]);
    expect(out.carried?.[0]?.entry).toEqual(quiet);
    expect(out.mended).toBeUndefined();
    expect(out.notices).toEqual([]);
  });

  it("a held source started and stopped again in one read stays as the line has it, and the same start read again adds nothing", () => {
    const e = entry();
    const again = source(EAST, {
      starts: [T(142)],
      stops: [{ at: T(145), trail: OURS }],
      dark: [{ from: T(145), to: null }],
      stopped: [OURS],
    });
    const out = carriedRun(e, view(e, [EAST]), [again]);
    expect(out.mended).toBeUndefined();
    expect(out.carried?.[0]?.entry).toEqual(e);
    // Closed at one read, the line holds nothing more: the same start read again changes nothing.
    const first = carriedRun(e, view(e, [EAST]), [eastBack]);
    const line = first.carried?.[0]?.entry as CaseIndexEntry;
    const shown = mendedView(view(e, [EAST]), first.mended?.get(e.case_id) as never);
    const second = carriedRun(line, shown, [eastBack]);
    expect(second.mended).toBeUndefined();
    expect(second.carried?.[0]?.entry).toEqual(line);
  });

  it("thirteen dark sources still write the index, with no dark list, and a tick then clears nothing", () => {
    const thirteen = Array.from({ length: 13 }, (_, i) => ({
      source: `trail:${ACCOUNT}:r-${i}`,
      since: T(100),
      trails: [OURS],
    }));
    const record = {
      case: decidedCase(entry()),
      case_sha256: sha("e"),
      held: thirteen,
    } as unknown as CaseRecord;
    const index = CaseIndex.parse(caseIndexOf(RUN_ID, T(110), { cases: [record], notices: [] }));
    const line = index.cases[0] as CaseIndexEntry;
    expect([line.phase, line.dark]).toEqual(["blind", undefined]);
    const out = carriedRun(line, view(line, [EAST]), [eastBack]);
    expect(out.carried?.[0]?.entry.phase).toBe("blind");
  });

  it("a held source the check did not read stays dark, and the rest is mended on what it read", () => {
    const e = entry({ dark: [held(EAST), held(WEST)] });
    // The view told an earlier EAST window while EAST logged.
    const told = mendedView(view(e, [EAST, WEST]), {
      phase: "blind",
      dark: [WEST],
      gaps: [{ id: EAST, from: T(80), to: T(85) }],
      held: [held(WEST)],
    });
    expect(JSON.stringify(told.could_not_check)).toContain("it is logging again");
    const out = carriedRun(e, told, [source(WEST, { starts: [T(142)] })]);
    const m = out.mended?.get(e.case_id);
    expect(m).toMatchObject({ phase: "blind", dark: [EAST], held: [held(EAST)] });
    expect(m?.gaps).toEqual([{ id: WEST, from: T(100), to: T(142) }]);
    const lines = mendedView(told, m as never).could_not_check.map((x) => JSON.stringify(x));
    const of = (id: string) => lines.filter((x) => x.includes(`"estate":"${id}"`) && x.includes("was off from"));
    // The EAST line no more says EAST is logging; the WEST window, back, says it is.
    expect(of(EAST).length).toBe(1);
    expect(of(EAST)[0]).not.toContain("it is logging again");
    expect(of(WEST)[0]).toContain("it is logging again");
  });

  it("a closed window the check's own decision read is told on the case it decided", () => {
    const e = entry({ phase: "quiet", status: "active_attack" });
    const quiet = {
      case: { ...decidedCase(e), phase: "quiet" },
      case_sha256: sha("f"),
      status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: "quiet", dark: [], gaps: [{ id: EAST, from: T(141), to: T(143) }] },
      plan_request: null,
      active_since: T(60),
    } as unknown as CaseRecord;
    const out = narrowedCases({ cases: [quiet], notices: [] }, [verdict(e)], new Map([[e.case_id, view(e, [])]]), {
      ...read([source(EAST, { starts: [T(143)] })]),
    });
    expect(out.mended?.get(e.case_id)?.gaps).toEqual([{ id: EAST, from: T(141), to: T(143) }]);
    expect(out.carried?.[0]?.entry).toEqual(e);
  });

  it("a window inside a wider one of the same source is not told again", () => {
    const e = entry();
    // The check's own decision told a second stop inside the held window; the held window, closed, is the wider one.
    const quiet = {
      case: { ...decidedCase(e), phase: "quiet" },
      case_sha256: sha("f"),
      status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: "quiet", dark: [], gaps: [{ id: EAST, from: T(120), to: T(142) }] },
      plan_request: null,
      active_since: T(60),
    } as unknown as CaseRecord;
    const out = narrowedCases({ cases: [quiet], notices: [] }, [verdict(e)], new Map([[e.case_id, view(e, [EAST])]]), {
      ...read([source(EAST, { starts: [T(142)] })]),
    });
    expect(out.mended?.get(e.case_id)?.gaps).toEqual([{ id: EAST, from: T(100), to: T(142) }]);
  });

  it("a multi-region trail's start, or an organization trail's start in its owner account, clears a held window anywhere", () => {
    const ORG = "c".repeat(32);
    const e = entry({ dark: [{ source: WEST, since: T(100), trails: [ORG] }] });
    // Made in the home Region or the owner account, the start is listed on every source the read covers.
    const out = carriedRun(e, view(e, [WEST], { region: "us-west-2" }), [
      source(WEST, { starts: [{ at: T(142), trail: ORG }] }),
    ]);
    expect(out.carried?.[0]?.entry.phase).toBe("quiet");
    const member = `trail:210987654321:us-east-1`;
    const m = entry({ dark: [{ source: member, since: T(100), trails: [ORG] }] });
    const memberSource = { ...source(EAST, { starts: [{ at: T(142), trail: ORG }] }), id: member };
    expect(carriedRun(m, view(m, [member]), [memberSource]).carried?.[0]?.entry.phase).not.toBe("blind");
  });

  it("the mend changes a view's phase, dark list and gap lines and nothing else", () => {
    const e = entry();
    const v = {
      ...view(e, [EAST]),
      status: "active_attack",
      severity: { word: "high" },
      headline: ["kept"],
    } as ShownCase;
    const out = carriedRun(e, v, [eastBack]);
    const shown = mendedView(v, out.mended?.get(e.case_id) as never);
    const { phase: _a, dark: _b, could_not_check: _c, ...before } = v;
    const { phase: _d, dark: _e, could_not_check: _f, ...after } = shown;
    expect(after).toEqual(before);
  });

  it("the mend pages nothing: a carried or quiet case's notices are dropped, a raise keeps its one Under attack", () => {
    const e = entry({ status: "active_attack" });
    const page = {
      case_id: e.case_id,
      kind: "under_attack",
      severity: "high",
      dark: [],
      at: T(150),
      since: T(60),
    } as never;
    const quiet = {
      case: { ...decidedCase(e), status: "active_attack", phase: "quiet" },
      case_sha256: sha("f"),
      status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: "quiet", dark: [] },
      plan_request: null,
      active_since: T(60),
    } as unknown as CaseRecord;
    const out = narrowedCases(
      { cases: [quiet], notices: [page] },
      [verdict(e)],
      new Map([[e.case_id, view(e, [EAST])]]),
      {
        ...read([eastBack]),
      },
    );
    expect(out.mended?.get(e.case_id)?.phase).toBe("quiet");
    expect(out.notices).toEqual([]);
    const up = entry({ status: "suspected" });
    const raised = narrowedCases(
      { cases: [quiet], notices: [page] },
      [verdict(up)],
      new Map([[e.case_id, view(up, [EAST])]]),
      {
        ...read([eastBack]),
      },
    );
    expect(raised.notices).toEqual([page]);
  });
});

describe("each gap line says what its source is doing now", () => {
  it("a raise that reads its source dark words the earlier line of that source, and a mend back words it back", () => {
    const e = entry({ phase: "quiet", status: "suspected" });
    const logging = mendedView(view(e, []), {
      phase: "quiet",
      dark: [],
      gaps: [{ id: EAST, from: T(100), to: T(142) }],
      held: [],
    });
    expect(JSON.stringify(logging.could_not_check)).toContain("it is logging again");
    const raised = {
      case: { ...decidedCase(e), status: "active_attack", phase: "blind" },
      case_sha256: sha("f"),
      status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: "blind", dark: [EAST] },
      plan_request: null,
      active_since: T(150),
      held: [{ source: EAST, since: T(145), trails: [OURS] }],
    } as unknown as CaseRecord;
    const out = narrowedCases({ cases: [raised], notices: [] }, [verdict(e)], new Map([[e.case_id, logging]]), {
      ...read([source(EAST, { dark: [{ from: T(145), to: null }], stopped: [OURS] })]),
    });
    const m = out.mended?.get(e.case_id);
    expect(m?.dark).toEqual([EAST]);
    const dark = mendedView(logging, m as never);
    expect(JSON.stringify(dark.could_not_check)).not.toContain("it is logging again");
    // Back again: the same line says so, once.
    const back = mendedView(dark, { phase: "quiet", dark: [], gaps: [], held: [] });
    const lines = JSON.stringify(back.could_not_check);
    expect(lines).toContain("it is logging again");
    expect(lines.split("Nothing needs turning back on").length).toBe(2);
  });
});

describe("a gap line is told once per window", () => {
  it("a fresh window inside one the view already tells for the same source is not told again", () => {
    const e = entry({ phase: "quiet" });
    const told = mendedView(view(e, []), {
      phase: "quiet",
      dark: [],
      gaps: [{ id: EAST, from: T(100), to: T(142) }],
      held: [],
    });
    const lines = (v: ShownCase) => v.could_not_check.filter((x) => JSON.stringify(x).includes("was off from")).length;
    expect(lines(told)).toBe(1);
    const inner = mendedView(told, {
      phase: "quiet",
      dark: [],
      gaps: [{ id: EAST, from: T(105), to: T(142) }],
      held: [],
    });
    expect(lines(inner)).toBe(1);
    // Another source's window, or a window reaching past the told one, is told.
    const west = mendedView(told, {
      phase: "quiet",
      dark: [],
      gaps: [{ id: WEST, from: T(105), to: T(142) }],
      held: [],
    });
    expect(lines(west)).toBe(2);
    const past = mendedView(told, {
      phase: "quiet",
      dark: [],
      gaps: [{ id: EAST, from: T(105), to: T(146) }],
      held: [],
    });
    expect(lines(past)).toBe(2);
  });
});
