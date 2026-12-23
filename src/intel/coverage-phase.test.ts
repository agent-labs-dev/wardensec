import { describe, expect, it } from "vitest";
import type { AccountId, IsoDateTime, Region } from "../model/primitives.js";
import { property } from "../testing/rng.js";
import { type CoverageSource, casePhase, coverageSpans, type PhaseActor } from "./coverage-phase.js";

// the case's phase is code. blind when a log source that covered an open case actor went dark, or when
// no source vouches for the actor at all; live when a lineage actor was seen within two ticks; quiet only when every
// covering source was read without a gap from the last sighting to now.

const T0 = Date.parse("2026-10-01T12:00:00.000Z");
const MIN = 60_000;
const TICK = 15 * MIN;
const iso = (ms: number): IsoDateTime => new Date(ms).toISOString() as IsoDateTime;
const ACC = "111122223333" as AccountId;
const OTHER = "444455556666" as AccountId;
const EU = "eu-west-1" as Region;

const actor = (last: number, over: Partial<PhaseActor> = {}): PhaseActor => ({
  account: ACC,
  region: EU,
  first_seen: iso(last),
  last_seen: iso(last),
  ...over,
});
const trail = (over: Partial<CoverageSource> = {}): CoverageSource => ({
  id: "trail:org",
  account: ACC,
  region: null,
  read_from: iso(T0 - 24 * 60 * MIN),
  read_through: iso(T0 + 6 * 60 * MIN),
  dark: [],
  ...over,
});
const now = T0 + 6 * 60 * MIN;
const phase = (actors: PhaseActor[], sources: CoverageSource[], at = now) =>
  casePhase({ now: iso(at), tick_ms: TICK, actors, sources });

describe("casePhase", () => {
  it("live when an actor was seen within two ticks, quiet with complete coverage after that", () => {
    expect(phase([actor(now - TICK)], [trail()])).toEqual({ phase: "live", dark: [] });
    expect(phase([actor(T0)], [trail()])).toEqual({ phase: "quiet", dark: [] });
  });

  it("blind while a covering source is dark, even when the actor was just seen", () => {
    const dark = trail({ dark: [{ from: iso(now - 10 * MIN), to: null }] });
    expect(phase([actor(now - MIN)], [dark])).toEqual({ phase: "blind", dark: ["trail:org"] });
  });

  it("blind by a source dark now still tells a window that closed inside the read, of that source or another", () => {
    const closed = { from: iso(T0 + 60 * MIN), to: iso(T0 + 90 * MIN) };
    const open = { from: iso(now - 10 * MIN), to: null };
    expect(phase([actor(T0)], [trail({ dark: [closed, open] })])).toEqual({
      phase: "blind",
      dark: ["trail:org"],
      gaps: [{ id: "trail:org", ...closed }],
    });
    const other = trail({ id: "trail:eu", region: EU, dark: [closed] });
    expect(phase([actor(T0)], [trail({ dark: [open] }), other])).toEqual({
      phase: "blind",
      dark: ["trail:org"],
      gaps: [{ id: "trail:eu", ...closed }],
    });
  });

  it("a source that went dark after the last sighting and is back now is a closed gap, named from A to B, not blind", () => {
    const window = { from: iso(T0 + 60 * MIN), to: iso(T0 + 90 * MIN) };
    const gap = trail({ dark: [window] });
    expect(phase([actor(T0)], [gap])).toEqual({ phase: "quiet", dark: [], gaps: [{ id: "trail:org", ...window }] });
    // Seen live, then a gap closed since: still live, and the gap is named.
    const recent = { from: iso(now - 12 * MIN), to: iso(now - 5 * MIN) };
    expect(phase([actor(now - TICK)], [trail({ dark: [recent] })])).toEqual({
      phase: "live",
      dark: [],
      gaps: [{ id: "trail:org", ...recent }],
    });
    // A dark window before the last sighting is history: the source is back and saw the actor since.
    const before = trail({ dark: [{ from: iso(T0 - 90 * MIN), to: iso(T0 - 60 * MIN) }] });
    expect(phase([actor(T0)], [before]).phase).toBe("quiet");
  });

  it("a closed window over the span the actor is known is one gap, however late the actor was seen again", () => {
    const window = { from: iso(T0 + 60 * MIN), to: iso(T0 + 70 * MIN) };
    const gap = trail({ dark: [window] });
    const told = { phase: "quiet", dark: [], gaps: [{ id: "trail:org", ...window }] };
    // Seen before, during and after the window: the calls in it may be missing.
    expect(phase([actor(T0 + 90 * MIN, { first_seen: iso(T0) })], [gap])).toEqual(told);
    expect(phase([actor(T0 + 65 * MIN, { first_seen: iso(T0) })], [gap])).toEqual(told);
    // The actor's own restart is its last sighting: the window ends at it, and it is still the case's gap.
    expect(phase([actor(T0 + 70 * MIN, { first_seen: iso(T0) })], [gap])).toEqual(told);
    // An actor first seen at the restart ended the window it may have acted in.
    expect(phase([actor(T0 + 70 * MIN)], [gap])).toEqual(told);
    // Seen again later and live: still told, and live.
    expect(phase([actor(now - TICK, { first_seen: iso(T0) })], [gap])).toEqual({ ...told, phase: "live" });
    // First seen after the window closed: the window is not this case's.
    expect(phase([actor(T0 + 80 * MIN)], [gap])).toEqual({ phase: "quiet", dark: [] });
    expect(phase([actor(T0 + 3 * 60 * MIN, { first_seen: iso(T0 + 71 * MIN) })], [gap])).toEqual({
      phase: "quiet",
      dark: [],
    });
    // Two actors that both span it, in one place or two: the window once.
    const two = [actor(T0 + 90 * MIN, { first_seen: iso(T0) }), actor(T0 + 70 * MIN, { first_seen: iso(T0 + MIN) })];
    expect(phase(two, [gap])).toEqual(told);
    expect(phase([two[0] as PhaseActor, actor(T0 + 120 * MIN, { first_seen: iso(T0), region: null })], [gap])).toEqual(
      told,
    );
    // With no actor, the case's own evidence is judged the same way.
    expect(
      casePhase({
        now: iso(now),
        tick_ms: TICK,
        actors: [],
        evidence: [actor(T0 + 90 * MIN, { first_seen: iso(T0) })],
        sources: [gap],
      }),
    ).toEqual(told);
  });

  it("after the restart nothing is dark: the gap runs from the stop to the restart, never dark or blind", () => {
    const stop = T0 + 60 * MIN + 12_345;
    const start = T0 + 61 * MIN + 32_100;
    const gap = trail({ dark: [{ from: iso(stop), to: iso(start) }] });
    const r = phase([actor(start, { first_seen: iso(stop) })], [gap]);
    expect(r.phase).not.toBe("blind");
    expect(r.dark).toEqual([]);
    expect(r.gaps).toEqual([{ id: "trail:org", from: iso(stop), to: iso(start) }]);
    // Before the restart, the same window is dark now: blind, no gap.
    expect(phase([actor(stop, { first_seen: iso(stop) })], [gap], start - MIN)).toEqual({
      phase: "blind",
      dark: ["trail:org"],
    });
  });

  it("blind when no source covers the actor, or a covering source is not read to now", () => {
    expect(phase([actor(T0)], []).phase).toBe("blind");
    expect(phase([actor(T0)], [trail({ account: OTHER })]).phase).toBe("blind");
    expect(phase([actor(T0)], [trail({ region: "us-east-1" as Region })]).phase).toBe("blind");
    expect(phase([actor(T0)], [trail({ read_through: iso(now - MIN) })]).phase).toBe("blind");
    // A global actor needs a source that reads every region.
    expect(phase([actor(T0, { region: null })], [trail({ region: EU })]).phase).toBe("blind");
    expect(phase([actor(T0, { region: null })], [trail()]).phase).toBe("quiet");
  });

  it("a source read to the end of the run's read is current: a quiet case is not blind for the read's lag", () => {
    const horizon = now - 15 * MIN;
    const read = trail({ read_through: iso(horizon) });
    expect(
      casePhase({ now: iso(now), horizon: iso(horizon), tick_ms: TICK, actors: [actor(T0)], sources: [read] }),
    ).toEqual({
      phase: "quiet",
      dark: [],
    });
    const short = trail({ read_through: iso(horizon - MIN) });
    expect(
      casePhase({ now: iso(now), horizon: iso(horizon), tick_ms: TICK, actors: [actor(T0)], sources: [short] }).phase,
    ).toBe("blind");
  });

  it("names the covering sources that were not read, and none when no source covers the actor", () => {
    const failed = trail({ id: "trail:eu", region: EU, read_through: iso(T0 - MIN) });
    expect(phase([actor(T0)], [failed, trail()])).toEqual({ phase: "blind", dark: [], unread: ["trail:eu"] });
    expect(phase([actor(T0)], [])).toEqual({ phase: "blind", dark: [], unread: [] });
  });

  it("a capped read, current but reaching back only past the actor's last sighting, names the source and is not blind", () => {
    const capped = trail({ id: "trail:eu", region: EU, read_from: iso(T0 + MIN) });
    expect(phase([actor(T0)], [capped, trail()])).toEqual({ phase: "quiet", dark: [], unread: ["trail:eu"] });
    expect(phase([actor(now - TICK)], [trail({ read_from: iso(now - 1) })])).toEqual({
      phase: "live",
      dark: [],
      unread: ["trail:org"],
    });
    // Reaching back over the sighting, it vouches for the actor whole.
    expect(phase([actor(T0)], [trail({ read_from: iso(T0) })])).toEqual({ phase: "quiet", dark: [] });
    // A stopped source still blinds the case beside a capped one.
    const stopped = trail({ dark: [{ from: iso(T0 + MIN), to: null }] });
    expect(phase([actor(T0)], [capped, stopped])).toEqual({ phase: "blind", dark: ["trail:org"] });
  });

  it("a source covering an unrelated account never blinds the case", () => {
    const other = trail({ id: "trail:other", account: OTHER, dark: [{ from: iso(T0), to: null }] });
    expect(phase([actor(T0)], [trail(), other]).phase).toBe("quiet");
  });

  it("coverageSpans keeps a dark window as a gap, so caseStatus cannot close across it", () => {
    const from = T0 - 24 * 60 * MIN;
    expect(coverageSpans([actor(T0)], [trail()], iso(now))).toEqual([{ from: iso(from), to: iso(now) }]);
    const gap = trail({ dark: [{ from: iso(T0 + 60 * MIN), to: iso(T0 + 90 * MIN) }] });
    expect(coverageSpans([actor(T0)], [gap], iso(now))).toEqual([
      { from: iso(from), to: iso(T0 + 60 * MIN) },
      { from: iso(T0 + 90 * MIN), to: iso(now) },
    ]);
    expect(coverageSpans([actor(T0)], [], iso(now))).toEqual([]);
  });

  it("with no actor, judges the sources that cover the case's own evidence, and is never live and never blind", () => {
    const evidence = (sources: CoverageSource[], at = now - MIN) =>
      casePhase({ now: iso(now), tick_ms: TICK, actors: [], evidence: [actor(at)], sources });
    expect(evidence([trail()])).toEqual({ phase: "quiet", dark: [] });
    // Stopped: no actor to vouch for, so not blind; the source is named as not read in full.
    expect(evidence([trail({ dark: [{ from: iso(T0), to: null }] })])).toEqual({
      phase: "quiet",
      dark: [],
      unread: ["trail:org"],
    });
    // Read nothing to the read's end: named, not blind. Not covered at all: nothing to name, quiet.
    expect(evidence([trail({ read_through: iso(now - MIN) })])).toEqual({
      phase: "quiet",
      dark: [],
      unread: ["trail:org"],
    });
    expect(evidence([trail({ account: OTHER })])).toEqual({ phase: "quiet", dark: [] });
    // A capped read short of the evidence: named, not blind.
    expect(evidence([trail({ read_from: iso(now) })], T0)).toEqual({ phase: "quiet", dark: [], unread: ["trail:org"] });
    // A closed window over the evidence is still told.
    const gap = { from: iso(now - 30 * MIN), to: iso(now - 20 * MIN) };
    expect(evidence([trail({ dark: [gap] })], now - 40 * MIN)).toEqual({
      phase: "quiet",
      dark: [],
      gaps: [{ id: "trail:org", ...gap }],
    });
  });

  it("a case with no actor and no evidence is never blind, whatever its sources", () => {
    // Vacuously, no source covers every actor of a case that has none: that is not Blinded.
    expect(phase([], [trail()])).toEqual({ phase: "quiet", dark: [] });
    expect(phase([], [])).toEqual({ phase: "quiet", dark: [] });
    expect(phase([], [trail({ dark: [{ from: iso(T0), to: null }] })])).toEqual({ phase: "quiet", dark: [] });
    // A named actor under the same stopped source is still blind, naming it.
    expect(phase([actor(T0)], [trail({ dark: [{ from: iso(T0), to: null }] })])).toEqual({
      phase: "blind",
      dark: ["trail:org"],
    });
  });

  it("darkening a source never makes a blind case quiet or live, and the spans agree with the phase", () => {
    property({ seed: 303, runs: 300 }, (r) => {
      const actors = Array.from({ length: r.int(1, 3) }, () =>
        actor(now - r.int(0, 300) * MIN, { region: r.chance(0.2) ? null : EU }),
      );
      const sources = Array.from({ length: r.int(1, 3) }, (_, i) =>
        trail({ id: `trail:${i}`, region: r.chance(0.5) ? null : EU, read_from: iso(T0 - r.int(-30, 600) * MIN) }),
      );
      const before = phase(actors, sources);
      const i = r.int(0, sources.length - 1);
      const s = sources[i] as CoverageSource;
      const from = now - r.int(0, 400) * MIN;
      const darker = sources.map((x, j) =>
        j === i
          ? { ...s, dark: [...s.dark, { from: iso(from), to: r.chance(0.5) ? null : iso(from + r.int(1, 60) * MIN) }] }
          : x,
      );
      const after = phase(actors, darker);
      if (before.phase === "blind") expect(after.phase).toBe("blind");
      // The spans read without a gap end where the phase says the case can be quiet.
      const spans = coverageSpans(actors, darker, iso(now));
      if (after.phase === "quiet") expect(spans.some((x) => Date.parse(x.to) >= now)).toBe(true);
    });
  });
});
