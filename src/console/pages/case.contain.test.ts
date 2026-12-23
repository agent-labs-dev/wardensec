import { describe, expect, it } from "vitest";
import { hex, text as raw, timeline } from "../__fixtures__/contain.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import type { LiveSnapshot } from "../model/cases.js";
import { type ContainState, durationWords, parseTimelines, stripOf } from "../words/contain.js";
import { dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { caseParts, containStrip } from "./case.js";

// The case page's contain strip. Its words come from the contain timeline's instants and nothing else: a segment whose
// marks are absent is said as not recorded, "partly contained" names what the rest wait for, and each clause links to
// the part of the page that holds its records.

const plain = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replaceAll("&#39;", "'")
    .replace(/\s+/g, " ")
    .replace(/ ([;:.,])/g, "$1")
    .trim();

const all = (s: ReturnType<typeof stripOf>) => [s.headline, ...s.clauses.map((c) => c.text)].join(" | ");

describe("durations", () => {
  it("say whole seconds, the larger unit first, and leave a zero part out", () => {
    expect([0, 4, 41, 59.6, 60, 100, 182, 372, 3600, 3660, 7325].map(durationWords)).toEqual([
      "0 s",
      "4 s",
      "41 s",
      "1 min",
      "1 min",
      "1 min 40 s",
      "3 min 2 s",
      "6 min 12 s",
      "1 h",
      "1 h 1 min",
      "2 h 2 min",
    ]);
  });
});

describe("the strip's words for each timeline fixture", () => {
  it("says a contained live-event case in the design's order, with the throttle wait apart", () => {
    const s = stripOf(timeline());
    expect(s.headline).toBe("Contained 6 min 14 s after the first call Warden saw.");
    expect(s.clauses.map((c) => c.text)).toEqual([
      "AWS took 1 min 40 s to deliver the call that triggered detection",
      "Warden had a plan 41 s later",
      "the notice went out in 9 s and you signed 3 min 2 s later",
      "all 7 steps were in effect 38 s after that (AWS throttling added 4 s)",
      "the trail confirmed every write 6 s after that",
    ]);
    expect(s.drill).toBe(false);
  });

  it("says a partly contained case with the actors, the first effect and what the rest wait for", () => {
    const s = stripOf(
      timeline({
        t: { t7: 130, t8: null, t9: null },
        contained: { state: "partly", actors_contained: 10, actors: 18, steps_contained: 5, steps: 9 },
      }),
    );
    expect(s.headline).toBe(
      "Partly contained: 10 of 18 actors. First effect 2 min 10 s after the first call Warden saw. The rest wait for a held step: a confirmation, a hold or the step cap.",
    );
    expect(s.clauses.map((c) => c.text)).not.toContain(expect.stringContaining("every write"));
    expect(all(s)).toContain("the steps marked now were in effect 38 s after that");
  });

  it("says a plan with a failed step is not contained, with the step's outcome, and never a time", () => {
    const s = stripOf(
      timeline({
        t: { t8: null, t9: null },
        contained: {
          state: "not_contained",
          actors_contained: 3,
          actors: 7,
          steps_contained: 3,
          steps: 7,
          failed: "failed",
        },
      }),
    );
    expect(s.headline.startsWith("Not contained. ")).toBe(true);
    expect(s.headline).not.toMatch(/\d+ (s|min)/);
  });

  it("says a case found by the scheduled scan or a scheduled check by how it was found, with no AWS delivery or live-event reader clause", () => {
    for (const by of ["tick", "sweep", "agent"] as const) {
      const s = stripOf(timeline({ detected_by: by, t: { t1: null, t2: null } }));
      expect(all(s), by).not.toContain("deliver");
      expect(s.clauses[0]?.text, by).toMatch(/^It was found by .*, 1 min 50 s after the first call Warden saw$/);
    }
  });

  it("says a mark that is absent as not recorded, never as an estimate", () => {
    const noDelivery = stripOf(timeline({ t: { t1: null } }));
    expect(noDelivery.clauses[0]?.text).toBe(
      "The time AWS took to deliver the call that triggered detection was not recorded.",
    );
    expect(noDelivery.clauses[1]?.text).toBe("The time Warden took to make a plan was not recorded.");
    const noFirstCall = stripOf(timeline({ t: { t0: null } }));
    expect(noFirstCall.headline).toBe("Contained. The first call Warden saw was not recorded, so no time is given.");
    const noThrottle = stripOf(timeline({ throttle_s: 0 }));
    expect(all(noThrottle)).not.toContain("throttling");
  });

  it("labels a dry run and leaves its numbers to the strip only", () => {
    expect(stripOf(timeline({ drill: true })).drill).toBe(true);
  });

  it("links each clause to a part of the case page", () => {
    const s = stripOf(timeline());
    expect(s.clauses.map((c) => c.link)).toEqual(["timeline", "activity", "response", "response", "activity"]);
  });
});

async function snap(): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + 200_000;
  return structuredClone(await sc.snapshot());
}

const state = (records: ReturnType<typeof timeline>[]): ContainState => {
  const parsed = parseTimelines({ now_ms: 0, records: records.map(raw) });
  if (parsed === null) throw new Error("unparsed");
  return { kind: "ok", now_ms: 0, ...parsed };
};

describe("the strip on the case page", () => {
  it("sits under the state bar, links to ids the page holds, and shows the case's own record", async () => {
    const s = await snap();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    const strip = containStrip(
      state([timeline({ case_id: c.case_id }), timeline({ case_id: hex("d"), t: { t8: 99 } })]),
      c,
    );
    expect(plain(strip)).toContain(
      "Contained 6 min 14 s after the first call Warden saw. AWS took 1 min 40 s to deliver",
    );
    expect(plain(strip)).not.toContain("1 min 39 s");
    const page = caseParts(s, c, undefined, strip);
    // The headline and the response lead; the state bar and this strip follow them, in sight.
    expect(page.indexOf('id="contain"')).toBeGreaterThan(page.indexOf('data-part="bar"'));
    expect(page.indexOf('data-part="bar"')).toBeGreaterThan(page.indexOf('data-part="response"'));
    expect(page.indexOf('id="contain"')).toBeLessThan(page.indexOf('data-part="lineage"'));
    expect(page).not.toContain('id="case-status-details"');
    for (const m of strip.matchAll(/href="#([a-z]+)"/g)) expect(page, m[1]).toContain(`id="${m[1]}"`);
  });

  it("says nothing for a case with no record, and the records could not be read for one with a plan", async () => {
    const s = await snap();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    expect(containStrip(state([timeline({ case_id: hex("d") })]), c)).toBe("");
    expect(containStrip({ kind: "none" }, c)).toBe("");
    const withPlan = { case_id: c.case_id, response: { ...c.response, contain_plan_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN" } };
    const unread = containStrip({ kind: "unread" }, withPlan);
    expect(plain(unread)).toContain("could not be read just now");
    expect(plain(unread)).not.toMatch(/\d+ (s|min)/);
    expect(
      containStrip(
        { kind: "unread" },
        { case_id: c.case_id, response: { ...c.response, contain_plan_id: null, secure_plan_id: null } },
      ),
    ).toBe("");
  });

  it("prefers the real plan's record over a dry run's for the same case, and says a dry run is not counted", async () => {
    const s = await snap();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    const both = containStrip(
      state([timeline({ case_id: c.case_id, drill: true, t: { t8: 60 } }), timeline({ case_id: c.case_id })]),
      c,
    );
    expect(plain(both)).toContain("Contained 6 min 14 s");
    const drillOnly = containStrip(state([timeline({ case_id: c.case_id, drill: true })]), c);
    expect(plain(drillOnly)).toContain("Test runs do not count in the figures.");
  });

  it("draws through the real route for an approver and a viewer, from the console's own reader", async () => {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const snapshot = await sc.snapshot();
    const c = snapshot.cases[0];
    if (c === undefined) throw new Error("no case");
    const h = await consoleHarness();
    h.deps.live = sc;
    h.deps.containTimelines = () => Promise.resolve({ now_ms: 0, records: [raw(timeline({ case_id: c.case_id }))] });
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, `/c/${c.case_id}`);
      expect(res.status, who).toBe(200);
      expect(plain(res.body)).toContain("Contained 6 min 14 s after the first call Warden saw.");
      expect(dumpViolations(res.body), who).toEqual([]);
      // The strip alone: the rest of the case page carries words of its own that the strip does not touch.
      const at = res.body.indexOf('id="contain"');
      const strip = res.body.slice(at, res.body.indexOf("</section>", at));
      expect(strip.length, who).toBeGreaterThan(100);
      expect(plainViolations(screenText(`<main><h1>x</h1>${strip}</main>`), { keepers: 1 }), who).toEqual([]);
    }
    const parts = await h.get(ALICE, `/c/${c.case_id}/parts`);
    expect(plain(parts.body)).toContain("Contained 6 min 14 s");
    h.deps.containTimelines = () => Promise.reject(new Error("bucket gone"));
    const unread = await h.get(ALICE, `/c/${c.case_id}`);
    expect(unread.status).toBe(200);
    delete h.deps.containTimelines;
    expect(plain((await h.get(ALICE, `/c/${c.case_id}`)).body)).not.toContain("after the first call Warden saw");
  });
});
