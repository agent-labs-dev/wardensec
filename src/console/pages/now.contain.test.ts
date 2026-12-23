import { describe, expect, it } from "vitest";
import { ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { BASE, hex, text as raw, timeline } from "../__fixtures__/contain.js";
import { consoleHarness } from "../__fixtures__/signing.js";
import {
  type ContainState,
  DETECT_TO_PLAN_PROMISE_S,
  durationWords,
  lastHour,
  nearestRank,
  parseTimelines,
  ROLLING_FIGURES,
  ROLLING_WORDS,
  readContain,
  rolling,
} from "../words/contain.js";
import { dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { laneBlock } from "./health.js";
import { containRolling } from "./now.js";

// The rolling 30-day figures on Defend, and the last hour on Health's lane block. Every number is computed from
// the contain timeline records and equals a reference computation; drills are apart.

const DAY = 86_400_000;
const NOW = BASE + 40 * DAY;

/** A small deterministic generator, so the fixtures are fixed. */
function lcg(seed: number): () => number {
  let x = seed;
  return () => {
    x = (x * 1_103_515_245 + 12_345) % 2_147_483_648;
    return x / 2_147_483_648;
  };
}

function records() {
  const r = lcg(7);
  const out = [];
  for (let i = 0; i < 60; i += 1) {
    const age = Math.floor(r() * 40 * DAY);
    const plan = 20 + Math.floor(r() * 140);
    const sign = 5 + Math.floor(r() * 80);
    const lane = r() > 0.2;
    const state = r() > 0.85 ? "partly" : r() > 0.9 ? "not_contained" : "contained";
    out.push(
      timeline({
        case_id: hex((i % 15).toString(16)),
        plan_hash: hex("a").slice(0, 60) + i.toString(16).padStart(4, "0"),
        drill: r() > 0.9,
        detected_by: lane ? "lane" : "tick",
        throttle_s: 0,
        // Marks in seconds after the record's own base; the shift places the whole plan `age` before NOW.
        t: {
          t0: 0,
          t1: lane ? 30 : null,
          t2: lane ? 32 : null,
          t3: 35,
          t4: lane ? 30 + plan : 35 + plan,
          t5: 40 + plan,
          t6: 60 + plan,
          t7: 62 + plan,
          t8a: 60 + plan + sign,
          t8: state === "contained" ? 60 + plan + sign + 20 : null,
          t9: null,
        },
        at_s: Math.floor((NOW - age - BASE) / 1000),
        contained:
          state === "contained"
            ? {}
            : {
                state,
                actors_contained: 1,
                actors: 3,
                steps_contained: 1,
                steps: 3,
                failed: state === "not_contained" ? "failed" : null,
              },
      }),
    );
  }
  return out;
}

/** The smallest value v with at least p of the values at or below it: the nearest rank, stated another way. */
function reference(values: number[], p: number): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted.find((v) => sorted.filter((x) => x <= v).length / sorted.length >= p) ?? null;
}

const stateOf = (rs: ReturnType<typeof records>, refused = 0): ContainState => ({
  kind: "ok",
  now_ms: NOW,
  records: rs,
  refused,
});

describe("the rolling figures equal a reference computation", () => {
  const rs = records();
  const roll = rolling(rs, NOW);
  const window = rs.filter((r) => {
    const t = r.marks.t8 ?? r.marks.t7 ?? r.marks.t6 ?? r.marks.t4 ?? r.marks.t0;
    return t !== null && NOW - t < 30 * DAY;
  });
  const real = window.filter((r) => !r.drill);

  it("takes the median and the 95th percentile of each figure over the real plans of the last 30 days", () => {
    for (const f of ROLLING_FIGURES) {
      const values = real.map((r) => r.figures_s[f]).filter((v): v is number => v !== null);
      expect(roll.figures[f].n, f).toBe(values.length);
      expect(roll.figures[f].p50, f).toBe(reference(values, 0.5));
      expect(roll.figures[f].p95, f).toBe(reference(values, 0.95));
      expect(values.length, f).toBeGreaterThan(5);
    }
  });

  it("counts the plans contained in full of the real plans, and the dry runs apart", () => {
    expect(roll.full).toEqual({
      contained: real.filter((r) => r.contained.state === "contained").length,
      of: real.length,
    });
    expect(roll.drills).toBe(window.length - real.length);
    expect(roll.drills).toBeGreaterThan(0);
    expect(rs.length).toBeGreaterThan(window.length);
  });

  it("leaves out a plan with no T1 from detect-to-plan, and never estimates it", () => {
    const tick = real.filter((r) => r.detected_by === "tick").length;
    expect(tick).toBeGreaterThan(0);
    expect(roll.figures.detect_to_plan.n).toBe(real.length - tick);
  });

  it("is the nearest rank: 19 values put the 95th percentile at the largest, 20 at the 19th", () => {
    const v19 = Array.from({ length: 19 }, (_, i) => i + 1);
    expect(nearestRank(v19, 0.95)).toBe(19);
    expect(nearestRank([...v19, 20], 0.95)).toBe(19);
    expect(nearestRank([], 0.5)).toBeNull();
    expect(nearestRank([5], 0.95)).toBe(5);
  });
});

const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .replace(/ ([;:.,])/g, "$1");

describe("the section on Now and Defend", () => {
  it("draws the median, the 95th percentile and the plan count of each figure, the share contained and the dry runs", () => {
    const rs = records();
    const roll = rolling(rs, NOW);
    const html = containRolling(stateOf(rs));
    const t = text(html);
    for (const f of ROLLING_FIGURES) {
      const x = roll.figures[f];
      const row = html.slice(html.indexOf(`data-figure="${f}"`));
      const cells = [...row.slice(0, row.indexOf("</tr>")).matchAll(/<td[^>]*>(.*?)<\/td>/g)].map((m) =>
        text(m[1] ?? "").trim(),
      );
      expect(cells, f).toEqual([
        durationWords(x.p50 as number),
        durationWords(x.p95 as number),
        `${x.n} ${x.n === 1 ? "plan" : "plans"}`,
      ]);
    }
    expect(t).toContain(`${roll.full.contained} of ${roll.full.of} plans contained in full.`);
    // The payoff leads, in one line, from the same records (H6).
    const ttc = roll.figures.time_to_contain;
    expect(t).toContain(
      `Time to contain: ${durationWords(ttc.p50 as number)} median, over ${ttc.n} ${ttc.n === 1 ? "plan" : "plans"}.`,
    );
    expect(t).toContain(`${roll.drills} test run${roll.drills === 1 ? "" : "s"} not counted.`);
    // The promise is said on the row it is made for, with whether it was kept, and only there.
    const row = html.slice(
      html.indexOf('data-figure="detect_to_plan"'),
      html.indexOf("</th>", html.indexOf('data-figure="detect_to_plan"')),
    );
    const p95 = roll.figures.detect_to_plan.p95;
    expect(text(row)).toContain(ROLLING_WORDS.row_promise(DETECT_TO_PLAN_PROMISE_S, p95));
    expect(text(row)).toMatch(/Promise: 95th percentile at most 90 s; (met|over)\./);
    expect(t.match(/Promise:/g)).toHaveLength(2);
    expect(t).toContain(ROLLING_WORDS.includes_sign);
  });

  it("marks a 95th percentile over the promise", () => {
    const slow = [timeline({ t: { t4: 300 }, at_s: Math.floor((NOW - BASE) / 1000) - 600 })];
    const html = containRolling(stateOf(slow));
    const row = html.slice(html.indexOf('data-figure="detect_to_plan"'));
    expect(row.slice(0, row.indexOf("</tr>"))).toContain('class="warn"');
  });

  it("says when there are no plans, when the records could not be read, when none are available, and what did not parse", () => {
    // A wired reader that found none says so as a fact about the window (H6); an unwired one never claims none.
    expect(text(containRolling(stateOf([])))).toContain(
      "No response plan recorded in the last 30 days. This card counts response plans only.",
    );
    const unread = text(containRolling({ kind: "unread" }));
    expect(unread).toContain("could not be read just now");
    expect(unread).not.toContain("No containment");
    const none = text(containRolling({ kind: "none" }));
    expect(none).toContain("not available on this install yet");
    expect(none).not.toContain("No containment");
    expect(text(containRolling(stateOf(records(), 3)))).toContain("3 records did not parse and are not counted.");
  });

  it("draws no table of blanks for dry runs alone: no plan ran, and the dry runs are named apart", () => {
    const at = Math.floor((NOW - BASE) / 1000) - 600;
    const html = containRolling(
      stateOf([timeline({ drill: true, at_s: at }), timeline({ drill: true, at_s: at - 60 })]),
    );
    expect(html).toContain('data-contain="empty"');
    expect(text(html)).toContain(
      "No response plan recorded in the last 30 days. This card counts response plans only.",
    );
    expect(text(html)).toContain("2 test runs not counted.");
    expect(html).not.toContain("<table");
  });

  it("parses each record strictly and counts the ones it refuses", () => {
    const good = raw(timeline());
    const parsed = parseTimelines({ now_ms: NOW, records: [good, "{}", "not json", good.replace('"v":1', '"v":2')] });
    expect(parsed?.records).toHaveLength(1);
    expect(parsed?.refused).toBe(3);
    expect(parseTimelines(null)).toBeNull();
  });
});

describe("through the console", () => {
  const reader = (rs: ReturnType<typeof records>) => () => Promise.resolve({ now_ms: NOW, records: rs.map(raw) });

  it("draws Defend's figures from the store and distinguishes an unread record from an empty one", async () => {
    const h = await consoleHarness();
    const render = async () => {
      const state = await readContain({ deps: h.deps });
      return `<main><h1>Defend</h1>${containRolling(state)}</main>`;
    };
    h.deps.containTimelines = reader(records());
    const page = await render();
    expect(text(page)).toContain("Time to contain, last 30 days");
    expect(dumpViolations(page)).toEqual([]);
    expect(plainViolations(screenText(page), { keepers: 1 })).toEqual([]);
    h.deps.containTimelines = () => Promise.reject(new Error("bucket gone"));
    expect(text(await render())).toContain("could not be read just now");
    delete h.deps.containTimelines;
    expect(text(await render())).toContain("not available on this install yet");
  });
});

describe("Health's live-event reader block, the last hour", () => {
  const hourAgo = (s: number) => Math.floor((NOW - BASE) / 1000) - s;
  const start = NOW - 270_000;
  const tally = new ReceiptTally("20261203T095500Z-0000beef", start);
  tally.received(10, 3_000);
  tally.persisted(0);
  tally.deleted(10);
  tally.handedOff({ casesSeeded: 0, plansRequested: 0, budgetStops: 0 });
  const lane = { now_ms: NOW, receipts: [serialiseReceipt(tally.finish(NOW - 60_000))], latency: [] };
  const recent = [
    timeline({ t: { t1: 0, t3: 50, t4: 60, t6: 400, t7: 420 }, at_s: hourAgo(1200) }),
    timeline({ t: { t1: 0, t3: 50, t4: 150, t6: 400, t7: 430 }, at_s: hourAgo(1500) }),
    timeline({ drill: true, t: { t1: 0, t4: 900 }, at_s: hourAgo(900) }),
    timeline({ t: { t1: 0, t4: 500 }, at_s: hourAgo(7200) }),
  ];
  const row = (html: string, key: string) => {
    const at = html.indexOf(`data-segment="${key}"`);
    return text(html.slice(at, html.indexOf("</tr>", at)));
  };

  it("figures the plan builder, the verifier's wake and detect-to-plan from the last hour's real plans", () => {
    const h = lastHour(recent, NOW);
    expect(h.detect_to_plan).toEqual({ n: 2, p50: 60, p95: 150 });
    expect(h.plan_builder).toEqual({ n: 2, p50: 10, p95: 100 });
    expect(h.verifier_wake).toEqual({ n: 2, p50: 20, p95: 30 });
  });

  it("is drawn in the block, with the promise beside detect-to-plan and over it when the 95th percentile is", () => {
    const html = laneBlock(lane, { kind: "ok", now_ms: NOW, records: recent, refused: 0 });
    expect(html).toContain("Time to contain, last hour");
    expect(row(html, "detect_to_plan")).toContain("p95 2 min 30 s against 90 s: over the promise");
    expect(row(html, "verifier_wake")).toContain("p50 20 s");
    expect(row(html, "verifier_wake")).toContain("p95 30 s");
    expect(row(html, "plan_builder")).toContain("p95 1 min 40 s");
    expect(row(html, "plan_builder")).toContain("2 plans");
    const quick = laneBlock(lane, {
      kind: "ok",
      now_ms: NOW,
      records: [recent[0] as (typeof recent)[number]],
      refused: 0,
    });
    expect(row(quick, "detect_to_plan")).toContain("p95 1 min against 90 s");
    expect(row(quick, "detect_to_plan")).not.toContain("over the promise");
  });

  it("says the records could not be read, and draws nothing extra when there is no reader", () => {
    expect(text(laneBlock(lane, { kind: "unread" }))).toContain("contain records could not be read just now");
    expect(laneBlock(lane, { kind: "none" })).not.toContain("Time to contain");
    expect(laneBlock(lane)).not.toContain("Time to contain");
  });
});
