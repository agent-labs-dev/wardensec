import { describe, expect, it } from "vitest";
import { learn } from "../../baseline/learn.js";
import { rollAggregates } from "../../diff/aggregates.js";
import type { BehavioralAggregates, EventRecord, Finding } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { ACCOUNT, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { historyAggregates, routineEstate, stolenKeyEstate, stolenKeyEvents } from "../__fixtures__/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V043 } from "./V-043.js";

// joined with: the rule reads what the run's rules view holds (the days before today plus today's raw counts), judges
// today against the days before it only, and what the learn step then keeps out of the baseline is still new tomorrow.

const KEY_ID = "0123456789abcdef";
const D = "2026-09-08";
const D1_NOW = "2026-09-09T06:00:00Z";
const receipts = [REGION, REGION2].map((region) => receipt("cloudtrail-events", { region }));

function rules(input: RuleCtxInput): Finding[] {
  return runEngine([V043], buildRuleCtx(RuleCtxInput.parse(input)), "detect").findings;
}
const novelty = (fs: readonly Finding[]) =>
  fs
    .filter((f) => String(f.facts.check).startsWith("NEW_") || f.facts.check === "FIRST_PRIVILEGED_USE")
    // The hour's value moves with the weekday; the check does not.
    .map((f) => (f.facts.check === "NEW_HOUR" ? "NEW_HOUR" : `${String(f.facts.check)}:${String(f.facts.value)}`))
    .sort();

// The rules view the diff step builds: the stored days plus today's raw counts from this run's events.
type Roll = ReturnType<typeof rollAggregates>;
function rulesView(
  previous: BehavioralAggregates,
  date: string,
  events: readonly EventRecord[],
  prior = stolenKeyEstate().scoped_history,
): Roll {
  return rollAggregates({
    previous,
    previousHistory: (prior as Roll["scoped_history"]) ?? {},
    date,
    events,
    receipts,
    fingerprintKeyId: KEY_ID,
  });
}

function ruleInput(...args: Parameters<typeof rulesView>) {
  const view = rulesView(...args);
  return { aggregates: view.aggregates, scoped_history: view.scoped_history };
}

function complete(a: BehavioralAggregates, day: string): void {
  const d = a.daily[day];
  if (d === undefined) return;
  for (const region of [REGION, REGION2]) {
    d.drained[`${ACCOUNT}|${region}|write_sample`] = 1;
    d.days_complete[`${ACCOUNT}|${region}|write_sample`] = 1;
  }
}

describe("V-043 joined with the learned counters", () => {
  it("judges today against the days before it: today's own raw counts never hide today's novelty", () => {
    const history = historyAggregates();
    const view = rulesView(history, D, stolenKeyEvents());
    // The view holds today, with the attack's values in it...
    expect(Object.keys(view.aggregates.daily[D]?.principal_ua ?? {}).some((k) => k.endsWith("|python_requests"))).toBe(
      true,
    );
    // ...and the rule still names them, exactly as it does against the stored days alone.
    const withToday = rules({ ...stolenKeyEstate(), aggregates: view.aggregates, scoped_history: view.scoped_history });
    expect(novelty(withToday)).toEqual(novelty(rules(stolenKeyEstate())));
    expect(novelty(withToday).length).toBeGreaterThan(0);
  });

  it("replay: what day D accused is not learned, so day D+1 raises the same NEW_* checks", () => {
    const history = historyAggregates();
    const events = stolenKeyEvents();
    const dayD = rules({ ...stolenKeyEstate(), ...ruleInput(history, D, events), events });
    const learned = learn({
      previous: history,
      previousHistory: stolenKeyEstate().scoped_history as NonNullable<Roll["scoped_history"]>,
      date: D,
      events,
      receipts,
      fingerprintKeyId: KEY_ID,
      run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      now_ms: Date.parse("2026-09-08T06:00:00Z"),
      findings: dayD,
      prior_index: null,
      accepts: [],
      hash_tid: (t) => sha256Hex(t).slice(0, 32),
    });
    // COMPOSITE is high, so the key's lineage is kept out whole: nothing of alice's day D is learned.
    expect(learned.excluded.reasons).toContain("lineage");
    const stored = learned.roll.aggregates;
    complete(stored, D);
    const again = events.map((e) => ({
      ...e,
      tid: e.tid.replace(/^t\/0/, "t/1"),
      time: e.time.replace(D, "2026-09-09"),
    }));
    const dayD1 = rules({
      ...stolenKeyEstate(),
      clock: { now: D1_NOW },
      ...ruleInput(stored, "2026-09-09", again, learned.roll.scoped_history),
      events: again,
    });
    expect(novelty(dayD1)).toEqual(novelty(dayD));

    // Without the learn step's exclusion, day D teaches the attack and day D+1 forgets most of it.
    const naive = rulesView(history, D, events);
    complete(naive.aggregates, D);
    const forgot = rules({
      ...stolenKeyEstate(),
      clock: { now: D1_NOW },
      ...ruleInput(naive.aggregates, "2026-09-09", again, naive.scoped_history),
      events: again,
    });
    expect(novelty(forgot).length).toBeLessThan(novelty(dayD).length);
  });

  it("a routine day joined with its own counters raises nothing", () => {
    const view = rulesView(historyAggregates(), D, routineEstate().events ?? []);
    expect(rules({ ...routineEstate(), aggregates: view.aggregates, scoped_history: view.scoped_history })).toEqual([]);
  });
});
