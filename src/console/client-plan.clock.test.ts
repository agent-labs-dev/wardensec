import { describe, expect, it } from "vitest";
import { PLAN_JS } from "./client-plan.js";

// The case page's clock is labelled Live: it is the time of the read, ticking on. The plan script beside it reads the
// live record, whose own time is when the record was written, minutes older; it never sets that clock.

interface FakeEl {
  textContent: string;
  inPart: boolean;
  closest(sel: string): FakeEl | null;
  getAttribute(): null;
  querySelector(): null;
}

function el(text: string, inPart: boolean): FakeEl {
  const self: FakeEl = {
    textContent: text,
    inPart,
    closest: (sel) => (sel === "[data-live-parts]" && self.inPart ? self : null),
    getAttribute: () => null,
    querySelector: () => null,
  };
  return self;
}

async function runPlanScript(clock: FakeEl, recordAt: string): Promise<void> {
  const doc = {
    hidden: false,
    querySelector: (sel: string) => (sel === "[data-live-clock]" ? clock : null),
    querySelectorAll: () => [],
    dispatchEvent: () => true,
  };
  const live = { v: 1, live: true, at: recordAt, plans: [], cases: [], heartbeat: { last_event_at: recordAt } };
  const fetch = () =>
    Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve(live) });
  const ticks: (() => void)[] = [];
  new Function("document", "fetch", "setInterval", "setTimeout", "CustomEvent", "location", PLAN_JS)(
    doc,
    fetch,
    (f: () => void) => ticks.push(f),
    () => 0,
    class {},
    { pathname: "/" },
  );
  for (let i = 0; i < 5; i++) await Promise.resolve();
  for (const t of ticks) t();
}

const hms = (ms: number) => `${new Date(ms).toISOString().slice(11, 19)} UTC`;

describe("the plan script and the case page's Live clock", () => {
  it("leaves a clock inside a live part to the case script: the record's older time never lands there", async () => {
    const recordAt = new Date(Date.now() - 4 * 60_000).toISOString();
    const clock = el("served", true);
    await runPlanScript(clock, recordAt);
    expect(clock.textContent).toBe("served");
    expect(clock.textContent).not.toContain(hms(Date.parse(recordAt)).slice(0, 5));
  });

  it("still keeps a plan page's own clock, outside any live part", async () => {
    const recordAt = new Date(Date.now() - 4 * 60_000).toISOString();
    const clock = el("served", false);
    await runPlanScript(clock, recordAt);
    expect(clock.textContent).toMatch(/^\d\d:\d\d:\d\d UTC$/);
  });
});
