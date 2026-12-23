import { describe, expect, it } from "vitest";
import type { RunId } from "../../model/primitives.js";
import { dashFid } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { StateStore } from "../../state/s3.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { ConsoleStore } from "../store.js";
import { screenText } from "../words/plain.js";

// A change check writes its board, then its history. The console reads both through the deployed store's holds; the
// first page served after a check ends lists what it found, on Findings, its chips and the rail of every page alike.

type BoardFinding = DashboardInput["findings"][number];
const later = (min: number) => new Date(Date.UTC(2099, 0, 1, 0, min)).toISOString();

async function world() {
  const h = await consoleHarness();
  // The deployed store's holds: a minute for the boards, checked as the store checks them.
  h.deps.store = new ConsoleStore(h.state, h.deps.config, () => h.clock.now);
  const cur = (await h.state.getDashboardCurrent())?.input as DashboardInput;
  const summary = cur.history.runs.at(-1);
  if (summary === undefined) throw new Error("fixture history");
  const seeded = cur.findings[0] as BoardFinding;
  const log = h.state.withProfile("log");
  const runs: (typeof summary)[] = [];
  const rows: BoardFinding[] = [];
  // One change check that files one new critical row, as its run writes it: the board, then the history.
  const check = async (n: number, records = 1) => {
    const run = { ...cur.run, run_id: `01J9Q3ZK2M7HX8ABCDEFGHJ2${String(10 + n)}`, started: later(n) };
    for (let i = 0; i < records; i++)
      rows.push({
        ...seeded,
        fid: dashFid(970 + n + i),
        state: "NEW",
        severity: "critical",
        evidence: [`t/5b0c1d2e-3f40-4a51-8b62-0000000003${String(70 + n)}`],
      });
    await log.putDashboardInput(run.run_id as RunId, { ...cur, run, findings: [...rows] });
    runs.push({ ...summary, run_id: run.run_id, started: later(n) });
    await log.putDashboardHistory({ schema_version: 1, runs: [...runs] });
  };
  // Every read of the change checks' prefix the store makes, by kind.
  const reads = { get: 0, head: 0 };
  const withProfile = h.state.withProfile.bind(h.state);
  h.state.withProfile = ((p: Parameters<StateStore["withProfile"]>[0]) => {
    const s = withProfile(p);
    if (p !== "log") return s;
    return Object.assign(Object.create(s) as StateStore, {
      getDashboardHistory: () => {
        reads.get += 1;
        return s.getDashboardHistory();
      },
      getDashboardCurrent: () => {
        reads.get += 1;
        return s.getDashboardCurrent();
      },
      headEtag: (k: string) => {
        reads.head += 1;
        return s.headEtag(k);
      },
    });
  }) as StateStore["withProfile"];
  const at = (ms: number) => {
    h.clock.now = new Date(ms);
  };
  return { h, check, reads, at };
}

const rail = (page: string) => {
  const i = page.indexOf(">", page.indexOf('href="/findings"')) + 1;
  return screenText(page.slice(i, page.indexOf("</a>", i)));
};

describe("a change check's rows on the first page served after it ends", () => {
  it("Findings lists the new row on the next load, with its chips and the rail of Now and Cases agreeing", async () => {
    const w = await world();
    const t0 = w.h.clock.now.getTime();
    await w.check(1);
    expect((await w.h.get(ALICE, "/findings")).body, "the first check").toContain(dashFid(971));
    // Thirty seconds on, inside the store's minute, the next check ends.
    w.at(t0 + 30_000);
    await w.check(2);
    const findings = (await w.h.get(ALICE, "/findings")).body;
    expect(findings, "the second check").toContain(dashFid(972));
    expect(screenText(findings)).toContain("2 found since by change checks");
    // The Findings tab under Risks carries the same count on every page of that place.
    expect(rail((await w.h.get(ALICE, "/posture")).body)).toBe(rail(findings));
    // Cases draws the Findings link without counts, and never an older one.
    expect(rail((await w.h.get(ALICE, "/cases")).body)).not.toContain("1 found since");
    expect(rail(findings)).toContain("including 2 found since by change checks, 2 critical");
  });

  it("serves overflow from the same change-check population on the full page and its rows endpoint", async () => {
    const w = await world();
    await w.check(1, 55);
    const query = "?view=all&sev=critical";
    const page = await w.h.get(ALICE, `/findings${query}`);
    const fragment = await w.h.get(ALICE, `/findings/rows${query}`);
    expect(page.status).toBe(200);
    expect(fragment.status).toBe(200);
    const start = page.body.indexOf("data-hourly-found");
    expect(start).toBeGreaterThan(-1);
    const split = page.body.indexOf("</section>", start);
    const first = page.body.slice(start, split);
    let overflow = 0;
    for (let i = 0; i < 55; i++) {
      const href = `href="/${dashFid(971 + i)}"`;
      expect(page.body.split(href)).toHaveLength(2);
      expect(fragment.body.includes(href)).toBe(!first.includes(href));
      if (fragment.body.includes(href)) overflow++;
    }
    expect(overflow).toBe(5);
  });

  it("an unchanged install makes no read of the change checks beyond one check a second", async () => {
    const w = await world();
    const t0 = w.h.clock.now.getTime();
    await w.check(1);
    await w.h.get(ALICE, "/findings");
    const first = { ...w.reads };
    for (const path of ["/findings", "/", "/cases"]) await w.h.get(ALICE, path);
    expect(w.reads).toEqual(first);
    // A second on, with nothing new: one check, and nothing read again.
    w.at(t0 + 1_000);
    for (const path of ["/findings", "/", "/cases"]) await w.h.get(ALICE, path);
    expect(w.reads.get).toBe(first.get);
    expect(w.reads.head).toBe(first.head + 1);
  });

  it("Runs and Findings name the same newest check at each load, and one that ended between loads on the next", async () => {
    const w = await world();
    const t0 = w.h.clock.now.getTime();
    const listed = (page: string, n: number) => page.includes(`data-run="01J9Q3ZK2M7HX8ABCDEFGHJ2${String(10 + n)}"`);
    await w.check(1);
    await w.h.get(ALICE, "/findings");
    w.at(t0 + 30_000);
    await w.h.get(ALICE, "/findings");
    // A check ends inside the second the store's check answers for: neither page names it yet.
    w.at(t0 + 30_400);
    await w.check(2);
    const runs = (await w.h.get(ALICE, "/runs")).body;
    const findings = (await w.h.get(ALICE, "/findings")).body;
    expect([listed(runs, 1), listed(runs, 2)]).toEqual([true, false]);
    expect(findings).not.toContain(dashFid(972));
    // The next load past that second names it on both.
    w.at(t0 + 31_000);
    const runsNext = (await w.h.get(ALICE, "/runs")).body;
    const findingsNext = (await w.h.get(ALICE, "/findings")).body;
    expect(listed(runsNext, 2)).toBe(true);
    expect(findingsNext).toContain(dashFid(972));
    expect(rail((await w.h.get(ALICE, "/posture")).body)).toBe(rail(findingsNext));
  });
});
