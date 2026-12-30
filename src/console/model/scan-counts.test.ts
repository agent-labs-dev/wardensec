import { describe, expect, it } from "vitest";
import { ulid } from "../../model/ulid.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { DASH_RUN_ID, dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { OPEN_STATES } from "../../run/digest.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { notReadLines } from "../now.js";
import { manifestStub } from "../pages/__fixtures__/console.js";
import { type HourlyRead, renderFindings, utcWords } from "../pages/findings.js";
import { boardGroups, clockWords } from "../pages/now.js";
import { renderRun, renderRuns } from "../pages/runs.js";
import { stateLine } from "../pages/verdict-banner.js";
import { BOOK_WORDS } from "../words/rules.js";
import { dayClockWords } from "../words/verdict.js";
import { sentenceText } from "./cases.js";
import { rulesWithUncheckedFindings } from "./completeness.js";
import { estateBoard, wholeBoard } from "./own-health.js";
import { scanCountsOf } from "./scan-counts.js";
import { verdictOf } from "./verdict.js";

// One count and one name for a full scan on every page that states them. The run's summary counts every row it wrote,
// Warden's checks on itself included; Findings, Now and Risks list the estate's rows alone. Runs and the run's page
// count the board they read the same way, so the same scan is never "11 high" on one page and "16 high" on another.

type Row = DashboardInput["findings"][number];
const HOURLY_ID = "01J9Q4ZZZZZZZZZZZZZZZZZZZZ";

function own(base: Row, i: number): Row {
  return {
    ...base,
    fid: `f/OwnHea1th${i}`,
    rule_id: "V-025",
    title: `Warden check ${i}`,
    state: "NEW",
    severity: "high",
  };
}

/** The whole board as the run wrote it, with three of Warden's own self codes, and its summary as the run counted it. */
function scan() {
  const raw = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
  const base = raw.findings.find((f) => f.state === "NEW") as Row;
  const whole: DashboardInput = { ...raw, findings: [...raw.findings, own(base, 1), own(base, 2), own(base, 3)] };
  const all = whole.findings;
  const state = (s: string) => all.filter((f) => f.state === s).length;
  const open = all.filter((f) => OPEN_STATES.has(f.state));
  const runs = whole.history.runs.map((r, i, xs) =>
    i === xs.length - 1
      ? {
          ...r,
          run_id: whole.run.run_id,
          started: whole.run.started,
          counts: {
            ...r.counts,
            new: state("NEW") + state("BASELINE"),
            changed: state("CHANGED"),
            reopened: state("REOPENED"),
            resolved: state("RESOLVED"),
            open_critical: open.filter((f) => f.severity === "critical").length,
            open_high: open.filter((f) => f.severity === "high").length,
          },
        }
      : r,
  );
  const history = { ...whole.history, runs };
  const board = estateBoard({ ...whole, history });
  // What Findings lists, counted here by hand from the estate's rows.
  const rows = board.findings;
  const est = (s: string) => rows.filter((f) => f.state === s).length;
  const estOpen = rows.filter((f) => OPEN_STATES.has(f.state));
  const k = {
    own: whole.findings.filter((f) => f.rule_id === "V-025" && OPEN_STATES.has(f.state)).length,
    rows: rows.length,
    found: est("NEW") + est("BASELINE"),
    changed: est("CHANGED"),
    reopened: est("REOPENED"),
    fixed: est("RESOLVED"),
    open: estOpen.length,
    critical: estOpen.filter((f) => f.severity === "critical").length,
    high: estOpen.filter((f) => f.severity === "high").length,
  };
  return { board, history, summary: runs.at(-1) as (typeof runs)[number], k };
}

function runsPage(board: DashboardInput, history: DashboardInput["history"], extra = {}): string {
  return renderRuns({ history, historyReadable: true, listing: null, posts: new Map(), page: 1, board, ...extra }).body;
}

describe("one count of the newest full scan's findings", () => {
  it("counts duplicate self-check sentences only once", () => {
    const { board } = scan();
    const findings = wholeBoard(board).findings.map((f) =>
      f.rule_id === "V-025" ? { ...f, title: "Warden check" } : f,
    );
    expect(scanCountsOf({ ...board, findings }).own).toBe(1);
  });
  it("is the same on Runs, the run's page, Findings, Now and Risks, from the same board", () => {
    const { board, history, summary, k } = scan();
    // The summary counts Warden's own rows: the figure the pages disagreed on.
    expect(summary.counts.open_high).toBeGreaterThanOrEqual(k.high + 3);
    expect(summary.counts.new).toBeGreaterThanOrEqual(k.found + 3);
    const runs = runsPage(board, history);
    expect(runs).toContain(`${k.found} found, ${k.changed} changed, ${k.reopened} reopened, ${k.fixed} fixed`);
    expect(runs).toContain(`${k.critical} critical, ${k.high} high`);
    expect(runs).not.toContain(`${k.critical} critical, ${k.high + 3} high`);
    const run = renderRun({ runId: DASH_RUN_ID, summary, manifest: manifestStub(), post: null, input: board }).body;
    expect(run).toContain(`${k.found} found, ${k.changed} changed, ${k.reopened} reopened and ${k.fixed} fixed.`);
    expect(run).toContain(`Open after the run: ${k.critical} critical and ${k.high} high;`);
    // The difference that is true is said, where the run's own total would otherwise be read.
    // Install splits them between its rows to look at and what its checks also noted: the run's sentence says where.
    expect(run).toContain(
      `Scan findings about Warden: ${k.own} rows this run. Live install checks are counted separately. They are listed on Install under Needs a person, and the counts on this page, Runs and Findings leave them out.`,
    );
    const findings = renderFindings(board, new URLSearchParams()).body;
    expect(findings).toContain(`${k.open} open · ${k.critical} critical`);
    expect(findings).toContain(`${k.rows} findings · full scan`);
    const risks = boardGroups(board, "", 5);
    expect(risks).toContain(`<b>${k.open}</b> open from the full scan`);
    expect(risks).toContain(`<b>${k.critical}</b> critical, <b>${k.high}</b> high,`);
    expect(risks).toContain("grouped by rule.");
  });

  it("says another run's counts from its summary, which the board does not hold", () => {
    const { board, history } = scan();
    const older = history.runs.at(-2);
    if (older === undefined) throw new Error("an older run");
    const runs = runsPage(board, history);
    const c = older.counts;
    expect(runs).toContain(`${c.new} found, ${c.changed} changed, ${c.reopened} reopened, ${c.resolved} fixed`);
  });
});

describe("one story of the newest change check", () => {
  function check() {
    const s = scan();
    const anOpen = s.board.findings.find((f) => OPEN_STATES.has(f.state) && f.rule_id !== "V-025") as Row;
    const fresh: Row = { ...anOpen, fid: "f/FreshCrit1", rule_id: "V-003", severity: "critical", state: "NEW" };
    // The same finding the scan holds, read again with the same calls: not listed again, but found by the check.
    const again: Row = { ...anOpen, state: "NEW" };
    const started = new Date(Date.parse(s.board.run.finished) + 60_000).toISOString();
    const hourlyBoard = estateBoard({
      ...s.board,
      run: { ...s.board.run, run_id: HOURLY_ID, started, finished: started },
      findings: [fresh, again, own(anOpen, 9)],
    });
    const hourlyRead: HourlyRead = { started, state: "COMPLETE", board: hourlyBoard };
    const summary = s.history.runs.at(-1) as DashboardInput["history"]["runs"][number];
    const hourlyHistory = {
      schema_version: 1 as const,
      runs: [
        {
          ...summary,
          run_id: HOURLY_ID,
          started,
          state: "COMPLETE",
          counts: { ...summary.counts, new: 3, resolved: 0, open_critical: 1, open_high: 2 },
        },
      ],
    };
    return { ...s, hourlyRead, hourlyHistory, anOpen };
  }

  it("is told with the same figures on Runs and on Findings", () => {
    const { board, history, hourlyRead, hourlyHistory } = check();
    const runs = runsPage(board, history, { hourly: hourlyHistory, hourlyRead });
    // The check's row and the line above it both state the figure Findings states: never the check's own tally.
    const row = runs.slice(runs.indexOf(`data-run="${HOURLY_ID}"`));
    expect(row).toContain("1 not on the full scan&#39;s list");
    expect(row).not.toContain("2 found");
    expect(runs).toContain(
      `since the full scan of ${escHtml(utcWords(board.run.started))}: 1 finding off the full scan&#39;s list.`,
    );
    const findings = renderFindings(board, new URLSearchParams(), null, hourlyRead).body;
    expect(findings).toContain("1 new · 0 already listed");
    expect(findings).toContain("Found by change checks since this scan");
  });

  it("says on a filtered list that the check found something, none of it in this view beyond the scan's list", () => {
    const { board, hourlyRead, anOpen } = check();
    const other = board.findings.find((f) => f.rule_id !== "V-003" && f.rule_id !== anOpen.rule_id) as Row;
    const filtered = renderFindings(board, new URLSearchParams({ rule: other.rule_id }), null, hourlyRead).body;
    expect(filtered).not.toContain("It found nothing new since this scan");
    expect(filtered).toContain(
      "Since the full scan, change checks found 1 not on its list; none of them is in this view.",
    );
  });
});

describe("one name for a full scan", () => {
  it("is when it started, on Runs, the run's page, Findings and Now; its finish is called its end", () => {
    const { board, history, summary } = scan();
    const start = utcWords(board.run.started);
    const end = utcWords(board.run.finished);
    expect(start).not.toBe(end);
    const runs = runsPage(board, history);
    expect(runs).toContain(`The full scan of ${escHtml(start)} made`);
    const run = renderRun({ runId: DASH_RUN_ID, summary, manifest: manifestStub(), post: null, input: board }).body;
    expect(run).toContain(`The full scan of ${escHtml(start)} made`);
    expect(run).toMatch(/Started [^<]*, ended [^<]*\./);
    expect(run).not.toContain(", finished ");
    const findings = renderFindings(board, new URLSearchParams()).body;
    expect(findings).toContain(`full scan of ${escHtml(start)}`);
    expect(findings).not.toContain(escHtml(end));
    // Home's one line about Warden names it by its start too, and Health calls the other time its end.
    const nowMs = Date.parse(board.run.finished) + 60 * 60_000;
    const verdict = verdictOf({
      nowMs,
      firstScanDone: true,
      lastFullScan: board.run.started,
      lastFullScanEnded: board.run.finished,
    });
    const now = stateLine(verdict);
    expect(now).toContain(`Last full scan ${dayClockWords(board.run.started, nowMs)}`);
    expect(now).toContain("06:00 UTC");
    expect(now).not.toContain("06:04 UTC");
    expect(verdict.parts.find((p) => p.key === "scan")?.when).toMatch(/^Ended .*06:04 UTC$/);
  });
});

describe("the change check Health names beside the full scan", () => {
  // The record's gaps are the read of the run that wrote it: that run is named by its start, as Runs lists it, never
  // by the full scan's board time or the record's own read time.
  it("is the run that wrote the record, named by its start, and says when a newer check has started since", async () => {
    const { board } = scan();
    const s = structuredClone(await new DemoScenario("quiet").snapshot());
    const checkAt = Date.parse(board.run.finished) + 60 * 60_000;
    const gap = [["The event trail in us-east-1 (not every page was read)."]] as never;
    const own = {
      ...s,
      cases: [],
      version: `${ulid(checkAt, new Uint8Array(10))}.code`,
      now: { ...s.now, last_full_read_at: board.run.finished, scope: { ...s.now.scope, not_visible: gap } },
    };
    const at = checkAt + 10 * 60_000;
    const h = await consoleHarness([]);
    h.deps.live = { version: () => Promise.resolve(own.version), snapshot: () => Promise.resolve(own) };
    h.deps.store.dashboard = () => Promise.resolve(board);
    h.deps.health = async () => ({
      full: healthVerdict("full"),
      integrity: healthVerdict("integrity"),
      reads: { ok: 1, wanted: 1, unwatched: 0 },
      defend_on: false,
    });
    const last = board.history.runs.at(-1);
    if (last === undefined) throw new Error("a run in the history");
    const health = async (nowMs: number, newest: string) => {
      h.clock.now = new Date(nowMs);
      const runs = [{ ...last, run_id: HOURLY_ID, started: newest, state: "COMPLETE" as const }];
      h.deps.store.hourly = () => Promise.resolve({ history: { schema_version: 1, runs }, board: null });
      return (await h.get(ALICE, "/install")).body.replace(/<[^>]*>/g, "");
    };
    const html = await health(at, new Date(checkAt).toISOString());
    expect(html).toContain(`The change check of ${clockWords(checkAt)} could not see: `);
    expect(html).not.toContain(`The change check of ${clockWords(Date.parse(board.run.finished))}`);
    const newer = new Date(checkAt + 60 * 60_000).toISOString();
    expect(await health(at + 60 * 60_000, newer)).toContain(
      `The change check of ${clockWords(Date.parse(newer))} has not saved its results yet. The one of ${clockWords(checkAt)} could not see: `,
    );
    // The full scan's own record names no check.
    own.version = `${board.run.run_id}.code`;
    expect(await health(at + 60 * 60_000, newer)).toContain("Warden cannot see: ");
  });

  it("names a trail it knows only by its source id by its Region, never by the id", async () => {
    const s = await new DemoScenario("suspected").snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("a case");
    const lines = notReadLines({ ...c, unread: [{ kind: "trail", name: { estate: "trail:123456789012:us-east-1" } }] });
    const text = sentenceText(lines[0]?.sentence ?? [""]);
    expect(text).toContain("Your CloudTrail trail in us-east-1 was not read in full by this check");
    expect(text).not.toContain("trail:");
    const named = notReadLines({ ...c, unread: [{ kind: "trail", name: { estate: "org-trail" } }] });
    expect(sentenceText(named[0]?.sentence ?? [""])).toContain("Your CloudTrail trail ‹org-trail›");
  });
});

describe("Findings' header, its box of rows found since and its chips", () => {
  // The live day's figures: a box of 10 rows, 1 critical and 8 info not on the scan's list, and 1 high the list holds
  // read again with activity after the scan.
  it("add up: the header says the row read again, and each chip counts a finding once", () => {
    const { board } = scan();
    const base = board.findings.find((f) => f.severity === "high" && OPEN_STATES.has(f.state)) as Row;
    const held: Row = { ...base, state: "NEW", last_burst_at: board.run.started, evidence: ["t/held0001"] };
    const full = { ...board, findings: board.findings.map((f) => (f.fid === base.fid ? held : f)) };
    const started = new Date(Date.parse(board.run.finished) + 60_000).toISOString();
    const fresh = (i: number, severity: Row["severity"]): Row => ({
      ...base,
      fid: `f/Since${String(i).padStart(5, "1")}`,
      severity,
      state: "NEW",
      evidence: [`t/since${i}`],
    });
    const again: Row = { ...held, last_burst_at: started, evidence: ["t/again001"] };
    const rows = [fresh(1, "critical"), ...Array.from({ length: 8 }, (_, i) => fresh(i + 2, "info")), again];
    const hourly: HourlyRead = {
      started,
      state: "PARTIAL",
      board: estateBoard({
        ...full,
        run: { ...full.run, run_id: HOURLY_ID, started, finished: started },
        findings: rows,
      }),
    };
    const page = renderFindings(full, new URLSearchParams(), null, hourly);
    const text = page.body.replace(/<[^>]*>/g, "");
    expect(text).toMatch(/\d+ open · \d+ critical · 9 new/);
    expect(text).toContain("9 new · 1 already listed");
    expect((page.body.match(/data-hourly-found[\s\S]*?<\/section>/)?.[0].match(/role="row" id=/g) ?? []).length).toBe(
      10,
    );
    const chip = (sev: string) => {
      const chips = page.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
      const at = chips.indexOf(`data-sev="${sev}"`);
      return chips.slice(at, chips.indexOf("</a>", at));
    };
    expect(chip("critical")).toContain("(1 new)");
    expect(chip("info")).toContain("(8 new)");
    expect(chip("high")).not.toContain("+");
  });
});

describe("a row's age on Findings", () => {
  // Age is counted from when the finding was first seen to the read, for a full scan's row as for a change check's.
  it("is the time since it was first seen, three hours after the scan, not the scan's own span", () => {
    const { board } = scan();
    const row = board.findings.find((f) => f.state === "NEW") as Row;
    const first = Date.parse(board.run.started);
    const one = { ...row, first_seen: board.run.started, last_seen: board.run.finished, age_days: 0 };
    const b = { ...board, findings: [one] };
    const now = first + 3 * 60 * 60_000 + 5 * 60_000;
    const body = renderFindings(b, new URLSearchParams({ view: "all" }), null, null, now).body;
    expect(body).toContain(" · found 3 hours ago</span>");
    expect(body).not.toContain("less than an hour");
    const days = renderFindings(b, new URLSearchParams({ view: "all" }), null, null, first + 50 * 3_600_000).body;
    expect(days).toContain(" · found 2 days ago</span>");
  });
});

describe("a finding this scan could not decide", () => {
  // An UNOBSERVED row the scan itself raised is undecided, not a finding "from earlier scans": a first scan has none.
  it("counts apart from the rows an earlier scan raised, and is worded as this scan's", () => {
    const { board } = scan();
    const base = board.findings.find((f) => f.state === "NEW") as Row;
    const before = new Date(Date.parse(board.run.started) - 86_400_000).toISOString();
    const row = (i: number, first_seen: string): Row => ({
      ...base,
      fid: `f/Undecided${i}`,
      rule_id: "V-002",
      state: "UNOBSERVED",
      first_seen,
    });
    const b = { ...board, findings: [row(1, board.run.started), row(2, board.run.started), row(3, before)] };
    const counts = scanCountsOf(b);
    expect(counts.uncheckedByRule["V-002"]).toBe(3);
    expect(counts.uncheckedEarlierByRule["V-002"]).toBe(1);
    const [v002] = rulesWithUncheckedFindings(b).filter((r) => r.id === "V-002");
    expect(v002).toMatchObject({ unchecked: 3, earlier: 1 });
    const words = (earlier: number) => BOOK_WORDS.rule_read_counts({ places: 2, unread: 1 }, 0, 3, earlier);
    expect(words(1)).toBe(
      "1 of 2 reads did not complete, 1 finding from earlier scans not re-checked, 2 findings this scan could not decide",
    );
    // A first scan: every row is its own, and nothing is "from earlier scans".
    expect(words(0)).toBe("1 of 2 reads did not complete, 3 findings this scan could not decide");
  });
});
