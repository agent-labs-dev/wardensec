import { describe, expect, it } from "vitest";
import { historyFactWords } from "../../agent/jobs/triage.js";
import type { RunId } from "../../model/primitives.js";
import {
  DASH_ACCT_A,
  DASH_ACCT_C,
  dashboardInput,
  dashFid,
  emptyDashboardInput,
  HOSTILE_NAMES,
} from "../../render/__fixtures__/dashboard.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { boardRefs, DashboardInput } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { OPEN_STATES } from "../../run/digest.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, CRITICAL, consoleHarness, HIGH, META, VIEWER } from "../__fixtures__/signing.js";
import { estate, readSnapshot, say } from "../model/cases.js";
import { attackViolations, dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { BASIS_WORDS } from "../words/provenance.js";
import {
  type BoardFinding,
  coverageGap,
  filteredFindingsForCsv,
  findingPath,
  findingProblems,
  findingRow,
  findingsHref,
  findingsList,
  groupKey,
  groupLabels,
  isHeld,
  isOpen,
  matchesFilters,
  NO_FILTERS,
  needsWork,
  newerHourly,
  PAGE_SIZE,
  parseFindingsQuery,
  renderFindingRows,
  renderFindings,
  STATE_FILTERS,
  severityChips,
  standingOf,
  worstFirst,
} from "./findings.js";
import { type LinkSource, parseArrange } from "./findings-links.js";

const board = (input = dashboardInput()) => sweepDashboardInput(DashboardInput.parse(input));
const query = (q: string) => new URLSearchParams(q);
const rowCount = (body: string) => body.match(/class="row sev-/g)?.length ?? 0;

describe("the subtitle's critical count", () => {
  it("keeps the coverage band when every account was read but one Region's read failed", () => {
    const b = board();
    expect(b.coverage.accounts[0]).toBe(b.coverage.accounts[1]);
    expect(b.coverage.receipts.some((r) => r.status === "FAILED" && r.region !== undefined)).toBe(true);
    const band = coverageGap(b);
    expect(band).toContain('class="coverage-gap" data-notice="warn" role="status"');
    expect(band).toContain('href="/coverage">Coverage</a>');
    expect(renderFindings(b, query("")).body).toContain(band);
  });

  it("shows a State heading only when the list has visible state labels", () => {
    const source = board();
    const sample = source.findings[0];
    if (sample === undefined) throw new Error("missing finding fixture");
    for (const view of ["rule", "all"]) {
      const persisted = { ...source, findings: [{ ...sample, state: "PERSISTING" as const }] };
      const fresh = { ...source, findings: [{ ...sample, state: "NEW" as const }] };
      expect(renderFindings(persisted, query(`view=${view}`)).body).not.toContain('role="columnheader">State');
      expect(renderFindings(fresh, query(`view=${view}`)).body).toContain('role="columnheader">State');
    }
  });

  it("links an empty live-event finding filter to the rule's own observations", () => {
    const body = renderFindings(board(), query("rule=LR-11")).body;
    expect(body).toContain("No scan findings match this live-event rule.");
    expect(body).toContain('href="/rules/LR-11">See this rule');
    expect(body).not.toContain("Nothing is open");
  });

  it("keeps the full list ahead of change-check, regional and GuardDuty details", () => {
    const scan = board();
    const sample = scan.findings[0];
    if (sample === undefined) throw new Error("missing finding fixture");
    const regional = (fid: string, region: string): BoardFinding => ({
      ...sample,
      fid,
      rule_id: "V-002",
      title: "GuardDuty protection feature disabled",
      severity: "low",
      state: "OPEN",
      region,
    });
    const withRegional = {
      ...scan,
      findings: [...scan.findings, regional(dashFid(41), "us-east-1"), regional(dashFid(42), "us-west-2")],
    };
    const check = {
      started: new Date(Date.parse(scan.run.finished) + 600_000).toISOString(),
      state: "COMPLETE",
      board: null,
    };
    const account = scan.accounts[0]?.id ?? "123456789012";
    const parity = [
      { account, region: "us-east-1", complete: true, counted: 4, listed: 4, fetched: 4, triaged: 4 },
      { account, region: "us-west-1", complete: true, counted: 2, listed: 1, fetched: 1, triaged: 1 },
    ];
    const body = renderFindings(withRegional, query(""), null, check, undefined, {
      native: new Map(),
      off: 0,
      parity,
    }).body;
    const list = body.indexOf('role="grid" aria-label="Findings"');
    expect(list).toBeGreaterThan(0);
    expect(body.indexOf("data-hourly-found")).toBeGreaterThan(list);
    expect(body.indexOf("<h2>Problems across regions</h2>")).toBeGreaterThan(list);
    expect(body.indexOf('aria-label="GuardDuty triage"')).toBeGreaterThan(list);
    const triage = body.split('aria-label="GuardDuty triage"')[1] ?? "";
    expect(triage).toContain("us-west-1");
    expect(triage).not.toContain("us-east-1");
    expect(triage).not.toContain("Counts agree");
  });

  it("sums only the displayed GuardDuty mismatch scopes in the Scopes shown footer", () => {
    const scan = board();
    const account = scan.accounts[0]?.id ?? "123456789012";
    const parity = [
      { account, region: "us-east-1", complete: true, counted: 100, listed: 100, fetched: 100, triaged: 100 },
      ...Array.from({ length: 30 }, (_, i) => ({
        account,
        region: `eu-region-${i + 1}`,
        complete: true,
        counted: 2,
        listed: 1,
        fetched: 1,
        triaged: 1,
      })),
      { account, region: "ap-hidden-31", complete: false, counted: 50, listed: 1, fetched: 1, triaged: 1 },
    ];
    const body = renderFindings(scan, query(""), null, null, undefined, { native: new Map(), off: 0, parity }).body;
    expect(body).toContain(
      '<tfoot><tr><th colspan="2">Scopes shown</th><td>60</td><td>30</td><td>30</td><td>30</td><td></td></tr></tfoot>',
    );
    expect(body).not.toContain("Includes incomplete reads");
    expect(body).toContain("<p>Showing 30 of 31 scopes to check. The totals add up the scopes shown.</p>");
  });

  it("accepts a live rule filter", () => {
    const parsed = parseFindingsQuery(query("rule=LR-11&view=all"));
    expect(parsed.filters.rule).toBe("LR-11");
    expect(parsed.ignored).not.toContain("rule");
  });

  it("is the Critical chip's: open, never one already handled, never another severity", () => {
    const b = board();
    const crit = b.findings.find((f) => f.severity === "critical" && f.state !== "RESOLVED") as BoardFinding;
    const high = b.findings.find((f) => f.severity === "high" && f.state !== "RESOLVED") as BoardFinding;
    const base = { ...b, findings: [crit, high] };
    const count = (input: typeof b) =>
      /· (\d+) critical/.exec(screenText(renderFindings(input, query(""), null).body))?.[1];
    expect(count(base)).toBe("1");
    const parked = { ...b, findings: [{ ...crit, parked: { why: "by_design" as const } }, high] };
    expect(count(parked)).toBe("0");
    const chip = renderFindings(parked, query(""), null).body;
    expect(chip).not.toContain('class="chip sev-critical"');
  });
});

describe("a finding's age on its first day", () => {
  it("is said in hours, so a day of new findings does not all read 0d", () => {
    const f = board().findings[0] as BoardFinding;
    const young = { ...f, age_days: 0, first_seen: "2026-09-10T01:00:00Z", last_seen: "2026-09-10T06:04:00Z" };
    expect(findingRow(young)).toContain('<span class="c-age" role="gridcell">5h</span>');
    const fresh = { ...young, first_seen: "2026-09-10T05:40:00Z" };
    expect(findingRow(fresh)).toContain('<span class="c-age" role="gridcell">&lt;1h</span>');
    expect(findingRow({ ...f, age_days: 3 })).toContain('<span class="c-age" role="gridcell">3d</span>');
  });
});

describe("the findings filters", () => {
  it("accept only closed values and name what they ignored, never echoing it", () => {
    expect(
      parseFindingsQuery(
        query("sev=critical&state=open&rule=V-013a&acct=123456789012&verdict=verified&decided=yes&page=2"),
      ),
    ).toEqual({
      filters: {
        sev: "critical",
        state: "open",
        rule: "V-013a",
        acct: "123456789012",
        verdict: "verified",
        decided: "yes",
        handled: null,
      },
      page: 2,
      ignored: [],
    });
    const bad = parseFindingsQuery(
      query("sev=urgent&state=gone&rule=%3Cscript%3E&acct=12&verdict=maybe&decided=1&page=0"),
    );
    expect(bad.filters).toEqual(NO_FILTERS);
    expect(bad.ignored).toEqual(["sev", "state", "rule", "acct", "verdict", "decided"]);
    expect(bad.page).toBe(1);
    // The form's "Any" sends an empty value: that is no filter, not a bad one.
    expect(parseFindingsQuery(query("sev=&state=&page=")).ignored).toEqual([]);
    const twice = parseFindingsQuery(query("sev=high&sev=low"));
    expect(twice.filters.sev).toBeNull();
    expect(twice.ignored).toEqual(["sev"]);
  });

  it("match states as the board groups them, verdicts in the verifier's words, and decided by suppression id", () => {
    const b = board();
    const pick = (q: string) => b.findings.filter((f) => matchesFilters(f, parseFindingsQuery(query(q)).filters));
    expect(pick("state=open")).toEqual(b.findings.filter(isOpen));
    expect(new Set(pick("state=persisting").map((f) => f.state))).toEqual(new Set(["PERSISTING", "OPEN"]));
    expect(pick("verdict=disputed").map((f) => f.rule_id)).toEqual(["V-004"]);
    expect(pick("verdict=none").every((f) => f.verdict === undefined)).toBe(true);
    expect(pick("decided=yes").map((f) => f.suppression?.id)).toEqual(["S-0012"]);
    expect(pick("decided=no").some(isHeld)).toBe(false);
    expect(pick(`acct=${DASH_ACCT_C}&sev=high&state=reopened`).map((f) => f.rule_id)).toEqual(["V-009"]);
  });

  it("count open exactly as the digest does: a learning finding is not open, and sorts after the open ones", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.severity === "critical" && f.state === "NEW");
    if (seed === undefined) throw new Error("fixture has a new critical");
    input.findings.push({ ...seed, fid: dashFid(90), state: "LEARNING" });
    const b = board(input);
    expect(STATE_FILTERS.open.states).toEqual([...OPEN_STATES]);
    for (const f of b.findings) expect(isOpen(f), f.state).toBe(OPEN_STATES.has(f.state));
    const open = b.findings.filter((f) => matchesFilters(f, parseFindingsQuery(query("state=open")).filters));
    expect(open.some((f) => f.state === "LEARNING")).toBe(false);
    const sorted = [...b.findings].sort(worstFirst).map((f) => f.state);
    expect(sorted.indexOf("LEARNING")).toBeGreaterThan(sorted.lastIndexOf("UNOBSERVED"));
    expect(sorted.indexOf("LEARNING")).toBeLessThan(sorted.indexOf("SUPPRESSED"));
  });

  it("order worst first: open before not re-checked, suppressed and fixed; critical first; new before the rest", () => {
    const rows = [...board().findings].sort(worstFirst);
    const standing: Record<string, number> = { UNOBSERVED: 1, SUPPRESSED: 2, RESOLVED: 3 };
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const key = (f: BoardFinding) => (standing[f.state] ?? 0) * 10 + (rank[f.severity] ?? 9);
    expect(rows.every((f, i) => i === 0 || key(f) >= key(rows[i - 1] ?? f))).toBe(true);
    expect(rows.slice(0, 2).map((f) => [f.severity, f.state])).toEqual([
      ["critical", "NEW"],
      ["critical", "NEW"],
    ]);
    expect(rows.at(-1)?.state).toBe("RESOLVED");
  });

  it("put only a checked finding id into a path, and build filter links in one order", () => {
    expect(findingPath(dashFid(2))).toBe(`/${dashFid(2)}`);
    for (const bad of ["f/0OIl000000", `${dashFid(2)}/x`, "javascript:alert(1)", "f/short", "/f/2QQQn5Xk13"]) {
      expect(findingPath(bad), bad).toBeNull();
    }
    expect(findingsHref(NO_FILTERS)).toBe("/findings");
    expect(findingsHref({ ...NO_FILTERS, rule: "V-013a", state: "open" }, 3)).toBe(
      "/findings?state=open&rule=V-013a&page=3",
    );
  });
});

describe("an open finding the owner has already handled", () => {
  const base = board().findings.find((f) => isOpen(f)) as BoardFinding;
  const parked: BoardFinding = { ...base, fid: dashFid(950), parked: { why: "quarantine", until: "2026-10-02" } };

  it("stands in its own section after the open ones, never under a severity's color", () => {
    expect(standingOf(base)).toBe("open");
    expect(standingOf(parked)).toBe("parked");
    expect(groupKey(parked)).toBe(`parked-${parked.severity}`);
    expect([parked, base].sort(worstFirst)[0]).toBe(base);
    const html = findingsList([base, parked].sort(worstFirst));
    expect(html).toContain("Already handled");
    expect(needsWork(base)).toBe(true);
    expect(needsWork(parked)).toBe(false);
    // Still open: it can be decided on, and the open filter still finds it.
    expect(isOpen(parked)).toBe(true);
  });

  it("the handled filter is what makes a tile's list the rows it counted", () => {
    const no = parseFindingsQuery(query("state=open&handled=no")).filters;
    const yes = parseFindingsQuery(query("handled=yes")).filters;
    expect(matchesFilters(base, no)).toBe(true);
    expect(matchesFilters(parked, no)).toBe(false);
    expect(matchesFilters(parked, yes)).toBe(true);
    expect(matchesFilters(base, yes)).toBe(false);
    expect(findingsHref({ ...NO_FILTERS, handled: "yes" })).toBe("/findings?handled=yes");
  });

  it("a board written before the field parses, and one carrying it round-trips", () => {
    const input = dashboardInput();
    const first = input.findings[0];
    if (first === undefined) throw new Error("fixture board has no findings");
    const withParked = {
      ...input,
      findings: [{ ...first, parked: { why: "by_design" as const } }, ...input.findings.slice(1)],
    };
    expect(DashboardInput.parse(withParked).findings[0]?.parked).toEqual({ why: "by_design" });
    expect(DashboardInput.parse(input).findings[0]?.parked).toBeUndefined();
  });
});

describe("a row under a rule heading", () => {
  const base = board().findings[0] as BoardFinding;
  const make = (n: number, over: Partial<BoardFinding>): BoardFinding => ({
    ...base,
    fid: dashFid(900 + n),
    title: "Coverage gap: collector receipt not OK",
    observed: "Coverage gap: collector receipt not OK",
    resources: [],
    resources_total: 0,
    ...over,
  });

  it("says what tells it from its neighbours: the resource, else what the measurement adds, else where it is", () => {
    const t = "Coverage gap: collector receipt not OK";
    const rows = [
      make(1, { observed: `${t} (eks-audit, SUSPECT ZERO)`, cluster: "web" }),
      make(2, { observed: `${t} (eks-audit, SUSPECT ZERO)`, cluster: "orders" }),
      make(3, { observed: `${t} (cloudtrail-events, SUSPECT ZERO)`, region: "us-east-2" }),
      make(4, {
        observed: `${t} ‹arn:aws:ec2:eu-west-1:123456789012:instance-metadata-defaults›(res-4)`,
        region: "eu-west-1",
      }),
      make(5, { resources: [{ type: "AWS::IAM::Role", handle: "res-5", name: "role/only-one" }] }),
    ];
    const labels = groupLabels(rows);
    expect(labels.get(dashFid(901))).toBe("eks-audit, SUSPECT ZERO · web");
    expect(labels.get(dashFid(902))).toBe("eks-audit, SUSPECT ZERO · orders");
    expect(labels.get(dashFid(903))).toBe("cloudtrail-events, SUSPECT ZERO");
    expect(labels.get(dashFid(904))).toContain("eu-west-1");
    // Handles are not what a measurement adds, named or bare; a region is kept.
    const cited = [
      make(6, { observed: `${t} ‹arn:aws:sts::123456789012:assumed-role/x›(user-511) res-20`, region: "us-east-2" }),
      make(7, { observed: `${t} ‹arn:aws:sts::123456789012:assumed-role/x›(user-511) res-21 in us-east-2` }),
    ];
    const citedLabels = groupLabels(cited);
    expect(citedLabels.get(dashFid(906))).not.toMatch(/user-511|res-20/);
    // A tail that only says where is said as a place, never as a sentence fragment.
    expect(citedLabels.get(dashFid(907))).toBe("Region us-east-2");
    // An observed line that is the title cut short adds nothing, and the row falls back to where it is.
    const short = [
      make(8, { title: "Reads on Resource *", observed: "Reads on Resource ‹a›(res-1)", region: "us-east-1" }),
      make(9, { title: "Reads on Resource *", observed: "Reads on Resource ‹b›(res-2)", region: "us-east-2" }),
    ];
    expect(groupLabels(short).get(dashFid(908))).toContain("us-east-1");
    expect(groupLabels(short).get(dashFid(908))).not.toContain("Reads on");
    // A resource nobody else in the group names is the label already.
    expect(labels.has(dashFid(905))).toBe(false);
  });

  it("keeps coverage notes below every severity without hiding failed reads or changing exports", () => {
    const notes = [
      make(21, { state: "UNOBSERVED", cause: "build", title: "Bucket exposure unobserved", observed: "" }),
    ];
    const readings = (["critical", "high", "medium", "low", "info"] as const).map((severity, i) =>
      make(22 + i, { severity, state: "PERSISTING", title: `Open ${severity}`, rule_id: `V-00${i + 1}` }),
    );
    const failed = make(27, { state: "UNOBSERVED", cause: "failure", title: "Read failed", rule_id: "V-008" });
    const input = { ...board(), findings: [...notes, failed, ...readings] };
    for (const view of ["linked", "all", "rule"]) {
      const params = query(`view=${view}`);
      const body = renderFindings(input, params).body;
      const cut = body.indexOf('<details class="row-fold" data-coverage-notes>');
      expect(cut).toBeGreaterThan(0);
      const active = body.slice(0, cut);
      const fold = body.slice(cut).split("</details>")[0] ?? "";
      expect(active).toContain('data-title="Read failed"');
      expect(active).not.toContain('data-title="Bucket exposure unobserved"');
      expect(fold).toContain("Coverage notes: 1 check not observed in this release");
      expect(fold).toContain('data-title="Bucket exposure unobserved"');
      const columns = view === "linked" ? 6 : 7;
      expect(body.match(/role="columnheader"/g), view).toHaveLength(columns);
      expect(fold.match(/role="gridcell"/g), view).toHaveLength(columns);
      expect(fold).not.toContain("Finding f/");
      expect(rowFids(body)).toEqual(rowFids(renderFindingRows(input, params)));
      expect(filteredFindingsForCsv(input, params)).toHaveLength(input.findings.length);
      expect(rowFids(active)).toHaveLength(6);
    }
    expect(renderFindings(input, query("state=open")).body).not.toContain("data-coverage-notes");
  });

  it("sections the list by standing: open by severity, then what was not re-checked, then what this build does not measure", () => {
    const rows = [
      make(11, {
        severity: "critical",
        state: "UNOBSERVED",
        cause: "build",
        title: "Snapshot sharing state unobserved",
      }),
      make(12, { severity: "critical", state: "PERSISTING", title: "An open critical" }),
      make(13, { severity: "high", state: "SUPPRESSED", title: "A held high" }),
      make(14, { severity: "critical", state: "UNOBSERVED", cause: "failure", title: "A read failed" }),
    ].sort(worstFirst);
    expect(rows.map(groupKey)).toEqual(["critical", "unread-critical", "build", "suppressed-high"]);
    const html = findingsList(rows);
    expect(html).toContain(
      'data-group="critical"><span class="chev" aria-hidden="true">▾</span><span class="sev sev-critical">Critical</span>',
    );
    // Only an open group wears its severity's colour.
    expect(html.indexOf("data-coverage-notes")).toBeGreaterThan(html.indexOf('data-group="suppressed-high"'));
    expect(html).toContain("Not checked by this release");
    expect(html).not.toContain("this build");
    // A row not read this run has no age to state, and says so with a dash its state tag explains.
    const unreadRow = html.slice(html.indexOf("A read failed")).split("</a>")[0] ?? "";
    expect(unreadRow).not.toContain("not read<");
    expect(unreadRow).toMatch(/>—</);
    expect(html).toContain('<span class="sev">Not re-checked · Critical</span>');
    expect(html).toContain('<span class="sev">Suppressed · High</span>');
    expect(html.match(/class="sev sev-critical">Critical</g)?.length).toBe(1);
  });
});

describe("the findings screen", () => {
  it("renders 50 rows a page, groups them by severity with a count, and keeps the filters on the next slice", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.state === "PERSISTING");
    if (seed === undefined) throw new Error("fixture has a PERSISTING finding");
    input.findings = Array.from({ length: 450 }, (_, i) => ({
      ...seed,
      fid: dashFid(i),
      severity: i % 2 === 0 ? ("high" as const) : ("low" as const),
    }));
    const b = board(input);
    const first = renderFindings(b, query("")).body;
    // Fifty, not the two hundred that measured 183,065 bytes and 22.9 screens of scroll.
    expect(PAGE_SIZE).toBe(50);
    expect(rowCount(first)).toBe(PAGE_SIZE);
    // A group header says how much of its severity this page holds and how much the whole set holds.
    expect(first).toContain('data-group="high"');
    expect(first).toContain("50 of 225");
    expect(first).toContain("Showing 1\u201350 of 450");
    expect(first).toContain('href="/findings?page=2"');
    expect(first).not.toContain("more-rows");
    expect(renderFindings(b, query("page=9")).body).not.toContain('rel="next"');
    expect(rowCount(renderFindings(b, query("page=9")).body)).toBe(50);
    const high = renderFindings(b, query("sev=high&page=5")).body;
    expect(rowCount(high)).toBe(25);
    // The severity chips sit inside the page body (never replacing the shell top status bar), and each is a server link.
    const chipsPage = renderFindings(b, query(""));
    expect(chipsPage.headRight).toBeUndefined();
    const chips = chipsPage.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    expect(chips).toContain('<a class="chip sev-high" role="button" aria-pressed="false" data-sev="high"');
    // Each chip opens the rows it counts: open and not yet handled, at its severity.
    expect(chips).toContain('href="/findings?sev=high&amp;state=open&amp;handled=no"');
    expect(renderFindings(b, query("sev=high")).body).toContain('aria-pressed="true"');
  });

  it("gives a row one line: a rail, one severity word, a state word only when it needs a look, and no filled badge", () => {
    const b = board();
    const body = renderFindings(b, query("")).body;
    expect(body).not.toContain("<table");
    expect(body).not.toContain('class="pill sev-');
    expect(body).toContain('<span class="rail" aria-hidden="true"></span>');
    expect(body).toContain('<span class="sev" aria-hidden="true">Critical</span>');
    expect(renderFindings(b, query("view=all")).body).toContain('<span class="sev" role="gridcell">Critical</span>');
    // A persisting row keeps its confidence in the State column.
    expect(body).toContain('<span class="c-state" role="gridcell"><span class="pill" data-basis=');
    expect(body).toMatch(/<span class="c-state" data-look="(new|changed|back|unread)"/);
    // No row ever says "none" for a thing it does not have.
    expect(body).not.toContain("none named");
  });

  it("keeps a finding Warden could not read at its severity, flags it on the row, and says so in place of an age", () => {
    const b = board();
    const body = renderFindings(b, query("state=unobserved")).body;
    expect(body).toContain("data-unread");
    expect(body).toContain('<span class="c-age" role="gridcell">—</span>');
    // The severity is retained: an unread critical is still a critical thing you now know nothing about.
    expect(body).toMatch(/class="row sev-(critical|high|medium|low|info)"[^>]*data-unread/);
  });

  it("says what it never read in a band above the list, never as a row inside it", () => {
    const input = dashboardInput();
    input.coverage = { ...input.coverage, accounts: [2, 5] as [number, number] };
    const body = renderFindings(board(input), query("")).body;
    const band = body.indexOf("coverage-gap");
    expect(band).toBeGreaterThan(-1);
    expect(band).toBeLessThan(body.indexOf('class="list"'));
    expect(body).toContain("3 of 5 accounts were not read in this run");
    // A board that read every account says nothing here: a repeated zero is not a signal.
    expect(renderFindings(board(), query("")).body).not.toContain("were not read in this run");
  });

  it("shows a regional input gap even when every account was reached", () => {
    const input = dashboardInput();
    input.coverage.accounts = [1, 1];
    input.coverage.receipts = [
      { collector: "cloudtrail", account: DASH_ACCT_A, region: "us-west-2", status: "FAILED", reason: "AccessDenied" },
    ];
    const body = renderFindings(board(input), query("")).body;
    const gap = body.match(/<p class="coverage-gap" data-notice="warn" role="status"[^>]*>([\s\S]*?)<\/p>/)?.[1];
    expect(gap).toContain('href="/coverage"');
    expect(gap).not.toContain("account was not read");
  });

  it("carries the measured sentence once per row for the no-JS peek and the panel, with its evidence pointer", () => {
    const body = renderFindings(board(), query("")).body;
    expect(body).toMatch(
      /<div class="peek">[^<]+<span class="src">V-[0-9]{3}[a-z]? \u00b7 finding [1-9A-HJ-NP-Za-km-z]{10} \u00b7 /,
    );
    expect(body).toContain('<aside class="panel" id="panel" aria-label="Finding detail" hidden></aside>');
  });

  it("distinguishes empty-because-nothing-is-wrong from empty-because-the-filter-excludes-everything", () => {
    const b = board();
    const none = renderFindings(b, query("rule=V-999")).body;
    expect(none).toContain("No finding matches this filter.");
    expect(none).toContain('<a href="/findings">Clear the filters</a> to see all 34 findings.');
    expect(none).not.toContain("Nothing is open");
    const empty = renderFindings(board(emptyDashboardInput()), query("")).body;
    expect(empty).toContain("Nothing is open");
    expect(empty).toContain("found nothing open");
    expect(renderFindings(null, query("")).body).toContain("Waiting for scan results");
  });

  it("names an ignored filter without echoing it, and offers a way out of the ones that are set", () => {
    const b = board();
    const both = renderFindings(b, query("sev=critical&acct=123456789012")).body;
    expect(both).toContain('<a class="control" href="/findings?sev=critical"');
    expect(both).toContain("Account prod-acct (123456789012) \u00d7");
    // Severity is not in the bar: it is a chip in the header, and removing it there costs no request.
    expect(both).not.toContain("Severity critical \u00d7");
    const hostile = renderFindings(b, query("rule=<script>alert(1)</script>")).body;
    expect(hostile).toContain("Ignored the rule filter: that is not a value this screen accepts.");
    expect(hostile).not.toContain("alert(1)");
    const unheld = renderFindings(b, query("decided=no")).body;
    expect(unheld).toContain("Not held by a suppression \u00d7");
  });

  it("serves the next slice as rows alone, without the shell, and without repeating the group already rendered", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.state === "PERSISTING");
    if (seed === undefined) throw new Error("fixture has a PERSISTING finding");
    input.findings = Array.from({ length: 120 }, (_, i) => ({ ...seed, fid: dashFid(i), severity: "high" as const }));
    const b = board(input);
    const slice = renderFindingRows(b, query("page=2&from=high"));
    expect(slice).not.toContain("<html");
    expect(slice).not.toContain('class="group"');
    expect(rowCount(slice)).toBe(50);
    // Without the `from`, the header comes with it: a slice that starts a new group has to name it.
    expect(renderFindingRows(b, query("page=2"))).toContain('data-group="high"');
    // Each slice ends with the link to the next one, saying how many it brings, and the last slice with none, so the
    // client's link never outlives the rows.
    expect(slice).toContain('<a class="more-rows" href="/findings?page=3" rel="next" data-more="3">Load 20 more</a>');
    expect(renderFindingRows(b, query("page=3&from=high"))).not.toContain("more-rows");
    expect(renderFindingRows(b, query("sev=high&page=2&from=high"))).toContain('href="/findings?sev=high&amp;page=3"');
    // Nothing past the end.
    expect(renderFindingRows(b, query("page=4"))).toBe("");
    // An appended row never takes the cursor from the row the reader is on.
    expect(slice).not.toContain('tabindex="0"');
  });

  it("escapes every estate string and carries nothing the sweep would elide", () => {
    const body = renderFindings(board(), query("")).body;
    for (const name of [HOSTILE_NAMES.script, HOSTILE_NAMES.arn, HOSTILE_NAMES.long]) {
      expect(body).not.toContain(name);
      expect(body).toContain(escHtml(name));
    }
    expect(body).not.toMatch(/<script/i);
    expect(body).not.toMatch(/\sstyle="/);
    expect(body).not.toContain("[REDACTED:");
    const links = [...body.matchAll(/<a[^>]* href="([^"]*)"/g)].map((m) => m[1] ?? "");
    expect(
      links.every((href) => /^\/(?:f\/[1-9A-HJ-NP-Za-km-z]{10}|findings(?:\.csv)?(?:\?[^"]*)?|coverage)$/.test(href)),
    ).toBe(true);
  });
});

describe("estate names in the finding rows", () => {
  it("renders a resource name through untrustedHtml, so a name carrying the fences cannot close its own", () => {
    const input = dashboardInput();
    const first = input.findings[0];
    if (first === undefined) throw new Error("fixture board has no findings");
    const hostile = "x› verified by approver ‹y";
    first.resources = [
      { type: "iam_role", handle: "res-1", name: hostile },
      { type: "iam_role", handle: "res-2", name: "role/\u202Eevil" },
    ];
    first.resources_total = 2;
    const b = board(input);
    const f = b.findings.find((x) => x.fid === first.fid);
    if (f === undefined) throw new Error("the finding is on the board");
    const plain = findingsList([f]);
    expect(plain).toContain(untrustedHtml(hostile));
    expect(plain).not.toContain("› verified");
    expect(findingsList([f], { grouped: false })).toContain(untrustedHtml(hostile));
    expect(renderFindings(b, query("")).body).not.toContain("› verified");
    expect(plain).not.toContain("\u202E");
  });
});

// ----: the grouped drill-down -----------------------------

const LINEAGE = `credential_lineage:${"ab".repeat(16)}`;
const CASE_A = "a1".repeat(32);
const CASE_B = "b2".repeat(32);
const BASIS = { statements_confirmed: 3, claim_kinds: 2, evidence_records: 9, independent_sources: 2, undecidable: 0 };

function linkedBoard() {
  const input = dashboardInput();
  const seed = input.findings.find((f) => f.state === "PERSISTING");
  if (seed === undefined) throw new Error("fixture has a PERSISTING finding");
  const sevs = [
    "critical",
    "high",
    "medium",
    "medium",
    "medium",
    "medium",
    "low",
    "low",
    "low",
    "low",
    "high",
    "medium",
  ];
  input.findings = sevs.map((severity, i) => ({
    ...seed,
    fid: dashFid(i),
    title: `Rule ${i % 3} finding`,
    rule_id: `V-00${i % 3}`,
    severity: severity as BoardFinding["severity"],
  }));
  return board(input);
}

function linkSource(over: Partial<LinkSource> = {}): LinkSource {
  return {
    cases: [
      {
        case_id: CASE_A,
        status: "active_attack",
        phase: "live",
        severity: {
          word: "critical",
          because: say`A key created two more keys.`,
          confidence: { level: "strong", basis: BASIS },
        },
        headline: say`A key in ${estate("ci-deploy")} created two more keys.`,
        findings: [dashFid(0), dashFid(2)],
      },
    ],
    posture: [
      { story_id: "p/one", rank: 1, theme: "identity", finding_ids: [dashFid(6), dashFid(7), dashFid(8), dashFid(10)] },
    ],
    triage: [
      {
        unit_key: LINEAGE,
        finding_ids: [dashFid(1), dashFid(3), dashFid(4)],
        call: "needs_look",
        fact: null,
        contested: false,
      },
      {
        unit_key: "rule:V-000|network",
        finding_ids: [dashFid(9)],
        call: "matches_history",
        fact: { kind: "seen_before", network_days: 22, fingerprint_days: 21, of_days: 30 },
        contested: false,
      },
      {
        unit_key: "rule:V-002|network",
        finding_ids: [dashFid(0), dashFid(11)],
        call: "matches_history",
        fact: { kind: "seen_before", network_days: 25, fingerprint_days: 25, of_days: 30 },
        contested: true,
      },
    ],
    agent: "on",
    ...over,
  };
}

const rowFids = (body: string) => [...body.matchAll(/id="r-([^"]+)"/g)].map((m) => `f/${m[1]}`).sort();
const fids = (...n: number[]) => n.map((i) => dashFid(i)).sort();
const EVERY_ROW = /<a class="view" href="\/findings\?[^"]*view=all[^"]*"[^>]*>Show every row<\/a>/;

describe("the grouped drill-down", () => {
  it("folds rows under code-confirmed links: a case, a lineage, a risk theme; a critical or high outside a case stays a row", () => {
    const b = linkedBoard();
    const body = renderFindings(b, query(""), linkSource()).body;
    // Case: 0 and 2. Lineage: 3 and 4 (1 is high, outside a case). A theme is the rule family's: V-001 is identity,
    // V-002 logging, and V-000, in no family, takes its story's theme. Identity: 6 (by its story) and 7; logging: 5, 8,
    // 11. 1 and 10 are high; 9 is in no theme.
    expect(rowFids(body)).toEqual(fids(1, 9, 10));
    const groups = [...body.matchAll(/<a class="lgroup" href="([^"]+)" data-kind="([a-z]+)"/g)].map((m) => [
      m[2],
      m[1],
    ]);
    expect(groups).toEqual([
      ["case", `/findings?case=${CASE_A}`],
      ["lineage", `/findings?lineage=${encodeURIComponent(LINEAGE)}`],
      ["theme", "/findings?theme=logging"],
      ["theme", "/findings?theme=identity"],
    ]);
    // The case is named by its headline, never by its id.
    expect(body).toContain('<span class="lg-kind">Case</span>');
    expect(body).not.toMatch(/[Cc]ase a1a1a1a1/);
    // W33: no internal prefix in the words.
    expect(body).not.toMatch(/\bk\/[0-9a-f]/);
    expect(body).toContain("Attack in progress");
    expect(unchip(body)).toContain("‹ci-deploy›");
    // The case's severity carries its reason, through the one severity component.
    expect(body).toContain('class="because">A key created two more keys');
    for (const fn of [attackViolations, dumpViolations]) expect(fn(body)).toEqual([]);
    expect(plainViolations(screenText(body), { keepers: 1 })).toEqual([]);
  });

  // A theme line folds what is left of a theme after its critical and high rows: it says so, counts them by severity,
  // and names the theme once.
  it("words a theme line as the theme's remaining rows, by their own severities", () => {
    const b = linkedBoard();
    const body = renderFindings(b, query(""), linkSource()).body;
    const line = (key: string) =>
      /<a class="lgroup"[^>]*>(?:(?!<\/a>)[\s\S])*<\/a>/.exec(body.slice(body.indexOf(`theme=${key}"`) - 60))?.[0] ??
      "";
    const text = (h: string) =>
      h
        .replace(/<[^>]*>/g, " ")
        .replace(/\s+/g, " ")
        .trim();
    const sevs = (ids: number[]) => ids.map((i) => b.findings.find((f) => f.fid === dashFid(i))?.severity);
    expect(text(line("logging"))).not.toContain("Theme");
    expect(text(line("logging"))).not.toContain("Risk theme");
    const order = ["critical", "high", "medium", "low", "info"];
    const words = (ids: number[]) => {
      const s = sevs(ids);
      if (s.every((x) => x === s[0])) return `${ids.length} more ${s[0]} ${ids.length === 1 ? "finding" : "findings"}`;
      const by = order.filter((o) => s.includes(o as never)).map((o) => `${s.filter((x) => x === o).length} ${o}`);
      return `${ids.length} more findings: ${by.join(", ")}`;
    };
    expect(text(line("logging"))).toContain(`Logging and visibility: ${words([5, 8, 11])}`);
    expect(text(line("identity"))).toContain(`Identity: ${words([6, 7])}`);
  });

  it("always offers the control that shows every row, and that view draws every row with its chips", () => {
    const b = linkedBoard();
    for (const q of ["", "view=rule", "view=all", `case=${CASE_A}`, "theme=identity", "sev=low"]) {
      expect(renderFindings(b, query(q), linkSource()).body, q).toMatch(EVERY_ROW);
      expect(renderFindings(b, query(q)).body, q).toMatch(EVERY_ROW);
      expect(renderFindings(b, query(q), "unread").body, q).toMatch(EVERY_ROW);
    }
    const all = renderFindings(b, query("view=all"), linkSource()).body;
    expect(rowFids(all)).toEqual(fids(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11));
    expect(all).not.toContain('class="lgroup"');
    expect(all).toContain('<a class="view" href="/findings?view=all" aria-current="page">Show every row</a>');
    // Each case member says so on its row.
    expect(
      all.match(
        /<span class="lchip" data-kind="case">part of the case “A key in ‹ci-deploy› created two more keys\.”<\/span>/g,
      )?.length,
    ).toBe(2);
    const byRule = renderFindings(b, query("view=rule"), linkSource()).body;
    // By rule draws one row per rule, its worst, with the rule's count and a link to the rule's own list.
    const firstOfRule = b.findings
      .filter((f) => rowFids(all).includes(f.fid))
      .filter((f, i, rows) => rows.findIndex((g) => g.rule_id === f.rule_id) === i);
    expect(rowFids(byRule)).toHaveLength(firstOfRule.length);
    expect(new Set(rowFids(byRule).map((fid) => b.findings.find((f) => f.fid === fid)?.rule_id)).size).toBe(
      firstOfRule.length,
    );
    expect([...byRule.matchAll(/data-group="(r-V-[0-9]+)"/g)].map((m) => m[1])).toEqual([
      "r-V-000",
      "r-V-001",
      "r-V-002",
    ]);
  });

  it("use the published name for a rule group", () => {
    const body = renderFindings(linkedBoard(), query("view=rule"), linkSource()).body;
    const group = /data-group="r-V-002"[^>]*>.*?<span class="sev">([^<]+)<\/span>/.exec(body)?.[1];
    expect(group).toBe("V-002 · Audit-logging and detection setup and tamper");
  });

  it("opens a group as a filter on its members, never folded, with every other filter kept", () => {
    const b = linkedBoard();
    const src = linkSource();
    expect(rowFids(renderFindings(b, query(`case=${CASE_A}`), src).body)).toEqual(fids(0, 2));
    expect(rowFids(renderFindings(b, query(`lineage=${encodeURIComponent(LINEAGE)}`), src).body)).toEqual(
      fids(1, 3, 4),
    );
    // A theme's list is every finding its rule family holds, and a family-less one its story places: the count the Risks
    // page tallies for the theme.
    expect(rowFids(renderFindings(b, query("theme=identity"), src).body)).toEqual(fids(1, 4, 6, 7, 10));
    expect(rowFids(renderFindings(b, query("theme=identity&sev=low"), src).body)).toEqual(fids(6, 7));
    expect(rowFids(renderFindings(b, query("theme=logging"), src).body)).toEqual(fids(2, 5, 8, 11));
    // A risk's list is exactly the findings it names.
    const story = renderFindings(b, query("story=p/one"), src).body;
    expect(rowFids(story)).toEqual(fids(6, 7, 8, 10));
    expect(story).toContain("4 open ·");
    expect(story).toContain("4 findings in Risk 1");
    // A case the console does not know is an empty filter, never every row.
    expect(rowFids(renderFindings(b, query(`case=${CASE_B}`), src).body)).toEqual([]);
    // A severity's header counts the rows the groups above hold too, so it says what the severity chip says.
    // Low: 9 is a row; 6, 7 and 8 sit in the themes above.
    expect(renderFindings(b, query(""), src).body).toContain(
      '<span class="count">1<span class="more"> and 3 in the groups above</span></span>',
    );
    const opened = renderFindings(b, query(`case=${CASE_A}`), src).body;
    expect(opened).toContain(
      `<a class="control" href="/findings" aria-label="Remove the filter Case “A key in ‹ci-deploy› created two more keys.”">`,
    );
    expect(
      findingsHref({ ...NO_FILTERS, sev: "low" }, 2, { view: "all", link: { kind: "theme", key: "identity" } }),
    ).toBe("/findings?sev=low&view=all&theme=identity&page=2");
  });

  it("keeps severity and rule when the grouped list offers to show all matching rows", () => {
    const b = linkedBoard();
    const q = "sev=critical&rule=V-000";
    const body = renderFindings(b, query(q), linkSource()).body;
    expect(body).toContain(
      'Every finding here is grouped. <a href="/findings?sev=critical&amp;rule=V-000&amp;view=all">Show every row</a>',
    );
    expect(rowFids(renderFindings(b, query(`${q}&view=all`), linkSource()).body)).not.toHaveLength(0);
  });

  it("checks every arrangement value against a closed list or a strict pattern, and never echoes a bad one", () => {
    const a = parseArrange(query(`view=rule&case=${CASE_A}`));
    expect(a).toEqual({ view: "rule", link: { kind: "case", key: CASE_A }, ignored: [] });
    const bad = parseArrange(query("view=<b>&case=zz&lineage=credential_lineage:XYZ&theme=posture"));
    expect(bad).toEqual({ view: "linked", link: null, ignored: ["view", "case", "lineage", "theme"] });
    // Two links at once is not a link this screen drew.
    expect(parseArrange(query(`case=${CASE_A}&theme=identity`)).link).toBeNull();
    const body = renderFindings(linkedBoard(), query("view=<script>x</script>&theme=<b>"), linkSource()).body;
    expect(body).not.toContain("<script>x");
    expect(body).toContain("Ignored the view, theme filters");
  });

  it("shows a triage call only as a counted fact or 'needs a look', never 'expected', and never as a fact on a critical, high or case row", () => {
    const b = linkedBoard();
    const all = renderFindings(b, query("view=all"), linkSource()).body;
    const tri = (i: number) => {
      const at = all.indexOf(`id="r-${dashFid(i).slice(2)}"`);
      const row = all.slice(at, all.indexOf("</a>", at));
      return /<span class="tri"[^>]*>([^<]*)<\/span>/.exec(row)?.[1] ?? null;
    };
    expect(tri(9)).toBe("seen on 22 of 30 days");
    expect(all).toContain(
      `title="${escHtml(historyFactWords({ kind: "seen_before", network_days: 22, fingerprint_days: 21, of_days: 30 }))}"`,
    );
    expect(tri(11)).toBe("seen on 25 of 30 days · contested");
    // The same unit's matches_history on a critical case member is a look, not a fact.
    expect(tri(0)).toBe("needs a look");
    expect(tri(1)).toBe("needs a look");
    expect(tri(5)).toBeNull();
    expect(all).not.toMatch(/\bexpected\b/i);
    expect(all).not.toMatch(/\bsafe\b/i);
  });

  it("lets no model call decide what is hidden: the triage call changes words, never which rows show", () => {
    const b = linkedBoard();
    const base = linkSource();
    const shown = rowFids(renderFindings(b, query(""), base).body);
    for (const call of ["matches_history", "needs_look", "part_of_case", "escalate"] as const) {
      const triage = base.triage.map((t) => ({
        ...t,
        call,
        fact: call === "matches_history" ? ({ kind: "deployer_iac" } as const) : null,
      }));
      expect(rowFids(renderFindings(b, query(""), { ...base, triage }).body), call).toEqual(shown);
      expect(rowFids(renderFindings(b, query("page=1"), { ...base, triage: [] }).body), call).toEqual(
        // Without the triage unit there is no lineage link, so 3 is a row again and 4 folds into its rule's theme; the
        // case and the themes still fold.
        fids(1, 3, 9, 10),
      );
    }
  });

  it("says what the agent's state does to triage, and never leaves the column silently empty", () => {
    const b = linkedBoard();
    const off = renderFindings(b, query("view=all"), linkSource({ agent: "rules_only" })).body;
    expect(off).not.toContain('class="tri"');
    expect(off).toContain("No triage: the agents are rules-only.");
    const tripped = renderFindings(b, query("view=all"), linkSource({ agent: "tripped" })).body;
    expect(tripped).not.toContain('class="tri"');
    const budget = renderFindings(b, query("view=all"), linkSource({ agent: "budget_reached" })).body;
    // Twelve open findings, six in a triage unit: six are deferred and counted.
    expect(budget).toContain(
      "Triage deferred: the day's model budget was reached; 6 open findings are not triaged yet.",
    );
    const unread = renderFindings(b, query(""), "unread").body;
    expect(unread).toContain("Not grouped by case: the console could not read the agent's cases just now.");
    expect(rowFids(unread)).toHaveLength(12);
  });

  it("serves the next slice of the grouped view without the folded rows", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.state === "PERSISTING");
    if (seed === undefined) throw new Error("fixture has a PERSISTING finding");
    // A rule in no family: the story's thirty fold under its theme and the other ninety stay rows.
    input.findings = Array.from({ length: 120 }, (_, i) => ({
      ...seed,
      fid: dashFid(i),
      rule_id: "V-000",
      severity: "medium" as const,
    }));
    const b = board(input);
    const story = {
      story_id: "p/one",
      rank: 1,
      theme: "data" as const,
      finding_ids: Array.from({ length: 30 }, (_, i) => dashFid(i)),
    };
    const src = linkSource({ cases: [], triage: [], posture: [story] });
    const first = renderFindings(b, query(""), src).body;
    expect(rowFids(first)).toHaveLength(50);
    expect(first).toContain('href="/findings?page=2"');
    const second = renderFindingRows(b, query("page=2"), src);
    expect(rowFids(second)).toHaveLength(40);
    expect(rowFids(second).some((f) => story.finding_ids.includes(f))).toBe(false);
    expect(rowFids(renderFindingRows(b, query("view=all&page=1"), src))).toHaveLength(120);
  });

  it("takes triage rows through the strict seam only with a fact that belongs to its call", async () => {
    const snap = structuredClone(await new DemoScenario("quiet").snapshot());
    const row = linkSource().triage[1];
    if (row === undefined) throw new Error("fixture row");
    expect(readSnapshot({ ...snap, triage: [row] }).ok).toBe(true);
    expect(readSnapshot({ ...snap, triage: [{ ...row, call: "needs_look" }] })).toEqual({
      ok: false,
      path: "triage.0.fact",
    });
    expect(readSnapshot({ ...snap, triage: [{ ...row, fact: null }] })).toEqual({ ok: false, path: "triage.0.fact" });
    const over = { ...row, fact: { kind: "seen_before", network_days: 31, fingerprint_days: 2, of_days: 30 } };
    expect(readSnapshot({ ...snap, triage: [over] })).toEqual({ ok: false, path: "triage.0.fact" });
    // Words never ride in: a unit key is code's token, and a fact is counts.
    expect(readSnapshot({ ...snap, triage: [{ ...row, unit_key: "rule:V-001|<b>" }] }).ok).toBe(false);
    expect(readSnapshot({ ...snap, triage: [{ ...row, fact: { kind: "seen_before", note: "expected" } }] }).ok).toBe(
      false,
    );
  });

  it("reads its links from the live source on the production route", async () => {
    const h = await consoleHarness();
    const ids = [HIGH.finding_id, CRITICAL.finding_id, META.finding_id];
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { findingIds: ids, wall: () => wall });
    wall = sc.clock.start + 60_000;
    h.deps.live = sc;
    const grouped = (await h.get(ALICE, "/findings")).body;
    expect(grouped).toMatch(/<a class="lgroup" href="\/findings\?case=[0-9a-f]{64}" data-kind="case"/);
    expect(grouped).toMatch(EVERY_ROW);
    const all = (await h.get(ALICE, "/findings?view=all")).body;
    // The self code in the case is Install's, not a row of the estate's list.
    expect(all.match(/class="lchip" data-kind="case"/g)?.length).toBe(2);
    // The next page's slice folds exactly as the page does: every row is in the case, so the grouped slice is empty.
    expect((await h.get(ALICE, "/findings/rows?page=1")).body).toBe("");
    expect(rowFids((await h.get(ALICE, "/findings/rows?view=all&page=1")).body)).toHaveLength(2);
    // Without a live source the page is the drill-down it was, with the control still there.
    const plain = (await (await consoleHarness()).get(ALICE, "/findings")).body;
    expect(plain).not.toContain('class="lgroup"');
    expect(plain).toMatch(EVERY_ROW);
  });
});

describe("a finding the full scan holds as its baseline, which a newer hourly read filed again", () => {
  const full = board();
  const f0 = full.findings[0] as BoardFinding;
  // Calls the full scan's row does not cite.
  const other = ["t/5b0c1d2e-3f40-4a51-8b62-000000000217", "t/5b0c1d2e-3f40-4a51-8b62-000000000218"];
  const held = { ...f0, state: "BASELINE" as const, severity: "info" as const };
  const fullBoard = { ...full, findings: [held, ...full.findings.slice(1)] };
  const hourlyOf = (row: BoardFinding) => ({
    started: "2026-09-10T07:30:00Z",
    state: "OK",
    board: { ...full, run: { ...full.run, started: "2026-09-10T07:30:00Z" }, findings: [row] },
  });
  const raised = { ...f0, state: "NEW" as const, severity: "medium" as const, evidence: other };
  const card = (row: BoardFinding) => {
    const body = renderFindings(fullBoard, query(""), null, hourlyOf(row)).body;
    const at = body.indexOf("data-hourly-found");
    return at === -1 ? "" : body.slice(at, body.indexOf("</section>", at));
  };

  it("is listed from the hourly read once that read left the baseline with other calls", () => {
    expect(card(raised)).toContain(f0.fid);
    expect(card({ ...raised, state: "PERSISTING" })).toContain(f0.fid);
    expect(newerHourly(held, raised)).toBe(true);
  });

  it("is listed from the hourly read when the full scan's row moved on but is still shown at info", () => {
    const shown = { ...held, state: "PERSISTING" as const };
    expect(newerHourly(shown, raised)).toBe(true);
    const body = renderFindings(
      { ...full, findings: [shown, ...full.findings.slice(1)] },
      query(""),
      null,
      hourlyOf(raised),
    ).body;
    expect(
      body.slice(body.indexOf("data-hourly-found"), body.indexOf("</section>", body.indexOf("data-hourly-found"))),
    ).toContain(f0.fid);
    // An hourly row no more severe than info does not outrank it, nor the baseline row.
    expect(newerHourly(shown, { ...raised, severity: "info" })).toBe(false);
    expect(newerHourly(held, { ...raised, state: "PERSISTING", severity: "info" })).toBe(false);
    expect(card({ ...raised, state: "PERSISTING", severity: "info" })).not.toContain(f0.fid);
  });

  it("is listed from the hourly read that judged it on a call of its own beside the full scan's earlier calls", () => {
    // The full scan read only the calls from before the watch start; the hourly read those and a later one.
    const later = { ...raised, evidence: [...f0.evidence, ...other] };
    expect(newerHourly(held, later)).toBe(true);
    expect(card(later)).toContain(f0.fid);
    // One that holds only some of the full row's calls read a part of them again.
    expect(card({ ...raised, evidence: [...other, ...f0.evidence.slice(-1)] })).not.toContain(f0.fid);
    // A row that counts bursts and cites any of the full row's calls is that burst read again.
    const burst = "2026-09-10T07:00:00Z";
    expect(newerHourly({ ...held, last_burst_at: burst }, { ...later, last_burst_at: burst })).toBe(false);
    // A full row told at the rule's severity stands.
    expect(newerHourly({ ...held, state: "PERSISTING", severity: "medium" }, later)).toBe(false);
  });

  it("is listed from the hourly read past the board's ref cap, by its first refs and its count of calls", () => {
    // Thirteen earlier calls on the full row, those and one later on the hourly row: each listed as its first 11 and last.
    const c = Array.from({ length: 14 }, (_, i) => `t/5b0c1d2e-3f40-4a51-8b62-${String(300 + i).padStart(12, "0")}`);
    const fullRow = { ...held, evidence: boardRefs(c.slice(0, 13)), evidence_cited: 13 };
    const later = { ...raised, evidence: boardRefs(c), evidence_cited: 14 };
    expect(later.evidence.at(-1)).toBe(c[13]);
    expect(newerHourly(fullRow, later)).toBe(true);
    // The same calls again, or fewer: no call of its own.
    expect(newerHourly(fullRow, { ...later, evidence: fullRow.evidence, evidence_cited: 13 })).toBe(false);
    expect(newerHourly(fullRow, { ...later, evidence_cited: 13 })).toBe(false);
    // One that lacks the full row's first calls read a part of them again.
    expect(newerHourly(fullRow, { ...later, evidence: boardRefs(c.slice(1)) })).toBe(false);
  });

  it("stays the full scan's row while the hourly read holds the same calls, is baseline too, or the full row was told", () => {
    expect(card({ ...raised, evidence: f0.evidence })).not.toContain(f0.fid);
    expect(card({ ...raised, evidence: [] })).not.toContain(f0.fid);
    expect(card({ ...raised, state: "BASELINE" })).not.toContain(f0.fid);
    expect(newerHourly({ ...held, state: "PERSISTING", severity: "medium" }, raised)).toBe(false);
    expect(newerHourly({ ...held, state: "NEW", severity: "medium" }, { ...raised, severity: "high" })).toBe(false);
    expect(newerHourly(held, { ...raised, state: "RESOLVED" })).toBe(false);
  });
});

describe("the finding page of a row the full scan holds as its baseline", () => {
  it("opens from the newer hourly read that filed it again on other calls, and from the full scan otherwise", async () => {
    const h = await consoleHarness();
    const cur = (await h.state.getDashboardCurrent())?.input as DashboardInput;
    const fid = CRITICAL.finding_id;
    const row = cur.findings.find((f) => f.fid === fid) as BoardFinding;
    const newer = "Change check found different calls";
    await h.state.putDashboardInput(cur.run.run_id as RunId, {
      ...cur,
      findings: cur.findings.map((f) => (f.fid === fid ? { ...f, state: "BASELINE" as const } : f)),
    });
    const hourly = { ...cur.run, run_id: "01J9Q3ZK2M7HX8ABCDEFGHJ216", started: "2099-01-01T00:00:00Z" };
    const filed = (on: typeof h) =>
      on.state.withProfile("log").putDashboardInput(hourly.run_id as RunId, {
        ...cur,
        run: hourly,
        findings: [
          { ...row, state: "NEW" as const, title: newer, evidence: ["t/5b0c1d2e-3f40-4a51-8b62-000000000216"] },
        ],
      });
    await filed(h);
    const page = await h.get(ALICE, `/${fid}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(newer);
    const again = await consoleHarness();
    await filed(again);
    // The full scan's row was told, not its baseline: it stands.
    expect((await again.get(ALICE, `/${fid}`)).body).not.toContain(newer);
    // A row the full scan carried on from its baseline, still at info: the hourly read's row opens.
    const day2 = await consoleHarness();
    const held = (await day2.state.getDashboardCurrent())?.input as DashboardInput;
    await day2.state.putDashboardInput(held.run.run_id as RunId, {
      ...held,
      findings: held.findings.map((f) =>
        f.fid === fid ? { ...f, state: "PERSISTING" as const, severity: "info" as const } : f,
      ),
    });
    await filed(day2);
    expect((await day2.get(ALICE, `/${fid}`)).body).toContain(newer);
  });
});

describe("what the change checks found since the full scan, counted where a person looks first", () => {
  const full = board();
  const AFTER = "2026-09-10T07:30:00Z";
  const base = full.findings[0] as BoardFinding;
  const other = full.findings.find((f) => f.rule_id !== base.rule_id) as BoardFinding;
  const found = (n: number, severity: BoardFinding["severity"], over: Partial<BoardFinding> = {}): BoardFinding => ({
    ...base,
    fid: dashFid(950 + n),
    state: "NEW",
    severity,
    title: `Found since ${n}`,
    evidence: [`t/5b0c1d2e-3f40-4a51-8b62-0000000003${String(n).padStart(2, "0")}`],
    ...over,
  });
  const rows = [found(1, "critical"), found(2, "critical"), found(3, "high", { rule_id: other.rule_id })];
  const hourly = (of: readonly BoardFinding[] = rows) => ({
    started: AFTER,
    state: "COMPLETE",
    board: { ...full, run: { ...full.run, started: AFTER }, findings: [...of] },
  });
  const card = (body: string) => body.slice(body.indexOf("data-hourly-found"));

  it("keeps open, critical and latest new counts under 20 words", () => {
    const text = screenText(renderFindings(full, query(""), null, hourly()).body);
    // In the chips' terms: the scan's open criticals, then what was found since with its own criticals.
    const header = text.match(/\d+ open · \d+ critical · 3 new/)?.[0] ?? "";
    expect(header).not.toBe("");
    expect(header.split(/\s+/).length).toBeLessThan(20);
    expect(text).not.toContain("and 3 found since by change checks, 2 critical");
    expect(screenText(renderFindings(full, query(""), null, hourly([rows[2] as BoardFinding])).body)).toContain(
      "1 new · 0 already listed",
    );
    expect(screenText(renderFindings(full, query(""), null, null).body)).not.toContain("found since");
  });

  it("a severity chip's found-since count holds only rows its link opens: never one already handled", () => {
    const handled = found(4, "critical", { parked: { why: "by_design" as const } });
    const body = renderFindings(full, query(""), null, hourly([rows[0] as BoardFinding, handled])).body;
    const chips = body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    const critical = chips.slice(
      chips.indexOf('data-sev="critical"'),
      chips.indexOf("</a>", chips.indexOf('data-sev="critical"')),
    );
    expect(critical).toContain("handled=no");
    expect(critical).toContain("(1 new)");
    expect(critical).not.toContain("(2 new)");
    const alone = renderFindings(full, query(""), null, hourly([handled])).body;
    const chip = alone.slice(
      alone.indexOf('data-sev="critical"'),
      alone.indexOf("</a>", alone.indexOf('data-sev="critical"')),
    );
    expect(chip).not.toContain("new)");
  });

  it("a severity chip counts the rows found since beside the scan's", () => {
    const chips =
      renderFindings(full, query(""), null, hourly()).body.match(
        /<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/,
      )?.[1] ?? "";
    const critical = chips.slice(
      chips.indexOf('data-sev="critical"'),
      chips.indexOf("</a>", chips.indexOf('data-sev="critical"')),
    );
    expect(critical).toContain("2 found since by change checks");
    expect(critical).toContain("(2 new)");
    const noHourlyChips =
      renderFindings(full, query(""), null, null).body.match(
        /<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/,
      )?.[1] ?? "";
    expect(noHourlyChips).not.toContain("found since");
  });

  it("the block of rows found since takes the view's filter, and its lead line sits inside it", () => {
    const body = renderFindings(full, query(`rule=${other.rule_id}`), null, hourly()).body;
    expect(card(body)).toContain(rows[2]?.fid);
    expect(card(body)).not.toContain(rows[0]?.fid);
    expect(screenText(body)).toContain("1 new · 0 already listed");
    expect(card(body)).toContain("Latest change check:");
    expect(body.indexOf("data-hourly>")).toBeGreaterThan(body.indexOf("data-hourly-found"));
    // Its columns are headed, the age among them.
    expect(card(body)).toMatch(/class="list-head"[^>]*>(?:(?!<\/div>).)*>Age</);
  });

  it("a case counts the rows a change check found in it", () => {
    const src = linkSource();
    const inCase = {
      ...src,
      cases: src.cases.map((c) => ({ ...c, findings: [...c.findings, rows[0]?.fid as string] })),
    };
    const line = (body: string) => {
      const at = body.indexOf('data-kind="case"');
      return screenText(body.slice(at, body.indexOf("</a>", at)));
    };
    expect(line(renderFindings(full, query(""), inCase, hourly()).body)).toContain("3 findings");
    expect(line(renderFindings(full, query(""), src, hourly()).body)).not.toContain("found since");
  });

  it("a case's own view lists and counts only that case's rows found since", () => {
    const src = linkSource();
    const inCase = {
      ...src,
      cases: src.cases.map((c) => ({ ...c, findings: [...c.findings, rows[0]?.fid as string] })),
    };
    const href = findingsHref(NO_FILTERS, 1, { view: "linked", link: { kind: "case", key: CASE_A } });
    const body = renderFindings(full, query(href.slice(href.indexOf("?") + 1)), inCase, hourly()).body;
    expect(card(body)).toContain(rows[0]?.fid);
    expect(card(body)).not.toContain(rows[1]?.fid);
    expect(card(body)).not.toContain(rows[2]?.fid);
    expect(screenText(body)).toContain("1 new · 0 already listed");
  });

  it("a severity chip under a rule filter counts only that rule's rows found since", () => {
    const chips =
      renderFindings(full, query(`rule=${other.rule_id}`), null, hourly()).body.match(
        /<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/,
      )?.[1] ?? "";
    const chip = (sev: string) => {
      const at = chips.indexOf(`data-sev="${sev}"`);
      return at < 0 ? "" : chips.slice(at, chips.indexOf("</a>", at));
    };
    expect(chip("critical")).not.toContain("found since");
    expect(chip("high")).toContain("1 found since by change checks");
  });

  it("a row found again since, whose finding the scan already holds open, is listed but never counted as found since", () => {
    const src = linkSource();
    const held = full.findings.find((f) => f.fid === dashFid(0)) as BoardFinding;
    const again = found(9, "critical", { fid: held.fid, last_burst_at: AFTER, rule_id: held.rule_id });
    const body = renderFindings(full, query(""), src, hourly([again])).body;
    const all = renderFindings(full, query("view=all"), src, hourly([again])).body;
    expect(rowFids(all).filter((fid) => fid === held.fid)).toHaveLength(1);
    expect(all).toContain("Found since 9");
    expect(screenText(body)).not.toContain("found since by change checks");
    const at = body.indexOf('data-kind="case"');
    expect(screenText(body.slice(at, body.indexOf("</a>", at)))).not.toContain("found since");
    const chips = body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    expect(chips).not.toContain("found since");
  });

  it("a row the scan holds at info that a change check filed high is listed, counted once, and marked as raised", () => {
    const shown = full.findings.find((f) => f.fid === dashFid(0)) as BoardFinding;
    const scan = {
      ...full,
      findings: full.findings.map((f) => (f.fid === shown.fid ? { ...f, severity: "info" as const } : f)),
    };
    const raised = found(8, "high", { fid: shown.fid, rule_id: shown.rule_id, state: "PERSISTING" });
    const page = renderFindings(scan, query(""), null, hourly([raised]));
    expect(card(page.body)).toContain("Found since 8");
    expect(screenText(page.body)).toContain("↑1 raised to high");
    const chips = page.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    expect(chips).not.toContain("found since");
    expect(chips).toContain("filed high since by a change check");
  });

  it("a chip's count of rows found since sits on the count's own line, never below it", () => {
    const chips =
      renderFindings(full, query(""), null, hourly()).body.match(
        /<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/,
      )?.[1] ?? "";
    expect(chips).toMatch(/<span class="count">\d+<span class="since"[^>]*>/);
    expect(chips).not.toContain('class="more"');
  });

  it("a change check that found nothing new says so, and one whose board was not read says that", () => {
    const quiet = card(renderFindings(full, query(""), null, hourly([])).body);
    expect(screenText(quiet)).toContain("found nothing new since this scan");
    expect(quiet).not.toContain("is listed here first");
    const unread = card(
      renderFindings(full, query(""), null, { started: AFTER, state: "COMPLETE", board: null, unread: true }).body,
    );
    expect(screenText(unread)).toContain("What it found could not be read just now");
    expect(screenText(unread)).not.toContain("found nothing new");
    const none = card(renderFindings(full, query(""), null, { started: AFTER, state: "STOPPED", board: null }).body);
    expect(screenText(none)).toContain("It left no list of findings");
  });

  it("the Findings tab's badge says what was found since on every page of Risks", async () => {
    const h = await consoleHarness();
    const cur = (await h.state.getDashboardCurrent())?.input as DashboardInput;
    const later = "2099-01-01T00:00:00Z";
    const run = { ...cur.run, run_id: "01J9Q3ZK2M7HX8ABCDEFGHJ217", started: later };
    const log = h.state.withProfile("log");
    const seeded = cur.findings[0] as BoardFinding;
    await log.putDashboardInput(run.run_id as RunId, {
      ...cur,
      run,
      findings: [
        {
          ...seeded,
          fid: dashFid(970),
          state: "NEW",
          severity: "critical",
          evidence: ["t/5b0c1d2e-3f40-4a51-8b62-000000000370"],
        },
      ],
    });
    const summary = cur.history.runs.at(-1);
    if (summary === undefined) throw new Error("fixture history");
    await log.putDashboardHistory({ schema_version: 1, runs: [{ ...summary, run_id: run.run_id, started: later }] });
    // Findings is a tab under Risks: its badge is drawn on every page of that place.
    for (const path of ["/findings", "/posture"]) {
      const page = (await h.get(ALICE, path)).body;
      const rail = page.slice(page.indexOf('href="/findings"'), page.indexOf("</a>", page.indexOf('href="/findings"')));
      expect(rail, path).toContain("including 1 found since by change checks, 1 critical");
      expect(rail, path).toContain("(1 new)");
    }
  });
});

describe("a row's first cell under a rule heading", () => {
  const base = board().findings[0] as BoardFinding;
  const regional = (n: number, region: string): BoardFinding => ({
    ...base,
    fid: dashFid(980 + n),
    title: "GuardDuty detector absent in an enabled region",
    observed: "GuardDuty detector absent in an enabled region",
    resources: [],
    resources_total: 0,
    region,
  });

  it("groups disabled plans with separate Regional grades", () => {
    const rows = [
      { ...regional(1, "eu-west-1"), severity: "low" as const },
      { ...regional(2, "us-west-1"), severity: "high" as const },
    ].map((row) => ({
      ...row,
      rule_id: "V-002",
      title: "GuardDuty protection feature disabled",
      observed: "GuardDuty protection feature disabled Disabled plans: EBS Malware Protection.",
    }));
    const html = renderFindings({ ...board(), findings: rows }, query("")).body;
    expect(html.match(/data-title="GuardDuty protection feature disabled"/g)).toHaveLength(1);
    expect(html).toContain("EBS Malware Protection");
    expect(html).toContain("/settings/change/guardduty.empty_region_exceptions");
    expect(html).toMatch(/eu-west-1<\/a> · low/);
    expect(html).toMatch(/us-west-1<\/a> · high/);
    // The folded summary names the worst member, whichever Region sorts first.
    expect(html).toMatch(/2 findings · up to high<\/summary>/);
  });

  it("names what tells the rows apart and never repeats the where column", () => {
    const rows = [regional(1, "eu-west-1"), regional(2, "us-west-1")];
    const labels = groupLabels(rows);
    expect(labels.get(dashFid(981))).toBe("eu-west-1");
    expect(labels.get(dashFid(982))).toBe("us-west-1");
    const html = findingsList(rows, { columns: true });
    for (const row of html.split('class="row ').slice(1)) {
      const title = /class="title t-res"[^>]*>(.*?)<\/span>/.exec(row)?.[1] ?? "";
      const where = /class="c-where"[^>]*>(.*?)<\/span>/.exec(row)?.[1] ?? "";
      expect(title).not.toBe(where);
    }
  });

  it("the grouped list heads its columns once, with a muted Age, and a fetched page of rows does not", () => {
    const body = renderFindings(board(), query("")).body;
    expect(body).toMatch(/<div class="list-head" data-titled data-static role="row">.*?>Age<\/span>/);
    expect(renderFindingRows(board(), query("page=2"))).not.toContain("list-head");
    expect(renderFindings(board(), query("view=rule")).body).toContain(
      '<div class="list-head" data-static role="row">',
    );
  });
});

describe("repeated scheduled-deletion KMS findings", () => {
  const mixed = () => {
    const b = board();
    const seed = { ...(b.findings.find((f) => f.severity === "high") as BoardFinding), state: "NEW" as const };
    const keys = Array.from({ length: 18 }, (_, i) => ({
      ...seed,
      fid: dashFid(500 + i),
      rule_id: "V-051",
      title: "Customer KMS key is scheduled for deletion",
      resources: [{ type: "kms.key", handle: `key-${i}`, name: `archive-${i}` }],
    }));
    const distinct = { ...seed, fid: dashFid(550), title: "A distinct high-severity problem" };
    return { b: { ...b, findings: [...keys, distinct] }, keys, distinct };
  };

  it("collapses only the repeated title while retaining all original rows, severity and evidence links", () => {
    const { b, keys, distinct } = mixed();
    const html = renderFindings(b, query("")).body;
    expect(html).toContain('data-total="19"');
    expect(html).toContain('data-kms-deletion><summary class="rule"');
    expect(html).toContain("High. Customer KMS key is scheduled for deletion. 18 findings on this page.");
    const fold = /<details class="row-fold" data-kms-deletion>[\s\S]*?<\/details>/.exec(html)?.[0] ?? "";
    expect(fold).not.toContain("<details open");
    expect(rowCount(fold)).toBe(18);
    for (const f of keys) {
      // Identical row HTML retains its deep link, resource, state and evidence peek.
      const label = groupLabels(keys).get(f.fid);
      const withoutCursor = (html: string) => html.replace(/ tabindex="[^"]*"| aria-selected="[^"]*"/g, "");
      expect(withoutCursor(fold)).toContain(
        withoutCursor(findingRow(f, { titled: true, ...(label === undefined ? {} : { label }) })),
      );
    }
    expect(fold).not.toContain(distinct.fid);
    expect(html).toContain(`href="/${distinct.fid}"`);
    expect(rowCount(html)).toBe(19);
  });

  it("leaves singletons, other rules and explicit all/rule views unchanged", () => {
    const { b, keys } = mixed();
    const one = keys[0] as BoardFinding;
    for (const findings of [[one], [one, { ...(keys[1] as BoardFinding), rule_id: "V-002" }]]) {
      expect(renderFindings({ ...b, findings }, query("")).body).not.toContain("data-kms-deletion");
    }
    const all = renderFindings(b, query("view=all")).body;
    expect(all).not.toContain("data-kms-deletion");
    expect(rowCount(all)).toBe(19);
    // By rule: one row per rule, the rule's own list a link away.
    const byRule = renderFindings(b, query("view=rule")).body;
    expect(byRule).not.toContain("data-kms-deletion");
    expect(rowCount(byRule)).toBe(new Set(b.findings.map((f) => f.rule_id)).size);
    // The rule's own list is a link, never a second "Load more" control beside the page's pagination.
    expect(byRule).toContain('<p class="more"><a href="/findings?rule=V-051">All 18 findings of V-051</a></p>');
  });

  it("keeps severities separate and folds only rows on the filtered page", () => {
    const { b, keys } = mixed();
    const many = Array.from({ length: 52 }, (_, i) => ({ ...(keys[0] as BoardFinding), fid: dashFid(600 + i) }));
    const input = { ...b, findings: many };
    const first = renderFindings(input, query("rule=V-051&sev=high")).body;
    expect(first).toContain("50 findings on this page");
    expect(first).toContain("50 of 52");
    expect(first).toContain("Showing 1\u201350 of 52");
    expect(first).toContain('href="/findings?sev=high&amp;rule=V-051&amp;page=2"');
    const next = renderFindingRows(input, query("rule=V-051&sev=high&page=2&from=high"));
    expect(next).toContain("2 findings on this page");
    expect(rowCount(next)).toBe(2);
    expect(next).not.toContain('class="group"');
    expect(next).not.toContain("more-rows");
    const split = renderFindings(
      { ...b, findings: [keys[0] as BoardFinding, { ...(keys[1] as BoardFinding), severity: "critical" }] },
      query(""),
    ).body;
    expect(split).not.toContain("data-kms-deletion");
    expect(renderFindings(b, query("sev=low")).body).not.toContain("data-kms-deletion");
  });
});

describe("finding problems", () => {
  it("groups GuardDuty receipts by their verified type and resource key", () => {
    const b = board();
    const rows = Array.from({ length: 4 }, (_, i) => ({
      ...(b.findings[0] as BoardFinding),
      fid: dashFid(700 + i),
      rule_id: "V-019",
      severity: "high" as const,
      state: "NEW" as const,
    }));
    const native = new Map(
      rows.map(({ fid }, i) => [
        fid,
        {
          fid,
          type: i < 3 ? "UnauthorizedAccess:EC2/SSHBruteForce" : "Recon:EC2/PortProbeUnprotectedPort",
          group: i < 2 ? "one" : i === 2 ? "another-resource" : "another-type",
          open: true,
        },
      ]),
    );
    const input = { ...b, findings: rows };
    const grouped = renderFindings(input, query("sev=high"), null, null, undefined, { native, parity: [], off: 0 });
    expect(rowCount(grouped.body)).toBe(3);
    expect(grouped.body).toContain("4 open ·");
    expect(grouped.body).toContain("3 groups (4 open findings) · full scan");
    expect(grouped.body).toContain("2 records");
    expect(grouped.body).toContain("4 listed records in 3 groups by type and resource");
    for (const f of rows) expect(grouped.body).toContain(`href="/${f.fid}"`);
    expect(renderFindingRows(input, query("sev=high"), null, undefined, native)).toContain("2 records");
    expect(rowCount(renderFindings(input, query("sev=high&view=all")).body)).toBe(4);
  });

  it("groups repeated open records only for the same resource, scope, grade and remedy", () => {
    const sample = board().findings.find((f) => f.resources.length === 1);
    if (sample === undefined) throw new Error("missing single-resource fixture");
    const base = { ...sample, state: "OPEN" as const, resources_total: 1 };
    const rows = [
      { ...base, fid: dashFid(750), severity: "medium" as const, evidence: ["e/aaaaaaaaaaaa"] },
      { ...base, fid: dashFid(751), severity: "medium" as const, evidence: ["e/bbbbbbbbbbbb"] },
      { ...base, fid: dashFid(754), severity: "critical" as const, evidence: ["e/cccccccccccc"] },
      { ...base, fid: dashFid(752), severity: "medium" as const, region: "us-west-1" },
      { ...base, fid: dashFid(753), severity: "medium" as const, fix: "A different documented fix." },
    ];
    expect(findingProblems(rows).map((g) => g.map((f) => f.fid))).toEqual([
      [dashFid(754)],
      [dashFid(750), dashFid(751)],
      [dashFid(752)],
      [dashFid(753)],
    ]);
  });

  it("never hides a record of another grade on the same resource, and counts records as before", () => {
    const sample = board().findings.find((f) => f.resources.length === 1);
    if (sample === undefined) throw new Error("missing single-resource fixture");
    const base = { ...sample, state: "OPEN" as const, resources_total: 1 };
    const medium = { ...base, fid: dashFid(760), severity: "medium" as const, evidence: ["e/dddddddddddd"] };
    const again = { ...medium, fid: dashFid(761), evidence: ["e/eeeeeeeeeeee"] };
    const critical = { ...base, fid: dashFid(762), severity: "critical" as const, evidence: ["e/ffffffffffff"] };
    const input = { ...board(), findings: [medium, again, critical] };
    const page = (q: string) => renderFindings(input, query(q));
    const meds = page("sev=medium");
    expect(rowFids(meds.body)).toEqual([medium.fid]);
    expect(meds.body).toContain(`href="/${again.fid}"`);
    expect(screenText(meds.body)).toContain("2 open · 0 critical");
    expect(screenText(meds.body)).toContain("2 findings · full scan");
    const crit = page("sev=critical");
    expect(rowFids(crit.body)).toEqual([critical.fid]);
    expect(screenText(crit.body)).toContain("1 open · 1 critical");
    const every = page("");
    expect(screenText(every.body)).toContain("3 open · 1 critical");
    expect(every.headRight).toBeUndefined();
    expect(every.body).toContain(
      'data-sev="medium" href="/findings?sev=medium&amp;state=open&amp;handled=no"><span class="rail" aria-hidden="true"></span><span>Medium</span><span class="count">2',
    );
    // What the same three records read as one row each: the counts a person sees do not move.
    for (const q of ["sev=medium", "sev=critical", ""]) {
      const all = renderFindings(input, query(`${q}&view=all`));
      expect(screenText(all.body).match(/\d+ open · \d+ critical/)?.[0]).toBe(
        screenText(page(q).body).match(/\d+ open · \d+ critical/)?.[0],
      );
    }
  });

  it("distinguishes repeated labels without exposing finding references as resource names", () => {
    const sample = board().findings.find((f) => f.resources.length === 1);
    if (sample === undefined) throw new Error("missing single-resource fixture");
    const rows = [
      { ...sample, fid: dashFid(755) },
      { ...sample, fid: dashFid(756) },
    ];
    const rendered = groupLabels(rows);
    expect(new Set(rendered.values()).size).toBe(2);
    for (const row of rows) expect(rendered.get(row.fid)).not.toContain(row.fid);
    const marker = `wd-withheld-secret-${"a".repeat(32)}-0`;
    const hidden = rows.map(({ region: _region, cluster: _cluster, ...f }) => ({
      ...f,
      observed: "",
      resources: [{ type: "iam_user", handle: "res-1", name: marker }],
    }));
    const masked = groupLabels(hidden);
    expect([...masked.values()]).toEqual(["Value withheld · 1 of 2", "Value withheld · 2 of 2"]);
    const all = findingsList(hidden, { grouped: false });
    expect(all).not.toContain("wd-withheld");
    expect(all).not.toContain("Finding f/");
    for (const row of hidden) expect(all).toContain(`href="/${row.fid}"`);
  });

  it("draws the observed IMDS set once and names each member", () => {
    const b = board();
    const base = {
      ...(b.findings[0] as BoardFinding),
      rule_id: "V-013a",
      severity: "medium" as const,
      state: "NEW" as const,
    };
    const a = { type: "ec2.instance", handle: "instance-a", name: "worker-a" };
    const z = { type: "ec2.instance", handle: "instance-z", name: "worker-z" };
    const title = "EC2 instance metadata hop limit above 1";
    const rows = [
      { ...base, title, fid: dashFid(711), resources: [a], resources_total: 1 },
      { ...base, title, fid: dashFid(712), resources: [z], resources_total: 1 },
      { ...base, title: "Weak-IMDS instance set", fid: dashFid(713), resources: [a, z], resources_total: 2 },
    ];
    expect(findingProblems(rows)).toHaveLength(1);
    const { body } = renderFindings({ ...b, findings: rows }, query("sev=medium"));
    expect(rowCount(body)).toBe(1);
    const primary = body.slice(body.indexOf('class="row sev-medium"'), body.indexOf('<div class="peek">'));
    expect(primary).toContain("worker-a");
    expect(primary).toContain("worker-z");
    expect(body).toContain("3 records");
    const regraded = rows.map((f, i) => (i === 1 ? { ...f, severity: "critical" as const } : f));
    // Unfiltered, the mixed-grade set is still drawn once under its worst grade with every member.
    const whole = renderFindings({ ...b, findings: regraded }, query("")).body;
    expect(whole).toContain("3 records");
    for (const f of regraded) expect(whole).toContain(`href="/${f.fid}"`);
    // A severity filter opens exactly the rows its chip counts: the critical member alone, then the two medium ones.
    const mixed = renderFindings({ ...b, findings: regraded }, query("sev=critical")).body;
    expect(rowCount(mixed)).toBe(1);
    expect(mixed).toContain('class="row sev-critical"');
    expect(mixed).toContain(`href="/${dashFid(712)}"`);
    expect(mixed).not.toContain(`href="/${dashFid(711)}"`);
    expect(mixed).toContain(
      'data-sev="medium" href="/findings?sev=medium&amp;state=open&amp;handled=no"><span class="rail" aria-hidden="true"></span><span>Medium</span><span class="count">2</span>',
    );
    const medium = renderFindings({ ...b, findings: regraded }, query("sev=medium")).body;
    expect(rowCount(medium)).toBe(2);
    for (const fid of [dashFid(711), dashFid(713)]) expect(medium).toContain(`href="/${fid}"`);
    expect(medium).not.toContain(`href="/${dashFid(712)}"`);
    expect(findingProblems(rows.filter((f) => f.fid !== dashFid(712)))).toHaveLength(2);
  });

  it("opens a High member of a mixed-grade GuardDuty group on the High filter it counts in", () => {
    const b = board();
    const rows = (["critical", "high"] as const).map((severity, i) => ({
      ...(b.findings[0] as BoardFinding),
      fid: dashFid(741 + i),
      rule_id: "V-019",
      severity,
      state: "NEW" as const,
    }));
    const native = new Map(
      rows.map(({ fid }) => [fid, { fid, type: "UnauthorizedAccess:EC2/SSHBruteForce", group: "one", open: true }]),
    );
    const gd = { native, parity: [], off: 0 };
    const whole = renderFindings({ ...b, findings: rows }, query(""), null, null, undefined, gd).body;
    expect(rowCount(whole)).toBe(1);
    expect(whole).toContain("2 records");
    const high = renderFindings({ ...b, findings: rows }, query("sev=high"), null, null, undefined, gd).body;
    // The alerts count on the provider's own chip, at the severity the filter holds, and its link opens that member.
    const chip =
      /data-source="provider" href="([^"]+)"><span>GuardDuty alerts<\/span><span class="count">1<\/span>/.exec(high);
    expect(chip).not.toBeNull();
    const opened = renderFindings(
      { ...b, findings: rows },
      query((chip?.[1] ?? "").replaceAll("&amp;", "&").split("?")[1] ?? ""),
      null,
      null,
      undefined,
      gd,
    ).body;
    expect(opened).toContain(`href="/${dashFid(742)}"`);
    expect(opened).not.toContain(`href="/${dashFid(741)}"`);
    expect(rowCount(high)).toBe(1);
    expect(high).toContain(`href="/${dashFid(742)}"`);
    expect(high).not.toContain(`href="/${dashFid(741)}"`);
  });

  it("counts on each severity chip the rows its link opens, Warden's own apart from the provider's alerts", () => {
    const b = board();
    const seed = b.findings[0] as BoardFinding;
    const row = (i: number, over: Partial<BoardFinding>): BoardFinding => ({
      ...seed,
      fid: dashFid(760 + i),
      rule_id: "V-022",
      title: "Root account has no MFA",
      state: "NEW",
      ...over,
    });
    const gd = { rule_id: "V-019", title: "GuardDuty finding: noisy port probe" };
    const rows = [
      row(0, { severity: "critical" }),
      row(1, { severity: "critical", parked: { why: "by_design" } }),
      row(2, { severity: "critical", state: "RESOLVED" }),
      row(3, { severity: "high" }),
      row(4, { severity: "critical", ...gd }),
      row(5, { severity: "high", ...gd }),
    ];
    const body = renderFindings({ ...b, findings: rows }, query("")).body;
    const chips = [
      ...body.matchAll(
        /<a class="chip[^"]*" role="button" aria-pressed="false" data-(?:sev|source)="([a-z]+)" href="([^"]+)">[\s\S]*?<span class="count">([\d,]+)/g,
      ),
    ];
    // Specified by hand: one open, unhandled critical and one high of Warden's own; two alerts of the provider's.
    const expected: Record<string, readonly string[]> = {
      critical: [dashFid(760)],
      high: [dashFid(763)],
      provider: [dashFid(764), dashFid(765)],
    };
    expect(Object.fromEntries(chips.map(([, key, , n]) => [key, Number(n)]))).toEqual({
      critical: 1,
      high: 1,
      provider: 2,
    });
    for (const [, key, href] of chips) {
      const opened = renderFindings(
        { ...b, findings: rows },
        query(`${(href ?? "").replaceAll("&amp;", "&").split("?")[1]}&view=all`),
      ).body;
      const fids = rows.map((f) => f.fid).filter((fid) => opened.includes(`href="/${fid}"`));
      expect(fids, `${key}: ${href}`).toEqual(expected[key ?? ""]);
    }
  });

  it("tags every row with how sure Warden is, its reason on hover and in the spoken label", () => {
    const b = board();
    const seed = b.findings[0] as BoardFinding;
    const rows = [
      { ...seed, fid: dashFid(751), rule_id: "V-022", state: "NEW" as const, title: "Root account has no MFA" },
      { ...seed, fid: dashFid(752), rule_id: "V-022", state: "UNOBSERVED" as const, title: "Root account has no MFA" },
      {
        ...seed,
        fid: dashFid(753),
        rule_id: "V-019",
        state: "NEW" as const,
        title: "GuardDuty finding: noisy port probe",
      },
    ];
    const body = renderFindings({ ...b, findings: rows }, query("view=all")).body;
    for (const [fid, basis] of [
      [dashFid(751), "confirmed"],
      [dashFid(752), "inferred"],
      [dashFid(753), "provider"],
    ] as const) {
      const at = body.indexOf(`href="/${fid}"`);
      const row = body.slice(at, body.indexOf("</a>", at));
      const w = BASIS_WORDS[basis];
      expect(row, basis).toContain(
        `<span class="pill" data-basis="${basis}" title="${escHtml(w.why)}">${w.label}</span>`,
      );
    }
    expect(body).toContain(`aria-label="${escHtml("Critical. new. Root account has no MFA. Confirmed.")}`);
  });

  it("states the provider's alerts apart on the failed-change-check header too", () => {
    const b = board();
    const seed = b.findings[0] as BoardFinding;
    const rows = [
      {
        ...seed,
        fid: dashFid(731),
        rule_id: "V-019",
        severity: "critical" as const,
        state: "NEW" as const,
        title: "GuardDuty finding: crypto miner activity",
      },
      {
        ...seed,
        fid: dashFid(732),
        rule_id: "V-022",
        severity: "high" as const,
        state: "NEW" as const,
        title: "Root account has no MFA",
      },
    ];
    const failed = renderFindings(
      { ...b, findings: rows },
      query(""),
      null,
      null,
      undefined,
      undefined,
      false,
      undefined,
      "The change check could not read CloudTrail.",
    ).body;
    const sub = failed.slice(
      failed.indexOf('<p class="sub">'),
      failed.indexOf("</p>", failed.indexOf('<p class="sub">')),
    );
    expect(sub).toContain("open at last full scan · 0 critical");
    expect(sub).toContain("1 GuardDuty alert to triage (1 graded critical by GuardDuty)");
  });

  it("keep low severity when switching to all 164 records", () => {
    const b = board();
    const template = b.findings[0] as BoardFinding;
    const rows = Array.from({ length: 165 }, (_, i) => ({
      ...template,
      fid: dashFid(800 + i),
      state: "NEW" as const,
      severity: i < 164 ? ("low" as const) : ("high" as const),
    }));
    const input = { ...b, findings: rows };
    const grouped = renderFindings(input, query("sev=low&page=2")).body;
    expect(grouped).toMatch(/href="\/findings\?sev=low&amp;view=all"[^>]*>Show every row/);
    const every = renderFindings(input, query("sev=low&view=all")).body;
    expect(every).toContain("164 open ·");
    expect(every).toContain("164 findings · full scan");
  });
});

it("Show every row keeps names and opens all 946 rows in two loads", async () => {
  const h = await consoleHarness();
  const data = board(dashboardInput());
  const base = data.findings[0] as BoardFinding;
  const findings = Array.from(
    { length: 946 },
    (_, i): BoardFinding => ({
      ...base,
      fid: dashFid(i),
      rule_id: "V-019",
      state: "OPEN",
      severity: "low",
      title: `GuardDuty reported a finding · UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration (${i})`,
      resources: [{ type: "iam_user", handle: "res-1", name: `fixture-user-${i}` }],
      resources_total: 3,
    }),
  );
  h.deps.store.dashboard = () => Promise.resolve({ ...data, findings });
  const first = await h.get(VIEWER, "/findings?view=all");
  const second = await h.get(VIEWER, "/findings/rows?view=all&page=2");
  expect(first.status).toBe(200);
  expect(second.status).toBe(200);
  expect(first.body).toContain('data-total="946"');
  expect(first.body).toContain('href="/findings?view=all&amp;page=2">Page 2</a>');
  expect(first.body).toContain('aria-label="Findings pages"');
  const rows = [...rowFids(first.body), ...rowFids(second.body)];
  expect(rows).toHaveLength(946);
  expect(new Set(rows).size).toBe(946);
  expect(first.body).toContain("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration");
  expect(first.body).toMatch(/fixture-user-\d+.*?\+2/);
  expect(second.body).not.toContain('rel="next"');
  const withheld = findingRow({
    ...base,
    resources: [{ type: "iam_user", handle: "res-1", name: `wd-withheld-secret-${"a".repeat(32)}-0` }],
    resources_total: 1,
  });
  // A withheld name is the resource's kind and one small badge, never the sentence.
  expect(withheld).toContain(
    '<span class="c-res" role="gridcell">IAM user <span class="pill" data-withheld="secret" title="The secret check withheld a credential-shaped value in this resource&#39;s name.">withheld</span></span>',
  );
  expect(withheld).not.toContain("Value withheld by the secret check");
});

it("preserves open, unhandled, and Warden source scope when clearing a selected severity chip", () => {
  const data = board(dashboardInput());
  const base = data.findings[0] as BoardFinding;
  const openCrit: BoardFinding = { ...base, fid: dashFid(1), rule_id: "V-001", state: "NEW", severity: "critical" };
  const handledCrit: BoardFinding = {
    ...base,
    fid: dashFid(2),
    rule_id: "V-001",
    state: "NEW",
    severity: "critical",
    parked: { why: "by_design" as const },
  };
  const gdAlert: BoardFinding = {
    ...base,
    fid: dashFid(3),
    rule_id: "V-019",
    state: "OPEN",
    severity: "high",
    title: "GuardDuty reported a finding · Recon:IAMUser/UserPermissions",
  };
  const input: DashboardInput = { ...data, findings: [openCrit, handledCrit, gdAlert] };
  const chips = severityChips(input, parseFindingsQuery(query("sev=critical")).filters, [openCrit, handledCrit]);
  const match = /<a class="chip sev-critical"[^>]*aria-pressed="true"[^>]*href="([^"]+)"/.exec(chips);
  expect(match?.[1]).toBeDefined();
  const href = (match?.[1] ?? "").replaceAll("&amp;", "&");
  expect(chips).toContain("(1 new)");
  expect(href).toContain("state=open");
  expect(href).toContain("handled=no");
  expect(href).toContain("source=warden");
  expect(href).not.toContain("sev=critical");
  const cleared = renderFindings(input, query(`${href.split("?")[1] ?? ""}&view=all`)).body;
  expect(rowFids(cleared)).toEqual([openCrit.fid]);
});
