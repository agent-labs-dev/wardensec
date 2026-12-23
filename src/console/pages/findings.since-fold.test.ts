import { describe, expect, it } from "vitest";
import { dashboardHistory, dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { NEWER_FINDINGS_KEYS_JS } from "../client.js";
import { screenText } from "../words/plain.js";
import { type BoardFinding, foundSince, renderFindings, sinceCount } from "./findings.js";
import { renderOverview } from "./overview.js";
import { hourlySection, renderRun } from "./runs.js";

// The table of rows a change check found since the full scan: rows of one rule and one title below high fold into one
// row with their count, which opens to the list; a critical or high row always has its own; and the rail, the chips
// and the header count the same findings.

const full = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
const AFTER = "2026-09-10T07:30:00Z";
const base = full.findings[0] as BoardFinding;
const FIRST_USE = "A principal used a privilege tier for the first time";
const query = (s: string) => new URLSearchParams(s);
const row = (n: number, severity: BoardFinding["severity"], over: Partial<BoardFinding> = {}): BoardFinding => ({
  ...base,
  fid: dashFid(700 + n),
  rule_id: "V-043",
  title: FIRST_USE,
  state: "NEW",
  severity,
  evidence: [`t/5b0c1d2e-3f40-4a51-8b62-0000000007${String(n).padStart(2, "0")}`],
  ...over,
});
const hourly = (of: readonly BoardFinding[]) => ({
  started: AFTER,
  state: "COMPLETE",
  board: { ...full, run: { ...full.run, started: AFTER }, findings: [...of] },
});
const card = (body: string) =>
  body.slice(body.indexOf("data-hourly-found"), body.indexOf("</section>", body.indexOf("data-hourly-found")));
// Six first uses at info, then a critical and a high of other rules, in the board's order.
const six = [1, 2, 3, 4, 5, 6].map((n) => row(n, "info"));
const critical = row(7, "critical", { rule_id: "V-003", title: "IAM role created by a non-deployer principal" });
const high = row(8, "high", { rule_id: "V-034", title: "Lifecycle rule set to expire a bucket's objects" });

describe("rows a change check found since the scan", () => {
  it("keeps arrow keys within the change check and leaves link activation to the browser", () => {
    const doc = { activeElement: {} };
    let focusIn: (e: { target: unknown }) => void = () => undefined;
    const link = () => ({
      offsetParent: {},
      attributes: new Map<string, string>(),
      setAttribute(name: string, value: string) {
        this.attributes.set(name, value);
      },
      closest() {
        return this;
      },
      focus() {
        doc.activeElement = this;
        if (this !== main) focusIn({ target: this });
      },
    });
    const first = link(),
      last = link(),
      main = link();
    const hidden = { ...link(), offsetParent: null };
    const newer = {
      addEventListener: (name: string, listener: typeof focusIn) => {
        expect(name).toBe("focusin");
        focusIn = listener;
      },
      contains: (node: unknown) => node === first || node === last,
      querySelectorAll: () => [first, hidden, last],
    };
    const handle = new Function("doc", "newer", `${NEWER_FINDINGS_KEYS_JS} return newerKey;`)(doc, newer);
    const key = (k: string) => {
      let prevented = false;
      handle(k, {
        preventDefault() {
          prevented = true;
        },
      });
      return prevented;
    };
    first.focus();
    expect(key("ArrowDown")).toBe(true);
    expect(doc.activeElement).toBe(last);
    expect(last.attributes.get("tabindex")).toBe("0");
    expect(last.attributes.get("aria-selected")).toBe("true");
    expect(first.attributes.get("tabindex")).toBe("-1");
    expect(first.attributes.get("aria-selected")).toBe("false");
    expect(key("Tab")).toBe(false);
    expect(key("Enter")).toBe(false);
    expect(key("ArrowUp")).toBe(true);
    expect(doc.activeElement).toBe(first);
    main.focus();
    expect(key("ArrowDown")).toBe(false);
    expect(doc.activeElement).toBe(main);
  });

  it("gives newer critical and high links their own tab stop with and without the main list", () => {
    for (const scan of [full, { ...full, findings: [] }]) {
      const newer = card(renderFindings(scan, query(""), null, hourly([critical, high])).body);
      expect(newer.match(/tabindex="0"/g)).toHaveLength(1);
      expect(newer).toMatch(new RegExp(`<a href="/${critical.fid}"[^>]*tabindex="0" aria-selected="true"`));
      expect(newer).toMatch(new RegExp(`<a href="/${high.fid}"[^>]*tabindex="-1" aria-selected="false"`));
      const folded = card(renderFindings(scan, query(""), null, hourly(six)).body);
      expect(folded.match(/tabindex="0"/g)).toHaveLength(1);
      expect(folded).toMatch(/<summary[^>]*tabindex="0"/);
    }
  });
  it("persists four findings across two checks until a recorded resolution or a full scan", () => {
    const previous = hourly([critical, row(10, "critical")]).board;
    const latest = [row(11, "high"), row(12, "medium")];
    const later = "2026-09-10T08:30:00Z";
    const next = (findings: BoardFinding[]) => ({
      started: later,
      state: "COMPLETE",
      board: { ...previous, run: { ...previous.run, started: later }, findings },
      earlier: [previous],
    });
    const page = renderFindings(full, query(""), null, next(latest));
    expect(screenText(page.body)).toContain("4 new · 0 already listed");
    expect(card(page.body)).toContain("Earlier change check");
    for (const f of [...previous.findings, ...latest]) expect(card(page.body)).toContain(`/${f.fid}"`);
    expect(foundSince(full, next([...latest, { ...critical, state: "UNOBSERVED" }]))).toHaveLength(4);
    expect(foundSince(full, next([...latest, { ...critical, state: "RESOLVED" }]))).toHaveLength(3);
    const rescanned = { ...full, run: { ...full.run, finished: later } };
    expect(foundSince(rescanned, next(latest))).toHaveLength(0);
  });

  it("keeps the last written change finding when a newer check leaves no readable board", () => {
    const earlier = hourly([critical]).board;
    const checked = {
      started: "2026-09-10T08:30:00Z",
      state: "COMPLETE",
      board: null,
      unread: true as const,
      earlier: [earlier],
    };
    const page = renderFindings(full, query(""), null, checked).body;
    expect(card(page)).toContain(`/${critical.fid}"`);
    expect(card(page)).toContain("Earlier change check");
    expect(screenText(page)).toContain("1 new · 0 already listed");
  });

  it("explains the non-open count only when the state filter has not already narrowed the list", () => {
    const scan = { ...full, findings: [critical, row(9, "medium", { state: "RESOLVED" })] };
    const all = renderFindings(scan, query("view=all")).body;
    expect(all).toContain("data-full-scan>2 findings · full scan");
    expect(all).toContain("1 not open");
    const fixed = renderFindings(scan, query("view=all&state=resolved")).body;
    expect(fixed).toContain("data-full-scan>1 finding · full scan");
    expect(fixed).not.toContain("1 not open");
  });

  it("keeps the full-scan count when a change check adds a finding to the current filter", () => {
    const scan = { ...full, findings: [row(1, "high")] };
    const checked = hourly([row(2, "critical")]);
    const all = renderFindings(scan, query("view=all"), null, checked).body;
    expect(all).toContain("2 open · 1 critical · 1 new since the full scan");
    expect(all).toContain("data-full-scan>1 finding · full scan");
    const filtered = renderFindings(scan, query("view=all&sev=critical"), null, checked).body;
    expect(filtered).toContain("1 open · 1 critical · 1 new");
    expect(filtered).toContain("data-full-scan>0 findings · full scan");
  });

  it("counts every folded change-check finding in the export and pages only the remaining rows", () => {
    const scan = { ...full, findings: Array.from({ length: 52 }, (_, i) => row(i + 20, "high")) };
    const { body } = renderFindings(scan, query("page=2"), null, hourly(six));
    expect(body).toContain("6 findings like this");
    expect(body).toContain("Export CSV of this view (58 rows)");
    expect(body).toContain("Includes 6 findings shown under newer change checks.");
    expect(body).toContain("Remaining list · Showing 51–52 of 52 rows · 6 findings already shown above");
  });

  it("six of one rule and title at info fold into one row with their count, after the critical and the high", () => {
    const body = card(renderFindings(full, query(""), null, hourly([...six, critical, high])).body);
    expect(body.match(/<details class="row-fold"/g)?.length).toBe(1);
    const fold = body.slice(body.indexOf('<details class="row-fold"'));
    expect(screenText(fold.slice(0, fold.indexOf("</summary>")))).toContain("6 findings like this");
    for (const f of six) expect(fold).toContain(`/${f.fid}"`);
    // Worst first: the critical, then the high, then the fold.
    expect(body.indexOf(`/${critical.fid}"`)).toBeLessThan(body.indexOf(`/${high.fid}"`));
    expect(body.indexOf(`/${high.fid}"`)).toBeLessThan(body.indexOf('<details class="row-fold"'));
  });

  it("the same rows at high, as an act role's calls with no signed record are filed, each keep their own row", () => {
    const loud = [1, 2, 3, 4, 5, 6].map((n) => row(n, "high"));
    const body = card(renderFindings(full, query(""), null, hourly([...loud, critical])).body);
    expect(body).not.toContain("row-fold");
    for (const f of loud) expect(body).toContain(`/${f.fid}"`);
    expect(body.match(new RegExp(`data-title="${FIRST_USE}"`, "g"))?.length).toBe(6);
  });

  it("one row of a kind stays a row, and two titles, two accounts or two medium rows never fold together", () => {
    const fold = (rows: readonly BoardFinding[]) =>
      card(renderFindings(full, query(""), null, hourly(rows)).body).match(/<details class="row-fold"/g)?.length ?? 0;
    expect(fold([row(1, "info"), row(2, "info", { title: "Another title" })])).toBe(0);
    expect(fold([1, 2, 3].map((n) => row(n, "medium")))).toBe(0);
    expect(fold([1, 2, 3].map((n) => row(n, "low")))).toBe(0);
    const other = { id: "210987654321", alias: "other-acct" };
    expect(
      fold([row(1, "info"), row(2, "info"), row(3, "info", { account: other }), row(4, "info", { account: other })]),
    ).toBe(2);
  });

  it("the folded row names its account, and its summary keeps the disclosure's own role", () => {
    const body = card(renderFindings(full, query(""), null, hourly(six)).body);
    const summary = body.slice(body.indexOf("<summary"), body.indexOf("</summary>"));
    expect(summary).not.toContain('role="row"');
    expect(summary).not.toContain("gridcell");
    expect(screenText(summary)).toContain(base.account.alias ?? base.account.id);
  });

  const raise = (to: BoardFinding["severity"]) => {
    const held = full.findings.find((f) => f.fid === dashFid(0)) as BoardFinding;
    const scan = {
      ...full,
      findings: full.findings.map((f) => (f.fid === held.fid ? { ...f, severity: "info" as const } : f)),
    };
    const raised = row(9, to, { fid: held.fid, rule_id: held.rule_id, title: held.title, state: "PERSISTING" });
    const h = hourly([...six, critical, raised]);
    return { held, scan, h, page: renderFindings(scan, query(""), null, h) };
  };
  const chip = (chips: string, sev: string) => {
    const at = chips.indexOf(`data-sev="${sev}"`);
    return at < 0 ? "" : chips.slice(at, chips.indexOf("</a>", at));
  };

  it("the rail, the chips and the header count the same findings, and a raise is its own mark", () => {
    const { held, scan, h, page } = raise("high");
    // The rail's badge: what prelude hands the shell.
    const rail = sinceCount(scan, foundSince(scan, h)).n;
    const chips = page.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    const added = [...chips.matchAll(/ \((\d+) new\)<\/span>/g)].reduce((n, m) => n + Number(m[1]), 0);
    const header = Number(/· (\d+) new/.exec(screenText(page.body))?.[1]);
    expect(rail).toBe(7);
    expect(added).toBe(rail);
    expect(header).toBe(rail);
    expect(card(page.body)).toContain(`/${held.fid}"`);
    expect(screenText(page.body)).toContain("7 new · 1 already listed");
    expect(screenText(page.body)).toContain("↑1 raised to high");
    expect(chip(chips, "high")).toContain(" ↑1</span>");
    expect(chip(chips, "high")).toContain("1 the list holds at a lower severity, filed high since by a change check");
    expect(chip(chips, "info")).not.toContain("↑");
  });

  it("Runs says the raise Findings says, from the same change check, and both move with it", () => {
    const both = (to: BoardFinding["severity"]) => {
      const { scan, h, page } = raise(to);
      const first = dashboardHistory().runs[0];
      if (first === undefined) throw new Error("fixture history");
      const history = { schema_version: 1 as const, runs: [{ ...first, run_id: h.board.run.run_id, started: AFTER }] };
      const run = renderRun({
        runId: h.board.run.run_id,
        summary: null,
        manifest: null,
        post: {
          push_status: "NO_DIGEST",
          attempts: 1,
          instance_id: "wardensec",
          digest_sha256: "0".repeat(64),
          posted_at: AFTER,
          payloads: 0,
          run_id: h.board.run.run_id,
          full_baseline: { run_id: scan.run.run_id, started: scan.run.started },
        },
        input: h.board,
        hourly: true,
        fullBaselineBoard: scan,
      });
      return {
        runs: screenText(hourlySection(history, scan, h)),
        findings: screenText(page.body),
        detail: screenText(run.body),
      };
    };
    for (const to of ["high", "critical"] as const) {
      const { runs, findings, detail } = both(to);
      const said = `1 the list holds, now filed ${to}, with activity since`;
      expect(runs, to).toContain(said);
      expect(runs, to).toContain(`1 filed ${to} after new activity`);
      expect(detail, to).toContain(`1 filed ${to} after new activity`);
      expect(findings, to).toContain(`↑1 raised to ${to}`);
    }
  });

  it("keeps a timestamped critical raise and the full-scan baseline", () => {
    const { held, scan, h } = raise("critical");
    const page = renderFindings(scan, query("sev=critical"), null, h);
    const chips = page.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    expect(chip(chips, "critical")).toContain(" (1 new)</span>");
    expect(chip(chips, "critical")).toContain(" ↑1</span>");
    expect(chip(chips, "critical")).toContain(
      "1 the list holds at a lower severity, filed critical since by a change check",
    );
    expect(screenText(page.body)).toMatch(/Latest change check: .*07:30 UTC.*↑1 raised to critical/);
    const bodyWithoutChips = page.body.replace(/<div class="findings-chips" data-findings-chips>[\s\S]*?<\/div>/, "");
    expect(screenText(bodyWithoutChips)).not.toMatch(/the list holds|with activity since/);
    expect(screenText(page.body)).toContain("full scan of");
    const table = card(page.body);
    expect(table.match(/data-sev="critical"/g)?.length).toBe(2);
    expect(table).toContain(`/${held.fid}"`);
  });

  it("lists the regraded ID once and counts only its current severity", () => {
    const { held, scan, h } = raise("critical");
    const fixture = { ...scan, findings: scan.findings.filter((f) => f.fid === held.fid) };
    const filtered = renderFindings(fixture, query(`rule=${held.rule_id}&view=all`), null, h);
    const linked = [...filtered.body.matchAll(/<a href="(\/f\/[^"]+)" class="row[^"]*"[^>]*data-sev="([^"]+)"/g)];
    const unique = linked.filter(([, href]) => href === `/${held.fid}`);
    expect(unique.map(([, , grade]) => grade)).toEqual(["critical"]);
    const critical = linked.filter(([, , grade]) => grade === "critical").length;
    expect(screenText(filtered.body)).toContain(`· ${critical} critical ·`);
    const filteredChips =
      filtered.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    expect(chip(filteredChips, "critical")).toContain(`<span class="count">${critical}`);
    expect(screenText(filtered.body)).toContain("Raised from Info");
    expect(screenText(filtered.body)).toContain("0 new · 1 raised since the full scan");
  });

  it("leads with the cases and agrees with the linked Critical queue", () => {
    const { scan, h } = raise("critical");
    const overview = renderOverview({ board: scan, hourly: h, criticalCases: 2, now: new Date(AFTER), manifest: null });
    const findings = renderFindings(scan, query("sev=critical&state=open&handled=no"), null, h);
    const findingsChips =
      findings.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    const critical = /<span class="count">(\d+)/.exec(chip(findingsChips, "critical"))?.[1];
    expect(Number(critical)).toBeGreaterThan(0);
    expect(overview.body).toContain(`<div class="n sev-critical">${critical}</div>`);
    expect(overview.body).toContain(
      '<h2>What needs a look</h2><h3>Cases</h3><p><a href="/cases">2 open critical cases</a>',
    );
    const look = screenText(overview.body.split("<h2>What needs a look</h2>")[1] ?? "");
    const fresh = sinceCount(scan, foundSince(scan, h)).n;
    expect(fresh).toBeGreaterThan(0);
    expect(look).toContain("Full scan Since the full scan before:");
    expect(look).toContain(
      `Change checks ${fresh} findings found since the full scan and not on its list; 1 finding on its list raised to a higher severity. Counted in the open findings on this page.`,
    );
    const quiet = renderOverview({ board: scan, hourly: null, criticalCases: 0, now: new Date(AFTER), manifest: null });
    expect(screenText(quiet.body)).not.toContain("Change checks");
  });

  it("hides the State column header when every row it lists is a raise of a held finding", () => {
    const held = full.findings.find((f) => f.fid === dashFid(0)) as BoardFinding;
    const scan = {
      ...full,
      findings: full.findings.map((f) => (f.fid === held.fid ? { ...f, severity: "info" as const } : f)),
    };
    const raised = row(9, "high", { fid: held.fid, rule_id: held.rule_id, title: held.title, state: "PERSISTING" });
    const found = card(renderFindings(scan, query(""), null, hourly([raised])).body);
    expect(found).toContain(`/${held.fid}"`);
    expect(found).not.toContain('<span role="columnheader">State</span>');
  });

  it("a row the list holds at the same severity is no raise", () => {
    const held = full.findings.find((f) => f.fid === dashFid(0)) as BoardFinding;
    const again = row(9, held.severity, {
      fid: held.fid,
      rule_id: held.rule_id,
      title: held.title,
      state: "PERSISTING",
      last_burst_at: AFTER,
    });
    const page = renderFindings(full, query(""), null, hourly([critical, again]));
    expect(screenText(page.body)).toContain("1 new · 1 already listed");
    const chips = page.body.match(/<div class="findings-chips" data-findings-chips>([\s\S]*?)<\/div>/)?.[1] ?? "";
    expect(chips).not.toContain("↑");
    expect(screenText(page.body)).not.toContain("now filed");
  });
});

it("states new and already-listed findings in one short line", () => {
  const prior = [row(30, "critical"), row(31, "high"), row(32, "medium")];
  const board = { ...full, findings: prior };
  const newer = prior.map((f, i) => ({ ...f, evidence: row(50 + i, "low").evidence, last_burst_at: AFTER }));
  const found = Array.from({ length: 9 }, (_, i) => row(i, "high"));
  const body = renderFindings(board, query(""), null, hourly([...found, ...newer])).body;
  expect(card(body)).toContain("data-hourly>9 new · 3 already listed</p>");
});

it("puts the change check's time and outcome on one line and what it means for the list on the next", () => {
  const quiet = card(renderFindings(full, query(""), null, hourly([])).body);
  expect(quiet).toMatch(
    /<p class="muted">Latest change check: [^<]+ · [^<]+<\/p><p data-hourly>It found nothing new since this scan\./,
  );
  expect(quiet).not.toContain("started");
  const listed = card(renderFindings(full, query(""), null, hourly([critical])).body);
  expect(listed).toMatch(
    /<p class="muted">Latest change check: [^<]+<\/p><p data-hourly>1 new · 0 already listed<\/p>/,
  );
});

it("summarizes matching GuardDuty counts and names exceptions", () => {
  const agreeing = {
    account: "123456789012",
    region: "us-east-1",
    complete: true,
    counted: 2,
    listed: 2,
    fetched: 2,
    triaged: 2,
  };
  const parity = [agreeing, { ...agreeing, region: "us-west-2" }];
  const panel = (data: typeof parity, off = 0) =>
    renderFindings(full, query(""), null, null, undefined, {
      native: new Map(),
      parity: data,
      off,
    }).body;
  expect(panel(parity)).toContain("GuardDuty · 4 open findings");
  expect(panel(parity)).not.toContain("Provider count");
  expect(panel(parity, 1)).toContain("GuardDuty · 4 open findings");
  expect(panel(parity, 1)).toContain("GuardDuty is off in 1 region");
  const mismatch = panel([agreeing, { ...agreeing, region: "us-west-2", listed: 1 }]);
  expect(mismatch).toContain("Check GuardDuty counts");
  expect(mismatch).toMatch(/<td>us-west-2<\/td><td>2<\/td><td>1<\/td>/);
  expect(mismatch).not.toMatch(/<td>us-east-1<\/td><td>2<\/td><td>2<\/td>/);
});
