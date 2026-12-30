import { describe, expect, it } from "vitest";
import { freshConsole } from "../../../tools/console-fresh.js";
import { localConsole } from "../../../tools/console-local.js";
import { scanReportCounts, scanReportDraft } from "../../notify/digest.js";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { defaultSchedule } from "../../run/schedule.js";
import { bigBoardInput, DEMO_ESTATE_ACCOUNTS } from "../__fixtures__/big-board.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { everySection } from "../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, NOW } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { run as foldLedger, K1, Ledger, newKey } from "../pages/__fixtures__/authority.js";
import { renderFindings, severityChips } from "../pages/findings.js";
import { renderOverview } from "../pages/overview.js";
import { EARLIER_BOARD_MAX_ROWS, earlierBoardSummary } from "../routes/read.js";
import { clockOrDateTimeWords, dateTimeWords } from "../words/when.js";
import { classifyAdvisoryStatus } from "./advisory-fetch.js";
import { projectLive } from "./live.js";
import { estateBoard } from "./own-health.js";
import { buildConsoleFacts, CONSOLE_READ_REGISTRY, readAbsent, readFailed, readOk } from "./read-model.js";
import { canonicalOpenFindings, type HourlyRead, nextScheduledRun, scanCountsOf } from "./scan-counts.js";
import type { AdvisoryStatus } from "./vulns.js";

const stripHtml = (html: string): string =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();

function buildBigBoardWithChangeCheck(): {
  full: DashboardInput;
  hourly: HourlyRead;
  changeBoard: DashboardInput;
} {
  const full = bigBoardInput();
  const afterMs = Date.parse(full.run.finished) + 30 * 60_000;
  const started = new Date(afterMs).toISOString();
  const finished = new Date(afterMs + 2 * 60_000).toISOString();
  const sample = full.findings.find((f) => f.severity === "critical" && f.state === "NEW");
  if (sample === undefined) throw new Error("bigBoard missing critical NEW finding");
  // Add 1 brand-new critical finding from the change check, plus 1 duplicate of an existing open critical
  // (must not double-count), and 1 suppressed row (must not count as open).
  const freshFinding = {
    ...sample,
    fid: dashFid(991),
    title: "Change-check fresh critical finding",
    first_seen: started,
    last_seen: finished,
    state: "NEW" as const,
  };
  const dupFinding = {
    ...sample,
    last_seen: finished,
  };
  const suppressedFinding = {
    ...sample,
    fid: dashFid(992),
    title: "Change-check suppressed finding",
    state: "SUPPRESSED" as const,
  };
  const changeBoard = DashboardInput.parse({
    ...full,
    run: { ...full.run, run_id: "01M7SYJETSASMSJVKWVV4YX999", started, finished, state: "COMPLETE" },
    findings: [freshFinding, dupFinding, suppressedFinding],
  });
  return {
    full,
    changeBoard,
    hourly: { started, state: "COMPLETE", board: changeBoard },
  };
}

describe("console read model cross-surface parity", () => {
  it("computes one canonical open-finding count across Overview, Findings (all views + chips), Rules, Home, and scan emails", async () => {
    const { full, hourly, changeBoard } = buildBigBoardWithChangeCheck();
    const now = new Date(Date.parse(changeBoard.run.finished) + 5 * 60_000);
    const schedule = { ...defaultSchedule("ledger", "full"), anchor_utc: "06:00", interval_seconds: 86_400 };
    const snap = await new DemoScenario("quiet", { wall: () => now.getTime() }).snapshot();
    const advisory = {
      last_fetch_ms: now.getTime() - 10 * 60_000,
      source: "wardensec_ai" as const,
      delegation_until_ms: now.getTime() + 30 * 86_400_000,
    };

    const facts = buildConsoleFacts(
      {
        board: readOk("store.dashboard", full, now),
        hourly: readOk("store.hourly", hourly, now),
        live: readOk("live.snapshot", snap, now),
        schedule: readOk("kube.cronJob", schedule, now),
        advisory: readOk("advisoryStatus", advisory, now),
      },
      now,
    );

    const canonical = canonicalOpenFindings(full, hourly);
    expect(facts.openFindings).toBe(canonical.counts?.open);
    expect(facts.openFindings).toBeGreaterThan(0);
    // Change check added 1 fresh finding without double-counting the existing critical or counting suppressed.
    expect(facts.openFindings).toBe(scanCountsOf(full).open + 1);
    expect(facts.openBySeverity.critical).toBe(scanCountsOf(full).openBy.critical + 1);

    // 1. Overview
    const overview = renderOverview({ board: full, hourly, manifest: null, now });
    const overviewText = stripHtml(overview.body);
    expect(overviewText).toContain(
      `${facts.openFindings} findings are open: ${facts.openBySeverity.critical} critical and ${facts.openBySeverity.high} high.`,
    );

    // 2. Findings — all 3 tabs (Grouped, By rule, Show every row) + severity chips
    const grouped = renderFindings(estateBoard(full), new URLSearchParams(), null, hourly, now.getTime());
    const byRule = renderFindings(estateBoard(full), new URLSearchParams("view=rule"), null, hourly, now.getTime());
    const everyRow = renderFindings(estateBoard(full), new URLSearchParams("view=all"), null, hourly, now.getTime());

    for (const [label, page] of [
      ["grouped", grouped],
      ["byRule", byRule],
      ["everyRow", everyRow],
    ] as const) {
      const txt = stripHtml(page.body);
      expect(txt, label).toContain(`${facts.openFindings} open`);
      expect(txt, label).toContain(`${facts.openBySeverity.critical} critical`);
    }

    // Severity chips must match identically across all 3 views even when native GuardDuty groups collapse rows.
    const native = new Map(
      facts.openList
        .filter((f) => f.severity === "high")
        .slice(0, 6)
        .map((f) => [f.fid, { fid: f.fid, open: true, group: "gd-group-1", type: "Recon:IAMUser" }]),
    );
    const chipsGrouped = severityChips(
      facts.board as DashboardInput,
      {
        sev: null,
        state: null,
        rule: null,
        acct: null,
        verdict: null,
        decided: null,
        handled: null,
      },
      [],
      [],
      { view: "linked", link: null },
      native,
    );
    const chipsRule = severityChips(
      facts.board as DashboardInput,
      {
        sev: null,
        state: null,
        rule: null,
        acct: null,
        verdict: null,
        decided: null,
        handled: null,
      },
      [],
      [],
      { view: "rule", link: null },
      native,
    );
    const chipsAll = severityChips(
      facts.board as DashboardInput,
      {
        sev: null,
        state: null,
        rule: null,
        acct: null,
        verdict: null,
        decided: null,
        handled: null,
      },
      [],
      [],
      { view: "all", link: null },
      native,
    );
    const highCount = (html: string) => /data-sev="high"[^>]*>.*?<span class="count">([\d,]+)/.exec(html)?.[1];
    expect(highCount(chipsGrouped)).toBe(highCount(chipsAll));
    expect(highCount(chipsRule)).toBe(highCount(chipsAll));
    expect(Number(highCount(chipsGrouped)?.replaceAll(",", ""))).toBe(facts.openBySeverity.high);

    // Grouped view with collapsed GuardDuty rows still displays canonical open count + explicit group label.
    const collapsedView = renderFindings(estateBoard(full), new URLSearchParams(), null, hourly, now.getTime(), {
      native,
      parity: [],
      off: 0,
    });
    expect(stripHtml(collapsedView.body)).toContain(`${facts.openFindings} open`);
    expect(stripHtml(collapsedView.body)).toContain(`(${facts.openFindings} open findings)`);

    // 3. Scan email digest (src/notify/digest.ts): change check never reports 0 critical open when full scan has open criticals.
    const mailCounts = scanReportCounts(full, hourly, { new: 0, changed: 0, resolved: 0, reopened: 0 });
    expect(mailCounts.open).toBe(facts.openFindings);
    expect(mailCounts.open_critical).toBe(facts.openBySeverity.critical);
    expect(mailCounts.open_high).toBe(facts.openBySeverity.high);
    const changeMail = scanReportDraft({
      profile: "log",
      state: "COMPLETE",
      finished: changeBoard.run.finished,
      fullBoard: full,
      hourly,
      runDelta: { new: 0, changed: 0, resolved: 0, reopened: 0 },
      reasons: ["incomplete"],
    });
    expect(changeMail.subject).toContain(`${facts.openBySeverity.critical} critical open`);
    expect(changeMail.subject).not.toContain("0 critical open");

    // 4. Live JSON needs_you count matches ConsoleFacts.needsYou.count
    const liveJson = projectLive(snap, now.getTime());
    expect(liveJson.live).toBe(true);
    if ("counters" in liveJson) {
      expect(liveJson.counters.needs_you).toBe(facts.needsYou?.count);
    }

    // 5. Full console harness routes (Overview, Findings, Rules, Runs) agree on the exact same open count.
    const h = await consoleHarness();
    h.deps.store.dashboard = () => Promise.resolve(full);
    const firstRun = full.history.runs[0];
    if (firstRun === undefined) throw new Error("missing history run");
    h.deps.store.hourly = () =>
      Promise.resolve({
        history: {
          schema_version: 1,
          runs: [
            {
              ...firstRun,
              run_id: changeBoard.run.run_id,
              started: changeBoard.run.started,
              state: "COMPLETE",
            },
          ],
        },
        board: changeBoard,
      });
    const [ovRes, findRes, rulesRes] = await Promise.all([
      h.get(ALICE, "/overview"),
      h.get(ALICE, "/findings"),
      h.get(ALICE, "/rules"),
    ]);
    expect(ovRes.status).toBe(200);
    expect(findRes.status).toBe(200);
    expect(rulesRes.status).toBe(200);
    expect(stripHtml(ovRes.body)).toContain(`${facts.openFindings} findings are open`);
    expect(stripHtml(findRes.body)).toContain(`${facts.openFindings} open`);
    expect(stripHtml(rulesRes.body)).toContain(`${facts.openFindings} open findings`);
  });

  it("renders earlierBoardSummary as a bounded table marked As of <time> with severity and finding links", () => {
    const big = bigBoardInput();
    const html = earlierBoardSummary(big);
    const at = dateTimeWords(Date.parse(big.run.finished));
    expect(html).toContain(`As of ${at}:`);
    expect(html).toContain("<table data-earlier-board>");
    expect(html).not.toContain("<ul>");
    // Strictly bounded to EARLIER_BOARD_MAX_ROWS, never 5,000 raw list items.
    const rowCount = (html.match(/<tr><td>/g) ?? []).length;
    expect(rowCount).toBe(EARLIER_BOARD_MAX_ROWS);
    expect(html).toContain(
      `Showing the worst ${EARLIER_BOARD_MAX_ROWS} of ${scanCountsOf(big).open} open findings as of ${at}.`,
    );
    // Each row carries plain severity, a finding link, and no live status-pill or sev-chip classes.
    expect(html).toContain('href="/f/');
    expect(html).not.toMatch(/class="[^"]*(?:status-pill|card stat|pill sev-)|class="n sev-/);
  });

  it("registers console display reads in one central registry and captures ReadResult failures", () => {
    expect(CONSOLE_READ_REGISTRY.length).toBeGreaterThanOrEqual(60);
    const facts = buildConsoleFacts(
      {
        board: readFailed("store.dashboard", Object.assign(new Error("denied"), { name: "AccessDenied" }), NOW),
        advisory: readAbsent("advisoryStatus", NOW),
      },
      NOW,
    );
    expect(facts.boardFailed).toBe(true);
    expect(facts.openFindings).toBe(0);
    expect(facts.readFailures).toEqual([
      expect.objectContaining({
        source: "store.dashboard",
        label: "Scan results",
        cause: "denied",
      }),
    ]);
    expect(facts.advisory?.state).toBe("not_loaded");
  });

  it("never falls back to unknown next scan when a signed schedule exists", () => {
    const schedule = { ...defaultSchedule("ledger", "full"), anchor_utc: "06:00", interval_seconds: 86_400 };
    const facts = buildConsoleFacts(
      {
        board: readOk("store.dashboard", dashboardInput(), NOW),
        schedule: readOk("kube.cronJob", schedule, NOW),
      },
      NOW,
    );
    expect(facts.nextFullScan?.kind).toBe("scheduled");
    if (facts.nextFullScan?.kind === "scheduled") {
      expect(facts.nextFullScan.source).toBe("signed schedule");
      expect(facts.nextFullScan.atMs).toBeGreaterThan(NOW.getTime());
    }
  });

  it("renders one identical next-scan timestamp across /api/status, /live.json, Rail, Settings, Install, Runs, and Overview even on ECS", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness();
    h.clock.now = new Date(NOW);
    h.deps.config = { ...h.deps.config, hosting: "ecs" };
    h.deps.kube = undefined;
    h.deps.store.dashboard = () => Promise.resolve(dashboardInput());
    h.deps.live = new DemoScenario("attack", { wall: () => NOW.getTime() });
    h.deps.authority = {
      fold: () => Promise.resolve(foldLedger(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    const expected = nextScheduledRun(defaultSchedule("defaults", "full"), null, NOW);
    expect(expected.kind).toBe("scheduled");
    if (expected.kind !== "scheduled") throw new Error("expected scheduled");
    const expectedClock = clockOrDateTimeWords(expected.atMs, NOW.getTime());
    const expectedIso = new Date(expected.atMs).toISOString();

    const [statusRes, liveRes, overviewRes, settingsRes, installRes, runsRes] = await Promise.all([
      h.get(ALICE, "/api/status"),
      h.get(ALICE, "/live.json"),
      h.get(ALICE, "/overview"),
      everySection(h, ALICE),
      h.get(ALICE, "/install"),
      h.get(ALICE, "/runs"),
    ]);
    expect(statusRes.status).toBe(200);
    const statusJson = JSON.parse(statusRes.body) as { view: { next_run: string } };
    expect(statusJson.view.next_run).toContain(expectedClock);
    expect(statusJson.view.next_run.toLowerCase()).not.toContain("unknown");

    expect(liveRes.status).toBe(200);
    const liveJson = JSON.parse(liveRes.body) as { next_full_scan_at?: string | null };
    expect(liveJson.next_full_scan_at).toBe(expectedIso);

    for (const [name, res] of [
      ["/overview", overviewRes],
      ["/settings", settingsRes],
      ["/install", installRes],
      ["/runs", runsRes],
    ] as const) {
      expect(res.status, name).toBe(200);
      expect(res.body, name).toContain(expectedClock);
      expect(res.body, name).not.toContain("unknown (this console does not read the ECS schedule)");
    }

    // When the schedule read itself fails, /api/status explicitly says so.
    h.deps.authority = {
      ...h.deps.authority,
      fold: () => Promise.reject(new Error("ledger unreadable")),
    };
    const failedStatus = JSON.parse((await h.get(ALICE, "/api/status")).body) as { view: { next_run: string } };
    expect(failedStatus.view.next_run).toContain("unknown");
  });

  it("renders the exact same canonical advisory phrase across Settings, Install, Health, Version, and Vulnerabilities", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const fetchedMs = NOW.getTime() - 25 * 60_000;
    const cases: readonly { readonly name: string; readonly status: AdvisoryStatus | "throw" }[] = [
      {
        name: "current",
        status: {
          last_fetch_ms: fetchedMs,
          head_issued_ms: fetchedMs,
          source: "wardensec_ai",
          delegation_until_ms: NOW.getTime() + 30 * 86_400_000,
        },
      },
      {
        name: "stale",
        status: {
          last_fetch_ms: fetchedMs - 86_400_000,
          head_issued_ms: fetchedMs - 86_400_000,
          failing_since_ms: fetchedMs,
          last_error: "timeout",
          source: "wardensec_ai",
          delegation_until_ms: NOW.getTime() + 30 * 86_400_000,
        },
      },
      {
        name: "not_loaded",
        status: {
          last_fetch_ms: null,
          source: null,
          delegation_until_ms: null,
        },
      },
      {
        name: "read_failed",
        status: "throw",
      },
    ];
    for (const c of cases) {
      const h = await consoleHarness();
      h.clock.now = new Date(NOW);
      h.deps.authority = {
        fold: () => Promise.resolve(foldLedger(L)),
        invoke: () => Promise.reject(new Error("unused")),
        keeperOf: () => K1,
        outcomes: new SignOutcomes(),
      };
      h.deps.advisoryStatus =
        c.status === "throw"
          ? () => Promise.reject(Object.assign(new Error("opaque"), { name: "AccessDenied" }))
          : () => Promise.resolve(c.status as AdvisoryStatus);
      const expected = classifyAdvisoryStatus(c.status === "throw" ? null : c.status, NOW.getTime(), {
        readFailed: c.status === "throw",
        ...(c.status === "throw" && { cause: "denied" as const }),
      });
      expect(expected.state, c.name).toBe(c.name);
      if (c.status === "throw") expect(expected.phrase).toContain("The console role lacks permission.");
      const [settings, install, version, vulns] = await Promise.all([
        everySection(h, ALICE),
        h.get(ALICE, "/install"),
        h.get(ALICE, "/install/reference/version"),
        h.get(ALICE, "/vulnerabilities"),
      ]);
      for (const [surface, res] of [
        ["/settings", settings],
        ["/install", install],
        ["/install/reference/version", version],
        ["/vulnerabilities", vulns],
      ] as const) {
        expect(res.status, `${c.name} ${surface}`).toBe(200);
        expect(res.body, `${c.name} ${surface}`).toContain(`data-advisory-state="${expected.state}"`);
        expect(stripHtml(res.body), `${c.name} ${surface}`).toContain(expected.phrase);
      }
    }
  });

  it("reports the exact same stored scan gaps across Overview, Now, Runs, the run page, and Settings › Watching without claiming every read finished", async () => {
    const c = await freshConsole({
      defend: true,
      ended: { agoMs: 18 * 60_000, reported: false },
      noReadback: true,
      firstScan: { liveRecord: false },
      pager: "pending",
    });
    const fetchPage = async (url: string) => {
      const out = await c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
      const html = String(out.body);
      const text = stripHtml(html).replace(/&#39;/g, "'").replace(/&amp;/g, "&");
      return { status: out.status, html, text };
    };
    const nowPage = await fetchPage("/");
    const overview = await fetchPage("/overview");
    const runs = await fetchPage("/runs");
    // Settings opens as an index now; what the scan did not read stands on its Watching page.
    const settings = await fetchPage("/settings?tab=watching");
    const runId = /href="\/runs\/([0-9A-Z]{26})"/.exec(runs.html)?.[1];
    expect(runId).toBeDefined();
    const runPage = await fetchPage(`/runs/${runId}`);

    const sharedGaps = [
      "The organization's list of accounts, so Warden does not know whether other accounts exist.",
      "Some groups of cluster objects.",
      /\d+ checks of \d+ rules \(V-017[^)]*V-050\), because a read they need is off or was not made\./,
    ];
    for (const [name, page] of [
      ["/", nowPage],
      ["/overview", overview],
      ["/runs", runs],
      ["run", runPage],
      ["/settings", settings],
    ] as const) {
      expect(page.status, name).toBe(200);
      expect(page.text, name).not.toContain("Every planned read finished");
      expect(page.text, name).not.toContain("Every read completed");
      if (name !== "/") {
        for (const gap of sharedGaps) {
          if (typeof gap === "string") expect(page.text, `${name}: ${gap}`).toContain(gap);
          else expect(page.text, name).toMatch(gap);
        }
      }
    }
    const notRun = (t: string) => /(\d+) checks of (\d+) rules/.exec(t)?.slice(1).join("/");
    expect(notRun(overview.text)).toBeTruthy();
    expect(notRun(runs.text)).toBe(notRun(overview.text));
    expect(notRun(runPage.text)).toBe(notRun(overview.text));
    expect(notRun(settings.text)).toBe(notRun(overview.text));
    // Home counts no reads. It only never says that all is well.
    expect(nowPage.text).not.toMatch(/No problems found|Everything it should read was read/);
    expect(overview.text).toContain("No full scan has read everything yet.");
  });

  it("counts the recording's same four accounts on Settings, Overview, and Runs without claiming an account read failed", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const fetchPage = async (url: string) => {
      const out = await c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
      const html = String(out.body);
      return { status: out.status, html, text: stripHtml(html) };
    };
    // Settings opens as an index now; the reads stand on its Watching page.
    const settings = await fetchPage("/settings?tab=watching");
    const nowPage = await fetchPage("/");
    const overview = await fetchPage("/overview");
    const runs = await fetchPage("/runs");

    const read = "of its reads in 4 accounts, 17 regions and 3 clusters";
    expect(nowPage.text).not.toMatch(/of its reads|\d+ of \d+ reads/);
    for (const [name, page] of [
      ["/settings", settings],
      ["/overview", overview],
      ["/runs", runs],
    ] as const) {
      expect(page.status, name).toBe(200);
      expect(page.text, name).toContain(read);
    }
    for (const account of DEMO_ESTATE_ACCOUNTS) {
      expect(settings.text, account.id).toContain(`${account.alias} ${account.id}`);
    }
    expect(settings.text).not.toMatch(/Not seen by the last full scan|read did not complete/);
  });

  it("models a failed hourly change-check read as failed (never absent) and carries the gap sentence across every surface, status line, and mail", async () => {
    const { full } = buildBigBoardWithChangeCheck();
    const now = new Date(Date.parse(full.run.finished) + 35 * 60_000);
    const deniedErr = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    const hourlyFailedRead = readFailed<HourlyRead>("store.hourly", deniedErr, now);
    const gapSentence =
      "Change check history read failed. The console role lacks permission. Ask an administrator to check its read permissions.";

    const facts = buildConsoleFacts(
      {
        board: readOk("store.dashboard", full, now),
        hourly: hourlyFailedRead,
      },
      now,
    );
    expect(facts.hourlyFailed).toBe(true);
    expect(facts.readFailures).toEqual([
      expect.objectContaining({
        source: "store.hourly",
        label: "Change check history",
        cause: "denied",
        sentence: gapSentence,
      }),
    ]);

    // Mail: scanReportDraft with a failed hourly read never presents full-scan counts as current and carries the gap sentence.
    const mail = scanReportDraft({
      profile: "log",
      state: "COMPLETE",
      finished: now.toISOString(),
      fullBoard: full,
      hourly: hourlyFailedRead,
      runDelta: { new: 0, changed: 0, resolved: 0, reopened: 0 },
      reasons: ["incomplete"],
    });
    expect(mail.subject).not.toContain("critical open");
    expect(mail.lines.join(" ")).toContain(gapSentence);
    expect(mail.lines.join(" ")).toContain("not current");

    // Console routes & status line when store.hourly throws AccessDenied.
    const h = await consoleHarness();
    h.clock.now = now;
    h.deps.store.dashboard = () => Promise.resolve(full);
    h.deps.store.hourly = () => Promise.reject(deniedErr);

    const [ovRes, findRes, rulesRes, nowRes, runsRes, statusRes] = await Promise.all([
      h.get(ALICE, "/overview"),
      h.get(ALICE, "/findings"),
      h.get(ALICE, "/rules"),
      h.get(ALICE, "/"),
      h.get(ALICE, "/runs"),
      h.get(ALICE, "/api/status"),
    ]);
    for (const [name, res] of [
      ["/overview", ovRes],
      ["/findings", findRes],
      ["/rules", rulesRes],
      ["/", nowRes],
      ["/runs", runsRes],
    ] as const) {
      expect(res.status, name).toBe(200);
      expect(stripHtml(res.body), name).toContain(gapSentence);
      // Rail must not present full-scan findings count badge as current.
      expect(res.body, `${name} rail badge`).not.toMatch(/href="\/findings"[^>]*>Findings\s*<span class="count">/);
      expect(res.body, `${name} status bar`).toContain('data-live="hourly_failure"');
    }
    expect(stripHtml(ovRes.body)).toContain("Last full scan:");
    expect(stripHtml(findRes.body)).not.toContain("· 0 new");
    expect(stripHtml(findRes.body)).toContain("open at last full scan");

    expect(statusRes.status).toBe(200);
    const statusJson = JSON.parse(statusRes.body) as { view: { hourly_failure?: string } };
    expect(statusJson.view.hourly_failure).toBe(gapSentence);
  });

  it("leaves omitted optional reads null in buildConsoleFacts instead of fabricating zero or not_loaded defaults (L6)", () => {
    const facts = buildConsoleFacts({ board: readOk("store.dashboard", dashboardInput(), NOW) }, NOW);
    expect(facts.needsYou).toBeNull();
    expect(facts.nextFullScan).toBeNull();
    expect(facts.advisory).toBeNull();
    expect(facts.laneRestarts).toBeNull();
    expect(facts.regionalReceipts).toBeNull();
  });
});
