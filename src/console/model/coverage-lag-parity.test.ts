import { describe, expect, it } from "vitest";
import { LOCAL_SCENARIOS, localConsole } from "../../../tools/console-local.js";
import { cycleId, isoSeconds, serialiseReceipt } from "../../lane/receipt.js";
import { dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { bigBoardInput } from "../__fixtures__/big-board.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness } from "../__fixtures__/signing.js";
import { gapWordsHtml, renderFindings } from "../pages/findings.js";
import { linkSourceOf } from "../pages/findings-links.js";
import { renderOverview } from "../pages/overview.js";
import { postureSection } from "../pages/posture.js";
import { handleConsoleRequest } from "../server.js";
import { screenText } from "../words/plain.js";
import { projectLive } from "./live.js";
import { liveAudit } from "./live-audit.js";
import { estateBoard } from "./own-health.js";
import { buildConsoleFacts, coverageFactOf, liveLagFactOf, readFailed, readOk } from "./read-model.js";
import type { HourlyRead } from "./scan-counts.js";

const stripHtml = (html: string): string =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();

function makePlannedReceipts(total: number, incompleteCollector: string, region: string) {
  const out: DashboardInput["coverage"]["receipts"] = [];
  for (let i = 0; i < total - 1; i++) {
    out.push({
      collector: `svc-${i % 25}`,
      account: "111122223333",
      region: `us-east-${(i % 2) + 1}`,
      status: "OK",
    });
  }
  out.push({
    collector: incompleteCollector,
    account: "111122223333",
    region,
    status: "PARTIAL",
    reason: "ThrottlingException",
  });
  return out;
}

function makeLaneReceipt(ended: string, oldestAgeS: number, newestEventTime: string): string {
  const startMs = Date.parse(ended) - 45_000;
  return serialiseReceipt({
    cycle_id: cycleId(startMs, "0000cafe"),
    started: isoSeconds(startMs),
    ended: isoSeconds(Date.parse(ended)),
    received: 120,
    persisted: 120,
    deleted: 120,
    rejected: 0,
    oldest_age_s: oldestAgeS,
    newest_event_time: isoSeconds(Date.parse(newestEventTime)),
    per_scope: [],
    hits_by_rule: {},
    cases_seeded: 0,
    plans_requested: 0,
    budget_stops: 0,
  });
}

function buildEstateFixture() {
  const base = bigBoardInput();
  const fullStarted = "2026-12-05T15:23:00.000Z";
  const fullFinished = "2026-12-05T15:50:00.000Z";
  const changeAt = "2026-12-05T18:33:00.000Z";
  const cycleEnded = "2026-12-05T18:47:33Z";
  const forwardedAt = "2026-12-05T18:34:00Z";
  const processedAt = "2026-12-05T18:20:00Z";
  const now = new Date("2026-12-05T18:50:00.000Z");

  const sampleCrit = base.findings.find((f) => f.severity === "critical" && f.state === "NEW");
  const sampleHigh = base.findings.find((f) => f.severity === "high" && f.state === "OPEN");
  if (sampleCrit === undefined || sampleHigh === undefined) {
    throw new Error("fixture missing seed findings");
  }

  const fullBoard = sweepDashboardInput(
    DashboardInput.parse({
      ...base,
      run: { ...base.run, started: fullStarted, finished: fullFinished, state: "PARTIAL" },
      coverage: {
        ...base.coverage,
        accounts: [1, 1],
        regions: [16, 17],
        collectors: [30, 31],
        receipts: makePlannedReceipts(415, "cloudtrail-events", "us-west-2"),
      },
    }),
  );

  const changeNewCritical = {
    ...sampleCrit,
    fid: dashFid(951),
    rule_id: "V-003",
    title: "Admin role created after full scan",
    severity: "critical" as const,
    state: "NEW" as const,
    first_seen: changeAt,
    last_seen: changeAt,
    evidence: ["t/5b0c1d2e-3f40-4a51-8b62-000000000951"],
  };

  const raisedTarget = fullBoard.findings.find((f) => f.severity === "high" && f.state === "OPEN");
  if (raisedTarget === undefined) throw new Error("missing high finding to raise");
  const changeRaisedCritical = {
    ...raisedTarget,
    severity: "critical" as const,
    state: "CHANGED" as const,
    last_seen: changeAt,
    last_burst_at: changeAt,
    evidence: ["t/5b0c1d2e-3f40-4a51-8b62-000000000952"],
  };

  const changeBoard = sweepDashboardInput(
    DashboardInput.parse({
      ...fullBoard,
      run: {
        ...fullBoard.run,
        run_id: "01M7SYJETSASMSJVKWVV4YX988",
        started: changeAt,
        finished: "2026-12-05T18:34:00.000Z",
        state: "DEGRADED",
      },
      findings: [changeNewCritical, changeRaisedCritical],
    }),
  );

  const hourly: HourlyRead = {
    started: changeAt,
    state: "DEGRADED",
    board: changeBoard,
  };

  const laneHealth = {
    now_ms: now.getTime(),
    receipts: [makeLaneReceipt(cycleEnded, 3548, forwardedAt)],
    latency: [],
  };

  return {
    fullBoard,
    changeBoard,
    hourly,
    laneHealth,
    now,
    changeNewCritical,
    changeRaisedCritical,
    changeAt,
    cycleEnded,
    forwardedAt,
    processedAt,
  };
}

describe("cross-surface parity for open counts, coverage denominator, live lag, and change-check findings", () => {
  it("keeps Overview, Findings (three views), Risks, and /live.json aligned on counts, 414 of 415 reads, 59 min lag, and inline change-check rows", async () => {
    const fx = buildEstateFixture();
    const sc = new DemoScenario("quiet", { wall: () => fx.now.getTime() });
    const rawSnap = await sc.snapshot();
    const snap = {
      ...rawSnap,
      at: fx.now.toISOString(),
      now: { ...rawSnap.now, last_event_at: fx.processedAt },
    };

    const facts = buildConsoleFacts(
      {
        board: readOk("store.dashboard", fx.fullBoard, fx.now),
        hourly: readOk("store.hourly", fx.hourly, fx.now),
        live: readOk("live.snapshot", snap, fx.now),
        laneHealth: readOk("laneHealth", fx.laneHealth, fx.now),
      },
      fx.now,
    );

    // Canonical read-model facts
    expect(facts.coverage).not.toBeNull();
    expect(facts.coverage?.made).toBe(414);
    expect(facts.coverage?.tried).toBe(415);
    expect(facts.coverage?.denominatorText).toBe("414 of 415 reads");
    expect(facts.liveLag.kind).toBe("ok");
    expect(facts.liveLag.lagMinutes).toBe(59);
    expect(facts.liveLag.asOfClock).toBe("18:47 UTC");
    expect(facts.liveLag.statusText).toContain("Live alerts: 59 min late (as of 18:47 UTC");
    expect(facts.liveLag.statusText).not.toMatch(/3,?548\s*s/);
    expect(facts.liveLag.newestEventClock).toBe("split");
    expect(facts.liveLag.newestEventText).toContain("18:34 UTC");
    expect(facts.liveLag.newestEventText).toContain("18:20 UTC");

    // 1. Overview
    const overview = renderOverview({
      board: fx.fullBoard,
      hourly: fx.hourly,
      liveLag: facts.liveLag,
      manifest: null,
      now: fx.now,
    });
    const ovText = stripHtml(overview.body);
    expect(ovText).toContain(`${facts.openFindings} findings are open: ${facts.openBySeverity.critical} critical`);
    expect(ovText).toContain("414 of 415 reads");
    expect(overview.body).toContain('data-coverage-reads="414/415"');
    expect(ovText).toContain("Live alerts: 59 min late (as of 18:47 UTC");
    expect(ovText).not.toMatch(/3,?548\s*s/);
    // Zero colon-broken paragraphs on Overview
    expect(overview.body).not.toMatch(/<p[^>]*>[^<]*:<\/p>\s*<p\b/);

    // 2. Findings — all three views (Grouped, By rule, Show every row)
    const linkSrc = linkSourceOf(snap);
    const views = [
      [
        "Grouped",
        renderFindings(
          estateBoard(fx.fullBoard),
          new URLSearchParams(),
          linkSrc,
          fx.hourly,
          fx.now.getTime(),
          undefined,
          false,
          undefined,
          undefined,
          facts.liveLag,
        ),
      ],
      [
        "By rule",
        renderFindings(
          estateBoard(fx.fullBoard),
          new URLSearchParams("view=rule"),
          linkSrc,
          fx.hourly,
          fx.now.getTime(),
          undefined,
          false,
          undefined,
          undefined,
          facts.liveLag,
        ),
      ],
      [
        "Show every row",
        renderFindings(
          estateBoard(fx.fullBoard),
          new URLSearchParams("view=all"),
          linkSrc,
          fx.hourly,
          fx.now.getTime(),
          undefined,
          false,
          undefined,
          undefined,
          facts.liveLag,
        ),
      ],
    ] as const;

    for (const [viewName, page] of views) {
      const txt = stripHtml(page.body);
      expect(txt, viewName).toContain(`${facts.openFindings} open · ${facts.openBySeverity.critical} critical`);
      // Findings counts no reads. It names the place that the same scan did not check whole, and links to Coverage.
      expect(txt, viewName).not.toContain("414 of 415 reads");
      if (facts.coverage === null) throw new Error("missing coverage");
      const unchecked = stripHtml(gapWordsHtml(facts.coverage, "list"));
      expect(unchecked).toContain("Not fully checked on this scan: ");
      expect(txt, viewName).toContain(unchecked);
      expect(page.body, viewName).toContain('data-coverage-reads="414/415"');
      // Full coverage paragraph is never pasted on Findings
      expect(txt, viewName).not.toContain("One read is one data source in one place");
      expect(page.body, viewName).not.toMatch(/<p[^>]*>[^<]*:<\/p>\s*<p\b/);
      // Same lag in minutes, never seconds
      expect(txt, viewName).toContain("Live alerts: 59 min late (as of 18:47 UTC");
      expect(txt, viewName).not.toMatch(/3,?548\s*s/);
      // Change-check Critical appears in the first 10 rendered rows with its source and time (18:33 UTC)
      const rowMatches = [...page.body.matchAll(/<a href="(\/f\/[^"]+)" class="row\b[^>]*>[\s\S]*?<\/a>/g)];
      const firstTenHrefs = rowMatches.slice(0, 10).map((m) => m[1]);
      expect(firstTenHrefs, `${viewName} first 10 rows`).toContain(`/${fx.changeNewCritical.fid}`);
      expect(firstTenHrefs, `${viewName} raised row in first 10`).toContain(`/${fx.changeRaisedCritical.fid}`);
      const newRowHtml = rowMatches.find((m) => m[1] === `/${fx.changeNewCritical.fid}`)?.[0] ?? "";
      expect(stripHtml(newRowHtml), `${viewName} new row time`).toContain("Change check · 18:33 UTC");
      const raisedRowHtml = rowMatches.find((m) => m[1] === `/${fx.changeRaisedCritical.fid}`)?.[0] ?? "";
      expect(stripHtml(raisedRowHtml), `${viewName} raised row time`).toContain(
        "Raised from High to Critical at 18:33 UTC",
      );
      // Change-check section sits above the full-scan grid
      expect(page.body.indexOf("data-hourly-found"), viewName).toBeLessThan(page.body.indexOf('aria-label="Findings"'));
    }

    // 3. Risks (postureSection)
    const risksHtml = postureSection(snap, undefined, facts);
    const risksText = stripHtml(risksHtml);
    expect(risksText).toContain(`${facts.openFindings} open · ${facts.openBySeverity.critical} critical`);
    // Risks names the same place, and counts no reads either.
    expect(risksText).not.toContain("414 of 415 reads");
    if (facts.coverage === null) throw new Error("missing coverage");
    expect(risksText).toContain(stripHtml(gapWordsHtml(facts.coverage, "page")));
    expect(risksHtml).toContain('data-coverage-reads="414/415"');
    expect(risksText).toContain("Live alerts: 59 min late (as of 18:47 UTC");
    expect(risksText).not.toMatch(/3,?548\s*s/);
    expect(risksText).toContain("Last event forwarded 18:34 UTC · last event processed 18:20 UTC");

    // 4. /live.json via live route handler & projectLive
    const h = await consoleHarness();
    h.clock.now = new Date(fx.now);
    h.deps.store.dashboard = () => Promise.resolve(fx.fullBoard);
    const firstRun = fx.fullBoard.history.runs[0];
    if (firstRun === undefined) throw new Error("missing history run");
    h.deps.store.hourly = () =>
      Promise.resolve({
        history: {
          schema_version: 1,
          runs: [{ ...firstRun, run_id: fx.changeBoard.run.run_id, started: fx.changeAt, state: "DEGRADED" }],
        },
        board: fx.changeBoard,
      });
    h.deps.laneHealth = () => Promise.resolve(fx.laneHealth);
    h.deps.live = {
      version: () => Promise.resolve("v-parity-1"),
      snapshot: () => Promise.resolve(snap),
    };
    const liveRes = await h.get(ALICE, "/live.json");
    expect(liveRes.status).toBe(200);
    const liveJson = JSON.parse(liveRes.body) as {
      open_findings: { total: number; by_severity: Record<string, number> };
      coverage: { made: number; tried: number; denominator: string };
      live_lag: {
        kind: string;
        lag_minutes: number;
        as_of: string;
        status: string;
        newest_event_clock: string;
        newest_event_text: string;
      };
      hourly_failure: null;
    };
    expect(liveJson.open_findings.total).toBe(facts.openFindings);
    expect(liveJson.open_findings.by_severity.critical).toBe(facts.openBySeverity.critical);
    expect(liveJson.coverage).toMatchObject({ made: 414, tried: 415, denominator: "414 of 415 reads" });
    expect(liveJson.live_lag.kind).toBe("ok");
    expect(liveJson.live_lag.lag_minutes).toBe(59);
    expect(liveJson.live_lag.as_of).toBe(fx.cycleEnded);
    expect(liveJson.live_lag.status).toContain("Live alerts: 59 min late (as of 18:47 UTC");
    expect(liveJson.live_lag.newest_event_clock).toBe("split");
    expect(liveJson.live_lag.newest_event_text).toContain("18:34 UTC");
    expect(liveJson.live_lag.newest_event_text).toContain("18:20 UTC");
    expect(liveJson.hourly_failure).toBeNull();
  });

  it("shows a failed change-check read and failed lane read as failed (source, time, cause), never as absence", async () => {
    const fx = buildEstateFixture();
    const sc = new DemoScenario("quiet", { wall: () => fx.now.getTime() });
    const rawSnap = await sc.snapshot();
    const snap = { ...rawSnap, at: fx.now.toISOString(), now: { ...rawSnap.now, last_event_at: fx.processedAt } };

    const failures = [
      ["denied", Object.assign(new Error("AccessDenied"), { name: "AccessDenied" })],
      ["timed out", Object.assign(new Error("timed out"), { name: "TimeoutError" })],
      ["unavailable", new Error("network unavailable")],
    ] as const;

    for (const [expectedCause, err] of failures) {
      const facts = buildConsoleFacts(
        {
          board: readOk("store.dashboard", fx.fullBoard, fx.now),
          hourly: readFailed<HourlyRead>("store.hourly", err, fx.now),
          live: readOk("live.snapshot", snap, fx.now),
          laneHealth: readFailed("laneHealth", err, fx.now),
        },
        fx.now,
      );

      expect(facts.hourlyFailed, expectedCause).toBe(true);
      expect(facts.hourlyFailure?.cause, expectedCause).toBe(expectedCause);
      expect(facts.hourlyFailure?.label, expectedCause).toBe("Change check history");
      expect(facts.liveLag.kind, expectedCause).toBe("failed");
      expect(facts.liveLag.failure?.cause, expectedCause).toBe(expectedCause);
      expect(facts.liveLag.statusText, expectedCause).not.toContain("current");

      // Overview shows failed change-check read and failed lag read, never claiming current
      const ov = renderOverview({
        board: fx.fullBoard,
        hourly: null,
        hourlyFailure: facts.hourlyFailure ?? undefined,
        liveLag: facts.liveLag,
        manifest: null,
        now: fx.now,
      });
      expect(ov.body, expectedCause).toContain("data-hourly-failed");
      expect(stripHtml(ov.body), expectedCause).toContain("Change check history");
      expect(stripHtml(ov.body), expectedCause).toContain(expectedCause);
      expect(stripHtml(ov.body), expectedCause).toContain("18:50 UTC");
      expect(ov.body, expectedCause).toContain('data-live-lag="failed"');

      // Findings shows failed change-check read across all three views and never says "0 new"
      for (const q of ["", "view=rule", "view=all"]) {
        const fPage = renderFindings(
          estateBoard(fx.fullBoard),
          new URLSearchParams(q),
          null,
          null,
          fx.now.getTime(),
          undefined,
          false,
          undefined,
          facts.hourlyFailure ?? undefined,
          facts.liveLag,
        );
        expect(fPage.body, `${expectedCause} ${q}`).toContain("data-hourly-failed");
        expect(stripHtml(fPage.body), `${expectedCause} ${q}`).toContain("Change check history");
        expect(stripHtml(fPage.body), `${expectedCause} ${q}`).toContain(expectedCause);
        expect(stripHtml(fPage.body), `${expectedCause} ${q}`).toContain("18:50 UTC");
        expect(stripHtml(fPage.body), `${expectedCause} ${q}`).not.toContain("· 0 new");
        expect(stripHtml(fPage.body), `${expectedCause} ${q}`).not.toContain("It found nothing new");
      }

      // Risks shows failed change-check read and failed lag
      const risks = postureSection(snap, undefined, facts);
      expect(risks, expectedCause).toContain("data-hourly-failed");
      expect(stripHtml(risks), expectedCause).toContain("Change check history");
      expect(risks, expectedCause).toContain('data-live-lag="failed"');

      // /live.json exposes hourly_failure and live_lag.kind === "failed"
      const liveOut = projectLive(snap, fx.now.getTime(), false, null, [], facts);
      expect("hourly_failure" in liveOut && liveOut.hourly_failure).toMatchObject({
        source: "store.hourly",
        label: "Change check history",
        cause: expectedCause,
        read_at: fx.now.toISOString(),
      });
      expect("live_lag" in liveOut && liveOut.live_lag?.kind).toBe("failed");
    }

    // Live route also exposes hourly_failure when store.hourly rejects
    const h = await consoleHarness();
    h.clock.now = new Date(fx.now);
    h.deps.store.dashboard = () => Promise.resolve(fx.fullBoard);
    h.deps.store.hourly = () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
    h.deps.laneHealth = () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
    h.deps.live = { version: () => Promise.resolve("v-fail-1"), snapshot: () => Promise.resolve(snap) };
    const res = await h.get(ALICE, "/live.json");
    expect(res.status).toBe(200);
    const json = JSON.parse(res.body) as {
      hourly_failure: { source: string; cause: string } | null;
      live_lag: { kind: string };
    };
    expect(json.hourly_failure).toMatchObject({ source: "store.hourly", cause: "denied" });
    expect(json.live_lag.kind).toBe("failed");

    // Failed board read yields coverage: null, never "Read in full"
    const failedBoardFacts = buildConsoleFacts(
      {
        board: readFailed("store.dashboard", new Error("down"), fx.now),
        laneHealth: readOk("laneHealth", fx.laneHealth, fx.now),
      },
      fx.now,
    );
    expect(failedBoardFacts.boardFailed).toBe(true);
    expect(failedBoardFacts.coverage).toBeNull();
    expect(coverageFactOf(fx.fullBoard).denominatorText).toBe("414 of 415 reads");
    expect(liveLagFactOf(readOk("laneHealth", fx.laneHealth, fx.now), undefined, fx.now).lagMinutes).toBe(59);
  });

  it("threads the one lag fact and Risks denominator through the real HTTP routes and never answers 304 over changed facts", async () => {
    const fx = buildEstateFixture();
    const sc = new DemoScenario("quiet", { wall: () => fx.now.getTime() });
    const rawSnap = await sc.snapshot();
    const snap = { ...rawSnap, at: fx.now.toISOString(), now: { ...rawSnap.now, last_event_at: fx.processedAt } };
    const h = await consoleHarness();
    h.clock.now = new Date(fx.now);
    let board = fx.fullBoard;
    let hourlyReject = false;
    h.deps.store.dashboard = () => Promise.resolve(board);
    const firstRun = fx.fullBoard.history.runs[0];
    if (firstRun === undefined) throw new Error("missing history run");
    h.deps.store.hourly = () =>
      hourlyReject
        ? Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }))
        : Promise.resolve({
            history: {
              schema_version: 1,
              runs: [{ ...firstRun, run_id: fx.changeBoard.run.run_id, started: fx.changeAt, state: "DEGRADED" }],
            },
            board: fx.changeBoard,
          });
    h.deps.laneHealth = () => Promise.resolve(fx.laneHealth);
    h.deps.live = { version: () => Promise.resolve(snap.version), snapshot: () => Promise.resolve(snap) };

    const firstLive = await h.get(ALICE, "/live.json");
    const liveData = JSON.parse(firstLive.body) as {
      live_lag: { status: string };
      coverage: { made: number; tried: number };
      open_findings: { total: number };
    };
    expect(liveData.live_lag.status).toContain("Live alerts: 59 min late (as of 18:47 UTC");
    for (const path of ["/overview", "/findings", "/posture"]) {
      const r = await h.get(ALICE, path);
      expect(stripHtml(r.body), path).toContain("Live alerts: 59 min late (as of 18:47 UTC");
    }
    const risks = (await h.get(ALICE, "/posture")).body;
    expect(risks).toContain(`data-coverage-reads="${liveData.coverage.made}/${liveData.coverage.tried}"`);

    // Unchanged state still answers 304 Not Modified.
    const etag1 = firstLive.headers.etag as string;
    const unchanged = await handleConsoleRequest(
      {
        method: "GET",
        url: "/live.json",
        headers: { ...browserHeaders(h.deps.identity, ALICE, "GET", "/live.json"), "if-none-match": etag1 },
        body: "",
      },
      h.deps,
    );
    expect(unchanged.status).toBe(304);

    // Changed open-findings count invalidates ETag (never 304).
    const gone = fx.fullBoard.findings.find((f) => f.state === "OPEN" || f.state === "NEW");
    board = sweepDashboardInput(
      DashboardInput.parse({
        ...fx.fullBoard,
        findings: fx.fullBoard.findings.filter((f) => f.fid !== gone?.fid),
      }),
    );
    const afterCount = await handleConsoleRequest(
      {
        method: "GET",
        url: "/live.json",
        headers: { ...browserHeaders(h.deps.identity, ALICE, "GET", "/live.json"), "if-none-match": etag1 },
        body: "",
      },
      h.deps,
    );
    expect(afterCount.status).toBe(200);
    const afterTotal = (JSON.parse(afterCount.body) as { open_findings: { total: number } }).open_findings.total;
    expect(afterTotal).not.toBe(liveData.open_findings.total);

    // Change-check failure also invalidates ETag (never 304).
    const etag2 = afterCount.headers.etag as string;
    hourlyReject = true;
    const afterFail = await handleConsoleRequest(
      {
        method: "GET",
        url: "/live.json",
        headers: { ...browserHeaders(h.deps.identity, ALICE, "GET", "/live.json"), "if-none-match": etag2 },
        body: "",
      },
      h.deps,
    );
    expect(afterFail.status).toBe(200);
    expect((JSON.parse(afterFail.body) as { hourly_failure: { cause: string } | null }).hourly_failure?.cause).toBe(
      "denied",
    );

    // Same full-scan ID, same open total, same severity totals, while projected Defend or lane alarm changes -> 200 (never 304).
    hourlyReject = false;
    let stalled = false;
    h.deps.installAlarms = () =>
      Promise.resolve({
        alarms: [
          {
            name: "wardensec-lane-stalled",
            state: stalled ? ("ALARM" as const) : ("OK" as const),
            pages: true,
            since: fx.now.toISOString(),
            condition: "lane stalled",
          },
        ],
        at: fx.now.toISOString(),
      });
    const beforeStall = await h.get(ALICE, "/live.json");
    expect(beforeStall.status).toBe(200);
    const etagBeforeStall = beforeStall.headers.etag as string;
    stalled = true;
    const afterStall = await handleConsoleRequest(
      {
        method: "GET",
        url: "/live.json",
        headers: { ...browserHeaders(h.deps.identity, ALICE, "GET", "/live.json"), "if-none-match": etagBeforeStall },
        body: "",
      },
      h.deps,
    );
    expect(afterStall.status).toBe(200);
    expect((JSON.parse(afterStall.body) as { lane?: { state: string } }).lane?.state).toBe("stalled");

    // Same full-scan ID, same open total, same severity totals, while earlier change board changes since_fresh -> 200 (never 304).
    stalled = false;
    let includeEarlierFresh = false;
    const extraFinding = fx.changeBoard.findings[0];
    if (extraFinding === undefined) throw new Error("missing change finding");
    const openOnFull = fx.fullBoard.findings.find((f) => f.state === "OPEN" || f.state === "NEW");
    if (openOnFull === undefined) throw new Error("missing full finding");
    // Swap one full-board finding out and replace with an identical-severity finding in earlierChangeBoards to keep open total & severity totals identical while changing since_fresh.
    const sameSevBoard = sweepDashboardInput(
      DashboardInput.parse({
        ...fx.fullBoard,
        findings: fx.fullBoard.findings.filter((f) => f.fid !== openOnFull.fid),
      }),
    );
    const earlierChangeBoard = sweepDashboardInput(
      DashboardInput.parse({
        ...fx.changeBoard,
        findings: [{ ...openOnFull, fid: dashFid(999), state: "NEW" }],
      }),
    );
    const noChangeBoard = sweepDashboardInput(
      DashboardInput.parse({
        ...fx.changeBoard,
        findings: [],
      }),
    );
    board = fx.fullBoard;
    h.deps.store.hourly = () =>
      Promise.resolve({
        history: {
          schema_version: 1,
          runs: [{ ...firstRun, run_id: fx.changeBoard.run.run_id, started: fx.changeAt, state: "COMPLETE" }],
        },
        board: noChangeBoard,
      });
    h.deps.store.earlierChangeBoards = () =>
      Promise.resolve({ boards: includeEarlierFresh ? [earlierChangeBoard] : [], incomplete: false });
    const baseOpen = await h.get(ALICE, "/live.json");
    const baseOpenJson = JSON.parse(baseOpen.body) as {
      open_findings: { total: number; by_severity: Record<string, number>; since_fresh: number };
    };
    // Now drop one finding from full board and surface the same-severity NEW finding via earlierChangeBoards:
    // full-scan ID, open total, and by_severity are ALL identical, while since_fresh increases from 0 to 1.
    board = sameSevBoard;
    includeEarlierFresh = true;
    const afterSinceFresh = await handleConsoleRequest(
      {
        method: "GET",
        url: "/live.json",
        headers: {
          ...browserHeaders(h.deps.identity, ALICE, "GET", "/live.json"),
          "if-none-match": baseOpen.headers.etag as string,
        },
        body: "",
      },
      h.deps,
    );
    expect(afterSinceFresh.status).toBe(200);
    const nextOpenJson = JSON.parse(afterSinceFresh.body) as {
      open_findings: { total: number; by_severity: Record<string, number>; since_fresh: number };
    };
    expect(nextOpenJson.open_findings.total).toBe(baseOpenJson.open_findings.total);
    expect(nextOpenJson.open_findings.by_severity).toEqual(baseOpenJson.open_findings.by_severity);
    expect(nextOpenJson.open_findings.since_fresh).toBe(baseOpenJson.open_findings.since_fresh + 1);
  });

  it("never claims Live alerts: current when snapshot is not_watching, lane is stalled, receipt has faults, or cycle is stale", () => {
    const now = new Date("2026-10-08T18:50:00.000Z");
    const freshReceipt = makeLaneReceipt("2026-10-08T18:49:00.000Z", 15, "2026-10-08T18:48:45.000Z");
    const freshLane = readOk("laneReceipts", { now_ms: now.getTime(), receipts: [freshReceipt], latency: [] }, now);
    const freshLive = readOk(
      "live.snapshot",
      {
        v: 1,
        version: "v1",
        at: now.toISOString(),
        now: { state: "watching", last_event_at: "2026-10-08T18:48:45.000Z" },
      } as never,
      now,
    );
    // Healthy baseline IS current.
    expect(liveLagFactOf(freshLane, freshLive, now, false).statusText).toContain("current");

    // 1. Fresh snapshot marked not_watching -> NEVER current.
    const notWatchingLive = readOk(
      "live.snapshot",
      {
        v: 1,
        version: "v1",
        at: now.toISOString(),
        now: { state: "not_watching", last_event_at: "2026-10-08T18:48:45.000Z" },
      } as never,
      now,
    );
    const lagNotWatching = liveLagFactOf(freshLane, notWatchingLive, now, false);
    expect(lagNotWatching.kind).toBe("absent");
    expect(lagNotWatching.statusText).not.toContain("current");

    // 2. wardensec-lane-stalled alarm firing -> NEVER current in liveLagFactOf OR ready in liveAudit (header).
    const lagStalled = liveLagFactOf(freshLane, freshLive, now, true);
    expect(lagStalled.kind).toBe("absent");
    expect(lagStalled.statusText).not.toContain("current");
    expect(
      liveAudit({ now_ms: now.getTime(), receipts: [freshReceipt], latency: [] }, now.getTime(), null, null, null, true)
        .ready,
    ).toBe(false);

    // 3. Receive/persist fault on recent receipt -> NEVER current in liveLagFactOf OR ready in liveAudit.
    const faultStartMs = Date.parse("2026-10-08T18:49:00.000Z") - 45_000;
    const faultReceipt = serialiseReceipt({
      cycle_id: cycleId(faultStartMs, "0000fa17"),
      started: isoSeconds(faultStartMs),
      ended: isoSeconds(Date.parse("2026-10-08T18:49:00.000Z")),
      received: 120,
      persisted: 119,
      deleted: 119,
      rejected: 0,
      oldest_age_s: 15,
      newest_event_time: isoSeconds(Date.parse("2026-10-08T18:48:45.000Z")),
      per_scope: [],
      hits_by_rule: {},
      cases_seeded: 0,
      plans_requested: 0,
      budget_stops: 0,
      faults: { receive: 1, persist: 0, delete: 0, fetch: 0 },
    });
    const faultLane = readOk("laneReceipts", { now_ms: now.getTime(), receipts: [faultReceipt], latency: [] }, now);
    const lagFault = liveLagFactOf(faultLane, freshLive, now, false);
    expect(lagFault.kind).toBe("absent");
    expect(lagFault.statusText).not.toContain("current");
    expect(liveAudit({ now_ms: now.getTime(), receipts: [faultReceipt], latency: [] }, now.getTime()).ready).toBe(
      false,
    );

    // 4. Stale receipt (> 5 min old, outside LIVE_AUDIT_FRESH_MS) -> NEVER current.
    const oldReceipt = makeLaneReceipt("2026-10-08T18:40:00.000Z", 15, "2026-10-08T18:39:45.000Z");
    const oldLane = readOk("laneReceipts", { now_ms: now.getTime(), receipts: [oldReceipt], latency: [] }, now);
    const lagOld = liveLagFactOf(oldLane, freshLive, now, false);
    expect(lagOld.kind).toBe("absent");
    expect(lagOld.statusText).not.toContain("current");
    expect(liveAudit({ now_ms: now.getTime(), receipts: [oldReceipt], latency: [] }, now.getTime()).ready).toBe(false);
  });

  it("keeps every page and /live.json aligned on stalled alarm, not_watching snapshot, and 7 min queue wait", async () => {
    const fx = buildEstateFixture();
    const now = fx.now;
    const sc = new DemoScenario("quiet", { wall: () => now.getTime() });
    const baseSnap = await sc.snapshot();
    const freshSnap = {
      ...baseSnap,
      at: now.toISOString(),
      now: { ...baseSnap.now, state: "watching" as const, last_event_at: isoSeconds(now.getTime() - 75_000) },
    };
    const freshReceipt = makeLaneReceipt(isoSeconds(now.getTime() - 60_000), 15, isoSeconds(now.getTime() - 75_000));
    const sevenMinReceipt = makeLaneReceipt(
      isoSeconds(now.getTime() - 60_000),
      7 * 60,
      isoSeconds(now.getTime() - 8 * 60_000),
    );

    const checkCase = async (opts: {
      readonly name: string;
      readonly stalled: boolean;
      readonly notWatching: boolean;
      readonly receipt: string;
      readonly expectFoot: string;
      readonly expectLagNotCurrent: boolean;
      readonly expectLaneState: string;
    }) => {
      const h = await consoleHarness();
      h.clock.now = new Date(now);
      h.deps.store.dashboard = () => Promise.resolve(fx.fullBoard);
      const snap = opts.notWatching
        ? { ...freshSnap, now: { ...freshSnap.now, state: "not_watching" as const } }
        : freshSnap;
      h.deps.live = { version: () => Promise.resolve(snap.version), snapshot: () => Promise.resolve(snap) };
      h.deps.laneHealth = () => Promise.resolve({ now_ms: now.getTime(), receipts: [opts.receipt], latency: [] });
      h.deps.installAlarms = () =>
        Promise.resolve({
          alarms: [
            {
              name: "wardensec-lane-stalled",
              state: opts.stalled ? ("ALARM" as const) : ("OK" as const),
              pages: true,
              since: now.toISOString(),
              condition: "lane stalled",
            },
          ],
          at: now.toISOString(),
        });

      const liveRes = await h.get(ALICE, "/live.json");
      expect(liveRes.status, opts.name).toBe(200);
      const liveBody = JSON.parse(liveRes.body) as {
        lane: { state: string };
        live_lag: { status: string };
      };
      expect(liveBody.lane.state, `${opts.name} /live.json lane.state`).toBe(opts.expectLaneState);
      if (opts.expectLagNotCurrent) {
        expect(liveBody.live_lag.status, `${opts.name} /live.json live_lag`).not.toContain("current");
      }

      // Every page says the same state. An alarm or a queue that waits changes no fact, so it does not change it.
      for (const path of ["/", "/cases", "/chat", "/install"] as const) {
        const res = await h.get(ALICE, path);
        expect(res.status, `${opts.name} ${path}`).toBe(200);
        expect(stripHtml(res.body), `${opts.name} ${path} lag`).not.toContain("Live alerts: current");
        const foot = /data-rail-checks[^>]*>([^<]+)/.exec(res.body)?.[1] ?? "";
        expect(foot, `${opts.name} ${path} state`).toContain(opts.expectFoot);
      }
    };

    await checkCase({
      name: "wardensec-lane-stalled ALARM",
      stalled: true,
      notWatching: false,
      receipt: freshReceipt,
      expectFoot: "Warden: working",
      expectLagNotCurrent: true,
      expectLaneState: "stalled",
    });
    await checkCase({
      name: "not_watching snapshot",
      stalled: false,
      notWatching: true,
      receipt: freshReceipt,
      expectFoot: "Warden: not watching",
      expectLagNotCurrent: true,
      expectLaneState: "unknown",
    });
    await checkCase({
      name: "7 min queue wait",
      stalled: false,
      notWatching: false,
      receipt: sevenMinReceipt,
      expectFoot: "Warden: working",
      expectLagNotCurrent: true,
      expectLaneState: "behind",
    });
  });

  it("keeps Risks denominator aligned with Overview and reconciles header live-reader vs /live.json lag across scenarios", async () => {
    const as = { cookie: "wardensec_local_as=alice" };
    for (const name of ["attack", "first-ended", "first-scan", "quiet", "ecs"] as const) {
      expect(LOCAL_SCENARIOS).toContain(name);
      const c = await localConsole({ WARDEN_LOCAL_SCENARIO: name });
      const get = async (p: string) => String((await c.serve({ method: "GET", url: p, headers: as, body: "" })).body);
      const ov = await get("/overview");
      const po = await get("/posture");
      const lj = JSON.parse(await get("/live.json")) as {
        now?: { state: string };
        live_lag?: { kind: string; status: string };
      };
      const ovReads = /data-coverage-reads="([^"]+)"/.exec(ov)?.[1] ?? null;
      const poReads = /data-coverage-reads="([^"]+)"/.exec(po)?.[1] ?? null;
      if (ovReads !== null) expect(poReads, `${name} Risks denominator`).toBe(ovReads);
      if (lj.live_lag !== undefined) {
        if (lj.now?.state === "not_watching") {
          expect(lj.live_lag.status, `${name} blind stream`).not.toMatch(/current/);
        }
        const header =
          /(?:No AWS events|No live-event report|Live events)[^.]*?(?=\d\d:\d\d:\d\d UTC)/
            .exec(screenText(po))?.[0]
            ?.trim() ?? "";
        if (/^(?:No AWS events|No live-event report) in the last hour/.test(header)) {
          expect(lj.live_lag.kind, `${name} header vs live_lag`).toBe("absent");
        }
      }
    }
  }, 120_000);
});
