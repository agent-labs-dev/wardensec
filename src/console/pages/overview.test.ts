import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { dashboardInput, dashFid, emptyDashboardInput, HOSTILE_NAMES } from "../../render/__fixtures__/dashboard.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { ledgerCounts } from "../../run/digest.js";
import type { ScanInterval, ScheduleRead } from "../freshness.js";
import { decisionId, manifestStub, NOW } from "./__fixtures__/console.js";
import { matchesFilters, parseFindingsQuery, renderFindings } from "./findings.js";
import { renderOverview } from "./overview.js";

// The CronJob fires a tick; how often a run is due is the ConfigMap's `scan` block (src/run/gate.ts).
const TICK = "*/2 * * * *";
const EVERY_DAY: ScanInterval = { seconds: 86400, anchor_utc: "06:00", source: "release default" };

const board = (input = dashboardInput()) => sweepDashboardInput(DashboardInput.parse(input));

describe("the overview", () => {
  it("carries the inventory tariff beside the monthly estimate", () => {
    const basis = "AWS list prices, us-east-1, read 9 Oct 2026";
    const { body } = renderOverview({
      board: board(),
      manifest: manifestStub(),
      now: NOW,
      spend: { run_usd: 1, day_usd: 5, model_enabled: true },
      installCost: { usd: 12, basis },
    });
    expect(body).toContain(basis);
  });

  it("keeps re-check wording when an earlier scan exists", () => {
    const body = renderOverview({
      board: board(),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(body).toContain(
      "27 findings are open: 7 critical and 7 high. Full scan 10 Sep 2026, 06:00 to 06:04 UTC. It is partly read. What was missing: the agents could not reach Bedrock; rules ran.",
    );
    // The not-re-checked line is a linked line to the tile's own count, never a bordered box or second count.
    expect(body).toContain(
      '<p class="muted" data-undecided-link><a href="/findings?state=unobserved">4 findings could not be re-checked; they stay as they were.</a></p>',
    );
    // Warden's checks on itself are named apart and counted in nothing else.
    expect(body).toContain(
      "Scan findings about Warden: 1 row open (1 high). Excluded from account findings. Live install checks are counted separately.",
    );
    expect(body).toContain(
      '<a class="card stat" href="/findings?sev=critical&amp;state=open&amp;handled=no"><div class="n sev-critical">7</div><div class="l">open critical</div></a>',
    );
    expect(body).toContain('<div class="n">4</div><div class="l">not re-checked</div>');

    const look = body.slice(
      body.indexOf("<h2>What needs a look</h2>"),
      body.indexOf("<h2>Expiring within 30 days</h2>"),
    );
    // One row per problem: rows that say the same thing are counted once, with how many there are.
    expect(look.match(/class="group-row"/g)?.length).toBe(9);
    expect(look).not.toContain("<table");
    expect(look).toContain("Since the full scan before: 3 new findings, 2 changed or back, 2 fixed.");
    expect(look).toContain('<a href="/findings?state=open&amp;rule=V-003">');
    expect(look).toContain('<span class="cnt">10 findings</span>');
    expect(look.indexOf("sev sev-critical")).toBeLessThan(look.indexOf("sev sev-high"));
    expect(look).toContain('<a href="/findings?state=open&amp;handled=no">See all 27 open findings</a>');

    // The decision ledger is gone: no card reads it.
    expect(body).not.toContain("<h2>Decisions</h2>");

    expect(body).toContain(
      "Open critical and high findings went from 10 on 12 Aug 2026 to 14 on 10 Sep 2026, across 30 runs.",
    );
    // One fixed height for any number of runs: the box stretches across, never down.
    expect(body).toMatch(
      /<div class="chart trend-chart"><svg role="img"[^>]* viewBox="0 0 600 120" preserveAspectRatio="none">/,
    );
    expect(body).not.toMatch(/<svg[^>]* height="/);
    expect(body.match(/<g><title>/g)?.length).toBe(30);
    expect(body).toContain('<div class="n">3<span class="muted"> of 3</span></div><div class="l">accounts</div>');
    expect(body).toContain(
      "made 2 of 4 reads in 3 accounts, 17 regions (16 read in full) and 1 cluster; 2 did not complete",
    );
    expect(body).not.toContain("Controls:");
  });

  // the owner's question is about the estate beyond the home cluster, so the first screen says how many
  // clusters nobody reads — out loud, in words, from the ratio the digest computed — and links to the screen that
  // names them. A tile the reader has to subtract for themselves is a number, not an answer.
  it("says how many clusters Warden does not run inside, and links to the screen that names them", () => {
    const input = dashboardInput();
    input.coverage.clusters = [1, 4];
    input.coverage.clusters_from_aws = [4, 4];
    const body = renderOverview({
      board: board(input),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(body).toContain(
      escHtml("Warden runs inside 1 of the 4 clusters in your accounts. The other 3 are watched from AWS only"),
    );
    expect(body).toMatch(/<a[^>]+href="\/clusters"[^>]*>See which ones<\/a>/);
    const read = dashboardInput();
    read.coverage.clusters = [4, 4];
    read.coverage.clusters_from_aws = [4, 4];
    const all = renderOverview({
      board: board(read),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(all).not.toContain("watched from AWS only");
    // plain words on every rail page: "your accounts", not "the estate".
    // How many it can see, never "every cluster": the organization's list may not have been read.
    expect(all).toMatch(/Warden runs inside \d+ of \d+ clusters? it can see\./);
  });

  // `0 - 0` is not "every cluster was read": no EKS in the estate, kubernetes disabled, or a discovery that returned
  // nothing all produce it, and the front door must not print the affirmative sentence over the top of a /clusters
  // screen warning that nothing here is evidence about any cluster. One board may not say two things.
  it("does not claim every cluster was read on a board that counted no clusters", () => {
    const input = dashboardInput();
    input.coverage.clusters = [0, 0];
    input.coverage.clusters_from_aws = [0, 0];
    input.coverage.cluster_rows = [];
    const body = renderOverview({
      board: board(input),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(body).not.toContain("Warden runs inside every cluster in your accounts.");
    expect(body).toContain(escHtml("No cluster was counted in your accounts this run"));
    expect(body).toMatch(/<a[^>]+href="\/clusters"[^>]*>The clusters screen<\/a>/);
  });

  it("counts open as history.json does, so the critical card matches the latest run on a board with a learning finding", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.severity === "critical" && f.state === "NEW");
    if (seed === undefined) throw new Error("fixture has a new critical");
    input.findings.push({ ...seed, fid: dashFid(90), state: "LEARNING" });
    // The history's counts are ledgerCounts over the run's findings (run/digest.ts).
    const counts = ledgerCounts(
      input.findings.map((f) => ({ state: f.state, severity: { assigned: f.severity } }) as unknown as Finding),
      null,
    );
    const latest = input.history.runs.at(-1);
    if (latest === undefined) throw new Error("fixture has history");
    latest.counts.open_critical = counts.open_critical;
    const body = renderOverview({
      board: board(input),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(counts.open_critical).toBe(7);
    expect(body).toContain(
      `<div class="n sev-critical">${latest.counts.open_critical}</div><div class="l">open critical</div>`,
    );
    expect(body).toContain("27 findings are open: 7 critical and 7 high.");
  });

  it("escapes every estate string and draws without a style attribute", () => {
    const body = renderOverview({
      board: board(),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(body).not.toContain(HOSTILE_NAMES.script);
    expect(body).not.toMatch(/<script/i);
    expect(body).not.toMatch(/\sstyle="/);
    expect(body).not.toContain("[REDACTED:");
  });

  it("reads well on a clean estate and before the first board", () => {
    const clean = renderOverview({
      board: board(emptyDashboardInput()),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    expect(clean).toContain("Nothing is open. Full scan");
    expect(clean).toContain("Nothing is open. When a scan finds something, the worst of it appears here first.");
    // The first run's trend is a designed state: its numbers, from the board itself, and no chart.
    expect(clean).toContain('<span class="n sev-critical">0</span><span class="l">critical open</span>');
    expect(clean).toContain("The trend starts with the next one");
    expect(clean).not.toContain("trend-chart");

    // The window that matters most: setup open, no run finished, and nothing on this page pointing anywhere.
    const first = renderOverview({
      board: null,
      manifest: null,
      now: NOW,
      nextAt: "13 Sep 2026, 06:00 UTC",
      schedule: { kind: "ok", schedule: TICK, suspended: false, interval: EVERY_DAY },
    }).body;
    expect(first).toContain("Warden has not finished a scan that writes a board yet.");
    expect(first).toContain('continue on <a href="/install">Install</a>');
    expect(first).toContain("The next scheduled scan starts at 13 Sep 2026, 06:00 UTC.");
    expect(first).not.toContain("decision ledger");
    expect(first).not.toContain("/setup shows the schedule");

    // A next run the console could not work out is said to be unknown, not left off.
    for (const nextAt of [null, undefined]) {
      const blind = renderOverview({ board: null, manifest: null, now: NOW, nextAt }).body;
      expect(blind).toContain('<a href="/install">Install</a>');
      expect(blind).toContain("The console could not read the scan schedule");
      expect(blind).not.toContain("The next scheduled scan starts at");
    }

    // nextAt is null for four reasons and only one of them is "there is no next run". This card is the whole of what
    // a stranger sees while they wait for a first board, so it names which one — and "suspended" is the one they can
    // act on. The read that did not happen keeps the pointer at /setup; the ones that did do not need it.
    const firstBoard = (schedule: ScheduleRead, nextAt: string | null = null): string =>
      renderOverview({ board: null, manifest: null, now: NOW, nextAt, schedule }).body;
    expect(firstBoard({ kind: "ok", schedule: TICK, suspended: true, interval: EVERY_DAY })).toContain(
      "The scan schedule */2 * * * * is suspended, so no scan is scheduled to write one.",
    );
    expect(firstBoard({ kind: "absent" })).toContain(
      "There is no CronJob named wardensec in the wardensec namespace, so no scan is scheduled to write one.",
    );
    expect(firstBoard({ kind: "unreadable", why: "no-reader" })).toContain(
      "This console has no Kubernetes reader, so it cannot say when the next scan starts.",
    );
    // The cadence has an ignorance of its own now: the CronJob reads and the interval does not.
    expect(firstBoard({ kind: "ok", schedule: TICK, suspended: false, interval: null })).toContain(
      "This console could not read how often Warden scans, so it cannot say when the next scan starts.",
    );
    for (const schedule of [
      { kind: "ok", schedule: TICK, suspended: true, interval: EVERY_DAY },
      { kind: "absent" },
      { kind: "unreadable", why: "no-reader" },
    ] as const) {
      const card = firstBoard(schedule);
      expect(card, JSON.stringify(schedule)).not.toContain("The console could not read the scan schedule");
      expect(card, JSON.stringify(schedule)).not.toContain("The next scheduled scan starts at");
    }
  });
});

// Every decision expires, and a lapsed one puts the finding back at full severity on the next run. The static board has
// warned about that since it was written; the console, which is the front door, did not.
describe("expiring within 30 days (K12)", () => {
  // the git half is retired; the board's other entries are signed kernel exceptions, renewed in Settings.
  it("lists the signed suppressions that lapse, with how to renew each", () => {
    const body = renderOverview({
      board: board(),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    const card = body.slice(body.indexOf("<h2>Expiring within 30 days</h2>"), body.indexOf("<h2>AI model spend</h2>"));
    expect(card).toContain("comes back at full severity on the next run");
    expect(card).not.toContain("Console decisions");
    expect(card).toContain("<h3>Suppressions and class passes</h3>");
    // Id, rule, signer local-part, days left and where to renew it.
    expect(card).toContain("<code>S-0012</code> (V-013a, signed by someone) — 6 days left");
    expect(card).toContain('<a href="/settings#exceptions">Renew</a>');
    expect(card).not.toMatch(/suppressions\.yaml|warden suppress|pull request/);
    // The owner's domain is not the console's to publish; the board prints the local part and so does this.
    expect(card).not.toContain("someone@example.invalid");
  });

  it("says nothing expires rather than showing an empty card", () => {
    const input = dashboardInput();
    input.suppressions_expiring = [];
    const body = renderOverview({
      board: board(input),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    const card = body.slice(body.indexOf("<h2>Expiring within 30 days</h2>"), body.indexOf("<h2>AI model spend</h2>"));
    expect(card).toContain("Nothing expires within 30 days.");
    expect(card).not.toContain("<h3>");
  });

  // An older console decision (a D- id) applies nowhere any more, so the board's copy of one is not listed.
  it("does not list an older console decision the board still carries under suppressions", () => {
    const input = dashboardInput();
    input.suppressions_expiring = [
      { id: decisionId(1), rule_id: "V-013a", owner: "op@example.invalid", days_left: 4 },
      { id: "S-0012", rule_id: "V-013a", owner: "someone@example.invalid", days_left: 6 },
    ];
    const body = renderOverview({
      board: board(input),
      manifest: manifestStub(),
      now: NOW,
    }).body;
    const card = body.slice(body.indexOf("<h2>Expiring within 30 days</h2>"), body.indexOf("<h2>AI model spend</h2>"));
    expect(card.match(/<li>/g)?.length).toBe(1);
    expect(card).not.toContain(`<code>${decisionId(1)}</code>`);
    expect(card).not.toContain("warden suppress");
  });
});

// Cost was on /runs, one figure per run, and the caps were on Config with nothing spent against them.
describe("the spend card (K13)", () => {
  const caps = { run_usd: 1, day_usd: 2, model_enabled: true };

  it("sums the last 7 and 30 days and shows the worst run and day beside their caps", () => {
    const body = renderOverview({
      board: board(),
      manifest: manifestStub(),
      now: NOW,
      spend: caps,
    }).body;
    const card = body.slice(body.indexOf("<h2>AI model spend</h2>"));
    expect(card).toMatch(/<div class="l">last 7 days \(\d+ runs?\)<\/div>/);
    expect(card).toMatch(/<div class="l">last 30 days \(\d+ runs?\)<\/div>/);
    expect(card).toContain("most expensive run in 30 days");
    expect(card).toContain("most expensive day in 30 days");
    expect(card).toContain("$1.00");
    expect(card).toContain("$2.00");
  });

  it("marks a run over its cap, and leaves one under it unmarked", () => {
    const input = dashboardInput();
    const last = input.history.runs.at(-1);
    if (last === undefined) throw new Error("the fixture has history");
    last.started = NOW.toISOString();
    last.model.usd = 3;
    const body = renderOverview({
      board: board(input),
      manifest: manifestStub(),
      now: NOW,
      spend: caps,
    }).body;
    const card = body.slice(body.indexOf("<h2>AI model spend</h2>"));
    expect(card).toContain('<div class="n sev-high">$3.00<span class="muted"> of $1.00</span></div>');
  });

  it("renders no card at all when the caller did not supply the caps", () => {
    const body = renderOverview({ board: board(), manifest: manifestStub(), now: NOW }).body;
    expect(body).not.toContain("<h2>AI model spend</h2>");
  });
});

it("describes first-scan findings as undecided", () => {
  const input = dashboardInput();
  input.history.runs = input.history.runs.slice(-1);
  const { body } = renderOverview({ board: board(input), manifest: manifestStub(), now: NOW });
  expect(body).toContain("4 findings this scan could not decide");
  expect(body).toContain('<div class="n">4</div><div class="l">undecided</div>');
  expect(body).not.toMatch(/re-checked|stay as they were/);
});

it("every Overview worst-10 link lands on a Findings list whose count equals the card count", () => {
  const base = dashboardInput();
  const seed = base.findings.find((f) => f.severity === "critical" && f.state === "NEW");
  if (seed === undefined) throw new Error("missing seed finding");
  // Build one rule (V-019) with 50 open findings: 3 under one title and 47 under another title.
  const findings = [
    ...Array.from({ length: 3 }, (_, i) => ({
      ...seed,
      fid: dashFid(700 + i),
      rule_id: "V-019",
      severity: "critical" as const,
      state: "NEW" as const,
      title: "GuardDuty finding: crypto miner activity",
    })),
    ...Array.from({ length: 47 }, (_, i) => ({
      ...seed,
      fid: dashFid(710 + i),
      rule_id: "V-019",
      severity: "high" as const,
      state: "OPEN" as const,
      title: "GuardDuty finding: noisy port probe",
    })),
    {
      ...seed,
      fid: dashFid(799),
      rule_id: "V-022",
      severity: "critical" as const,
      state: "NEW" as const,
      title: "Root account has no MFA",
    },
  ];
  const sample = board({ ...base, findings });
  const { body } = renderOverview({ board: sample, manifest: manifestStub(), now: NOW });
  const items = [
    ...body.matchAll(
      /<li class="group-row">[\s\S]*?<a href="([^"]+)">([^<]+)<\/a><span class="cnt">([^<]*)<\/span><\/li>/g,
    ),
  ];
  expect(items.length).toBeGreaterThanOrEqual(3);
  for (const [, rawHref, title, countLabel] of items) {
    const href = (rawHref ?? "").replaceAll("&amp;", "&");
    const expectedCount = countLabel === "" ? 1 : Number(/(\d+) finding/.exec(countLabel ?? "")?.[1] ?? 0);
    expect(expectedCount, `${title} expected count`).toBeGreaterThan(0);
    if (expectedCount === 1) {
      expect(href, title).toMatch(/^\/f\/[1-9A-HJ-NP-Za-km-z]{10}$/);
      continue;
    }
    expect(href, title).toMatch(/^\/findings\?/);
    const query = new URLSearchParams(href.slice("/findings?".length));
    const parsed = parseFindingsQuery(query);
    expect(parsed.ignored, `${title} ignored params`).toEqual([]);
    const matched = sample.findings.filter((f) => matchesFilters(f, parsed.filters));
    expect(matched.length, `${title}: card says ${expectedCount}, link ${href} matched ${matched.length}`).toBe(
      expectedCount,
    );
    const rendered = renderFindings(sample, query);
    expect(rendered.body).toContain(`${expectedCount} open`);
  }
});

it("Overview's severity tiles count Warden's own findings and each tile opens the rows it counts", () => {
  const base = dashboardInput();
  const seed = base.findings.find((f) => f.severity === "critical" && f.state === "NEW");
  if (seed === undefined) throw new Error("missing seed finding");
  const row = (i: number, rule_id: string, severity: "critical" | "high", title: string) => ({
    ...seed,
    fid: dashFid(900 + i),
    rule_id,
    severity,
    state: "NEW" as const,
    title,
  });
  const findings = [
    row(0, "V-019", "critical", "GuardDuty finding: crypto miner activity"),
    row(1, "V-019", "high", "GuardDuty finding: noisy port probe"),
    row(2, "V-019", "high", "GuardDuty finding: noisy port probe"),
    row(3, "V-019", "critical", "Severe GuardDuty finding archived by hand"),
    row(4, "V-022", "critical", "Root account has no MFA"),
  ];
  const sample = board({ ...base, findings });
  const { body } = renderOverview({ board: sample, manifest: manifestStub(), now: NOW });
  const tiles = [
    ...body.matchAll(
      /<a class="card stat" href="([^"]+)"><div class="n[^"]*">([\d,]+)<\/div><div class="l">([^<]+)<\/div><\/a>/g,
    ),
  ];
  const byLabel = new Map(
    tiles.map(([, href, n, label]) => [label, { href: (href ?? "").replaceAll("&amp;", "&"), n: Number(n) }]),
  );
  // The archived-by-hand check is Warden's own; the three provider alerts take their own tile.
  expect(byLabel.get("open critical")?.n).toBe(2);
  expect(byLabel.get("open high")?.n).toBe(0);
  expect(byLabel.get("GuardDuty alerts to triage")?.n).toBe(3);
  for (const [label, { href, n }] of byLabel) {
    if (!href.startsWith("/findings?")) continue;
    const parsed = parseFindingsQuery(new URLSearchParams(href.slice("/findings?".length)));
    const matched = sample.findings.filter((f) => matchesFilters(f, parsed.filters));
    expect(matched.length, `${label}: tile says ${n}, ${href} matched ${matched.length}`).toBe(n);
  }
  // The chart beside the tiles draws the same Warden-own population.
  expect(body).toContain('aria-label="2 critical, 0 high, 0 medium, 0 low, 0 info"');
});

it("labels the Trend with the population each run recorded, the provider's alerts included", () => {
  const { body } = renderOverview({ board: board(), manifest: manifestStub(), now: NOW });
  const trend = body.slice(body.indexOf(">Trend<"));
  expect(trend).toContain(
    '<p class="muted" data-trend-population>The Trend counts every open critical and high finding each run recorded, GuardDuty&#39;s alerts included; the tiles above count Warden&#39;s own apart.</p>',
  );
});
