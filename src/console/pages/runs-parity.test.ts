import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildRunbooks } from "../../../tools/build-runbooks.js";
import { fold } from "../../authority/kernel/fold.js";
import { REGIONAL_AUDIT_CAUSES, REGIONAL_AUDIT_RECEIPTS } from "../../install/regional-audit.js";
import { ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { RunId } from "../../model/primitives.js";
import { dashboardHistory, dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { handleSignerRequest } from "../../signer/server.js";
import { manifestFor } from "../../state/__fixtures__/fakes.js";
import { keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { HEARTBEAT_REL, heartbeatBytes } from "../../verifier/heartbeat.js";
import { ALICE, consoleHarness, DAY, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { readRegionalAuditReceipts } from "../command.js";
import type { LiveSnapshot } from "../model/cases.js";
import { atRequest } from "../model/record-time.js";
import { runbookMarkdown } from "../words/runbook-hosting.js";
import { casesBody } from "./cases.js";
import { afterGenesisBody } from "./genesis.js";
import { CHECK_GUIDE_ANCHORS, CODE_GUIDE_ANCHORS } from "./health-guides.js";
import { ledgerBody } from "./ledger.js";
import { liveSections } from "./now.js";
import { INDEX_ID, RunbookBook } from "./runbook.js";
import { renderRun, renderRuns } from "./runs.js";

const ROOT = process.cwd();

describe("Runs, Health, Cases, Genesis, Signer, and Runbook parity", () => {
  it("names one scan by the same kind, start time, and second-consistent end time across Runs, Home, Overview, and Rules", async () => {
    const h = await consoleHarness();
    const runId = RunId.parse("01M2AEN8G00000000000000000");
    const started = "2026-09-12T09:20:00.000Z";
    const finished = "2026-09-12T09:24:15.000Z";
    const board = sweepDashboardInput(
      DashboardInput.parse({
        ...dashboardInput(),
        run: { ...dashboardInput().run, run_id: runId, started, finished, state: "COMPLETE" },
      }),
    );
    const fullStore = h.state;
    await fullStore.putManifest(
      manifestFor(runId, { instance_id: fullStore.instance_id, profile: "full", started, finished }),
    );
    await fullStore.putDashboardInput(runId, board);
    await fullStore.putRuleSummary(runId, {
      schema_version: 1,
      run_id: runId,
      rules: [
        {
          rule: "V-003",
          version: "1.0.0",
          source: "warden",
          ms: 4,
          checks: [{ id: "V-003", outcome: "ran", unobserved_scopes: 0, findings_new: 0, findings_open: 0 }],
        },
      ],
    });
    const logStore = h.state.withProfile("log");
    const logId = RunId.parse("01M2AFM0000000000000000000");
    const logStart = "2026-09-12T09:40:00.000Z";
    const logEnd = "2026-09-12T09:43:20.000Z";
    await logStore.putManifest(
      manifestFor(logId, { instance_id: logStore.instance_id, profile: "log", started: logStart, finished: logEnd }),
    );
    await logStore.putRuleSummary(logId, {
      schema_version: 1,
      run_id: logId,
      rules: [
        {
          rule: "V-003",
          version: "1.0.0",
          source: "warden",
          ms: 2,
          checks: [{ id: "V-003", outcome: "ran", unobserved_scopes: 0, findings_new: 0, findings_open: 0 }],
        },
      ],
    });
    h.clock.now = new Date("2026-09-12T09:45:00.000Z");

    const runPage = renderRun({
      runId,
      summary: null,
      manifest: manifestFor(runId, {
        instance_id: fullStore.instance_id,
        profile: "full",
        started,
        finished,
        image_digest: `sha256:${"a".repeat(64)}`,
        policy_git_sha: "b".repeat(40),
      }),
      post: null,
      input: board,
    });
    expect(runPage.title).toBe("Full scan of 12 Sep 2026, 09:20 UTC");
    // Shown duration matches shown end minus shown start (4 min 15 s).
    expect(runPage.body).toContain("Started 12 Sep 2026, 09:20:00 UTC, ended 12 Sep 2026, 09:24:15 UTC (4 min 15 s).");

    const baseRun = dashboardHistory().runs[0];
    if (baseRun === undefined) throw new Error("missing fixture run");
    const runsPage = renderRuns({
      history: {
        schema_version: 1,
        runs: [{ ...baseRun, run_id: runId, started, state: "COMPLETE" }],
      },
      historyReadable: true,
      page: 1,
      listing: [{ run_id: runId, manifest: true, post: false, started: true }],
      posts: new Map(),
    });
    expect(runsPage.body).toContain("12 Sep 2026, 09:20 UTC");

    // Risks, Overview, and Rules all identify the full scan and change check by their start times (09:20 UTC / 09:40 UTC).
    const changeBoard = sweepDashboardInput(
      DashboardInput.parse({
        ...dashboardInput(),
        run: { ...dashboardInput().run, run_id: logId, started: logStart, finished: logEnd, state: "PARTIAL" },
      }),
    );
    changeBoard.coverage.receipts = [
      { collector: "cloudtrail-events", account: "111122223333", status: "FAILED", reason: "ReadFailed" },
      { collector: "cloudtrail-events", account: "111122223333", status: "OK" },
    ] as typeof changeBoard.coverage.receipts;
    const postureHtml = liveSections({
      page: "posture",
      snapshot: null,
      board,
      changeBoard,
      boardNotice: "",
      now: new Date("2026-09-12T09:45:00.000Z"),
    });
    expect(postureHtml).toContain("full scan of 09:20 UTC");
    expect(postureHtml).not.toContain("full scan of 09:24 UTC");
    expect(postureHtml).toContain("Change check started 12 Sep 2026, 09:40 UTC, ended 12 Sep 2026, 09:43 UTC.");

    const overviewHtml = (await h.get(VIEWER, "/overview")).body;
    expect(overviewHtml).toContain("12 Sep 2026, 09:20 UTC");

    const rulesHtml = (await h.get(VIEWER, "/rules/V-003")).body;
    expect(rulesHtml).toContain("Change check · 12 Sep 2026, 09:40 UTC");
    expect(rulesHtml).not.toContain("Change check · 12 Sep 2026, 09:43 UTC");
  });

  it("keeps Health's candidate count wording and Cases' empty state in agreement on the same lane receipts", async () => {
    const now = Date.UTC(2026, 9, 12, 12, 0, 0);
    const t = new ReceiptTally("20261012T115500Z-00000001", now - 300_000);
    t.handedOff({ casesSeeded: 2, plansRequested: 0, budgetStops: 0 });
    const receipt = serialiseReceipt(t.finish(now - 240_000, { receive: 5, persist: 2, delete: 0, fetch: 1 }));
    const h = await consoleHarness();
    h.clock.now = new Date(now);
    h.deps.laneHealth = async () => ({ now_ms: now, latency: [], receipts: [receipt] });
    const healthRes = await h.get(VIEWER, "/install/reference/health");
    expect(healthRes.status).toBe(200);
    const healthHtml = healthRes.body;
    expect(healthHtml).toContain("Candidates checked");
    expect(healthHtml).not.toContain("Cases seeded");
    expect(healthHtml).not.toContain("Past the seed budget");

    const snap = atRequest(
      {
        schema_version: 1,
        at: new Date(now - 90 * 60_000).toISOString(),
        version: "1",
        now: { last_event_at: new Date(now - 60_000).toISOString() },
        agent: { state: "ok", mode: "watch" },
        cases: [],
        plans: [],
      } as unknown as LiveSnapshot,
      now,
    );
    const casesHtml = casesBody(snap, null, [], false, undefined, null, 2);
    expect(casesHtml).toContain("2 candidates in the last hour; none met the bar to open a case.");
    expect(casesHtml).toContain('class="control primary" href="/findings">Open Findings</a>');
    // Stale banner appears once and does not duplicate a second record-read line under it.
    expect(casesHtml.match(/<strong>Stale<\/strong>/g)).toHaveLength(1);
    expect(casesHtml).not.toContain('class="record-read"');
  });

  it("lists unfinished items on /genesis and labels six-word lists as non-secret fingerprints on /genesis and /ledger", () => {
    const L = new Ledger();
    const a = newKey(keeperId(1));
    L.genesis([a]);
    const state = fold(L.input(), L.now());
    const genesisHtml = afterGenesisBody(state, {
      defendOff: true,
      bootstrapOpen: true,
      regionsMissing: { missing: 2, total: 4 },
    });
    expect(genesisHtml).toContain("data-genesis-unfinished");
    expect(genesisHtml).toContain("not a secret");
    expect(genesisHtml).toContain("data-fingerprint");

    const ledgerHtml = ledgerBody(state, L.t);
    expect(ledgerHtml).toContain("not a secret");
  });

  it("styles Finish as primary and Add a spare passkey as secondary on the signer first-signature page", () => {
    const res = handleSignerRequest(
      { method: "GET", url: "/enrol", headers: { host: "sign.wd.example.test" } },
      {
        consoleHostname: "console.wd.example.test",
        instanceId: "inst-1",
        signingHostname: "sign.wd.example.test",
        loginOrigin: null,
      },
    );
    expect(res.status).toBe(200);
    expect(res.body).toMatch(/make\.className\s*=\s*['"]secondary['"]/);
    expect(res.body).toMatch(/finish\s*=\s*el\(['"]button['"],\s*['"]primary['"]/);
  });

  it("lands every Install guide anchor on a real runbook heading and places Do this first before the first table on every runbook", async () => {
    const h = await consoleHarness();
    const shipped = RunbookBook.parse(buildRunbooks(join(ROOT, "runbooks")));
    h.deps.runbooks = () => shipped;

    const allTargets = [...Object.values(CHECK_GUIDE_ANCHORS), ...Object.values(CODE_GUIDE_ANCHORS)].filter(
      (t): t is NonNullable<typeof t> => t !== undefined,
    );
    expect(allTargets.length).toBeGreaterThanOrEqual(7);

    const rendered = new Map<string, string>();
    for (const target of allTargets) {
      let body = rendered.get(target.runbook);
      if (body === undefined) {
        const res = await h.get(ALICE, `/runbooks/${target.runbook}`);
        expect(res.status, target.runbook).toBe(200);
        body = res.body;
        rendered.set(target.runbook, body);
      }
      expect(body, `${target.runbook}#${target.fragment}`).toContain(`id="${target.fragment}"`);
    }

    const config = h.deps.config;
    const checked = new Set<string>();
    for (const hosting of ["eks", "ecs"] as const) {
      h.deps.config = hosting === "ecs" ? { ...config, hosting } : config;
      for (const page of shipped.pages) {
        if (page.id === INDEX_ID) continue;
        const target = `${hosting}: ${page.id}`;
        const visible = runbookMarkdown(page.markdown, hosting) !== null;
        const res = await h.get(ALICE, `/runbooks/${page.id}`);
        expect(res.status, target).toBe(visible ? 200 : 404);
        if (!visible) continue;
        checked.add(page.id);
        const doFirst = res.body.indexOf('<h2 id="do-this-first">Do this first</h2>');
        expect(doFirst, target).toBeGreaterThan(-1);
        const firstTable = res.body.indexOf("<table>");
        if (firstTable !== -1) expect(doFirst, target).toBeLessThan(firstTable);
      }
    }
    expect(checked.size).toBe(shipped.pages.length - 1);
    h.deps.config = config;

    const v018 = await h.get(VIEWER, "/rules/V-018");
    expect(v018.status).toBe(200);
    expect(v018.body).toContain('href="/runbooks/R-secret-reads"');
  });

  it("discloses failed reads and shows open install window and missing Regions through the /genesis route", async () => {
    const L = new Ledger();
    const a = newKey(keeperId(1));
    L.genesis([a]);
    const makeHarness = async () => {
      const h = await consoleHarness();
      h.clock.now = new Date(L.t);
      h.deps.authority = {
        fold: () => Promise.resolve(fold(L.input(), L.now())),
        invoke: () => Promise.reject(new Error("unused")),
        keeperOf: (id: { email: string }) => (id.email === ALICE ? a.keeper : null),
        emailHmac: () => "a".repeat(64),
        outcomes: new SignOutcomes(),
      } as never;
      return h;
    };

    // Failed regionalAudit read is disclosed (never omitted or reported as "Nothing left open.").
    const hUnread = await makeHarness();
    hUnread.deps.regionalAudit = () => Promise.reject(new Error("AccessDenied"));
    const resUnread = await hUnread.get(ALICE, "/genesis");
    const blockUnread =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(resUnread.body)?.[0] ?? "";
    expect(blockUnread).toContain("Regional event forwarding could not be read");
    expect(blockUnread).not.toContain("Nothing left open.");

    // Live GateBootstrap=yes from hubParameterStack and missing Regions from regionalAudit both render through /genesis.
    const hOpen = await makeHarness();
    hOpen.deps.hubParameterStack = async () =>
      ({
        checks: {
          gate: { verified: true, createdMs: L.t - 60_000, params: { GateBootstrap: "yes" } },
        },
      }) as never;
    hOpen.deps.regionalAudit = async () => [
      {
        region: "us-east-1",
        at: new Date(L.t).toISOString(),
        state: "deployed",
        stack_id: "s1",
        cause: null,
        next_step: "wait_for_event",
      },
      {
        region: "eu-west-1",
        at: new Date(L.t).toISOString(),
        state: "failed",
        stack_id: null,
        cause: "denied",
        next_step: "inspect_stack_events",
      },
    ];
    const resOpen = await hOpen.get(ALICE, "/genesis");
    const blockOpen = /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(resOpen.body)?.[0] ?? "";
    expect(blockOpen).toContain("The first signature ended unsigned setup access.");
    expect(blockOpen).toContain("The install settings still show it as enabled.");
    expect(blockOpen).toContain("1 of 2 Regions have no event forwarding");

    // Active Defend + closed GateBootstrap still NEVER print "Nothing left open." when regional forwarding is empty,
    // submitted, or read_failed (and read_failed never inflates the confirmed "no event forwarding" count).
    const activeDefendRecord = "a".repeat(64);
    const activeClosedHarness = async () => {
      const h = await makeHarness();
      const baseFold = fold(L.input(), L.now());
      h.deps.authority = {
        fold: () =>
          Promise.resolve({
            ...baseFold,
            defend: {
              ...baseFold.defend,
              on: { by: activeDefendRecord, since_ms: L.t - 60_000, classes: ["quarantine"] },
            },
          }),
        invoke: () => Promise.reject(new Error("unused")),
        keeperOf: (id: { email: string }) => (id.email === ALICE ? a.keeper : null),
        emailHmac: () => "a".repeat(64),
        outcomes: new SignOutcomes(),
      } as never;
      h.deps.defendDeployment = async () => ({
        at_ms: L.t,
        since_ms: L.t - 60_000,
        stacks: "confirmed",
        record: activeDefendRecord,
        release: "1.0.0",
      });
      h.deps.deploymentEvidence = async () => "settled";
      Object.assign(h.state, {
        getBytesWithEtag: async (k: string) =>
          k.endsWith(HEARTBEAT_REL) ? { bytes: heartbeatBytes("1.0.0"), etag: "hb1", lastModified: L.t - 5_000 } : null,
      });
      h.deps.hubParameterStack = async () =>
        ({ checks: { gate: { verified: true, createdMs: L.t - 60_000, params: { GateBootstrap: "no" } } } }) as never;
      return h;
    };

    const hEmpty = await activeClosedHarness();
    hEmpty.deps.regionalAudit = async () => [];
    const blockEmpty =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hEmpty.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockEmpty).not.toContain("Nothing left open.");
    expect(blockEmpty).toContain("unverified");

    const hSubmitted = await activeClosedHarness();
    hSubmitted.deps.regionalAudit = async () => [
      {
        region: "us-east-1",
        at: new Date(L.t).toISOString(),
        state: "deployed",
        stack_id: "s1",
        cause: null,
        next_step: "wait_for_event",
      },
      {
        region: "eu-west-1",
        at: new Date(L.t).toISOString(),
        state: "submitted",
        stack_id: "s2",
        cause: null,
        next_step: "wait_for_event",
      },
    ];
    const blockSub =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hSubmitted.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockSub).not.toContain("Nothing left open.");
    expect(blockSub).toContain("1 of 2 Regions are still waiting for event forwarding to finish deploying.");

    const hReadFailed = await activeClosedHarness();
    hReadFailed.deps.regionalAudit = async () => [
      {
        region: "us-east-1",
        at: new Date(L.t).toISOString(),
        state: "deployed",
        stack_id: "s1",
        cause: null,
        next_step: "wait_for_event",
      },
      {
        region: "ap-south-1",
        at: new Date(L.t).toISOString(),
        state: "failed",
        stack_id: null,
        cause: REGIONAL_AUDIT_CAUSES.readFailed,
        next_step: "inspect_stack_events",
      },
    ];
    const blockRf =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hReadFailed.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockRf).not.toContain("Nothing left open.");
    expect(blockRf).not.toContain("have no event forwarding");
    expect(blockRf).toContain("1 of 2 Regions could not be read for event forwarding");

    // Production regionalAudit reader rejects on 1,000-key cap, missing object, or corrupt JSON (never empty array).
    const hCapped = await activeClosedHarness();
    hCapped.deps.regionalAudit = () =>
      readRegionalAuditReceipts({
        list: async () => Array.from({ length: 1000 }, (_, i) => `${REGIONAL_AUDIT_RECEIPTS}us-east-1/${i}.json`),
        get: async () => null,
      });
    const blockCapped =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hCapped.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockCapped).toContain("Regional event forwarding could not be read");
    expect(blockCapped).not.toContain("Nothing left open.");

    const hCorrupt = await activeClosedHarness();
    hCorrupt.deps.regionalAudit = () =>
      readRegionalAuditReceipts({
        list: async () => [`${REGIONAL_AUDIT_RECEIPTS}us-east-1/01.json`],
        get: async () => new TextEncoder().encode("{bad json"),
      });
    const blockCorrupt =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hCorrupt.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockCorrupt).toContain("Regional event forwarding could not be read");
    expect(blockCorrupt).not.toContain("Nothing left open.");

    // Declared RegionalAuditRegions helper (shown: string for clear value, null for unverified/redacted value).
    const withDeclaredRegions = async (shown: string | null) => {
      const h = await activeClosedHarness();
      const prevFold = h.deps.authority?.fold;
      if (prevFold === undefined) throw new Error("missing fold");
      h.deps.authority = {
        ...(h.deps.authority as object),
        fold: async () => {
          const base = await prevFold();
          return {
            ...base,
            install_records: {
              ...base.install_records,
              params: [
                ...(base.install_records?.params ?? []),
                { stack: "hub", name: "RegionalAuditRegions", shown, value_sha256: "0".repeat(64) },
              ],
            },
          };
        },
      } as never;
      return h;
    };

    // Positive deployed coverage matching declared RegionalAuditRegions + active Defend + closed GateBootstrap -> "Nothing left open.".
    const hDone = await withDeclaredRegions("us-east-1");
    hDone.deps.regionalAudit = async () => [
      {
        region: "us-east-1",
        at: new Date(L.t).toISOString(),
        state: "deployed",
        stack_id: "s1",
        cause: null,
        next_step: "wait_for_event",
      },
    ];
    const blockDone =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hDone.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockDone).toContain("Nothing left open.");

    // Missing RegionalAuditRegions param OR shown: null with 1 deployed receipt -> NEVER "Nothing left open.".
    for (const hUnknownDeclared of [await activeClosedHarness(), await withDeclaredRegions(null)]) {
      hUnknownDeclared.deps.regionalAudit = async () => [
        {
          region: "us-east-1",
          at: new Date(L.t).toISOString(),
          state: "deployed",
          stack_id: "s1",
          cause: null,
          next_step: "wait_for_event",
        },
      ];
      const blockUnknown =
        /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
          (await hUnknownDeclared.get(ALICE, "/genesis")).body,
        )?.[0] ?? "";
      expect(blockUnknown).not.toContain("Nothing left open.");
      expect(blockUnknown).toContain("declared list of watched Regions could not be verified");
    }

    // Declared RegionalAuditRegions: 3 declared Regions with only 1 deployed receipt -> NEVER "Nothing left open.".

    const hPartialDeclared = await withDeclaredRegions("us-east-2,eu-west-1,ap-south-1");
    hPartialDeclared.deps.regionalAudit = async () => [
      {
        region: "us-east-2",
        at: new Date(L.t).toISOString(),
        state: "deployed",
        stack_id: "s1",
        cause: null,
        next_step: "wait_for_event",
      },
    ];
    const blockPartial =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hPartialDeclared.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockPartial).not.toContain("Nothing left open.");
    expect(blockPartial).toContain("2 of 3 Regions have no event forwarding");

    // Home-only install (empty declared RegionalAuditRegions) reaches "Nothing left open." cleanly without false banner.
    const hHomeOnly = await withDeclaredRegions("");
    hHomeOnly.deps.regionalAudit = async () => [];
    const blockHomeOnly =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hHomeOnly.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockHomeOnly).toContain("Nothing left open.");
    expect(blockHomeOnly).not.toContain("No regional event-forwarding coverage records");

    // Region whose only receipt is dated after `now` counts as unread instead of silently dropping out.
    const hFuture = await activeClosedHarness();
    hFuture.deps.regionalAudit = async () => [
      {
        region: "us-east-1",
        at: new Date(L.t).toISOString(),
        state: "deployed",
        stack_id: "s1",
        cause: null,
        next_step: "wait_for_event",
      },
      {
        region: "eu-central-1",
        at: new Date(L.t + 3600_000).toISOString(),
        state: "deployed",
        stack_id: "s2",
        cause: null,
        next_step: "wait_for_event",
      },
    ];
    const blockFuture =
      /<section class="card" data-genesis-unfinished>[\s\S]*?<\/section>/.exec(
        (await hFuture.get(ALICE, "/genesis")).body,
      )?.[0] ?? "";
    expect(blockFuture).not.toContain("Nothing left open.");
    expect(blockFuture).toContain("1 of 2 Regions could not be read for event forwarding");
  });

  it("reports Run a scan now allowance truthfully when runs are unread, within min gap, or at the daily cap", async () => {
    const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const runIdAt = (ms: number): string => {
      let t = ms;
      let head = "";
      for (let i = 0; i < 10; i++) {
        head = CROCKFORD[t % 32] + head;
        t = Math.floor(t / 32);
      }
      return `${head}0000000000000000`;
    };
    const L = new Ledger();
    const a = newKey(keeperId(1));
    L.genesis([a]);
    const makeRunsHarness = async () => {
      const h = await consoleHarness();
      h.clock.now = new Date(L.t + DAY);
      h.deps.authority = {
        fold: () => Promise.resolve(fold(L.input(), L.now())),
        invoke: () => Promise.reject(new Error("unused")),
        keeperOf: (id: { email: string }) => (id.email === ALICE ? a.keeper : null),
        emailHmac: () => "a".repeat(64),
        outcomes: new SignOutcomes(),
      } as never;
      return h;
    };

    // Unread runs listing -> data-run-allowance="unread" (never "allowed").
    const hFail = await makeRunsHarness();
    Object.assign(hFail.state, {
      listRuns: () => Promise.reject(new Error("AccessDenied")),
      listRunsPartial: () => Promise.reject(new Error("AccessDenied")),
    });
    const failRes = await hFail.get(ALICE, "/runs");
    expect(failRes.body).toContain('data-run-allowance="unread"');
    expect(failRes.body).not.toContain('data-run-allowance="allowed"');
    // A list with a page that could not be read is no list to start from either, whichever page it was.
    for (const page of [1, 2]) {
      const hPart = await makeRunsHarness();
      Object.assign(hPart.state, {
        listRunsPartial: () => Promise.resolve({ runs: [], failure: { page, reason: "read failed" } }),
      });
      const partRes = await hPart.get(ALICE, "/runs");
      expect(partRes.body, `page ${page}`).toContain('data-run-allowance="unread"');
      expect(partRes.body, `page ${page}`).not.toContain('data-run-allowance="allowed"');
    }

    // Scheduled run 5 min ago blocks manual scan even when an earlier manual run was 3 hours ago.
    const hGap = await makeRunsHarness();
    const now = hGap.clock.now.getTime();
    const dayStart = Date.UTC(
      hGap.clock.now.getUTCFullYear(),
      hGap.clock.now.getUTCMonth(),
      hGap.clock.now.getUTCDate(),
    );
    const manualAt = Math.max(dayStart + 60_000, now - 3 * 3600_000);
    const scheduledAt = now - 5 * 60_000;
    for (const [at, trigger] of [
      [manualAt, "manual"],
      [scheduledAt, "scheduled"],
    ] as const) {
      await hGap.state.putRunStart({
        v: 1,
        run_id: RunId.parse(runIdAt(at)),
        instance_id: hGap.deps.config.config.instance_id,
        started: new Date(at).toISOString(),
        trigger,
      } as never);
    }
    const gapRes = await hGap.get(ALICE, "/runs");
    expect(gapRes.body).toContain('data-run-allowance="blocked"');

    // Daily manual cap counts accepted RunRequestRecords by UTC decision date (matching src/run/gate.ts dayCount),
    // including accepted requests whose start marker has not been written yet, and excluding scheduled-served requests.
    const hCap = await makeRunsHarness();
    const capDay = Date.UTC(hCap.clock.now.getUTCFullYear(), hCap.clock.now.getUTCMonth(), hCap.clock.now.getUTCDate());
    hCap.clock.now = new Date(capDay + 8 * 3600_000);
    // 5 accepted verdicts with NO RunStart + 1 scheduled-served verdict -> 5 of 6 used (still allowed).
    for (let i = 0; i < 5; i++) {
      const at = capDay + (i + 1) * 60_000;
      await hCap.state.putRunRequestRecord({
        v: 1,
        instance_id: hCap.deps.config.config.instance_id,
        request_id: runIdAt(at),
        verdict: "accepted",
        decided: new Date(at).toISOString(),
        run_id: RunId.parse(runIdAt(at)),
      });
    }
    await hCap.state.putRunRequestRecord({
      v: 1,
      instance_id: hCap.deps.config.config.instance_id,
      request_id: runIdAt(capDay + 7 * 60_000),
      verdict: "accepted",
      decided: new Date(capDay + 7 * 60_000).toISOString(),
      run_id: RunId.parse(runIdAt(capDay + 7 * 60_000)),
      served_by: "scheduled",
    });
    const underCapRes = await hCap.get(ALICE, "/runs");
    expect(underCapRes.body).toContain('data-run-allowance="allowed"');
    expect(underCapRes.body).toContain("5 of 6 today");

    // 6th accepted manual request verdict (still without a RunStart marker) exhausts the gate's daily cap -> blocked.
    const sixthAt = capDay + 10 * 60_000;
    await hCap.state.putRunRequestRecord({
      v: 1,
      instance_id: hCap.deps.config.config.instance_id,
      request_id: runIdAt(sixthAt),
      verdict: "accepted",
      decided: new Date(sixthAt).toISOString(),
      run_id: RunId.parse(runIdAt(sixthAt)),
    });
    const capRes = await hCap.get(ALICE, "/runs");
    expect(capRes.body).toContain('data-run-allowance="blocked"');
    expect(capRes.body).toContain("6 of 6 today");

    // Truncated request verdict listing -> unread (never "allowed").
    const hTrunc = await makeRunsHarness();
    Object.assign(hTrunc.state, {
      listRunRequestRecords: () => Promise.resolve({ ids: [], truncated: true }),
    });
    const truncRes = await hTrunc.get(ALICE, "/runs");
    expect(truncRes.body).toContain('data-run-allowance="unread"');
    expect(truncRes.body).not.toContain('data-run-allowance="allowed"');

    // >64 request verdict ids -> unread; getRunRequestRecord failure -> unread.
    const hOverCap = await makeRunsHarness();
    Object.assign(hOverCap.state, {
      listRunRequestRecords: () =>
        Promise.resolve({ ids: Array.from({ length: 65 }, (_, i) => runIdAt(capDay + i * 1000)), truncated: false }),
    });
    expect((await hOverCap.get(ALICE, "/runs")).body).toContain('data-run-allowance="unread"');

    const hRecErr = await makeRunsHarness();
    Object.assign(hRecErr.state, {
      listRunRequestRecords: () => Promise.resolve({ ids: [runIdAt(capDay + 60_000)], truncated: false }),
      getRunRequestRecord: () => Promise.reject(new Error("S3 read error")),
    });
    expect((await hRecErr.get(ALICE, "/runs")).body).toContain('data-run-allowance="unread"');

    // Yesterday's accepted verdict does NOT count toward today's cap, and unstarted/unmanifested/non-failed run listing does NOT block gap.
    const hFilter = await makeRunsHarness();
    const filterDay = Date.UTC(
      hFilter.clock.now.getUTCFullYear(),
      hFilter.clock.now.getUTCMonth(),
      hFilter.clock.now.getUTCDate(),
    );
    hFilter.clock.now = new Date(filterDay + 8 * 3600_000);
    await hFilter.state.putRunRequestRecord({
      v: 1,
      instance_id: hFilter.deps.config.config.instance_id,
      request_id: runIdAt(filterDay - 3600_000),
      verdict: "accepted",
      decided: new Date(filterDay - 3600_000).toISOString(),
      run_id: RunId.parse(runIdAt(filterDay - 3600_000)),
    });
    Object.assign(hFilter.state, {
      listRuns: () =>
        Promise.resolve([
          {
            run_id: RunId.parse(runIdAt(hFilter.clock.now.getTime() - 60_000)),
            started: false,
            manifest: false,
            failed: false,
            post: false,
          },
        ]),
    });
    const filterRes = await hFilter.get(ALICE, "/runs");
    expect(filterRes.body).toContain('data-run-allowance="allowed"');
    expect(filterRes.body).toContain("0 of 6 today");
  });
});
