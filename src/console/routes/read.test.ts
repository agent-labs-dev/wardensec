import { mkdirSync, writeFileSync } from "node:fs";
import { beforeEach, describe, expect, it } from "vitest";
import { renderFinding as showFinding } from "../../cli/show.js";
import { admitValue } from "../../fieldpolicy/finding-value.js";
import { createObsLogger } from "../../log.js";
import {
  event as sampleEvent,
  finding as sampleFinding,
  manifest as sampleManifest,
} from "../../model/__fixtures__/samples.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import type { SnapshotManifest } from "../../model/manifest.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { ahashFor } from "../../normalise/canonical.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { materialAhashOf } from "../../policy/bind.js";
import { DASH_RUN_ID, dashboardInput, dashFid, dashRunId, HOSTILE_NAMES } from "../../render/__fixtures__/dashboard.js";
import { escHtml } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { REGION2, receipt } from "../../rules/__fixtures__/estate.js";
import { detectorRecord, passwordPolicyRecord, twoRegionInput } from "../../rules/__fixtures__/V-002.js";
import { gdFinding } from "../../rules/__fixtures__/V-019.js";
import { cite, citeEvent } from "../../rules/build.js";
import { V002 } from "../../rules/core/V-002.js";
import { buildRuleCtx, RuleCtxInput } from "../../rules/ctx.js";
import { runEngine } from "../../rules/engine.js";
import type { PostRecord, Snapshot, StateStore } from "../../state/s3.js";
import { unchip } from "../__fixtures__/names.js";
import { stubToken, stubVerifier } from "../__fixtures__/signing.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { CONSOLE_CSS_PATH, firstPaintHead } from "../html.js";
import { IntentSigner } from "../intent.js";
import { sentenceHtml } from "../model/cases.js";
import type { WardenState } from "../model/verdict.js";
import {
  CLASS_FACTS,
  DEPLOYER,
  decisionId,
  FP_A,
  HOST,
  HOSTILE_NOTE,
  loadedConfig,
  manifestStub,
  NOW,
  OP_A,
  OPERATORS,
  ROSTER,
  SECRET_REASON,
  VIEWER,
} from "../pages/__fixtures__/console.js";
import { boardAccounts } from "../pages/findings.js";
import { handleConsoleRequest, type RawRequest } from "../server.js";
import type { ConsoleStore } from "../store.js";
import { themeHead } from "../theme.js";
import type { ConsoleDeps, ConsoleHealthRead, KubeReads } from "../types.js";
import { findingSays } from "../words/row.js";
import { dayClockWords, footWords, STATE_LINES, type StateLine } from "../words/verdict.js";
import { NOW_ROUTES } from "./now.js";
import { footerOf, forgetRunReads, READ_ROUTES } from "./read.js";

// loadedConfig is an alb-cognito console (the one provider), so these screens are read behind its header.
const identity = stubVerifier("alb-cognito");
const intents = new IntentSigner(Buffer.alloc(32, 9));

interface World {
  board: DashboardInput | null;
  manifest: SnapshotManifest | null;
  runInputs: Map<string, DashboardInput>;
  runInputReads: string[];
  // Run inputs whose read fails, as a throttled or unreachable bucket would.
  failRunInputs: Set<string>;
  hourlyUnread?: boolean;
  bundleReads: number;
  savedFinding?: Finding;
  savedFindings?: readonly Finding[];
  evidence?: EvidenceRecord;
  snapshot?: Snapshot;
  posts: Map<string, PostRecord>;
  postReads: string[];
  // A failed read of the ledger head, as a throttled bucket would answer it.
  failDecisionHead: boolean;
  kube: KubeReads | undefined;
  health?: ConsoleHealthRead;
  ecsSchedule?: ConsoleDeps["ecsSchedule"];
  // "Run a scan now" (src/console/runstate.ts): the request the console wrote, the gate's verdict and the run's start
  // marker, each read separately so a card can be built from whichever of them exist.
  runRequests: Map<string, unknown>;
  // A request listing that did not fit one page.
  runRequestsTruncated?: boolean;
  runVerdicts: Map<string, unknown>;
  runStarts: Map<string, unknown>;
}

function postRecord(runId: string, pushStatus: number): PostRecord {
  return {
    run_id: runId,
    instance_id: "wardensec",
    posted_at: "2026-09-10T06:04:30Z",
    push_status: pushStatus,
    digest_sha256: "0".repeat(64),
    attempts: 1,
    payloads: 2,
  };
}

function fakeKube(over: Partial<KubeReads> = {}): KubeReads {
  return {
    cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: false, lastScheduleTime: "2026-09-12T06:00:00Z" }),
    activeJobs: () => Promise.resolve([]),
    ...over,
  };
}

function world(over: Partial<World> = {}): World {
  return {
    board: DashboardInput.parse(dashboardInput()),
    manifest: manifestStub(),
    runInputs: new Map(),
    runInputReads: [],
    failRunInputs: new Set(),
    bundleReads: 0,
    posts: new Map([[DASH_RUN_ID, postRecord(DASH_RUN_ID, 200)]]),
    postReads: [],
    failDecisionHead: false,
    kube: fakeKube(),
    runRequests: new Map(),
    runVerdicts: new Map(),
    runStarts: new Map(),
    ...over,
  };
}

// A store that answers from memory with the methods the read routes call, and records which run inputs were read.
function storeOf(w: World): ConsoleStore {
  const bundle = {
    findings: [
      {
        finding_id: dashFid(2),
        fingerprint: FP_A,
        rule_id: "V-013a",
        facts: { ...CLASS_FACTS },
        severity: { assigned: "high" },
      },
    ],
  };
  return {
    dashboard: () => Promise.resolve(w.board),
    runInput: (id: string) => {
      w.runInputReads.push(id);
      if (w.failRunInputs.has(id)) return Promise.reject(new Error("throttled"));
      return Promise.resolve(w.runInputs.get(id) ?? null);
    },
    latestManifest: () => Promise.resolve(w.manifest),
    invalidate: () => undefined,
    state: {
      withProfile: () => ({
        getDashboardCurrent: () => (w.hourlyUnread ? Promise.reject(new Error("unread")) : Promise.resolve(null)),
      }),
      getDashboardHistory: () => Promise.resolve(w.board?.history ?? null),
      ...(() => {
        // The whole listing (first-scan and Now read it) and the page-by-page one (Runs and Rules) list the same runs.
        const runs = () =>
          (w.board?.history.runs ?? []).map((r) => ({
            run_id: r.run_id,
            manifest: true,
            post: w.posts.has(r.run_id),
            started: false,
          }));
        return {
          listRuns: async () => runs(),
          listRunsPartial: async () => ({ runs: runs() }),
        } satisfies Pick<StateStore, "listRuns" | "listRunsPartial">;
      })(),
      getRunRequest: (id: string) => Promise.resolve(w.runRequests.get(id) ?? null),
      listRunRequests: () =>
        Promise.resolve({ ids: [...w.runRequests.keys()].sort(), truncated: w.runRequestsTruncated === true }),
      getRunRequestRecord: (id: string) => Promise.resolve(w.runVerdicts.get(id) ?? null),
      getRunStart: (id: string) => Promise.resolve(w.runStarts.get(id) ?? null),
      getManifest: (id: string) => Promise.resolve(id === DASH_RUN_ID ? w.manifest : null),
      getPost: (id: string) => {
        w.postReads.push(id);
        return Promise.resolve(w.posts.get(id) ?? null);
      },
      getFindings: () => {
        w.bundleReads += 1;
        return Promise.resolve(
          w.savedFindings !== undefined
            ? { run_id: w.board?.run.run_id, findings: w.savedFindings }
            : w.savedFinding === undefined
              ? bundle
              : { run_id: w.board?.run.run_id, findings: [w.savedFinding] },
        );
      },
      getSnapshot: (id: string) => Promise.resolve(w.snapshot?.run_id === id ? w.snapshot : null),
      getEvidence: (_run: string, ref: string) => Promise.resolve(w.evidence?.eid === ref ? w.evidence : null),
      getDecisionHead: () =>
        w.failDecisionHead
          ? Promise.reject(new Error("throttled"))
          : Promise.resolve({ head: { v: 1, head: decisionId(10), hash: "e".repeat(64), count: 10 }, etag: '"1"' }),
    },
  } as unknown as ConsoleStore;
}

function depsOf(w: World): ConsoleDeps {
  return {
    config: loadedConfig(),
    operators: OPERATORS,
    people: ROSTER,
    store: storeOf(w),
    identity,
    intents,
    log: createObsLogger({ level: "silent" }),
    clock: () => NOW,
    newDecisionId: () => decisionId(99),
    newEnrolmentId: () => "E-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
    ...(w.kube === undefined ? {} : { kube: w.kube }),
    ...(w.health === undefined ? {} : { health: () => Promise.resolve(w.health ?? null) }),
    ...(w.ecsSchedule === undefined ? {} : { ecsSchedule: w.ecsSchedule }),
  };
}

async function get(w: World, url: string, email = VIEWER, method = "GET") {
  const raw: RawRequest = { method, url, body: "", headers: { host: HOST, [identity.header]: stubToken(email) } };
  // `/` is Now (routes/now.ts); with no live source it draws the scheduled run's Overview under the not-running state.
  return await handleConsoleRequest(raw, depsOf(w), [...NOW_ROUTES, ...READ_ROUTES]);
}

// Every string in the board fixture that an HTML page must escape: none may reach a page as written.
function hostileStrings(value: unknown, out = new Set<string>()): Set<string> {
  if (typeof value === "string") {
    if (/[<>"']/.test(value)) out.add(value);
  } else if (Array.isArray(value)) {
    for (const v of value) hostileStrings(v, out);
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value)) hostileStrings(v, out);
  }
  return out;
}

const SCREENS = [
  "/",
  "/findings",
  `/${dashFid(1)}`,
  `/${dashFid(2)}`,
  "/runs",
  `/runs/${DASH_RUN_ID}`,
  // /coverage and /clusters are Settings › Watching now and answer with a redirect there.
];
// The decisions screen and the predecessor's config page are gone; their addresses answer 301.
const MOVED: readonly [string, string][] = [
  ["/decisions", "/ledger"],
  ["/decisions/config", "/settings"],
];

// A schedule the CronJob controller would take and this console's reader will not resolve to a time.
const ODD = { schedule: "0 6 30 2 *", suspend: false, lastScheduleTime: null };

const postForms = (body: string) =>
  [
    ...body.matchAll(/<form method="post" action="([^"]+)">\s*<input type="hidden" name="intent" value="([^"]+)">/g),
  ].map((m) => ({ action: m[1] ?? "", intent: m[2] ?? "" }));

describe("the read screens through the console's console endpoint", () => {
  beforeEach(() => forgetRunReads());

  it("serve every screen in the shell with the live status and every environment string escaped", async () => {
    const w = world();
    const hostile = [...hostileStrings(dashboardInput()), HOSTILE_NOTE, SECRET_REASON, DEPLOYER];
    for (const url of SCREENS) {
      for (const email of [VIEWER, OP_A]) {
        const out = await get(w, url, email);
        expect(out.status, url).toBe(200);
        expect(out.headers["content-type"]).toBe("text/html; charset=utf-8");
        const nonce = /nonce-([A-Za-z0-9+/=]+)/.exec(out.headers["content-security-policy"] ?? "")?.[1] ?? "none";
        // The stylesheet is one same-origin, content-addressed file, cached for a year, and not 24 KB of
        // inline CSS re-sent under a fresh nonce on every navigation.
        expect(out.body).toContain(`<link rel="stylesheet" href="${CONSOLE_CSS_PATH}">`);
        // the one inline style is the first-paint rule, under this response's nonce.
        expect(out.body).toContain(firstPaintHead(nonce));
        expect(out.body.replace(firstPaintHead(nonce), "")).not.toContain("<style");
        expect(out.body.match(/<script/g)?.length, url).toBe(2);
        expect(out.body).toContain(themeHead(nonce));
        expect(out.body).toContain(`<script nonce="${nonce}">`);
        // One status block: the rail says when the next full scan is due, by day; the last one is the health line's.
        expect(out.body).not.toContain('data-live="last_run"');
        expect(out.body).toContain('Next full scan <b data-live="next_run">06:00 UTC tomorrow (in 20 h)</b>');
        expect(out.body).toContain('data-live="running">No run in progress</span>');
        expect(out.body).not.toContain("[REDACTED:");
        expect(out.body).not.toMatch(/\sstyle="/);
        expect(out.body).not.toMatch(/\son[a-z]+="/i);
        for (const s of hostile) expect(out.body, `${url} carries ${s}`).not.toContain(s);
      }
    }
    expect((await get(w, `/${dashFid(1)}`)).body).toContain(escHtml(HOSTILE_NAMES.script));
    for (const [url, to] of MOVED) {
      const out = await get(w, url);
      expect([out.status, out.headers.location], url).toEqual([301, to]);
      expect(out.body).toBe("");
    }
  });

  it("render operator forms only for operators, each with an intent for that form and that person", async () => {
    const w = world();
    for (const url of [`/${dashFid(2)}`]) {
      const viewer = await get(w, url);
      const main = viewer.body.slice(viewer.body.indexOf("<main"), viewer.body.indexOf("</main>"));
      expect(main, url).not.toContain('name="intent"');
      expect(main, url).not.toContain('method="post"');
    }
    // the finding page's two forms draft kernel records (Not a problem, Accept all like this), under the authority
    // draft route's form id; the config page offers no overlay form.
    const finding = postForms((await get(w, `/${dashFid(2)}`, OP_A)).body);
    expect(finding.map((f) => f.action)).toEqual(["/authority/suppress/draft", "/authority/accept_class/draft"]);
    for (const f of finding) {
      expect(intents.verify(f.intent, `sub-${OP_A}`, AUTHORITY_DRAFT_FORM, NOW.getTime())).toBe(true);
      expect(intents.verify(f.intent, `sub-${VIEWER}`, AUTHORITY_DRAFT_FORM, NOW.getTime())).toBe(false);
      expect(intents.verify(f.intent, `sub-${OP_A}`, "draft:config", NOW.getTime())).toBe(false);
    }
    // no screen offers a decision-ledger form any more: the decisions screen and its approve and revoke are gone.
  });

  // the ledger head left /api/status with the frozen decision ledger; the answer is the status words.
  it("answer /api/status with the status bar's words and nothing else", async () => {
    const status = async (w: World) => {
      const out = await get(w, "/api/status");
      expect(out.status).toBe(200);
      expect(out.headers["content-type"]).toBe("application/json; charset=utf-8");
      return JSON.parse(out.body) as { view: Record<string, string> };
    };
    expect(await status(world())).toEqual({
      view: {
        last_run: "10 Sep 2026, 06:04 UTC (not all read)",
        next_run: "06:00 UTC tomorrow (in 20 h)",
        running: "No run in progress",
      },
    });
    const busy = await status(
      world({
        kube: fakeKube({
          activeJobs: () => Promise.resolve([{ name: "wardensec-29302438", startTime: "2026-09-12T09:58:00Z" }]),
        }),
      }),
    );
    expect(busy.view.running).toBe("A run is in progress, started 12 Sep 2026, 09:58 UTC");
    const suspended = await status(
      world({
        kube: fakeKube({
          cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: true, lastScheduleTime: null }),
        }),
      }),
    );
    expect(suspended.view.next_run).toBe("suspended");
    const failing = await status(
      world({
        kube: fakeKube({
          cronJob: () => Promise.reject(new Error("Forbidden")),
          activeJobs: () => Promise.reject(new Error("Forbidden")),
        }),
      }),
    );
    expect(failing.view).toEqual({
      last_run: "10 Sep 2026, 06:04 UTC (not all read)",
      next_run:
        "unknown (the scan schedule could not be read). The request failed without a specific reason. Retry after checking the console log.",
      running: "Run status unknown",
    });
    // every unknown names the read it could not make, and the third span is a sentence rather than empty.
    expect((await status(world({ kube: undefined, board: null }))).view).toEqual({
      last_run: "no run yet",
      next_run: "unknown (no Kubernetes reader)",
      running: "Run status unknown",
    });
  });

  it("shows the same partial-run label in the rail and status feed", async () => {
    const board = DashboardInput.parse(dashboardInput());
    const latest = board.history.runs.find((run) => run.run_id === board.run.run_id);
    expect(latest).toBeDefined();
    if (latest === undefined) throw new Error("fixture needs the latest full run");
    board.history.runs = [
      ...board.history.runs.filter((r) => r.run_id !== latest.run_id).slice(-6),
      { ...latest, state: "PARTIAL" },
    ];
    board.run.state = "PARTIAL";
    const w = world({ board });
    const rail = await get(w, "/overview");
    const feed = await get(w, "/api/status");
    const state = (JSON.parse(feed.body) as { view: { last_run: string } }).view.last_run;
    expect(state).toMatch(/\(not all read\)$/);
    expect(rail.body).toMatch(/class="tick tick-partial" aria-label="[^"]+: not all read"/);
  });

  it("reject paths that are not a finding or run id, and say when a well-formed one is unknown", async () => {
    const w = world();
    for (const url of [
      "/f/0OIl000000",
      "/f/abc",
      "/f/",
      `/${dashFid(2)}/extra`,
      "/runs/not-a-run",
      `/runs/${DASH_RUN_ID}/x`,
      "/findings/",
      "/api/status/x",
    ]) {
      expect((await get(w, url)).status, url).toBe(404);
    }
    expect((await get(w, `/${dashFid(2)}`, OP_A, "POST")).status).toBe(405);
    const unknown = await get(w, "/f/zzzzzzzzzz");
    expect(unknown.status).toBe(404);
    // "the latest scan results", not "the current findings": the fixture board is two days old, and the same card
    // carries the freshness banner that says so.
    expect(unknown.body).toContain("is not in the latest scan results");
    expect(unknown.body).toContain(BANNER);
    const noRun = await get(w, `/runs/${"0".repeat(26)}`);
    expect(noRun.status).toBe(404);
    expect(noRun.body).toContain("Warden has no record of run");
  });

  // The same card answered both "the last run did not find this" and "there has never been a run", and the second is
  // the state a fresh install is in. Told a finding "may have been fixed before that run", a stranger who pasted a
  // link has been sold a run this install has never had. The chat screen already told the two apart
  // (renderChatMissing's no_board); this is the finding page catching up.
  it("keeps a recorded finding available and distinguishes an unread hourly board from a missing finding", async () => {
    const w = world({ hourlyUnread: true });
    expect((await get(w, `/${dashFid(2)}`)).status).toBe(200);
    const absent = await get(w, `/${dashFid(999)}`);
    expect(absent.status).toBe(503);
    expect(absent.body).toContain("could not be read");
  });

  it("does not invent a last run for a finding link opened before any board exists", async () => {
    const fresh = await get(world({ board: null }), `/${dashFid(2)}`);
    expect(fresh.status).toBe(404);
    expect(fresh.body).toContain("No run has written a board");
    expect(fresh.body).toContain(dashFid(2));
    expect(fresh.body).not.toContain("is not in the latest scan results");
    expect(fresh.body).not.toContain("It may have been fixed before that run");
    // And it says what it does know about when a board is coming, in the schedule's own words.
    expect(fresh.body).toContain("The next scheduled scan starts at 13 Sep 2026, 06:00 UTC.");

    const parked = await get(
      world({
        board: null,
        kube: fakeKube({
          cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: true, lastScheduleTime: null }),
        }),
      }),
      `/${dashFid(2)}`,
    );
    expect(parked.body).toContain("is suspended, so no scan is scheduled to write one.");
    expect(parked.body).not.toContain("The next scheduled scan starts at");
  });

  it("read the finding's state across the newest 30 runs", async () => {
    const w = world();
    const board = w.board;
    if (board === null) throw new Error("world has a board");
    const older = board.history.runs.slice(-30, -1).map((r) => r.run_id);
    const earlier = DashboardInput.parse(dashboardInput());
    earlier.findings = earlier.findings.map((f) => (f.fid === dashFid(2) ? { ...f, state: "NEW" as const } : f));
    for (const runId of older.slice(-2)) w.runInputs.set(runId, earlier);

    const out = await get(w, `/${dashFid(2)}?recorded=${decisionId(1)}`);
    expect(out.status).toBe(200);
    expect(new Set(w.runInputReads)).toEqual(new Set(older));
    expect(w.runInputReads).toHaveLength(29);
    expect(w.runInputReads).not.toContain(DASH_RUN_ID);
    expect(out.body).toContain("Across the last 30 runs");
    expect(out.body).toContain('<td class="num">1</td><td><span class="state st-CHANGED">changed</span></td>');
    expect(out.body).toContain('<td class="num">2</td><td><span class="state st-NEW">new</span></td>');
    expect(out.body).toContain('<td class="num">27</td><td><span class="muted">not recorded for that scan</span></td>');
    // no decision ledger is read, so the page lists no decisions.
    expect(out.body).not.toContain("Decisions on this finding");
    // no recorded flash (nothing records a decision-ledger record any more).
    expect(out.body).not.toContain(`Decision ${decisionId(1)} is recorded`);
    expect((await get(w, `/${dashFid(2)}?recorded=<script>`)).body).not.toContain('class="flash');
  });

  // The header names the finding a reader opened; its handle is a support detail, never the breadcrumb.
  it("head a finding's page with its sentence, not its handle", async () => {
    const w = world();
    const f = w.board?.findings.find((x) => x.fid === dashFid(2));
    if (f === undefined) throw new Error("world has the finding");
    const out = await get(w, `/${dashFid(2)}`);
    const says = sentenceHtml(findingSays(f, boardAccounts(w.board as DashboardInput).length));
    expect(out.body).toContain(`<a href="/findings">Findings</a><span class="sep">›</span>${says}</span>`);
    expect(out.body).toContain(`<h1>${says}</h1>`);
    expect(out.body).not.toContain(`<span class="sep">›</span>${dashFid(2)}`);
  });

  it("reuses the past run inputs and reads evidence from each finding's own bundle", async () => {
    const w = world();
    expect((await get(w, `/${dashFid(2)}`)).status).toBe(200);
    expect(w.runInputReads).toHaveLength(29);
    expect(w.bundleReads).toBe(1);
    w.runInputReads.length = 0;
    const second = await get(w, `/${dashFid(1)}`, OP_A);
    expect(second.status).toBe(200);
    expect(second.body).toContain("Across the last 30 runs");
    expect(w.runInputReads).toEqual([]);
    expect(w.bundleReads).toBe(2);
  });

  it("puts the regional listing before the cited account record in the evidence, download and brief", async () => {
    const base = dashboardInput();
    const record = { ...passwordPolicyRecord(), collector_run_id: DASH_RUN_ID };
    record.ahash = ahashFor(record.material, record.fingerprints);
    const empty = receipt("guardduty", { region: REGION2, items: 0 });
    const denied = receipt("guardduty", { region: REGION2, status: "FAILED", items: 0 });
    for (const regional of [empty, denied]) {
      const input = twoRegionInput({ evidence: [record, detectorRecord()] });
      const receipts = (input.receipts ?? []).map((r) =>
        r.collector === "guardduty" && r.region === REGION2 ? regional : r,
      );
      const data = RuleCtxInput.parse({ ...input, receipts });
      const ctx = buildRuleCtx(data);
      const check = regional.status === "OK" ? "gd_detector_absent" : "gd_detector_unobserved";
      const savedFinding = runEngine([V002], ctx, "detect").findings.find((f) => f.facts.check === check);
      if (!savedFinding) throw Error("missing GuardDuty finding");
      if (regional.status === "OK") {
        expect(savedFinding.evidence).toEqual([
          {
            ref: "e/DmdCKYyTP3Rp",
            fields: [],
            ahash_at_eval: "3b3e99fe7f0d18ef58dc78ba5e697a0975cec9132c72535814c07cd8ee375467",
          },
        ]);
        expect(savedFinding.region).toBeUndefined();
        expect(savedFinding.facts.absent_region_1).toBe(REGION2);
        expect(savedFinding.fingerprint).toBe(V002.fingerprint(savedFinding));
        expect(materialAhashOf(savedFinding, { byEid: () => record })).toBe(
          "5d1d98a2af83ccb891927a5328d30e53cf3d0187e693d741e658d4da79496098",
        );
      }
      const row = base.findings[0];
      if (!row) throw Error("missing board row");
      const { region: _region, ...fixtureRow } = row;
      const board = {
        ...base,
        run: { ...base.run, started: record.observed_at, finished: savedFinding.last_seen },
        findings: [
          {
            ...fixtureRow,
            fid: savedFinding.finding_id,
            rule_id: savedFinding.rule_id,
            title: savedFinding.title,
            ...(savedFinding.region === undefined ? {} : { region: savedFinding.region }),
            state: savedFinding.state,
            evidence: [record.eid],
          },
        ],
      };
      const manifest = manifestStub({
        run_id: board.run.run_id,
        started: record.observed_at,
        finished: savedFinding.last_seen,
        coverage: { ...sampleManifest().coverage, receipts: data.receipts },
      });
      const w = world({ board, manifest, savedFinding, evidence: record });
      const url = `/${savedFinding.finding_id}`;
      const page = await get(w, url);
      const brief = page.body.match(/id="agent-prompt" tabindex="0">([\s\S]*?)<\/pre>/)?.[1];
      const download = await get(w, `${url}?format=json`);
      if (process.env.WD_TRUTH_EVIDENCE) {
        mkdirSync(process.env.WD_TRUTH_EVIDENCE, { recursive: true });
        writeFileSync(`${process.env.WD_TRUTH_EVIDENCE}/guardduty-${regional.status}.html`, page.body);
      }
      expect(page.status).toBe(200);
      expect(download.status).toBe(200);
      expect(brief).toBeDefined();
      const line = "guardduty:ListDetectors in us-west-2 returned no detector.";
      if (regional.status === "OK") {
        const html = page.body.split("<h3>Evidence</h3>")[1]?.split("<ul>")[0] ?? "";
        expect(html).toMatch(/^<p>guardduty:ListDetectors in us-west-2 returned no detector\. Receipt:/);
        for (const other of [
          [],
          [denied, empty],
          [{ ...empty, region: "us-east-1" }],
          [{ ...empty, items: 1 }],
          [{ ...empty, account: "222222222222" }],
        ]) {
          const mismatch = world({
            board,
            savedFinding,
            evidence: record,
            manifest: { ...manifest, coverage: { ...manifest.coverage, receipts: other } },
          });
          expect((await get(mismatch, url)).body).not.toContain("returned no detector");
        }
      }
      if (regional.status === "OK") {
        const old = world({
          board,
          savedFinding,
          evidence: record,
          manifest: {
            ...manifest,
            started: "2000-01-01T00:00:00Z",
            finished: "2000-01-01T01:00:00Z",
          },
        });
        const unavailable = await get(old, url);
        expect(unavailable.body).not.toContain("returned no detector");
        expect(unavailable.body).toContain("Matching GuardDuty receipt unavailable");
        if (process.env.WD_TRUTH_EVIDENCE)
          writeFileSync(`${process.env.WD_TRUTH_EVIDENCE}/guardduty-unavailable.html`, unavailable.body);
        const otherRun = world({
          board,
          savedFinding,
          evidence: record,
          manifest: { ...manifest, run_id: dashRunId(99) },
        });
        expect((await get(otherRun, url)).body).not.toContain("returned no detector");
        expect(page.body).toContain(
          `Receipt: account ${savedFinding.account}, Region ${REGION2}, scan ${board.run.run_id}`,
        );
        expect(page.body).toContain("it does not establish GuardDuty detector absence");
      }
      for (const body of [
        page.body.split("<h3>Evidence</h3>")[1]?.split("</section>")[0] ?? "",
        brief ?? "",
        download.body,
      ]) {
        if (regional.status !== "OK") {
          expect(body).not.toContain("returned no detector");
          continue;
        }
        expect(body).toContain(line);
        expect(body.indexOf(line)).toBeLessThan(body.indexOf("Contextual cited account record"));
        expect(body.indexOf("Contextual cited account record")).toBeLessThan(
          body.indexOf("iam:GetAccountPasswordPolicy"),
        );
      }
    }
  });

  it("follows only exact cited inventory and trail records", async () => {
    const base = dashboardInput();
    const row = base.findings[0];
    if (row === undefined) throw new Error("fixture has a finding");
    const native = gdFinding("evidence-link", { severity: 8.7 });
    const record = { ...native, collector_run_id: DASH_RUN_ID };
    record.ahash = ahashFor(record.material, record.fingerprints);
    const event = { ...sampleEvent(), time: record.observed_at, event_name: "GetAccountSummary", read_only: true };
    const savedFinding: Finding = {
      ...sampleFinding(),
      rule_id: "V-019",
      first_seen: record.observed_at,
      last_seen: record.observed_at,
      evidence: [cite(record, ["material.Severity"]), citeEvent(event, ["event_name"])],
    };
    const board = {
      ...base,
      run: { ...base.run, started: record.observed_at },
      findings: [{ ...row, fid: savedFinding.finding_id, rule_id: savedFinding.rule_id }],
    };
    const snapshot = {
      schema_version: "1.0",
      instance_id: loadedConfig().config.instance_id,
      run_id: DASH_RUN_ID,
      events: [event],
      evidence: [],
    };
    const w = world({ board, savedFinding, evidence: record, snapshot });
    const url = `/${savedFinding.finding_id}`;
    const page = await get(w, url);
    expect(page.status).toBe(200);
    expect(page.body).toContain('id="evidence"');
    for (const ref of [record.eid, event.tid]) {
      expect(page.body).toContain(`href="#${encodeURIComponent(`evidence-${ref}`)}"`);
      expect(page.body).toContain(`id="evidence-${ref}"`);
    }
    expect(page.body).toContain("<code>GetAccountSummary</code>");
    expect(page.body).toContain(event.account);
    expect(page.body).toContain(event.region);
    expect(page.body).toContain("<code>Severity</code> 8.7");
    const runLink = `<a href="/runs/${encodeURIComponent(DASH_RUN_ID)}">read by run ${DASH_RUN_ID}</a>`;
    expect(page.body.split(runLink)).toHaveLength(3);
    const exported = await get(w, `${url}?format=json`);
    expect(JSON.parse(exported.body).records).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ ref: event.tid, observed_at: event.time, run: DASH_RUN_ID }),
        expect.objectContaining({ ref: record.eid, run: DASH_RUN_ID }),
      ]),
    );

    w.snapshot = { ...snapshot, events: [{ ...event, event_name: "GetCallerIdentity" }] };
    w.evidence = { ...record, material: { ...record.material, Severity: 1 } };
    const unread = await get(w, url);
    expect(unread.body).not.toContain('href="#evidence-');
    expect(unread.body).toContain("cited trail record is unavailable");
    expect(unread.body).not.toContain("GetCallerIdentity");
    delete w.evidence;
    w.snapshot = { ...snapshot, events: [] };
    const absent = await get(w, url);
    expect(absent.body).not.toContain('href="#evidence-');
    expect(absent.body).toContain("has no saved copy of the cited record");
    expect(absent.body).toContain("recording snapshot has no matching event");
  });

  it("passes the stored finding assessment to /f/:id for severity explanation and empty-Region GuardDuty exception", async () => {
    const base = dashboardInput();
    const row = base.findings[0];
    if (row === undefined) throw new Error("fixture has a finding");
    const savedFinding: Finding = {
      ...sampleFinding(),
      rule_id: "V-002",
      title: "GuardDuty protection feature disabled",
      region: "us-east-1",
      facts: { check: "gd_feature_off", optional_workloads: "none" },
      severity: { floor: "low", ceiling: "medium", assigned: "low", reasons: [] },
    };
    const board = {
      ...base,
      findings: [
        {
          ...row,
          fid: savedFinding.finding_id,
          rule_id: "V-002",
          title: "GuardDuty protection feature disabled",
          severity: "low" as const,
          state: "OPEN" as const,
          region: "us-east-1",
        },
      ],
    };
    const page = await get(world({ board, savedFinding }), `/${savedFinding.finding_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain("<summary>Why this severity</summary>");
    expect(page.body).toContain("The rule&#39;s range is Low to Medium.");
    expect(page.body).toContain('href="/settings/change/guardduty.empty_region_exceptions"');
    expect(page.body).toContain(`would cover in ${savedFinding.account}:us-east-1, so the finding is Low.`);
    expect(page.body).not.toContain('href="/settings/change/guardduty.optional_protections"');
  });

  it("uses the same deciding facts and cited values in the page, copied brief and JSON export", async () => {
    const credential = ["sk", "fixture_example_1234"].join("_");
    const connection = "postgres://user:example-password@database.invalid/db";
    const type = `UnauthorizedAccess:IAMUser/${credential}`;
    const native = gdFinding("evidence-view", { type, severity: 8.7 });
    const record = { ...native, collector_run_id: DASH_RUN_ID };
    record.ahash = ahashFor(record.material, record.fingerprints);
    const stored = sampleFinding();
    const savedFinding: Finding = {
      ...stored,
      rule_id: "V-019",
      title: "GuardDuty severe finding",
      first_seen: record.observed_at,
      last_seen: record.observed_at,
      cluster: admitValue(credential, "cluster", keyedHasher()),
      evidence: [cite(record, ["material.Type", "material.Severity"])],
      facts: {
        gd_severity: 8.7,
        native_provider: "guardduty",
        native_type: admitValue(type, "native_type", keyedHasher()),
      },
    };
    const unrelated = "legacy board observation should never supply deciding facts";
    const base = dashboardInput();
    const row = base.findings[0];
    if (row === undefined) throw new Error("fixture has a finding");
    const board = {
      ...base,
      run: { ...base.run, started: record.observed_at },
      findings: [
        {
          ...row,
          fid: savedFinding.finding_id,
          rule_id: savedFinding.rule_id,
          cluster: admitValue(credential, "cluster", keyedHasher()),
          observed: unrelated,
          agent: unrelated,
          resources: row.resources.map((resource) => ({ ...resource, name: connection })),
        },
      ],
    };
    const w = world({ board, savedFinding, evidence: record });
    const url = `/${savedFinding.finding_id}`;
    const page = await get(w, url);
    const exported = await get(w, `${url}?format=json`);
    const readback = showFinding({
      run_id: DASH_RUN_ID,
      latest: true,
      scan: board.run,
      finding: savedFinding,
      cited: [record],
      missing: [],
    });
    const brief = page.body.match(/id="agent-prompt" tabindex="0">([\s\S]*?)<\/pre>/)?.[1];
    expect(page.body).toContain("<code>guardduty:GetFindings</code>");
    expect(page.body).toContain("<h2>GuardDuty record</h2>");
    expect(page.body).toMatch(/<dt>Where<\/dt><dd>[^<]*a cluster with a hidden name</);
    const list = await get(w, "/findings");
    expect(list.body).toMatch(/<span class="c-where" hidden>[^<]*a cluster with a hidden name</);
    expect(list.body).not.toMatch(/withheld/i);
    expect(list.body).not.toContain(credential);
    expect(page.body).toContain("<code>Severity</code> 8.7");
    expect(brief).toContain("- Severity = 8.7");
    expect(readback).toContain("- Severity = 8.7");
    expect(exported.headers["content-type"]).toContain("application/json");
    expect(JSON.parse(exported.body)).toMatchObject({
      scope: {
        account: savedFinding.account,
        region: savedFinding.region,
        cluster: "Value withheld by the secret check.",
      },
      facts: expect.arrayContaining([
        { field: "native_type", value: "Value withheld by the secret check.", meaning: expect.any(String) },
      ]),
      records: [
        {
          api: record.source.api,
          account: record.source.account,
          region: record.source.region,
          observed_at: record.observed_at,
          values: [
            { field: "Type", value: "Value withheld by the secret check." },
            { field: "Severity", value: "8.7" },
          ],
        },
      ],
    });
    for (const output of [page.body, brief ?? "", exported.body, readback]) {
      expect(output).toContain("Value withheld by the secret check.");
      for (const raw of [credential, connection, "example-password", unrelated, "InstanceDetails", "STR#0401"]) {
        expect(output).not.toContain(raw);
      }
    }
  });

  it("names every alert whose GuardDuty type looks like a secret, and prints no part of the type", async () => {
    const credential = ["sk", "fixture_example_1234"].join("_");
    const base = dashboardInput();
    const rows = base.findings.slice(0, 2).map((f) => ({ ...f, rule_id: "V-019", state: "NEW" as const }));
    const savedFindings = rows.map((row) => ({
      ...sampleFinding(),
      finding_id: row.fid,
      rule_id: "V-019" as const,
      facts: {
        native_provider: "guardduty",
        native_open: true,
        native_type: admitValue(`UnauthorizedAccess:EC2/${credential}`, "native_type", keyedHasher()),
        native_region: "us-east-1",
        native_entity_h: "a".repeat(32),
        resource_type: "Instance",
        gd_severity: 8,
      },
    }));
    const out = await get(world({ board: { ...base, findings: rows }, savedFindings }), "/findings?rule=V-019");
    expect(out.body).toContain("1 more alert of this type</summary>");
    for (const row of rows) {
      const link = out.body.match(new RegExp(`<a href="/${row.fid}"[\\s\\S]*?</a>`))?.[0] ?? "";
      expect(unchip(link), row.fid).toContain(`‹${escHtml(row.resources[0]?.name ?? "")}›`);
      expect(link, row.fid).toContain(": GuardDuty says that something is wrong here.");
    }
    expect(out.body).not.toMatch(/withheld/i);
    expect(out.body).not.toContain(credential);
  });

  it("never keep a run input that could not be read: the next view reads that run again, and only that run", async () => {
    const w = world();
    const board = w.board;
    if (board === null) throw new Error("world has a board");
    const flaky = board.history.runs.at(-5)?.run_id ?? "";
    w.failRunInputs.add(flaky);
    const first = await get(w, `/${dashFid(2)}`);
    expect(first.body).toContain(
      '<span class="warn">The evidence could not be read. The result is incomplete. Check the source scan in Runs.</span>',
    );
    expect(w.runInputReads).toHaveLength(29);
    w.failRunInputs.clear();
    w.runInputReads.length = 0;
    const again = await get(w, `/${dashFid(2)}`);
    expect(w.runInputReads).toEqual([flaky]);
    expect(again.body).not.toContain(
      '<span class="warn">The evidence could not be read. The result is incomplete. Check the source scan in Runs.</span>',
    );
  });

  it("read post records for the rows on the page alone, and show a failed post as failed", async () => {
    const input = DashboardInput.parse(dashboardInput());
    const template = input.history.runs[0];
    if (template === undefined) throw new Error("fixture has history");
    input.history = {
      schema_version: 1,
      runs: Array.from({ length: 120 }, (_, i) => ({ ...template, run_id: dashRunId(i) })),
    };
    const w = world({ board: input });
    w.posts = new Map(
      Array.from({ length: 120 }, (_, i): [string, PostRecord] => [
        dashRunId(i),
        postRecord(dashRunId(i), i === 60 ? 500 : 200),
      ]),
    );
    const out = await get(w, "/runs?page=2");
    expect(out.status).toBe(200);
    // Page 2, newest first, is runs 69 down to 20: fifty post records and nothing past the page.
    expect(w.postReads).toHaveLength(50);
    expect(new Set(w.postReads)).toEqual(new Set(Array.from({ length: 50 }, (_, i) => dashRunId(69 - i))));
    const row = out.body.slice(out.body.indexOf(`/runs/${dashRunId(60)}"`)).split("</tr>")[0] ?? "";
    expect(row).toContain('<td data-label="Alerts"><span class="warn">Alerts not delivered (HTTP 500)</span></td>');
    expect(row).not.toMatch(/Sent: \d+/);
    expect(out.body.match(/<td data-label="Alerts">Sent: \d+<\/td>/g)).toHaveLength(49);
  });

  it("filter the findings through the query string", async () => {
    const out = await get(world(), "/findings?sev=critical&state=open");
    const sevs = [...out.body.matchAll(/class="row sev-([a-z]+)"/g)].map((m) => m[1]);
    expect(sevs).toHaveLength(7);
    expect(new Set(sevs)).toEqual(new Set(["critical"]));
    // The severity filter is a pressed chip in the page header, not a row of selects and an Apply button.
    expect(out.body).toContain('data-sev="critical" href="/findings?state=open"');
    expect(out.body).toContain('aria-pressed="true"');
  });

  it("degrade a screen instead of failing it when Kubernetes cannot be read", async () => {
    const w = world({
      kube: fakeKube({
        cronJob: () => Promise.reject(new Error("Forbidden")),
        activeJobs: () => Promise.reject(new Error("Forbidden")),
      }),
    });
    const home = await get(w, "/");
    expect(home.status).toBe(200);
    expect(home.body).toContain(
      'data-live="next_run">unknown (the scan schedule could not be read). The request failed without a specific reason. Retry after checking the console log.</b>',
    );
    expect(home.body).toContain('data-live="running">Run status unknown</span>');
    const none = world({ board: null });
    for (const url of ["/", "/findings", "/runs"]) {
      expect((await get(none, url)).status, url).toBe(200);
    }
    expect((await get(none, `/${dashFid(2)}`)).status).toBe(404);
  });
});

// what the console says about itself. The fixture board finished 2026-09-10 06:04 and NOW is 2026-09-12 10:00, so on
// the fixture's daily 06:00 schedule the run due 2026-09-11 never arrived.
const BANNER = 'class="banner warn"';
// The finding page is aged with the rest: it is the one screen that renders the Decide form, so an operator acts there
// on what the board saw. A past run, a decision and the config in git do not claim to be now.
const AGED = ["/findings", `/${dashFid(1)}`];
const UNAGED = ["/runs", `/runs/${DASH_RUN_ID}`, "/decisions/config", "/decisions"];
// Home says it too, in the one line of Warden's state. The health record is what says that a scan is late or failed.
const HOME = "/";

function boardFinished(finished: string): DashboardInput {
  const raw = dashboardInput();
  return DashboardInput.parse({ ...raw, run: { ...raw.run, finished } });
}

const CURRENT = boardFinished("2026-09-12T06:04:10Z");

/** The health record that goes with a board: how old its full scan is, and the one check that fails on it, if any. */
function healthFor(board: DashboardInput, fails?: "cadence.full" | "run.state"): ConsoleHealthRead {
  const full = healthVerdict("full");
  const age = (NOW.getTime() - Date.parse(board.run.finished)) / 1000;
  return {
    full: {
      ...full,
      as_of: NOW.toISOString(),
      checks: full.checks.map((c) => ({
        ...c,
        ...(c.id === "cadence.full" ? { value: age } : {}),
        ...(c.id === fails ? { status: "fail" as const } : {}),
      })),
      ...(fails === undefined
        ? {}
        : { verdict: "failing", driver: "scanner", headline: "failing", slots: { check: fails, n: 1 } }),
    },
    integrity: healthVerdict("integrity"),
    reads: { ok: 900, wanted: 900, unwatched: 0 },
    defend_on: false,
  };
}

/** Home says the state in its first lines, above the list of what to fix, and the menu says the same in one word. */
function homeSays(body: string, state: WardenState, line?: StateLine) {
  const at = body.indexOf(`data-warden-state="${state}"`);
  expect(at, state).toBeGreaterThan(-1);
  expect(at, state).toBeLessThan(body.indexOf('id="fix-first"'));
  expect(body).toMatch(new RegExp(`data-rail-checks[^>]*>${footWords(state, 1)}<`));
  if (line !== undefined) expect(body).toContain(`<b>${escHtml(line.lead)}</b> ${sentenceHtml(line.rest)}`);
}

describe("the console's own freshness", () => {
  beforeEach(() => forgetRunReads());

  it("warns before scan results on every screen that draws them from an older scan", async () => {
    const w = world();
    for (const url of AGED) {
      const out = await get(w, url);
      expect(out.body, url).toContain(
        "The last full scan finished 2 days ago and the next one was due 28 hours ago. Everything below is what that scan saw.",
      );
      expect(out.body.indexOf(BANNER), url).toBeGreaterThan(-1);
      // Above whatever the screen leads with: an <h1> where it has one, and the list itself on the findings screen,
      // which carries a breadcrumb in the page header instead.
      const h1 = out.body.search(/<h1[\s>]/);
      const leads = h1 > -1 ? h1 : out.body.indexOf('class="list"');
      expect(leads, url).toBeGreaterThan(-1);
      expect(out.body.indexOf(BANNER), url).toBeLessThan(leads);
    }
    const board = DashboardInput.parse(dashboardInput());
    const late = await get(world({ board, health: healthFor(board, "cadence.full") }), HOME);
    homeSays(late.body, "not-watching", STATE_LINES.scan_late(dayClockWords(board.run.finished, NOW.getTime()), false));
    expect(late.body).toContain("The last one ended 10 September, 06:04 UTC.");
    // A past run, a decision and the config in git do not claim to be now, so they are not aged.
    for (const url of UNAGED) expect((await get(w, url)).body, url).not.toContain(BANNER);
  });

  it("says nothing when the run that should be current has arrived", async () => {
    const w = world({ board: CURRENT });
    for (const url of AGED) {
      const out = await get(w, url);
      expect(out.body, url).not.toContain(BANNER);
      expect(out.body, url).toContain('data-live="next_run">06:00 UTC tomorrow (in 20 h)</b>');
    }
    const home = await get(world({ board: CURRENT, health: healthFor(CURRENT) }), HOME);
    homeSays(home.body, "gaps");
    expect(home.body).toContain('data-live="next_run">06:00 UTC tomorrow (in 20 h)</b>');
  });

  it("names a suspended schedule as suspended rather than leaving it gray in the status bar", async () => {
    const suspended = world({
      board: CURRENT,
      kube: fakeKube({
        cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: true, lastScheduleTime: null }),
      }),
    });
    for (const url of AGED) {
      const out = await get(suspended, url);
      expect(out.body, url).toContain(BANNER);
      expect(out.body, url).toContain("The scan schedule is suspended, so no new full scan will start.");
      expect(out.body, url).toContain('data-live="next_run">suspended</b>');
    }
    // Home has no banner: there the menu says it, and the state turns red once the next scan is late.
    expect((await get(suspended, HOME)).body).toContain('data-live="next_run">suspended</b>');
  });

  it("says the schedule is unknown, never that it is current, when the console cannot read it", async () => {
    for (const [kube, words] of [
      [undefined, "unknown (no Kubernetes reader)"],
      [
        fakeKube({ cronJob: () => Promise.reject(new Error("Forbidden")) }),
        "unknown (the scan schedule could not be read). The request failed without a specific reason. Retry after checking the console log.",
      ],
      [fakeKube({ cronJob: () => Promise.resolve(null) }), "unknown (no wardensec CronJob)"],
      [fakeKube({ cronJob: () => Promise.resolve(ODD) }), "unknown (the schedule was not understood)"],
    ] as const) {
      const w = world({ board: CURRENT, kube });
      const out = await get(w, "/");
      expect(out.body, words).toContain(`data-live="next_run">${words}</b>`);
      // Unknown is not a warning to a reader — it is a row on /setup — but it is never rendered as healthy either.
      expect(out.body, words).not.toContain(BANNER);
      homeSays(out.body, "gaps");
      expect((await get(w, "/findings")).body, words).not.toContain(BANNER);
      expect(out.body, words).not.toContain('data-live="running"></span>');
    }
  });

  it("says a failed run failed, and says it beside the overdue sentence when both are true", async () => {
    const raw = dashboardInput();
    const failed = DashboardInput.parse({
      ...raw,
      run: { ...raw.run, finished: "2026-09-12T06:04:10Z", state: "FAILED" },
    });
    const out = await get(world({ board: failed }), "/findings");
    expect(out.body).toContain("The last full scan failed, so what is below is only what it saw before it stopped.");
    const home = await get(world({ board: failed, health: healthFor(failed, "run.state") }), HOME);
    homeSays(home.body, "not-watching", STATE_LINES.scan_failed("today, 06:04 UTC", false));

    const both = DashboardInput.parse({ ...raw, run: { ...raw.run, state: "FAILED" } });
    const aged = await get(world({ board: both }), "/findings");
    expect(aged.body).toContain("The last full scan failed");
    expect(aged.body).toContain("was due 28 hours ago");
  });

  it("points a console with no board yet at the setup it may still be running", async () => {
    const out = await get(world({ board: null }), "/");
    expect(out.status).toBe(200);
    // Now says it in one hero: the state, the sentence, the facts with the next scan, and Runs as the one action.
    expect(out.body).toContain("Waiting for your first scan.");
    expect(out.body).toContain(
      "No scan has run on this install yet · The next scheduled scan starts at 13 Sep 2026, 06:00 UTC",
    );
    expect(out.body).toContain('<a class="button primary" href="/runs">Open Runs</a>');
    expect(out.body).not.toContain("No full scan results yet.");
    // The Overview page still tells the same story in its own card.
    const overview = await get(world({ board: null }), "/overview");
    expect(overview.body).toContain('<a href="/overview" aria-current="page">Overview</a>');
    expect(overview.body).not.toContain('<a href="/" aria-current="page">Home');
    expect(overview.body).toContain("No full scan results yet.");
    expect(overview.body).toContain('continue on <a href="/install">Install</a>');
    expect(overview.body).toContain("The next scheduled scan starts at 13 Sep 2026, 06:00 UTC.");

    // And admits it cannot say when, rather than leaving the sentence off — naming which of the four no-time states
    // it is in, because a suspended CronJob is one the reader can un-suspend and a failed read is not.
    const blind = await get(world({ board: null, kube: undefined }), "/");
    expect(blind.body).toContain('<a class="button primary" href="/runs">Open Runs</a>');
    expect(blind.body).toContain("This console has no Kubernetes reader, so it cannot say when the next scan starts");

    const parked = await get(
      world({
        board: null,
        kube: fakeKube({
          cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: true, lastScheduleTime: null }),
        }),
      }),
      "/",
    );
    expect(parked.body).toContain("The scan schedule 0 6 * * * is suspended, so no scan is scheduled to write one");
    expect(parked.body).not.toContain("The console could not read the scan schedule");
    expect(parked.body).not.toContain("The next scheduled scan starts at");

    const none = await get(world({ board: null, kube: fakeKube({ cronJob: () => Promise.resolve(null) }) }), "/");
    expect(none.body).toContain("There is no CronJob named wardensec in the wardensec namespace");
    expect(none.body).not.toContain("The console could not read the scan schedule");
  });

  it("carries no decisions notice on any screen the poller runs on, and reads no ledger head", async () => {
    const w = world({ failDecisionHead: true });
    for (const url of SCREENS) {
      const out = await get(w, url);
      expect(out.body, url).not.toContain('id="decisions-changed"');
    }
    const api = await get(w, "/api/status");
    expect(api.status).toBe(200);
    expect(Object.keys(JSON.parse(api.body) as Record<string, unknown>)).toEqual(["view"]);
  });

  // again. Nothing records a decision-ledger record any more, so a `recorded` query is no flash at all and promises no
  // run, parked or not. This replaces the recorded-flash test, whose subject was deleted.
  it("promises no run for a recorded query, on a parked scanner or a running one", async () => {
    const w = world({
      kube: fakeKube({
        cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: true, lastScheduleTime: null }),
      }),
    });
    const out = await get(w, `/${dashFid(1)}?recorded=${decisionId(1)}`);
    expect(out.status).toBe(200);
    expect(out.body).not.toContain("so none is scheduled");
    expect(out.body).not.toContain("It applies at the next run");

    const running = await get(world(), `/${dashFid(1)}?recorded=${decisionId(1)}`);
    expect(running.body).not.toContain("It applies at the next run");
  });
});

// "Run a scan now" (src/run/gate.ts). One operator form on one page, and a state under it that is
// read back rather than assumed. The button's whole promise is that the request is recorded and signed.
describe("the Runs page's request card", () => {
  const REQ = "01M2AQPJA0040G2081040G2081";
  const RUN = "01M2AQZZZZ040G2081040G2081";

  it("offers the form to an operator and never to a viewer", async () => {
    const w = world();
    const operator = await get(w, "/runs", OP_A);
    expect(postForms(operator.body).map((f) => f.action)).toContain("/runs/request");
    expect(operator.body).toContain("Run a scan now");
    const viewer = await get(w, "/runs", VIEWER);
    expect(postForms(viewer.body).map((f) => f.action)).not.toContain("/runs/request");
  });

  // A request nothing will pick up would sit under console/runs/ until its own window closed, and the operator would
  // read the silence as progress. The button refuses instead, and names what to un-suspend.
  it("refuses the button on a suspended schedule, and says which object to un-suspend", async () => {
    const w = world({
      kube: fakeKube({
        cronJob: () => Promise.resolve({ schedule: "*/2 * * * *", suspend: true, lastScheduleTime: null }),
      }),
    });
    const out = await get(w, "/runs", OP_A);
    expect(postForms(out.body).map((f) => f.action)).not.toContain("/runs/request");
    expect(out.body).toContain("no scheduled scan will fire");
    expect(out.body).toContain("Un-suspend the wardensec CronJob");
  });

  it("says the request is recorded, and does not say a run started, until the scanner says so", async () => {
    const w = world();
    w.runRequests.set(REQ, {
      actor: OP_A,
      note: "checking",
      created: "2026-09-12T11:48:00.000Z",
      not_after: "2026-09-12T12:08:00.000Z",
    });
    const recorded = await get(w, `/runs?requested=${REQ}`, OP_A);
    expect(recorded.body).toContain("Your request is recorded and signed.");
    expect(recorded.body).toContain("takes it at its next check");
    expect(recorded.body).not.toContain("started at");

    // Once the gate has taken it, the card reads the verdict and the marker the scanner wrote.
    w.runVerdicts.set(REQ, {
      v: 1,
      request_id: REQ,
      instance_id: "wardensec",
      verdict: "accepted",
      decided: "2026-09-12T12:02:00.000Z",
      run_id: RUN,
    });
    w.runStarts.set(RUN, {
      v: 1,
      run_id: RUN,
      instance_id: "wardensec",
      started: "2026-09-12T12:02:00.000Z",
      trigger: "manual",
    });
    const started = await get(w, `/runs?requested=${REQ}`, OP_A);
    expect(started.body).toContain(RUN);
    expect(started.body).toContain("started at 12 Sep 2026, 12:02 UTC");
  });

  it("reads a refusal in the scanner's own words rather than reporting nothing", async () => {
    const w = world();
    w.runVerdicts.set(REQ, {
      v: 1,
      request_id: REQ,
      instance_id: "wardensec",
      verdict: "refused",
      decided: "2026-09-12T12:02:00.000Z",
      why: "signature",
    });
    const out = await get(w, `/runs?requested=${REQ}`, OP_A);
    expect(out.body).toContain("its signature did not verify");
  });

  // the gate recorded "expired" and the page said nothing once the press's own link was gone.
  it("shows a request that expired untaken on a later visit, from the gate's record, and asks for a new signature", async () => {
    const w = world();
    w.runRequests.set(REQ, {
      actor: OP_A,
      note: "checking",
      created: "2026-09-12T11:48:00.000Z",
      not_after: "2026-09-12T12:08:00.000Z",
    });
    w.runVerdicts.set(REQ, {
      v: 1,
      request_id: REQ,
      instance_id: "wardensec",
      verdict: "expired",
      decided: "2026-09-12T12:30:14.000Z",
    });
    const out = await get(w, "/runs", OP_A);
    expect(out.body).toContain(
      "Your request from 12 Sep 2026, 11:48 UTC expired before the scanner&#39;s next check; sign again.",
    );
    expect(out.body).toContain("Warden starts it at its next check, within 5 minutes");
    // A listing that did not fit one page cannot name the newest request, so the card names none.
    w.runRequestsTruncated = true;
    expect((await get(w, "/runs", OP_A)).body).not.toContain("Your request from");
  });
});

describe("the next full scan in the rail's words", () => {
  it("says today, tomorrow, or the date beyond that", async () => {
    const { nextScanWords } = await import("./read.js");
    const now = Date.parse("2026-09-12T10:00:00Z");
    expect(nextScanWords(Date.parse("2026-09-12T18:00:00Z"), now)).toBe("18:00 UTC today");
    expect(nextScanWords(Date.parse("2026-09-13T06:00:00Z"), now)).toBe("06:00 UTC tomorrow");
    expect(nextScanWords(Date.parse("2026-09-15T06:00:00Z"), now)).toBe("15 Sep 2026, 06:00 UTC");
  });

  it("reads the ECS scanner schedule on Home and /api/status when running without Kubernetes", async () => {
    const activeWorld = world({
      kube: undefined,
      ecsSchedule: () => Promise.resolve({ schedule: "rate(5 minutes)", suspend: false }),
    });
    const statusActive = await get(activeWorld, "/api/status");
    expect(statusActive.status).toBe(200);
    expect(JSON.parse(statusActive.body).view.next_run).toBe("06:00 UTC tomorrow (in 20 h)");
    const active = await get(activeWorld, "/");
    expect(active.status).toBe(200);
    expect(active.body).toContain('data-live="next_run">06:00 UTC tomorrow (in 20 h)</b>');
    expect((await get(activeWorld, "/findings")).body).not.toContain("The scan schedule is suspended");
    const pausedWorld = world({
      kube: undefined,
      ecsSchedule: () => Promise.resolve({ schedule: "rate(5 minutes)", suspend: true }),
    });
    const statusPaused = await get(pausedWorld, "/api/status");
    expect(JSON.parse(statusPaused.body).view.next_run).toBe("suspended");
    const paused = await get(pausedWorld, "/");
    expect(paused.status).toBe(200);
    expect(paused.body).toContain('data-live="next_run">suspended</b>');
    expect((await get(pausedWorld, "/findings")).body).toContain("The scan schedule is suspended");
  });

  it.each(["absent", "unread"] as const)("uses the ledger schedule when the ECS schedule is %s", async (how) => {
    const w = world({
      kube: undefined,
      ecsSchedule: () => (how === "absent" ? Promise.resolve(null) : Promise.reject(new Error("unread"))),
    });
    const status = await get(w, "/api/status");
    expect(JSON.parse(status.body).view.next_run).toBe("06:00 UTC tomorrow (in 20 h, default schedule)");
    expect((await get(w, "/")).body).not.toContain("CronJob");
  });
});

describe("Warden's own self codes are Install's, not the estate's findings", () => {
  // A healthy install's own unconfirmed pager subscription, as the full scan files it: rule V-025, high.
  const OWN_FID = dashFid(37);
  function withOwn(): DashboardInput {
    const base = DashboardInput.parse(dashboardInput());
    const like = base.findings[0] as DashboardInput["findings"][number];
    const own = {
      ...like,
      fid: OWN_FID,
      rule_id: "V-025",
      title: "Dead-man alarm has no confirmed subscription",
      severity: "high" as const,
      state: "NEW" as const,
      resources: [],
      evidence: [],
    };
    return { ...base, findings: [...base.findings, own] };
  }
  const counts = (body: string) =>
    body.match(/(\d+) open · \d+ critical · \d+ new[\s\S]*?data-full-scan>(\d+) findings/)?.slice(1) ?? null;
  const unNonced = (body: string) => body.replace(/nonce="[^"]*"/g, "");

  // The menu says the one state of Warden on every page. Overview only leads to the checks behind it.
  const foot = (body: string) => body.match(/data-rail-checks[^>]*>([^<]*)/)?.[1];

  it("keeps Findings and its badge unchanged while the rail reports the extra failing check", async () => {
    const own = await get(world({ board: withOwn() }), "/findings");
    const estate = await get(world(), "/findings");
    expect(own.status).toBe(200);
    expect(own.body).not.toContain("Dead-man alarm has no confirmed subscription");
    expect(counts(own.body)).not.toBeNull();
    expect(counts(own.body)).toEqual(counts(estate.body));
    expect(foot(own.body)).toBe(footWords("alerts-reach-nobody"));
    expect(foot(estate.body)).toBe(footWords("gaps", 1));
    const checks = async (w: World) =>
      (await get(w, "/overview")).body.match(/<p class="own-checks">.*?<\/p>/s)?.[0] ?? "";
    for (const w of [world({ board: withOwn() }), world()]) expect(await checks(w)).toContain('href="/install#needs"');
    const results = (body: string) => unNonced(body.split('class="findings-controls"')[1] ?? "");
    expect(results(own.body)).not.toBe("");
    expect(results(own.body)).toBe(results(estate.body));
  });

  it("keeps Warden's own checks out of Home's risks and uses them to report alert delivery", async () => {
    const own = await get(world({ board: withOwn() }), "/");
    const estate = await get(world(), "/");
    const risks = (body: string) => body.match(/<section[^>]+id="fix-first">.*?<p class="all-findings".*?<\/p>/s)?.[0];
    expect(risks(own.body)).toBeDefined();
    expect(risks(own.body)).toEqual(risks(estate.body));
    expect(own.body).toContain('data-warden-state="alerts-reach-nobody"');
    expect(own.body).toContain(STATE_LINES.alerts().lead);
    expect(estate.body).toContain('data-warden-state="gaps"');
    expect(estate.body).not.toContain(STATE_LINES.alerts().lead);
  });

  it("its own page still opens", async () => {
    const out = await get(world({ board: withOwn() }), `/${OWN_FID}`);
    expect(out.status).toBe(200);
    expect(out.body).toContain("Dead-man alarm has no confirmed subscription");
    // Its history reads the whole board too: on the newest run it is on the board, as it is.
    expect(out.body).not.toContain("not on the board");
  });
});

describe("footerOf", () => {
  it("shows the policy hash in the grouped short form the board footer uses", () => {
    const board = dashboardInput();
    board.footer.policy_hash = `${"9876543210".repeat(6)}9876`;
    expect(footerOf(board)?.policy).toBe(`9876_5432_1098@${board.footer.policy_git_sha.slice(0, 7)}`);
  });
});
