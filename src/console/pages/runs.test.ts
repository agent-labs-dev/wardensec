import { describe, expect, it } from "vitest";
import { NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import { NOT_PUSHED } from "../../model/ledger.js";
import { SCAN_KIND_WORDS } from "../../obs/words.js";
import { DASH_RUN_ID, dashboardHistory, dashboardInput, dashRunId } from "../../render/__fixtures__/dashboard.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { type DashboardHistory, DashboardInput, STOPPED_RUN_STATE } from "../../render/dashboard-types.js";
import type { PostRecord } from "../../state/s3.js";
import { scanName } from "../model/scan-read.js";
import { verdictOf } from "../model/verdict.js";
import { uncheckedOf } from "../model/verdict-read.js";
import { STATE_WORD as HOURLY_STATE_WORD, HOURLY_WORDS } from "../words/hourly.js";
import { screenText } from "../words/plain.js";
import { RUN_GAP_WORDS } from "../words/run-gaps.js";
import { RUN_STATE_WORDS } from "../words/status.js";
import { GAP_WORDS } from "../words/verdict.js";
import { manifestStub } from "./__fixtures__/console.js";
import { coveragePart } from "./coverage.js";
import { utcWords } from "./findings.js";
import { liveSections } from "./now.js";
import { renderOverview } from "./overview.js";
import { type RunPageInput, renderRun, renderRuns, runPath, runsPage } from "./runs.js";

const runLinks = (body: string) => [...body.matchAll(/<a href="\/runs\/([0-9A-Z]{26})">/g)].map((m) => m[1]);

const PUSH: NonNullable<PostRecord["push"]> = {
  configured: ["slack"],
  delivered: 1,
  refused: 0,
  failed: 0,
  skipped: 2,
};

const POST: PostRecord = {
  run_id: DASH_RUN_ID,
  instance_id: "wardensec",
  posted_at: "2026-09-10T06:04:30Z",
  push_status: 200,
  digest_sha256: "0".repeat(64),
  attempts: 2,
  payloads: 3,
  push: PUSH,
};

describe("the runs list", () => {
  it("leads with scans and suppresses empty detail labels on quick looks", () => {
    const history = dashboardHistory();
    const latest = history.runs.at(-1);
    if (!latest) throw new Error("missing run fixture");
    const board = dashboardInput();
    const html = renderRuns({
      history,
      historyReadable: true,
      listing: [],
      posts: new Map(),
      page: 1,
      board: { ...board, run: { ...board.run, run_id: latest.run_id } },
      quickLooks: [
        {
          schema_version: 1,
          mark: latest.started,
          started: latest.started,
          ended: latest.started,
          late_seconds: 0,
          outcome: "ok",
          reasons: [],
          rules: [],
        },
      ],
    }).body;
    expect(html.indexOf("data-runs-summary")).toBeLessThan(html.indexOf("<table>"));
    expect(html.indexOf("</table>")).toBeLessThan(html.indexOf("data-run-coverage"));
    expect(html.slice(html.indexOf('id="quick-looks"'))).toContain('<td data-label=""></td>');
  });

  it("lists the history newest first with what each run found, its model spend and whether its push landed", () => {
    const history = dashboardHistory();
    const listing = history.runs.map((r, i) => ({
      run_id: r.run_id,
      manifest: i !== 5,
      post: i % 2 === 0,
      started: true,
    }));
    // A post record is kept whatever the destination answered: 200 is pushed, anything else failed with its
    // status or code.
    const posts = new Map<string, PostRecord | null | "unreadable">();
    for (const [i, r] of history.runs.entries()) {
      if (i % 2 !== 0) continue;
      const push_status = i === 4 ? 500 : i === 8 ? "POST_EXCEPTION" : i === 14 || i === 16 ? NOT_PUSHED : 200;
      // Run 16 had nothing to itemise: its notification was written, and no gate ran, so its record has no tally.
      const post = i === 16 ? { ...POST, push: undefined } : POST;
      posts.set(r.run_id, i === 10 ? "unreadable" : { ...post, run_id: r.run_id, push_status });
    }
    const body = renderRuns({ history, historyReadable: true, listing, posts, page: 1 }).body;
    const row = (i: number) => body.slice(body.indexOf(`/runs/${dashRunId(i)}"`)).split("</tr>")[0] ?? "";
    expect(row(4)).toContain('<span class="warn">Alerts not delivered (HTTP 500)</span>');
    expect(row(8)).toContain('<span class="warn">Alerts not delivered (POST_EXCEPTION)</span>');
    expect(row(10)).toContain(
      '<span class="warn">post record could not be read. The run result request failed. Reload Runs.</span>',
    );
    for (const i of [4, 8, 10]) expect(row(i)).not.toContain("Sent: ");
    expect(row(12)).toContain('<td data-label="Alerts">Sent: 3</td>');
    // A row names its run by when it started; the run's id is for support, in the closed fold under the list.
    expect(row(12)).not.toContain(`<code>${dashRunId(12)}</code>`);
    const open = body.replace(/<details[\s\S]*?<\/details>/g, "");
    expect(open).not.toContain(`<code>${dashRunId(12)}</code>`);
    expect(body).toContain(`<code>${dashRunId(12)}</code>`);
    expect(row(14)).toContain('<span class="muted">Notice delivery was not recorded for this run.');
    expect(row(16)).toContain('<span class="muted">None sent</span>');
    // Two of the seventeen pushed runs became runs 14 and 16 above.
    expect(body.match(/<td data-label="Alerts">Sent: \d+<\/td>/g)).toHaveLength(15);
    // The coverage sentence is said once below the table.
    const coverage = (history.runs.at(-1)?.coverage_line ?? "").replace(/ on run \d+(?=\.$)/, "");
    expect(body.split(escHtml(coverage)).length - 1).toBe(1);
    expect(body).not.toMatch(/ on run \d+\./);
    const ids = runLinks(body);
    expect(ids).toHaveLength(40);
    expect(ids[0]).toBe(dashRunId(39));
    expect(ids.at(-1)).toBe(dashRunId(0));
    expect(body).toContain('<p class="sub">40 full scans, newest first</p>');
    for (const post of [
      '<td data-label="Alerts">Sent: 3</td>',
      "no post record",
      "no alert record kept",
      "no model called",
    ]) {
      expect(body).toContain(post);
    }
    expect(body).not.toContain("<nav");
  });

  // A run in a list is named by when it started, as its page is titled; its id is a muted support handle under it.
  it("leads each run and each change check with when it started, linked, its id in the support fold", () => {
    const history = dashboardHistory();
    const listing = history.runs.map((r) => ({ run_id: r.run_id, manifest: true, post: false, started: true }));
    const newest = history.runs.at(-1);
    if (newest === undefined) throw new Error("history has runs");
    const hourly = { ...history, runs: [{ ...newest, run_id: dashRunId(40) }] };
    const body = renderRuns({ history, historyReadable: true, listing, posts: new Map(), page: 1, hourly }).body;
    expect(body).toContain("<th>Started</th><th>State</th>");
    expect(body).not.toContain("<th>Run</th>");
    expect(body).not.toMatch(/<a href="\/runs\/[0-9A-Z]{26}"><code>/);
    for (const r of [newest, hourly.runs[0]]) {
      if (r === undefined) continue;
      const when = escHtml(utcWords(r.started));
      expect(body).toContain(`<a href="/runs/${r.run_id}">${when}</a></td>`);
    }
  });

  it("lists the runs on the pages it read and names the page that failed", () => {
    const history = dashboardHistory();
    const listing = history.runs.map((r) => ({
      run_id: r.run_id as never,
      started: true,
      manifest: true,
      post: false,
    }));
    const body = renderRuns({
      history,
      historyReadable: true,
      listing,
      listingFailure: { page: 2, reason: "read failed" },
      posts: new Map(),
      page: 1,
    }).body;
    expect(body).toContain("The run list is incomplete. Page 2 could not be read (read failed).");
    expect(body).toContain(runPath(history.runs[0]?.run_id ?? ""));
    const whole = renderRuns({ history, historyReadable: true, listing, posts: new Map(), page: 1 }).body;
    expect(whole).not.toContain("The run list is incomplete.");
  });

  it("pages fifty at a time and says when the history or the listing cannot be read", () => {
    const base = dashboardHistory().runs[0];
    if (base === undefined) throw new Error("fixture has history");
    const history: DashboardHistory = {
      schema_version: 1,
      runs: Array.from({ length: 120 }, (_, i) => ({
        ...base,
        run_id: dashRunId(i),
        coverage_line: `read <b>${i}</b>`,
      })),
    };
    expect(runsPage(history, 2).rows.map((r) => r.run_id)).toEqual(
      Array.from({ length: 50 }, (_, i) => dashRunId(69 - i)),
    );
    expect(runsPage(history, 99).current).toBe(3);
    const first = renderRuns({ history, historyReadable: true, listing: null, posts: new Map(), page: 1 }).body;
    expect(runLinks(first)).toHaveLength(50);
    expect(first).toContain('Page 1 of 3 · <a href="/runs?page=2" rel="next">Older runs</a>');
    expect(first).toContain('<span class="muted">unknown</span>');
    expect(first).not.toContain("<b>119</b>");
    expect(first).toContain(escHtml("read <b>119</b>"));
    const partial = renderRuns({
      history: null,
      historyReadable: false,
      listing: null,
      posts: new Map(),
      page: 1,
      hourly: history,
    }).body;
    expect(partial).toContain("The run history read failed");
    expect(partial).toContain(dashRunId(119));
    const last = renderRuns({ history, historyReadable: true, listing: null, posts: new Map(), page: 3 }).body;
    expect(runLinks(last)).toHaveLength(20);
    expect(last).toContain('<a href="/runs?page=2" rel="prev">Newer runs</a>');
    expect(
      renderRuns({ history: null, historyReadable: false, listing: null, posts: new Map(), page: 1 }).body,
    ).toContain("The run history read failed");
    expect(renderRuns({ history: null, historyReadable: true, listing: [], posts: new Map(), page: 1 }).body).toContain(
      "No scans yet.",
    );
  });
});

// A run that stopped before its manifest left a start marker and nothing history.json could carry, so a list that
// skips it, with a 404 for its page, hides the one run worth a second look.
describe("a run that stopped before it finished", () => {
  const history = dashboardHistory();
  const listed = (extra: { run_id: string; manifest: boolean }[]) => [
    ...history.runs.map((r) => ({ run_id: r.run_id, manifest: true, post: true, started: true })),
    ...extra.map((r) => ({ ...r, post: false, started: true })),
  ];
  const marker = (run_id: string, started: string) => ({
    v: 1 as const,
    run_id,
    instance_id: "wardensec",
    started,
    trigger: "scheduled" as const,
    pod_name: "wardensec-29281234-x1y2z",
  });

  it("is a row of the list, in its place, stopped unless the cluster says a Job is running", () => {
    // One between the two newest runs the history carries, and one newer than all of them.
    const between = dashRunId(38);
    const gapped = { ...history, runs: history.runs.filter((r) => r.run_id !== between) };
    const newest = "01M9ZZZZZZZZZZZZZZZZZZZZZZ";
    const listing = [
      ...gapped.runs.map((r) => ({ run_id: r.run_id, manifest: true, post: true, started: true })),
      { run_id: between, manifest: false, post: false, started: true },
      { run_id: newest, manifest: false, post: false, started: true },
    ];
    const page = (active: boolean | null) =>
      renderRuns({ history: gapped, historyReadable: true, listing, posts: new Map(), page: 1, active }).body;
    const body = page(false);
    const ids = runLinks(body);
    expect(ids).toHaveLength(41);
    expect(ids.slice(0, 3)).toEqual([newest, dashRunId(39), between]);
    expect(body).toContain('<p class="sub">41 full scans, newest first</p>');
    const row = (b: string, id: string) => b.slice(b.indexOf(`/runs/${id}"`)).split("</tr>")[0] ?? "";
    for (const id of [newest, between]) {
      expect(row(body, id)).toContain('<span class="state st-STOPPED">stopped</span>');
      expect(row(body, id)).toContain("Stopped before it wrote its run summary");
    }
    // The newest one may be the run in progress; an older one cannot be, whatever the cluster says.
    // One plain status for the run in progress, across the columns it speaks for, with no word of the cluster's.
    expect(row(page(true), newest)).toContain('<span class="state st-RUNNING">running</span>');
    expect(row(page(true), newest)).toContain('colspan="4"');
    expect(row(page(true), newest)).not.toMatch(/Job|CronJob/);
    expect(row(page(true), newest)).not.toContain("st-STOPPED");
    expect(row(page(null), newest)).toContain("cannot tell whether the scan job is still running");
    expect(row(page(true), between)).toContain("st-STOPPED");
    // A run with a manifest is the history's to show, never a second row.
    expect(
      runLinks(renderRuns({ history, historyReadable: true, listing: listed([]), posts: new Map(), page: 1 }).body),
    ).toHaveLength(40);
  });

  it("shows a run its successor set aside as stopped, without the counts nothing accepted", () => {
    const runs = history.runs.map((r, i) =>
      i === 39 ? { ...r, state: STOPPED_RUN_STATE, coverage_line: "set aside by run X" } : r,
    );
    const body = renderRuns({
      history: { ...history, runs },
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
    }).body;
    const row = body.slice(body.indexOf(`/runs/${dashRunId(39)}"`)).split("</tr>")[0] ?? "";
    expect(row).toContain('<span class="state st-STOPPED">stopped</span>');
    expect(row).toContain("Stopped before the scan was recorded.");
    expect(row).not.toMatch(/ new, .* changed/);
  });

  it("has a page built from its start marker that says whether it stopped or may still be running", () => {
    const id = "01M9ZZZZZZZZZZZZZZZZZZZZZZ";
    const started = "2026-09-10T06:00:00.000Z";
    const input = (over: Partial<RunPageInput>): RunPageInput => ({
      runId: id,
      summary: null,
      manifest: null,
      post: null,
      input: null,
      start: marker(id, started),
      now: new Date("2026-09-10T08:00:00Z"),
      active: false,
      ...over,
    });
    const stopped = renderRun(input({}));
    expect(stopped.found).toBe(true);
    expect(stopped.body).toContain('<span class="state st-STOPPED">stopped</span> Started 10 Sep 2026, 06:00 UTC.');
    expect(stopped.body).toContain("stopped before it wrote its run summary");
    expect(stopped.body).toContain("<code>wardensec-29281234-x1y2z</code>");
    expect(stopped.body).not.toContain("What it found");
    // Inside the active deadline, with a Job active or the cluster unreadable, it may be the run in progress.
    const young = new Date("2026-09-10T06:10:00Z");
    const running = renderRun(input({ now: young, active: true })).body;
    expect(running).toContain("is running: for 10 min so far");
    expect(running).toContain('<span class="state st-RUNNING">running</span>');
    for (const w of ["manifest", "CronJob", "No post record", "left no record of its coverage"]) {
      expect(running, w).not.toContain(w);
    }
    // The first full scan with the cluster unreadable is the run in progress Now names.
    expect(renderRun(input({ now: young, active: null, firstRunning: true })).body).toContain("is running");
    expect(renderRun(input({ now: young, active: null })).body).toContain(
      "cannot tell whether the scan job is still running",
    );
    expect(renderRun(input({ now: young, active: true })).body).not.toContain("st-STOPPED");
    expect(renderRun(input({ now: young, active: false })).body).toContain("st-STOPPED");
    expect(renderRun(input({ start: null })).found).toBe(false);
  });

  it("has a page that names a set-aside run stopped, over the COMPLETE its own manifest claims", () => {
    const summary = {
      ...(history.runs.at(-1) ?? history.runs[0]),
      state: STOPPED_RUN_STATE,
    } as (typeof history.runs)[number];
    const page = renderRun({
      runId: DASH_RUN_ID,
      summary,
      manifest: manifestStub({ state: "COMPLETE" }),
      post: null,
      input: null,
    });
    expect(page.body).toContain('<span class="state st-STOPPED">stopped</span>');
    expect(page.body).not.toContain("st-COMPLETE");
    expect(page.body).toContain("stopped before it was recorded");
    expect(page.body).toContain("ignored as a baseline");
  });
});

describe("one run", () => {
  const full = (over: Partial<RunPageInput> = {}): RunPageInput => ({
    runId: DASH_RUN_ID,
    summary: dashboardHistory().runs.at(-1) ?? null,
    manifest: manifestStub(),
    post: POST,
    input: sweepDashboardInput(DashboardInput.parse(dashboardInput())),
    ...over,
  });

  it("lists the same failed read in several Regions once, with its places under one reason", () => {
    const base = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const account = base.accounts[0]?.id ?? "";
    const failed = (region: string) =>
      ({ collector: "guardduty", account, region, status: "FAILED", reason: "AccessDenied" }) as const;
    const input = {
      ...base,
      coverage: { ...base.coverage, receipts: [failed("eu-west-1"), failed("us-west-2"), failed("ap-south-1")] },
    };
    const body = renderRun(full({ input })).body;
    const gaps = body.split('<ul class="gaps">')[1]?.split("</ul>")[0] ?? "";
    const grouped =
      /^<li><details class="fold"><summary>[^<]* · 3 reads · [^<]*<\/summary><p>([^<]*)<\/p><\/details><div class="gap-action muted">[\s\S]*?<\/div><\/li>$/.exec(
        gaps,
      );
    expect(grouped).not.toBeNull();
    for (const region of ["eu-west-1", "us-west-2", "ap-south-1"]) expect(grouped?.[1]).toContain(region);
  });

  it("names the installed scope on a full scan before the first signature", () => {
    expect(renderRun(full({ beforeSignature: true })).body).toContain(
      "This full scan used the scope approved at installation",
    );
    expect(renderRun(full()).body).not.toContain("This full scan used the scope approved at installation");
  });

  it("a run whose agents had no model granted says so, as Health and the Agents page do", () => {
    const body = renderRun(full({ agentCodes: ["AGENT_NO_MODEL_GRANTED"] })).body;
    expect(body).toContain(`${NO_MODEL_GRANTED_WORDS.head}.`);
    expect(body).not.toContain("Agents&#39; summary");
    expect(body).not.toContain("Agents' summary");
    expect(renderRun(full({ agentCodes: [] })).body).not.toContain("no model granted");
  });

  // A run page shows one run's coverage; /clusters shows the latest. The link says so, because a link labelled
  // "these clusters" on a page about a run from weeks ago hands the reader another run's estate.
  it("links a run's coverage to the clusters screen, labeled as the latest run's", () => {
    const body = renderRun(full()).body;
    expect(body).toContain('<a href="/clusters">Every cluster as the latest run left it</a>');
  });

  it("names the release associated with the scan's own image", () => {
    expect(renderRun(full({ release: "0.0.0-beta.74" })).body).toContain(
      "Release 0.0.0-beta.74 ran on scanner image abababababab with rules v1.4.",
    );
    expect(renderRun(full({ release: null })).body).toContain("The run&#39;s release could not be read.");
  });

  it("keeps the rule version when an ECS scan recorded no image digest", () => {
    const input = full();
    if (input.manifest === null || input.manifest === "unreadable") throw new Error("manifest missing");
    const body = renderRun({
      ...input,
      release: null,
      manifest: {
        ...input.manifest,
        image_digest: `sha256:${"0".repeat(64)}`,
      },
    }).body;
    expect(body).toContain("It ran with rules v1.4.");
    expect(body).not.toContain("scanner image 000000000000");
  });

  it("shows only dated model activity for an older run on an installed scanner", () => {
    const { body } = renderRun(full({ installedScanner: true }));
    expect(body).toContain("in 3 calls costing");
    expect(body).not.toContain("AI agents: allowed");
  });

  it("shows its state, timing, findings, coverage, model spend and post", () => {
    const page = renderRun(full());
    expect(page.found).toBe(true);
    for (const text of [
      '<span class="state st-PARTIAL">not all read</span> Started 10 Sep 2026, 06:00:00 UTC, ended 10 Sep 2026, 06:04:10 UTC (4 min 10 s).',
      "The AI checks could not reach a model, so code alone decided.",
      "It ran on scanner image abababababab with rules v1.4.",
      "Clusters: 1 of 1 clusters.",
      "AI checks: 1 asked, 3 confirmed, 0 disputed and 1 undecided, in 3 calls costing",
      // The agents are named in the one sentence every page says them in, never the digest's "llm:" fine print.
      "AI agents: allowed, no record yet. No scan has recorded them working yet.",
      "Sent to slack 10 Sep 2026, 06:04 UTC after 2 attempts, in 3 messages.",
      `It compared against <a href="/runs/${dashRunId(38)}">an earlier run</a>, a sound starting point.<br><span class="muted">That earlier run&#39;s id <code>${dashRunId(38)}</code></span>`,
    ]) {
      expect(page.body).toContain(text);
    }
    expect(page.body).toMatch(
      /The full scan of [^<]* made \d+ of \d+ reads in 3 accounts, 17 regions[^;]*; 2 did not complete: /,
    );
    // no decision ledger is read, so the run page lists no decisions.
    expect(page.body).not.toContain("<h2>Decisions</h2>");
    expect(page.body).not.toMatch(/<script/i);
  });

  it("withholds unrecorded Notice delivery and names a failed post and what could not be read", () => {
    expect(renderRun(full({ post: { ...POST, push_status: 429 } })).body).toContain(
      "slack answered HTTP 429 at 10 Sep 2026, 06:04 UTC after 2 attempts.",
    );
    // A record from before the push tally names no destination and must still read as a sentence.
    expect(renderRun(full({ post: { ...POST, push: undefined, push_status: 429 } })).body).toContain(
      "The push destination answered HTTP 429 at 10 Sep 2026, 06:04 UTC after 2 attempts.",
    );
    // Console-only: not a warning, and the sentence says where the run is rather than what to fix.
    const none = renderRun(full({ post: { ...POST, push: { ...PUSH, configured: [] }, push_status: NOT_PUSHED } }));
    expect(none.body).toContain("Notice delivery was not recorded for this run.");
    // What the post record measured, never a claim that nobody was told: a signed channel's sends are the ledger's.
    expect(none.body).not.toContain("nobody to tell");
    const receipt = renderRun(full({ post: { ...POST, push_status: NOT_PUSHED, notice_published: 4 } }));
    expect(receipt.body).toContain(
      "The Notice topic accepted 4 messages in this run’s delivery round by 10 Sep 2026, 06:04:30 UTC. Subscription status was not recorded.",
    );
    expect(receipt.body).not.toContain("None sent");
    expect(none.body).not.toContain('class="warn">This install');
    // A run with nothing to itemise writes its notification and sends nothing: no gate ran, so the page says so.
    const quiet = renderRun(full({ post: { ...POST, push: undefined, push_status: NOT_PUSHED } }));
    expect(quiet.body).toContain("This run had nothing to list, so it wrote its notification and sent none.");
    expect(quiet.body).not.toContain("handed its notification");
    expect(renderRun(full({ post: null })).body).toContain("No record of alerts");
    const unreadable = renderRun(
      full({ summary: null, manifest: "unreadable", post: "unreadable", input: "unreadable" }),
    );
    expect(unreadable.found).toBe(true);
    expect(unreadable.body).toContain("The run summary could not be read.");
    expect(unreadable.body).toContain("board input could not be read");
    expect(unreadable.body).toContain("The post record could not be read.");
    expect(renderRun({ runId: DASH_RUN_ID, summary: null, manifest: null, post: null, input: null }).found).toBe(false);
  });

  // A reader names a run by what it was and when it started; the id is for support, so it sits muted under the title.
  it("is titled by its kind and start, never by its id", () => {
    const page = renderRun(full());
    expect(page.title).toBe("Full scan of 10 Sep 2026, 06:00 UTC");
    expect(page.body).toContain("<h1>Full scan of 10 Sep 2026, 06:00 UTC</h1>");
    expect(page.body).toContain('<p class="muted"><a href="/runs">Runs</a> / Full scan of 10 Sep 2026, 06:00 UTC</p>');
    expect(page.body).toContain(`Run id <code>${DASH_RUN_ID}</code>`);
    // The run's codes sit only inside the closed fold for support: the id, the image digest and the policy.
    const open = page.body.replace(/<details[\s\S]*?<\/details>/g, "");
    expect(open).not.toContain(DASH_RUN_ID);
    expect(open).not.toMatch(/sha256:|Image <code>/);
    expect(page.body).toMatch(
      /<details class="fold" id="run-codes"><summary>The run&#39;s own codes, for support<\/summary>/,
    );
    // The only "Run id" a reader can copy without opening the fold is never another run's.
    expect(open).not.toMatch(/>Run id </);
    // A policy of zeros is no policy: it is said as not recorded.
    const zeros = renderRun(full({ manifest: manifestStub({ policy_git_sha: "0".repeat(40) } as never) }));
    expect(zeros.body).toContain("policy not recorded");
    expect(zeros.body).not.toContain("<code>000000000000</code>");
    const real = renderRun(full({ manifest: manifestStub({ policy_git_sha: "1a2b3c4d5e6f7a8b" } as never) }));
    expect(real.body).toContain("policy <code>1a2b3c4d5e6f</code>");
    expect(page.title).not.toContain(DASH_RUN_ID);
    expect(page.body).not.toContain(`<h1>Run <code>`);
    const hourly = renderRun(full({ manifest: manifestStub({ profile: "log" } as never) }));
    expect(hourly.title).toBe("Change check of 10 Sep 2026, 06:00 UTC");
    // A run with nothing that says when it started is still named in words.
    const bare = renderRun(full({ summary: null, manifest: "unreadable", input: "unreadable", start: null }));
    expect(bare.found).toBe(true);
    expect(bare.title).toBe("Run with no recorded start");
  });

  it("keeps the Pager loss warning on the run when no delivery record is available", () => {
    for (const profile of ["log", "full"] as const) {
      const manifest = manifestStub({ profile, pager_subscriptions_lost: 1 });
      const page = renderRun(full({ manifest, post: "unreadable" }));
      expect(page.body).toContain("Pager lost 1 previously confirmed subscription.");
    }
  });

  it("links only a run id that is one", () => {
    expect(runPath(DASH_RUN_ID)).toBe(`/runs/${DASH_RUN_ID}`);
    for (const bad of ["../x", "01j9q3zk2m7hx8abcdefghjk00", `${DASH_RUN_ID}/x`]) expect(runPath(bad)).toBeNull();
  });
});

describe("a run's state, its marks and its gaps, in words", () => {
  const input = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
  const run = (over: Partial<RunPageInput> = {}): RunPageInput => ({
    runId: DASH_RUN_ID,
    summary: dashboardHistory().runs.at(-1) ?? null,
    manifest: manifestStub(),
    post: POST,
    input,
    ...over,
  });

  it("says a partly read run in words, one line per gap, with the run's codes only in a fold", () => {
    const partial = { ...input, run: { ...input.run, state: "PARTIAL", degraded_by: ["COLLECT_PARTIAL"] } };
    const body = renderRun(run({ input: partial })).body;
    expect(body).toContain('<span class="state st-PARTIAL">not all read</span>');
    expect(body).toContain("Not all read: 2 of 4 reads did not complete.");
    expect(body).toContain("<li>GuardDuty in sandbox, eu-west-1: Warden&#39;s role was not allowed to read it.");
    expect(body).toContain("<li>S3 buckets in ");
    const fold = body.slice(body.indexOf('<details class="fold" id="run-codes">'));
    expect(fold).toContain("COLLECT_PARTIAL");
    expect(fold).toContain("guardduty FAILED AccessDenied");
    // Outside the fold no code is said.
    const shown = body.slice(0, body.indexOf('<details class="fold" id="run-codes">'));
    expect(shown).not.toMatch(/COLLECT_PARTIAL|>PARTIAL<|AccessDenied|Degraded by/);
  });

  it("names the exact full scan recorded by the change check even after a newer scan", () => {
    const anchor = { run_id: dashRunId(36), started: "2026-09-09T13:45:00Z" };
    const body = renderRun(
      run({
        runs: dashboardHistory().runs.slice(-2),
        hourly: true,
        post: { ...POST, full_baseline: anchor },
        manifest: manifestStub({ baseline_run_id: null }),
      }),
    ).body;
    expect(body).toContain(
      `${HOURLY_WORDS.held_from(SCAN_KIND_WORDS.full)} <a href="/runs/${anchor.run_id}">9 Sep 2026, 13:45 UTC</a>`,
    );
    expect(body).not.toContain("No comparison scan was recorded");
  });

  it("uses the run's dated subscription counts in both run views", () => {
    const post = {
      ...POST,
      notice_published: 4,
      notice_subscriptions: {
        at: "2026-09-10T06:04:20Z",
        confirmed: 1,
        pending: 2,
      },
    };
    const receipt =
      "The Notice topic accepted 4 messages in this run’s delivery round by 10 Sep 2026, 06:04:30 UTC. Email subscriptions checked at 10 Sep 2026, 06:04:20 UTC: 1 confirmed, 2 pending.";
    expect(renderRun(run({ post })).body).toContain(receipt);
    const first = dashboardHistory().runs[0];
    if (first === undefined) throw new Error("fixture history");
    const row = { ...first, run_id: POST.run_id };
    const history = { schema_version: 1 as const, runs: [row] };
    const listed = renderRuns({
      history,
      historyReadable: true,
      page: 1,
      listing: [{ run_id: POST.run_id, manifest: true, post: true, started: true }],
      posts: new Map([[POST.run_id, post]]),
    });
    expect(listed.body).toContain("4 notices accepted; 1 confirmed, 2 pending");
    expect(listed.body).not.toContain("no Slack or email channel");
  });

  it("shows notices held before confirmation alongside the subscription read", () => {
    const post = {
      ...POST,
      push_status: NOT_PUSHED,
      notice_held: 2,
      notice_subscriptions: { at: POST.posted_at, confirmed: 0, pending: 1 },
    };
    const body = renderRun(run({ post })).body;
    expect(body).toContain("The Notice topic accepted 0 messages");
    expect(body).toContain("0 confirmed, 1 pending");
    expect(body).toContain("2 notices held for email confirmation");
    expect(body).not.toContain("Notice delivery was not recorded");
  });

  it("names the run it compared against by when it started, its id muted", () => {
    const base = dashboardHistory().runs.find((r) => r.run_id === dashRunId(38));
    if (base === undefined) throw new Error("fixture history");
    const body = renderRun(run({ runs: [base] })).body;
    expect(body).toContain(`>the full scan of ${utcWords(base.started)}</a>`);
    expect(body).not.toContain(`It compared against run <a`);
  });

  it("says under a change check's state what its read did not complete, as a full scan's row does", () => {
    const short =
      "coverage: accounts 1/1 · regions 16/17 · clusters 0/0 · collectors 29/30 OK (cloudtrail-events PARTIAL(PaginationIncomplete) acct-R/us-east-1) · controls 12/12";
    const whole = "coverage: accounts 1/1 · regions 17/17 · clusters 0/0 · collectors 30/30 OK · controls 12/12";
    const runs = dashboardHistory().runs.slice(-2);
    const hourly: DashboardHistory = {
      schema_version: 1,
      runs: [
        { ...(runs[0] as DashboardHistory["runs"][number]), state: "COMPLETE", coverage_line: whole },
        { ...(runs[1] as DashboardHistory["runs"][number]), state: "COMPLETE", coverage_line: short },
      ],
    };
    const body = renderRuns({
      history: dashboardHistory(),
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      hourly,
    }).body;
    const row = (id: string) => {
      const at = body.indexOf(`<tr data-run="${id}">`);
      return body.slice(at, body.indexOf("</tr>", at));
    };
    const capped = row(hourly.runs[1]?.run_id ?? "");
    expect(capped).toContain(RUN_STATE_WORDS.COMPLETE);
    expect(capped).toContain(
      "It read 1 of 1 account and 16 of 17 regions in full. 29 of 30 kinds of read completed everywhere; the run&#39;s page names each gap.",
    );
    expect(row(hourly.runs[0]?.run_id ?? "")).not.toContain("kinds of read");
  });

  it("never says a change check watched 0 clusters: it reads no cluster's placement, the full scan does", () => {
    const short =
      "coverage: accounts 1/1 · regions 16/17 · clusters 0/1 watched from AWS · Warden runs inside 0/1 · collectors 29/30 OK (cloudtrail-events PARTIAL(PaginationIncomplete) acct-R/us-east-1) · controls 12/12";
    const runs = dashboardHistory().runs.slice(-1);
    const hourly: DashboardHistory = {
      schema_version: 1,
      runs: [{ ...(runs[0] as DashboardHistory["runs"][number]), state: "COMPLETE", coverage_line: short }],
    };
    const page = (board: ReturnType<typeof dashboardInput> | null) =>
      renderRuns({
        history: dashboardHistory(),
        historyReadable: true,
        listing: null,
        posts: new Map(),
        page: 1,
        hourly,
        ...(board === null ? {} : { board }),
      }).body;
    const row = (body: string) => {
      const at = body.indexOf(`<tr data-run="${hourly.runs[0]?.run_id}">`);
      return body.slice(at, body.indexOf("</tr>", at));
    };
    const board = dashboardInput();
    const withScan = row(page(board));
    expect(withScan).toContain(
      `It read 1 of 1 account and 16 of 17 regions in full. It did not read the clusters&#39; placement: the full scan of ${escHtml(scanName(board))} did. 29 of 30 kinds of read completed everywhere`,
    );
    expect(withScan).not.toContain("0 of 1 cluster");
    expect(withScan).not.toContain("Warden runs inside 0");
    // No full scan read here to name: the clause is left out, never a zero.
    const without = row(page(null));
    expect(without).toContain("It read 1 of 1 account and 16 of 17 regions in full. 29 of 30 kinds of read");
    expect(without).not.toContain("cluster");
  });

  it("says on a change check's own page that it did not read the clusters' placement, never 0 of 1", () => {
    const base = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const input = { ...base, coverage: { ...base.coverage, clusters: [0, 1], clusters_from_aws: [0, 1] } } as never;
    const at = (hourly: boolean) =>
      renderRun({
        runId: DASH_RUN_ID,
        summary: dashboardHistory().runs.at(-1) ?? null,
        manifest: manifestStub(),
        post: null,
        input,
        hourly,
      }).body;
    const check = at(true);
    expect(check).toContain("It did not read the clusters&#39; placement; a full scan reads it.");
    expect(check).not.toContain("clusters watched from AWS");
    // An install with no cluster: nothing said of clusters.
    const none = { ...base, coverage: { ...base.coverage, clusters: [0, 0] } } as never;
    const bare = renderRun({
      runId: DASH_RUN_ID,
      summary: null,
      manifest: manifestStub(),
      post: null,
      input: none,
      hourly: true,
    }).body;
    expect(bare).not.toContain("placement");
    // A full scan that read 0 of 1 still says so.
    expect(at(false)).toContain("0 of 1 clusters watched from AWS (Warden runs inside 0 of 1)");
  });

  it("says the Runs list's coverage in words and keeps the line the run wrote in a fold", () => {
    const line =
      "coverage: accounts 1/1 · regions 16/17 (dataservices unresolved in 1) · clusters 0/1 watched from AWS · collectors 26/30 OK (orgs PARTIAL(AccessDenied: ListAWSServiceAccessForOrganization AccessDeniedException, global_api) acct-R) · controls 387/387";
    const history: DashboardHistory = {
      schema_version: 1,
      runs: dashboardHistory().runs.map((r) => ({ ...r, coverage_line: line })),
    };
    const body = renderRuns({ history, historyReadable: true, listing: null, posts: new Map(), page: 1 }).body;
    expect(body).toContain(
      "The newest full scan read 1 of 1 account and 16 of 17 regions in full. 0 of 1 cluster watched from AWS. 26 of 30 kinds of read completed everywhere; the scan&#39;s page names each gap.",
    );
    const shown = body.slice(0, body.indexOf("<details"));
    expect(shown).not.toContain("AccessDenied");
    expect(body.slice(body.indexOf("<details"))).toContain("AccessDeniedException");
    // A line the run already wrote in words is said as it is, with no fold.
    const worded = renderRuns({
      history: dashboardHistory(),
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
    }).body;
    expect(worded).toContain('<p class="muted" data-coverage>Warden read 3 accounts, 17 regions and 1 cluster.</p>');
    expect(worded).not.toContain(RUN_GAP_WORDS.codes_summary);
  });

  const acct = input.accounts[0]?.id ?? "";
  const ok = { collector: "iam", account: acct, status: "OK" as const };
  const skip = (collector: string, reason: string, region?: string) => ({
    collector,
    account: acct,
    ...(region === undefined ? {} : { region }),
    status: "SKIPPED" as const,
    reason,
  });
  const withReceipts = (receipts: readonly unknown[], degraded_by: readonly string[] = [], state = "COMPLETE") =>
    sweepDashboardInput(
      DashboardInput.parse({
        ...dashboardInput(),
        run: { ...dashboardInput().run, state, degraded_by },
        coverage: { ...dashboardInput().coverage, receipts },
      }),
    );

  it("groups recurring coverage gaps and keeps every affected Region", () => {
    const regions = [
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "us-west-2",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "eu-central-1",
      "eu-north-1",
      "ap-south-1",
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
    ];
    const receipts = (collector: string, reason: string, places: string[]) =>
      places.map((region) => ({ collector, region, account: acct, status: "FAILED", reason }));
    const input = withReceipts(
      [
        ...Array.from({ length: 382 }, () => ok),
        ...receipts("cloudtrail-events", "ReadFailed", regions),
        ...receipts("eks-audit", "BudgetExhausted", regions.slice(0, 5)),
        ...receipts("eks-audit", "NoInClusterReader", regions.slice(0, 4)),
      ],
      ["COLLECT_PARTIAL"],
      "PARTIAL",
    );
    const body = renderRun(run({ input })).body;
    const list = body.match(/<ul class="gaps">[\s\S]*?<\/ul>/)?.[0] ?? "";
    const summaries = [...list.matchAll(/<summary>(.*?)<\/summary>/g)].map((m) => m[1]);
    expect(summaries).toHaveLength(3);
    for (const n of [16, 5, 4]) expect(summaries.some((line) => line?.includes(`${n} reads`))).toBe(true);
    const cloudTrail = list.slice(0, list.indexOf("</details>"));
    for (const region of regions) expect(cloudTrail).toContain(region);
    const now = new Date(input.run.finished);
    const surfaces = [
      renderOverview({ board: input, manifest: null, now }).body,
      renderRuns({
        board: input,
        history: input.history,
        historyReadable: true,
        listing: null,
        posts: new Map(),
        page: 1,
      }).body,
      body,
    ];
    for (const page of surfaces) {
      const summary = [...page.matchAll(/<p\b[^>]*>([\s\S]*?)<\/p>/g)]
        .map((m) => screenText(m[1] ?? ""))
        .find((line) => line.includes("382 of 407 reads"));
      expect(summary).toContain("25 incomplete");
      expect(summary?.split(/\s+/).length).toBeLessThanOrEqual(40);
    }
    // Home names the gap in the event history as one sentence that counts all 16 Regions, with the way to the run.
    const verdict = verdictOf({ nowMs: now.getTime(), firstScanDone: true, found: uncheckedOf(input, null).gaps });
    const home = liveSections({ page: "now", snapshot: null, board: input, boardNotice: "", now, verdict });
    const line = [...home.matchAll(/<(p class="state-line"|li)\b[^>]*>([\s\S]*?)<\/(?:p|li)>/g)]
      .map((m) => m[2] ?? "")
      .find((words) => words.includes(`href="/runs/${input.run.run_id}"`));
    const notice = screenText(line ?? "");
    expect(notice).toContain(GAP_WORDS.history([...regions].sort(), false, false));
    expect(notice).toContain("ap-northeast-1, ap-northeast-2 and 14 other Regions");
    expect(notice.split(/\s+/).length).toBeLessThanOrEqual(40);
  });

  it("never lists a read the plan left out on purpose as a gap: a change check outside its profile reads clean", () => {
    const regions = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1"];
    const left = ["s3", "ec2", "rds", "kms", "lambda"].flatMap((c) => regions.map((r) => skip(c, "ByProfile", r)));
    expect(left).toHaveLength(30);
    const body = renderRun(run({ input: withReceipts([ok, ...left]), hourly: true })).body;
    expect(body).not.toContain('<ul class="gaps">');
    expect(body).not.toContain("not read on this kind of run");
    expect(body).toContain("every read completed");
    expect(body).toContain(`${RUN_GAP_WORDS.left_out} (30)`);
    // No fold of codes either: the run was not marked down and no read failed.
    expect(body).not.toContain(RUN_GAP_WORDS.codes_summary);
  });

  it("shows the same planned omissions in Runs and Settings, and both move with the receipts", () => {
    for (const clusters of [
      ["web", "worker", "batch", "search"],
      ["web", "worker", "batch", "search", "edge"],
    ]) {
      const n = clusters.length;
      const planned = clusters.map((cluster) => ({ ...skip("k8s", "NoInClusterReader"), cluster }));
      const input = withReceipts([ok, ...planned]);
      const runs = renderRun(run({ input })).body;
      const settings = coveragePart(input);
      const runOmissions = runs.split(`${RUN_GAP_WORDS.left_out} (${n})`)[1]?.split("</details>")[0];
      const settingsOmissions = settings.split(`<h4>${RUN_GAP_WORDS.left_out}</h4>`)[1]?.split("</table>")[0];
      expect(runOmissions?.match(/<li>/g), `${n}`).toHaveLength(n);
      // The header row, then one row a scope.
      expect(settingsOmissions?.match(/<tr>/g), `${n}`).toHaveLength(n + 1);
      expect(runs).not.toContain("did not complete");
      expect(settings).not.toMatch(/reads did not complete/);
    }
  });

  it("keeps failed and planned read scopes in separate lists", () => {
    const partial = withReceipts(
      [
        { collector: "guardduty", account: acct, region: "eu-west-1", status: "FAILED", reason: "AccessDenied" },
        { collector: "s3", account: acct, status: "PARTIAL", reason: "Throttled" },
        skip("orgs", "NoOrganization"),
        skip("ec2", "ByPolicy", "ap-south-1"),
      ],
      ["COLLECT_PARTIAL"],
      "PARTIAL",
    );
    const body = renderRun(run({ input: partial })).body;
    expect(body).toContain("Not all read: 2 of 2 reads did not complete.");
    // The scan's read in the one sentence every page says it in, counted as the line above it counts.
    expect(body).toMatch(
      /The full scan of [^<]* made 0 of 2 reads in \d+ accounts?, \d+ regions?[^;]*; 2 did not complete: /,
    );
    const list = body.slice(
      body.indexOf('<ul class="gaps">'),
      body.indexOf("</ul>", body.indexOf('<ul class="gaps">')),
    );
    expect(list.match(/<li>/g)).toHaveLength(2);
    expect(list).not.toMatch(/in no organization|by your policy/);
    expect(body).toContain(`${RUN_GAP_WORDS.left_out} (2)`);
    const start = body.indexOf(`${RUN_GAP_WORDS.left_out} (2)`);
    const fold = body.slice(start, body.indexOf("</details>", start));
    expect(fold.match(/<li>/g)).toHaveLength(2);
  });

  it("never says a run marked down for any cause had part of it set aside, in its pill or in the change checks' words", () => {
    for (const note of ["LLM_UNAVAILABLE", "STEP_RENDER_OVERRAN", "COLLECT_PARTIAL"]) {
      const body = renderRun(
        run({ input: withReceipts([ok], [note], "DEGRADED"), manifest: manifestStub({ state: "DEGRADED" }) }),
      ).body;
      const at = body.indexOf('<span class="state st-DEGRADED">');
      expect(at, note).toBeGreaterThan(-1);
      expect(body.slice(at, body.indexOf("</span>", at)), note).toBe(
        `<span class="state st-DEGRADED">${RUN_STATE_WORDS.DEGRADED}`,
      );
    }
    expect(RUN_STATE_WORDS.DEGRADED).not.toMatch(/set aside/);
    expect(HOURLY_STATE_WORD.DEGRADED).not.toMatch(/set aside/);
  });

  it("names the step that ran past its budget, and says whether its results are complete", () => {
    const page = (note: string) =>
      screenText(
        renderRun(run({ input: withReceipts([ok], [note], "DEGRADED"), manifest: manifestStub({ state: "DEGRADED" }) }))
          .body,
      );
    const late = page("STEP_VULNS_OVERRAN");
    expect(late).toContain("The vulnerability match step ran past its time budget; its results are complete.");
    expect(late).not.toContain("A step ran out of its time and stopped early");
    // Inverted: a step that never returned stopped early, and is named.
    expect(page("STEP_VULNS_BREACHED")).toContain(
      "The vulnerability match step ran out of its time and stopped early.",
    );
  });

  it("names the run it compared against in a sentence that ends before its id", () => {
    const base = dashboardHistory().runs.find((r) => r.run_id === dashRunId(38));
    if (base === undefined) throw new Error("fixture history");
    const text = screenText(renderRun(run({ runs: [base] })).body);
    expect(text).toContain(`It compared against the full scan of ${utcWords(base.started)}, a sound starting point.`);
    expect(text).toContain(`That earlier run's id ${dashRunId(38)}`);
    expect(text).not.toMatch(new RegExp(`point ${dashRunId(38)}`));
  });
});

describe("the Runs list's coverage line", () => {
  const LIVE =
    "coverage: accounts 1/1 · regions 16/17 (dataservices unresolved in 1) · clusters 0/1 watched from AWS · Warden runs inside 1/1 · collectors 26/30 OK (orgs PARTIAL(AccessDenied) acct-R) · controls 387/387";
  const list = (line: string, page = 1, rows = dashboardHistory().runs) =>
    renderRuns({
      history: { schema_version: 1, runs: rows.map((r) => ({ ...r, coverage_line: line })) },
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page,
    }).body;

  it("says the clusters it watched from AWS and the ones Warden runs inside, so a cluster not watched is never only in the fold", () => {
    const shown = screenText(list(LIVE).slice(0, list(LIVE).indexOf("<details")));
    expect(shown).toContain("0 of 1 cluster watched from AWS; Warden runs inside 1 of 1.");
    const older = "coverage: accounts 1/1 · regions 17/17 · clusters 2/3 · collectors 30/30 OK · controls 387/387";
    expect(screenText(list(older))).toContain("2 of 3 clusters read.");
    const none = "coverage: accounts 1/1 · regions 17/17 · clusters 0/0 · collectors 30/30 OK · controls 387/387";
    expect(screenText(list(none))).not.toContain("cluster");
  });

  it("on a later page names the newest full scan on that page, never the install's newest", () => {
    const many = Array.from({ length: 60 }, (_, i) => ({
      ...(dashboardHistory().runs.at(-1) as NonNullable<ReturnType<typeof dashboardHistory>["runs"][number]>),
      run_id: dashRunId(100 + i),
    }));
    expect(screenText(list(LIVE, 1, many))).toContain("The newest full scan read 1 of 1 account");
    const two = screenText(list(LIVE, 2, many));
    expect(two).toContain("The newest full scan on this page read 1 of 1 account");
  });

  it("keeps a row's own line when it is already in words and differs from the page's", () => {
    const rows = dashboardHistory().runs;
    const worded = rows.map((r, i) => ({
      ...r,
      coverage_line: i === rows.length - 1 ? LIVE : "Set aside after it stopped: nothing it read is counted.",
    }));
    const body = renderRuns({
      history: { schema_version: 1, runs: worded },
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
    }).body;
    expect(body).toContain('<span class="muted">Set aside after it stopped: nothing it read is counted.</span>');
  });
});

describe("the change checks on Runs", () => {
  const full = dashboardInput();
  const base = full.findings[0] as DashboardInput["findings"][number];
  const summary = dashboardHistory().runs.at(-1) as DashboardHistory["runs"][number];
  const AT = "2026-09-10T07:42:00Z";
  const check = (n: number, own: number) => ({
    ...summary,
    run_id: dashRunId(60 + n),
    started: AT,
    counts: { ...summary.counts, new: own, resolved: 0 },
  });
  // One row off the scan's list at critical, and the scan's own row filed again with a call of its own.
  const row = (n: number, over: Partial<DashboardInput["findings"][number]>) => ({
    ...base,
    fid: `f/R${String(n).padStart(9, "0")}`,
    state: "NEW" as const,
    severity: "critical" as const,
    evidence: [`t/5b0c1d2e-3f40-4a51-8b62-0000000004${String(n).padStart(2, "0")}`],
    ...over,
  });
  const boardOf = (runId: string, findings: DashboardInput["findings"]) => ({
    ...full,
    run: { ...full.run, run_id: runId, started: AT },
    findings,
  });
  const read = check(1, 91);
  const live = check(2, 4);
  const hourly = { schema_version: 1 as const, runs: [read, live] };
  const newestBoard = boardOf(live.run_id, [row(1, {})]);
  const readBoard = boardOf(read.run_id, [row(1, {}), row(2, { severity: "high" })]);
  const page = () =>
    renderRuns({
      history: dashboardHistory(),
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      board: full,
      hourly,
      hourlyRead: { started: AT, state: "COMPLETE", board: newestBoard },
      hourlyStarts: new Map([
        [read.run_id, "scheduled"],
        [live.run_id, "tick"],
      ]),
      hourlyBoards: new Map([[read.run_id, readBoard]]),
    }).body;
  const rowOf = (body: string, runId: string) => {
    const at = body.indexOf(`<tr data-run="${runId}">`);
    return screenText(body.slice(at, body.indexOf("</tr>", at)));
  };

  it("counts scheduled change checks and live-event checks in the summary", () => {
    expect(page()).toContain("(1 scheduled change check, 1 live-event check)");
    const runs = Array.from({ length: 16 }, (_, i) => check(i + 1, 0));
    const body = renderRuns({
      history: dashboardHistory(),
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      hourly: { ...hourly, runs },
      hourlyStarts: new Map(runs.map((r, i) => [r.run_id, i < 4 ? "scheduled" : "tick"] as const)),
    }).body;
    expect(body).toContain("(4 scheduled change checks, 12 live-event checks)");
  });

  it("says what started each check, and counts each row as Findings counts it, never the check's own tally", () => {
    const body = page();
    expect(rowOf(body, live.run_id)).toContain("Check of live events");
    expect(rowOf(body, read.run_id)).toContain("Scheduled read of the whole trail");
    expect(rowOf(body, live.run_id)).toContain("1 not on the full scan's list");
    expect(rowOf(body, read.run_id)).toContain("2 not on the full scan's list");
    expect(rowOf(body, read.run_id)).not.toContain("91");
    expect(rowOf(body, live.run_id)).not.toContain("4 found");
  });

  it("says what is true of each way a check starts: the schedule, a person's request, a hand-made job, live events", () => {
    const kinds = {
      scheduled: "Scheduled read of the whole trail",
      manual: "Asked for on Runs",
      break_glass: "Started by hand",
      tick: "Check of live events",
    } as const;
    for (const [trigger, words] of Object.entries(kinds)) {
      const body = renderRuns({
        history: dashboardHistory(),
        historyReadable: true,
        listing: null,
        posts: new Map(),
        page: 1,
        board: full,
        hourly,
        hourlyStarts: new Map([[read.run_id, trigger as "scheduled"]]),
      }).body;
      expect(rowOf(body, read.run_id), trigger).toContain(words);
      for (const other of Object.values(kinds))
        if (other !== words) expect(rowOf(body, read.run_id)).not.toContain(other);
    }
  });

  it("says a check's own tally in its own words where its board is not read", () => {
    const body = renderRuns({
      history: dashboardHistory(),
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      board: full,
      hourly,
      hourlyRead: { started: AT, state: "COMPLETE", board: newestBoard },
    }).body;
    expect(rowOf(body, read.run_id)).toContain("91 new and 0 fixed against the check before it");
    expect(rowOf(body, read.run_id)).not.toContain("Hourly read");
  });

  it("holds the runs' codes in one fold, under the list", () => {
    const body = page();
    expect(body.match(/The run&#39;s own codes, for support/g)?.length).toBe(1);
    expect(body.indexOf('id="runs-codes"')).toBeGreaterThan(body.indexOf("</table>"));
  });
});
