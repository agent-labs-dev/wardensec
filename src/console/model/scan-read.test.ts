import { describe, expect, it } from "vitest";
import { DASH_ACCT_A, DASH_RUN_ID, dashboardHistory, dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { receiptDetail } from "../../render/layouts.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { manifestStub } from "../pages/__fixtures__/console.js";
import { utcWords } from "../pages/findings.js";
import { stateSection } from "../pages/now.js";
import { renderRun, renderRuns } from "../pages/runs.js";
import { gapReceipt } from "../words/run-gaps.js";
import { unreadReceipt, unreadSentences } from "../words/unread.js";
import { sentenceText } from "./cases.js";
import { scanReadCounts, scanReadOf, scanReadSentence } from "./scan-read.js";

// One full scan's read, counted once and said in the same words on Now, Runs and the run's page (Install's Reads tile
// and Settings' Accounts line are held in their own tests): the reads it tried, without the scopes its plan left out,
// the ones that did not complete, and where.

function board(): DashboardInput {
  const b = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
  const planned = { collector: "orgs", account: DASH_ACCT_A, status: "SKIPPED", reason: "NoOrganization" };
  return {
    ...b,
    run: { ...b.run, state: "PARTIAL", degraded_by: ["COLLECT_PARTIAL"] },
    coverage: { ...b.coverage, receipts: [...b.coverage.receipts, planned] },
  };
}

describe("one read model of the newest full scan", () => {
  it("counts a pre-call skip apart from a capped stream", () => {
    const b = board();
    const cluster = {
      collector: "k8s",
      account: DASH_ACCT_A,
      region: "us-east-1",
      cluster: "edge",
      status: "SKIPPED",
      reason: "NoInClusterReader",
    };
    const capped = {
      collector: "eks-audit",
      account: DASH_ACCT_A,
      region: "us-east-1",
      status: "PARTIAL",
      reason: "HighVolumeSkipped",
    };
    const withBoth = { ...b, coverage: { ...b.coverage, receipts: [...b.coverage.receipts, cluster, capped] } };
    const r = scanReadOf(withBoth);
    expect(r.gaps).toHaveLength(3);
    expect(scanReadCounts(r)).not.toContain("cluster ‹edge›");
    expect(r.gaps.map((g) => g.what)).toContain("EKS audit log");
    expect(r).toMatchObject({ tried: 5, made: 2, leftOut: 2 });
    // The one predicate: Now's "cannot see" list and Install's verdict line take the same receipts as gaps.
    for (const x of withBoth.coverage.receipts)
      expect(unreadReceipt(x), `${x.collector} ${x.reason}`).toBe(gapReceipt(x));
    expect(gapReceipt(cluster)).toBe(false);
    expect(gapReceipt(capped)).toBe(true);
    // A read denied by the resource's own policy is a gap too; a skip by signed policy is not, nor is what read nothing.
    expect(gapReceipt({ ...capped, reason: "ResourcePolicy" })).toBe(true);
    expect(gapReceipt({ ...capped, status: "SKIPPED", reason: "ByPolicy" })).toBe(false);
    expect(gapReceipt({ ...capped, reason: "FootprintUnverified" })).toBe(false);
    expect(gapReceipt({ ...capped, reason: "WriteStreamQuiet" })).toBe(false);
  });

  it("names a capped audit log and a trail read stopped at its budget, and counts both, on every page", async () => {
    const b = board();
    const capped = {
      collector: "eks-audit",
      account: DASH_ACCT_A,
      region: "us-east-1",
      status: "PARTIAL",
      reason: "HighVolumeSkipped",
    };
    const budget = {
      collector: "cloudtrail-events",
      account: DASH_ACCT_A,
      region: "us-east-1",
      status: "PARTIAL",
      reason: "BudgetExhausted",
    };
    const two = {
      ...b,
      coverage: { ...b.coverage, receipts: [{ collector: "iam", account: DASH_ACCT_A, status: "OK" }, capped, budget] },
    };
    const r = scanReadOf(two);
    const counts = scanReadCounts(r);
    expect(counts).toMatch(/made 1 of 3 reads .*; 2 did not complete: /);
    const sentence = escHtml(scanReadSentence(r, utcWords(two.run.started)));
    const runPage = renderRun({
      runId: DASH_RUN_ID,
      summary: null,
      manifest: manifestStub(),
      post: null,
      input: two,
    }).body;
    expect(runPage).toContain(sentence);
    expect(runPage).toContain(
      "it was read only within the audit-log volume budget set in Settings › Watching › Clusters",
    );
    const runs = renderRuns({
      history: {
        ...dashboardHistory(),
        runs: dashboardHistory().runs.map((x, i, all) => (i === all.length - 1 ? { ...x, run_id: two.run.run_id } : x)),
      },
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      board: two,
    }).body;
    expect(runs).toContain(sentence);
    // Now: the scope line, and the snapshot's own "cannot see" list from the same receipts.
    const s = await new DemoScenario("quiet").snapshot();
    const now = stateSection({ ...s, cases: [] }, Date.parse(s.at), undefined, two.run.finished, undefined, two);
    expect(now).toContain(escHtml(counts));
    const seen = unreadSentences(two.coverage.receipts as never).map((x) => sentenceText(x));
    expect(seen.join(" ")).toContain("read only within its volume budget, set in Settings › Watching › Clusters");
    expect(seen).toHaveLength(2);
    // Install's Reads tile counts the same reads.
    expect(r.made).toBe(1);
    expect(r.tried).toBe(3);
  });

  it("an audit log cut at its query's fixed result cap says so, and never sends a person to a setting for it", () => {
    const b = board();
    const errors = [
      { api: "logs:DescribeLogStreams", code: "AuthenticatorStreamAbsent", count: 2 },
      { api: "logs:GetQueryResults", code: "ResultCap", count: 1 },
    ];
    const run = {
      collector: "eks-audit",
      account: DASH_ACCT_A,
      region: "us-east-1",
      status: "PARTIAL",
      reason: "HighVolumeSkipped",
      errors,
    };
    const { errors: _, ...rest } = run;
    const capped = { ...rest, detail: receiptDetail({ errors }) };
    const two = {
      ...b,
      coverage: { ...b.coverage, receipts: [{ collector: "iam", account: DASH_ACCT_A, status: "OK" }, capped] },
    };
    const runPage = renderRun({
      runId: DASH_RUN_ID,
      summary: null,
      manifest: manifestStub(),
      post: null,
      input: two,
    }).body;
    const cut =
      "its results were cut at the query's fixed limit of 10,000 groups of requests, which no setting changes";
    expect(runPage).toContain(escHtml(cut));
    expect(runPage).not.toContain("volume budget");
    for (const receipts of [two.coverage.receipts, [run]]) {
      const seen = unreadSentences(receipts as never)
        .map((x) => sentenceText(x))
        .join(" ");
      expect(seen).toContain("results cut at the query's fixed limit of 10,000 groups, which no setting changes");
      expect(seen).not.toContain("Settings");
    }
    // A budget's narrowing still names the setting that holds it.
    const narrowed = unreadSentences([{ ...rest }] as never)
      .map((x) => sentenceText(x))
      .join(" ");
    expect(narrowed).toContain("set in Settings › Watching › Clusters");
  });

  it("says where a read did not complete without the account's number on an install that watches one account", async () => {
    const b = board();
    const one: DashboardInput = {
      ...b,
      accounts: [{ id: DASH_ACCT_A, alias: "prod-acct" }],
      coverage: {
        ...b.coverage,
        accounts: [1, 1],
        receipts: [
          { collector: "iam", account: DASH_ACCT_A, status: "OK" },
          {
            collector: "cloudtrail-events",
            account: DASH_ACCT_A,
            region: "us-east-1",
            status: "PARTIAL",
            reason: "BudgetExhausted",
          },
          {
            collector: "eks-audit",
            account: DASH_ACCT_A,
            cluster: "edge",
            status: "PARTIAL",
            reason: "HighVolumeSkipped",
          },
        ],
      },
    };
    const r = scanReadOf(one);
    const counts = scanReadCounts(r);
    expect(counts).toContain(
      "2 did not complete: CloudTrail event history in us-east-1 and EKS audit log in this account, cluster ‹edge›",
    );
    expect(counts).not.toContain(DASH_ACCT_A);
    expect(counts).not.toContain("prod-acct");
    const sentence = escHtml(scanReadSentence(r, utcWords(one.run.started)));
    // The run's page: the sentence and its list of gaps; the account stays only in the fold's codes, for support.
    const runPage = renderRun({
      runId: DASH_RUN_ID,
      summary: null,
      manifest: manifestStub(),
      post: null,
      input: one,
    }).body;
    expect(runPage).toContain(sentence);
    const gaps = runPage.slice(
      runPage.indexOf('<ul class="gaps">'),
      runPage.indexOf("</ul>", runPage.indexOf('<ul class="gaps">')),
    );
    expect(gaps).toContain("CloudTrail event history in us-east-1: ");
    expect(gaps).toContain("EKS audit log in this account, cluster");
    expect(gaps).not.toContain(DASH_ACCT_A);
    const s = await new DemoScenario("quiet").snapshot();
    const now = stateSection({ ...s, cases: [] }, Date.parse(s.at), undefined, one.run.finished, undefined, one);
    expect(now).toContain(escHtml(counts));
    expect(now).not.toContain(DASH_ACCT_A);
    // With several accounts each is named by the name Settings shows, the number only where there is none.
    const several = scanReadCounts(
      scanReadOf({
        ...one,
        accounts: [{ id: DASH_ACCT_A, alias: "prod-acct" }, { id: "210987654321" }],
        coverage: {
          ...one.coverage,
          accounts: [2, 2],
          receipts: [
            ...one.coverage.receipts,
            { collector: "s3", account: "210987654321", status: "SKIPPED", reason: "AccessDenied" },
          ],
        },
      }),
    );
    expect(several).toContain("CloudTrail event history in prod-acct, us-east-1");
    expect(several).toContain("EKS audit log in prod-acct, cluster ‹edge›");
    expect(several).toContain("in 210987654321");
  });

  it("counts the reads tried without the planned skips, the reads made, and each gap", () => {
    const r = scanReadOf(board());
    expect(r).toMatchObject({ tried: 4, made: 2, leftOut: 1, accounts: 3, regions: 17 });
    expect(r.gaps).toHaveLength(2);
    expect(scanReadCounts(r)).toBe(
      "made 2 of 4 reads in 3 accounts, 17 regions (16 read in full) and 1 cluster; 2 did not complete: GuardDuty in sandbox, eu-west-1 and S3 buckets in 234567890123",
    );
  });

  it("is said in the same counts and words on Now, Runs, the run's page and Install", async () => {
    const b = board();
    const r = scanReadOf(b);
    const sentence = escHtml(scanReadSentence(r, utcWords(b.run.started)));
    const runPage = renderRun({
      runId: DASH_RUN_ID,
      summary: null,
      manifest: manifestStub(),
      post: null,
      input: b,
    }).body;
    expect(runPage).toContain(sentence);
    const runs = renderRuns({
      history: {
        ...dashboardHistory(),
        runs: dashboardHistory().runs.map((x, i, all) => (i === all.length - 1 ? { ...x, run_id: b.run.run_id } : x)),
      },
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      board: b,
    }).body;
    expect(runs).toContain(sentence);
    // Raw coverage codes stay in a fold.
    expect(runs.slice(0, runs.indexOf("<details"))).not.toMatch(/coverage: accounts/);
    const s = await new DemoScenario("quiet").snapshot();
    const now = stateSection({ ...s, cases: [] }, Date.parse(s.at), undefined, b.run.finished, undefined, b);
    expect(now).toContain(escHtml(scanReadCounts(r)));
    expect(now).not.toMatch(/across \d+ accounts?, \d+ regions?/);
    // The gaps are said once: the snapshot that scan wrote names the same ones, so its "cannot see" line is not drawn;
    // a newer check's snapshot keeps its own.
    const gap = [["The event trail in us-east-1 (the read stopped at its budget)."]] as never;
    const own = {
      ...s,
      cases: [],
      version: `${b.run.run_id}.code`,
      now: { ...s.now, scope: { ...s.now.scope, not_visible: gap } },
    };
    const ownHtml = stateSection(own, Date.parse(s.at), undefined, b.run.finished, undefined, b);
    expect(ownHtml).not.toContain("Warden cannot see");
    expect(ownHtml).not.toContain("Every source Warden reads is reporting");
    const newer = { ...own, version: "01HAAAAAAAAAAAAAAAAAAAAAAA.code" };
    // A newer check's gaps are named as that check's, by when it read.
    const newerHtml = stateSection(newer, Date.parse(s.at), undefined, b.run.finished, undefined, b);
    expect(newerHtml).toMatch(/The change check of [^<]* could not see: /);
    expect(newerHtml).not.toContain("Warden cannot see");
  });
});
