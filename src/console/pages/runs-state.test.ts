import { describe, expect, it } from "vitest";
import { DASH_RUN_ID, dashboardHistory, dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { type DashboardHistory, DashboardInput, STOPPED_RUN_STATE } from "../../render/dashboard-types.js";
import { RUN_BEFORE_SIGNATURE, RUN_SCOPE_UNREAD, RUN_SIGNED_SCOPE } from "../words/run-now.js";
import { RUN_STATE_WORDS } from "../words/status.js";
import { UNRECORDED_WORDS } from "../words/unrecorded.js";
import { manifestStub } from "./__fixtures__/console.js";
import { coveragePart } from "./coverage.js";
import { renderOverview } from "./overview.js";
import { hourlySection, type RunPageInput, renderRun, renderRuns } from "./runs.js";

// One run state in one word on every page, the history ahead of the request, and a run's gaps grouped by reason.

const ACCOUNT = "123456789012";
type Receipt = DashboardInput["coverage"]["receipts"][number];
const parse = (over: Partial<DashboardInput> = {}) =>
  sweepDashboardInput(DashboardInput.parse({ ...(dashboardInput() as DashboardInput), ...over }));
const withReceipts = (receipts: readonly Receipt[]) => {
  const raw = dashboardInput() as DashboardInput;
  return parse({ coverage: { ...raw.coverage, receipts: [...receipts] } });
};
const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replaceAll("&#39;", "'")
    .replace(/\s+/g, " ");
const RAIL = "A run is in progress, started 10 Sep 2026, 08:00 UTC";

const runOf = (over: Partial<RunPageInput> = {}): RunPageInput => ({
  runId: DASH_RUN_ID,
  summary: dashboardHistory().runs.at(-1) ?? null,
  manifest: manifestStub(),
  post: null,
  input: parse(),
  ...over,
});

describe("the Runs list", () => {
  it("leads with the run history and puts the scan request under it", () => {
    const body = renderRuns({
      history: dashboardHistory(),
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      runNow: { intent: "intent-token" },
    }).body;
    expect(body.indexOf("<h2>Run a scan now</h2>")).toBeGreaterThan(body.indexOf("<table>"));
  });

  it("says a run in progress in the rail's own sentence across normal, empty and unreadable history", () => {
    const normal = { history: dashboardHistory(), historyReadable: true, listing: null, posts: new Map(), page: 1 };
    expect(renderRuns({ ...normal, active: false, inProgress: RAIL }).body).toContain(`<p data-run-state>${RAIL}</p>`);
    expect(renderRuns({ ...normal, inProgress: null }).body).not.toContain("data-run-state");

    const empty = { history: null, historyReadable: true, listing: [], posts: new Map(), page: 1 };
    expect(renderRuns({ ...empty, inProgress: RAIL }).body).toContain(`<p data-run-state>${RAIL}</p>`);
    expect(renderRuns({ ...empty, inProgress: null }).body).not.toContain("data-run-state");

    const unreadable = { history: null, historyReadable: false, listing: null, posts: new Map(), page: 1 };
    expect(renderRuns({ ...unreadable, inProgress: RAIL }).body).toContain(`<p data-run-state>${RAIL}</p>`);
    expect(renderRuns({ ...unreadable, inProgress: null }).body).not.toContain("data-run-state");
  });

  it("says a change check set aside after it stopped as a full scan says it, with no counts nothing accepted", () => {
    const [kept, stopped] = dashboardHistory().runs.slice(-2) as DashboardHistory["runs"];
    if (kept === undefined || stopped === undefined) throw new Error("fixture");
    const hourly: DashboardHistory = { schema_version: 1, runs: [kept, { ...stopped, state: STOPPED_RUN_STATE }] };
    const body = hourlySection(hourly);
    const row = body.slice(body.indexOf(`<tr data-run="${stopped.run_id}">`));
    const cells = row.slice(0, row.indexOf("</tr>"));
    expect(cells).toContain(`${UNRECORDED_WORDS.stoppedNote} ${UNRECORDED_WORDS.setAside}`);
    expect(cells).not.toContain(" found, ");
  });
});

describe("a run's page", () => {
  it("groups the reads it did not complete by reason, one line each, with every place under it", () => {
    const input = withReceipts([
      { collector: "iam", account: ACCOUNT, status: "FAILED", reason: "AccessDenied" },
      { collector: "ec2", account: ACCOUNT, region: "us-east-1", status: "FAILED", reason: "AccessDenied" },
      {
        collector: "cloudtrail-events",
        account: ACCOUNT,
        region: "eu-west-1",
        status: "FAILED",
        reason: "AccessDenied",
      },
      { collector: "s3", account: ACCOUNT, status: "OK" },
    ]);
    const body = renderRun(runOf({ input })).body;
    const list = body.slice(
      body.indexOf('<ul class="gaps">'),
      body.indexOf("</ul>", body.indexOf('<ul class="gaps">')),
    );
    expect((list.match(/<li>/g) ?? []).length).toBe(1);
    expect(text(list)).toContain("Warden's role was not allowed to read it · 3 reads");
    expect(text(list)).toContain("CloudTrail event history in");
    expect(text(list)).toContain("EC2 instances and networks in");
  });

  it("names the scope a full scan used: installed, signed, or not known when the ledger could not say", () => {
    expect(renderRun(runOf({ beforeSignature: true })).body).toContain(RUN_BEFORE_SIGNATURE);
    const signed = renderRun(runOf({ beforeSignature: false, scopeSigned: true })).body;
    expect(signed).toContain(RUN_SIGNED_SCOPE);
    expect(signed).not.toContain(RUN_BEFORE_SIGNATURE);
    const unread = renderRun(runOf({ beforeSignature: null })).body;
    expect(unread).toContain(RUN_SCOPE_UNREAD);
    expect(unread).not.toContain(RUN_SIGNED_SCOPE);
  });
});

describe("the Overview's state", () => {
  it("names a run's state in the word Runs uses for it", () => {
    for (const state of ["PARTIAL", "DEGRADED", "FAILED"] as const) {
      const board = parse({ run: { ...(dashboardInput() as DashboardInput).run, state } });
      const body = renderOverview({ board, manifest: manifestStub(), now: new Date("2026-09-10T08:00:00Z") }).body;
      const pill = /<span class="status-pill [a-z]+">([^<]*)<\/span>/.exec(body)?.[1];
      expect(pill).toBe(RUN_STATE_WORDS[state]);
    }
  });
});

describe("Settings › what the last run could not read", () => {
  it("names each read in words, groups one cause across regions, and keeps codes off the tables", () => {
    const board = withReceipts([
      { collector: "ec2", account: ACCOUNT, region: "us-east-1", status: "FAILED", reason: "AccessDenied" },
      { collector: "ec2", account: ACCOUNT, region: "us-west-2", status: "FAILED", reason: "AccessDenied" },
      { collector: "ec2", account: ACCOUNT, region: "eu-west-1", status: "FAILED", reason: "AccessDenied" },
      { collector: "eks-audit", account: ACCOUNT, region: "eu-west-2", status: "EXCLUDED", reason: "ByProfile" },
    ]);
    const body = coveragePart(board);
    const failed = body.slice(body.indexOf("<h4>Reads that did not complete</h4>"));
    const table = failed.slice(0, failed.indexOf("</table>"));
    expect((table.match(/<tr>/g) ?? []).length).toBe(2);
    expect(text(table)).toContain("EC2 instances and networks");
    expect(text(table)).toContain("3 regions");
    expect(table).not.toContain(">FAILED<");
    const planned = body.slice(body.indexOf("left out before any call"));
    expect(planned).not.toContain("<code>eks-audit</code>");
    expect(text(planned)).not.toContain("eks-audit");
  });
});
