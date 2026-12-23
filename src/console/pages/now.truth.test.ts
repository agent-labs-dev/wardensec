import { describe, expect, it } from "vitest";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { bigBoardInput } from "../__fixtures__/big-board.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { say } from "../model/cases.js";
import { openProblems } from "../model/problems.js";
import { RANK_WORDS } from "../words/posture.js";
import { unreadSentences } from "../words/unread.js";
import { featureSection, homeRailQuiet, liveSections, stateSection, topRisks } from "./now.js";

// What Now says about what was read and what is open, held to the facts behind it: the newest run's receipts and the
// newest full scan's state, the ranking only when one was written, the critical count by what it holds, and the
// features only once they were read.

const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, "")
    .replace(/&#39;|&#x27;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

async function quiet() {
  const sc = new DemoScenario("quiet", { wall: () => Date.parse("2026-10-19T14:00:30Z") });
  const s = structuredClone(await sc.snapshot());
  s.now.scope.not_visible = [];
  return s;
}

type Finding = DashboardInput["findings"][number];

function boardWith(findings: readonly Partial<Finding>[], run: Partial<DashboardInput["run"]> = {}): DashboardInput {
  const base = bigBoardInput(10, 1);
  const template = base.findings[0] as Finding;
  return {
    ...base,
    run: { ...base.run, state: "COMPLETE", started: "2026-10-19T13:40:00Z", finished: "2026-10-19T13:48:00Z", ...run },
    findings: findings.map((f, i) => ({
      ...template,
      fid: `f${i}`,
      state: "NEW",
      region: undefined,
      cluster: undefined,
      resources_total: undefined,
      ...f,
    })) as Finding[],
  };
}

const ACCOUNT = { id: "111122223333" };
const REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-west-2", "ap-south-1"];

describe("Now's scope line says every source is reporting only when it is true", () => {
  it("says it after a complete full scan whose newest run left nothing unread", async () => {
    const s = await quiet();
    const board = boardWith([]);
    board.coverage.receipts = [{ collector: "iam", account: ACCOUNT.id, region: "global", status: "OK" }];
    const html = stateSection(s, Date.parse(s.at), undefined, null, undefined, board);
    expect(text(html)).toContain("Every source Warden reads is reporting.");
  });

  it("stays off quiet when an account denial is known but the full account count is missing", async () => {
    const s = await quiet();
    const board = boardWith([]);
    board.coverage.receipts = [
      {
        collector: "iam",
        account: ACCOUNT.id,
        region: "global",
        status: "FAILED",
        reason: "AccessDenied",
        detail: "AssumeRole AccessDenied",
      },
    ];
    const now = new Date(s.at);
    const input = {
      page: "now" as const,
      snapshot: { ...s, needs_you: [], posture: [], plans: [] },
      board,
      boardNotice: "",
      now,
    };
    const html = liveSections(input);
    expect(html).toContain("<h1>Watch needs attention.</h1>");
    expect(html).toContain("data-account-diagnosis");
    expect(homeRailQuiet(input)).toBe(false);
  });

  it("names what a partial full scan left unread, from its receipts, even after a clean change check", async () => {
    const s = await quiet();
    const board = boardWith([], { state: "PARTIAL", run_id: "01M786N9T9PZ4SPNQRFTTPPFJ2" });
    board.coverage.receipts = [
      { collector: "iam", account: ACCOUNT.id, region: "global", status: "OK" },
      {
        collector: "cloudtrail-events",
        account: ACCOUNT.id,
        region: "us-east-1",
        status: "PARTIAL",
        reason: "BudgetExhausted",
      },
      {
        collector: "identity-center",
        account: ACCOUNT.id,
        region: "us-east-1",
        status: "PARTIAL",
        reason: "AccessDenied",
      },
    ];
    const html = stateSection(s, Date.parse(s.at), undefined, board.run.finished, undefined, board);
    const t = text(html);
    expect(t).not.toContain("Every source Warden reads is reporting");
    expect(t).toContain(
      "The full scan of 13:40 UTC did not read everything: the event trail in us-east-1 (the read stopped at its budget); IAM Identity Center in us-east-1 (Warden's role was refused).",
    );
    expect(html).toContain('href="/runs/01M786N9T9PZ4SPNQRFTTPPFJ2"');
  });

  it("says a full scan that read everything and ran a step late read everything, naming the step", async () => {
    const s = await quiet();
    const board = boardWith([], { state: "DEGRADED", degraded_by: ["STEP_VULNS_OVERRAN"] });
    board.coverage.receipts = [];
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, board));
    expect(t).not.toContain("did not read or finish everything");
    expect(t).toContain(
      "The full scan of 13:40 UTC read and wrote everything; its vulnerability match step ran past its time budget. See the run",
    );
    // Inverted: a step that never returned did not finish.
    const cut = boardWith([], { state: "DEGRADED", degraded_by: ["STEP_VULNS_BREACHED"] });
    cut.coverage.receipts = [];
    expect(text(stateSection(s, Date.parse(s.at), undefined, null, undefined, cut))).toContain(
      "did not read or finish everything",
    );
  });

  it("says a partial full scan did not finish when no receipt names the gap", async () => {
    const s = await quiet();
    const board = boardWith([], { state: "DEGRADED" });
    board.coverage.receipts = [];
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, board));
    expect(t).not.toContain("Every source Warden reads is reporting");
    expect(t).toContain("The full scan of 13:40 UTC did not read or finish everything. See the run");
  });

  it("never says it after a complete full scan whose own receipts hold an unread read", async () => {
    const s = await quiet();
    const board = boardWith([], { run_id: "01M786N9T9PZ4SPNQRFTTPPFJ2" });
    board.coverage.receipts = [
      {
        collector: "cloudtrail-events",
        account: ACCOUNT.id,
        region: "us-east-1",
        status: "PARTIAL",
        reason: "BudgetExhausted",
      },
    ];
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, board));
    expect(t).not.toContain("Every source Warden reads is reporting");
    expect(t).toContain(
      "The full scan of 13:40 UTC did not read everything: the event trail in us-east-1 (the read stopped at its budget). See the run",
    );
  });

  it("before any full scan has written its results, says that instead of every source reporting", async () => {
    const s = await quiet();
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, null));
    expect(t).not.toContain("Every source Warden reads is reporting");
    expect(t).toContain(
      "No full scan has written its results yet. Until one does, Warden does not say every source is reporting.",
    );
  });

  it("names one unread region once when a source left several reads unread there", async () => {
    const s = await quiet();
    const board = boardWith([], { state: "PARTIAL" });
    const page = {
      collector: "s3",
      account: ACCOUNT.id,
      region: "us-east-1",
      status: "PARTIAL" as const,
      reason: "Throttled",
    };
    board.coverage.receipts = [page, { ...page }];
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, board));
    expect(t).toMatch(/did not read everything: [^;]* in us-east-1 \(/);
    expect(t).not.toContain("2 regions");
  });

  it("tells a change check's capped event read in the scope line while its record is the newest", async () => {
    const s = await quiet();
    s.now.scope.not_visible = unreadSentences([
      {
        collector: "cloudtrail-events",
        account: ACCOUNT.id,
        region: "us-east-1",
        status: "PARTIAL",
        reason: "PaginationIncomplete",
      },
    ]);
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, boardWith([])));
    expect(t).toContain("event trail in us-east-1 (not every page was read)");
    expect(t).not.toContain("Every source Warden reads is reporting");
  });

  it("lists the newest run's own unread reads in the scope line, and then no all-reporting line", async () => {
    const s = await quiet();
    s.now.scope.not_visible = [say`The event trail in us-east-1 (the read stopped at its budget).`];
    const t = text(stateSection(s, Date.parse(s.at), undefined, null, undefined, boardWith([])));
    expect(t).toContain("Warden cannot see:");
    expect(t).toContain("event trail in us-east-1 (the read stopped at its budget)");
    expect(t).not.toContain("Every source Warden reads is reporting");
  });
});

describe("Home without ranked stories", () => {
  it("uses the highest-severity scan findings and omits informational rows", () => {
    const board = boardWith([
      { severity: "info", title: "Informational row" },
      { severity: "high", title: "High problem" },
      { severity: "critical", title: "Critical problem" },
    ]);
    const html = text(topRisks(null, board));
    expect(html).not.toContain("Informational row");
    expect(html).toContain("Critical problem");
    expect(html).toContain("High problem");
    expect(html.indexOf("Critical problem")).toBeLessThan(html.indexOf("High problem"));
    expect(html).toContain(
      "The worst open problems, one line per open problem by resource and scope, from the full scan and the change checks since.",
    );
    expect(topRisks(null)).toContain('id="proactive" hidden');
  });

  it("tells tied open problems apart by resource, account or Region, never by repeating the rule id", () => {
    const board = boardWith([
      {
        fid: "f/inst111111",
        rule_id: "V-051",
        severity: "high",
        title: "EC2 instance has a public address",
        account: ACCOUNT,
        region: "us-east-1",
        resources: [{ type: "ec2_instance", handle: "ec2-1", name: "i-01111111111111111" }],
      },
      {
        fid: "f/inst222222",
        rule_id: "V-051",
        severity: "high",
        title: "EC2 instance has a public address",
        account: ACCOUNT,
        region: "us-east-1",
        resources: [{ type: "ec2_instance", handle: "ec2-2", name: "i-02222222222222222" }],
      },
    ]);
    const html = topRisks(null, board);
    const items = [...html.matchAll(/<li>(.*?)<\/li>/g)].map(([, item]) => text(item ?? ""));
    expect(items).toHaveLength(2);
    expect(items[0]).not.toBe(items[1]);
    expect(items[0]).toContain("i-01111111111111111");
    expect(items[1]).toContain("i-02222222222222222");
    expect(html).not.toContain("V-051");

    const byAccount = topRisks(
      null,
      boardWith([
        {
          fid: "f/acct111111",
          rule_id: "V-002",
          severity: "high",
          title: "GuardDuty detector absent in an enabled region",
          account: { id: "111122223333", alias: "prod" },
          region: "us-east-1",
          resources: [],
        },
        {
          fid: "f/acct222222",
          rule_id: "V-002",
          severity: "high",
          title: "GuardDuty detector absent in an enabled region",
          account: { id: "444455556666", alias: "staging" },
          region: "us-east-1",
          resources: [],
        },
      ]),
    );
    const acctItems = [...byAccount.matchAll(/<li>(.*?)<\/li>/g)].map(([, item]) => text(item ?? ""));
    expect(acctItems).toHaveLength(2);
    expect(acctItems[0]).toContain("prod 111122223333");
    expect(acctItems[1]).toContain("staging 444455556666");
    expect(byAccount).not.toContain("V-002");
  });

  it("includes a change-check finding in Top risks and keeps the fallback label true", () => {
    const full = boardWith([
      {
        fid: "f/full111111",
        rule_id: "V-051",
        severity: "medium",
        title: "Full scan finding",
        account: ACCOUNT,
        region: "us-east-1",
      },
    ]);
    const changeBoard = boardWith(
      [
        {
          fid: "f/hour111111",
          rule_id: "V-011",
          severity: "critical",
          title: "Change-check critical finding",
          account: ACCOUNT,
          region: "us-east-1",
        },
      ],
      { started: "2026-10-19T14:00:00Z", finished: "2026-10-19T14:01:00Z" },
    );
    const html = liveSections({
      page: "now",
      snapshot: null,
      board: full,
      boardNotice: "",
      hourly: { started: changeBoard.run.started, state: "COMPLETE", board: changeBoard },
      now: new Date("2026-10-19T14:05:00Z"),
    });
    const proactive = html.match(/<section[^>]+id="proactive"[^>]*>.*?<\/section>/)?.[0] ?? "";
    expect(text(proactive)).toContain("Change-check critical finding");
    expect(text(proactive)).toContain(RANK_WORDS.home_board);
    expect(text(proactive)).toContain("from the full scan and the change checks since");
    expect(text(proactive)).not.toContain("one line for each rule and title");
  });
});

describe("Now's critical count says what it is made of", () => {
  const guardDuty = (region: string) => ({
    severity: "critical" as const,
    rule_id: "V-002",
    title: "GuardDuty detector absent in an enabled region",
    account: ACCOUNT,
    region,
    resources: [],
  });

  const counts = (rows: Parameters<typeof boardWith>[0]) =>
    openProblems(boardWith(rows).findings).map((problem) => problem.length);

  it("counts one problem across regions, and keeps other problems separate", () => {
    expect(
      counts([
        ...REGIONS.map(guardDuty),
        { severity: "critical", rule_id: "V-001", title: "Secret material inline in workload configuration" },
        { severity: "high", rule_id: "V-013", title: "Something high" },
        { severity: "info", rule_id: "V-014", title: "Something informational" },
      ]),
    ).toEqual([1, 7, 1]);
  });

  const fn = (handle: string, region: string, more: Partial<Finding> = {}): Partial<Finding> => ({
    severity: "critical",
    rule_id: "V-011",
    title: "Function policy admits callers outside your organization",
    account: ACCOUNT,
    region,
    resources: [{ type: "lambda_function", handle }],
    ...more,
  });

  it("keeps different resources and findings repeated within a region separate", () => {
    expect(
      counts([fn("res-1", "us-east-1"), fn("res-2", "us-east-1"), fn("res-3", "us-east-1"), fn("res-4", "eu-west-1")]),
    ).toEqual([1, 1, 1, 1]);
    expect(
      counts([fn("res-1", "us-east-1"), fn("res-1", "us-east-1", { fid: "x" }), fn("res-1", "eu-west-1")]),
    ).toEqual([1, 1, 1]);
  });

  it("folds a resource seen from multiple regions but keeps cluster or truncated resource lists separate", () => {
    const regions = REGIONS.slice(0, 3);
    expect(counts(regions.map((r) => fn("res-1", r)))).toEqual([3]);
    expect(counts(regions.map((r) => fn("res-1", r, { cluster: "prod" })))).toEqual([1, 1, 1]);
    expect(counts(regions.map((r) => fn("res-1", r, { resources_total: 2 })))).toEqual([1, 1, 1]);
  });

  it("counts two different conditions repeated across the same regions", () => {
    const regions = REGIONS.slice(0, 3);
    expect(
      counts([
        ...regions.map(guardDuty),
        ...regions.map((r) => ({ ...guardDuty(r), title: "CloudTrail log file validation disabled" })),
      ]),
    ).toEqual([3, 3]);
  });
});

describe("Make Warden better on Install", () => {
  it("never says everything is on before any feature was read", async () => {
    const s = await quiet();
    const t = text(featureSection({ ...s, features: [] }, true));
    expect(t).not.toContain("Everything Warden can use is on");
    // No scan on this install reads these settings: each is said as not checked, never as a state.
    expect(t).toContain("Not checked");
    expect(t).not.toContain("Unknown");
    expect(t.match(/Not checked/g)).toHaveLength(1);
    expect(t).toContain("An organization trail");
  });
});
