import { describe, expect, it } from "vitest";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { bigBoardInput } from "../__fixtures__/big-board.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { openProblems } from "../model/problems.js";
import { featureSection, liveSections } from "./now.js";

// What Home says about what was read and what is open, held to the facts behind it: the receipts of the newest full
// scan, every open critical row counted as Findings counts it, and the features only once they were read.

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

describe("Home says that everything was read only when it was", () => {
  type Receipt = DashboardInput["coverage"]["receipts"][number];
  const read: Receipt = { collector: "iam", account: ACCOUNT.id, region: "global", status: "OK" };
  const refused: Receipt = { ...read, status: "FAILED", reason: "AccessDenied" };

  async function home(receipts: Receipt[], run: Partial<DashboardInput["run"]> = {}) {
    const h = await consoleHarness();
    const board = boardWith([], { started: "2026-09-12T05:40:00Z", finished: "2026-09-12T06:00:00Z", ...run });
    board.coverage.receipts = receipts;
    board.history = { ...board.history, runs: board.history.runs.slice(-2) };
    h.deps.store.dashboard = async () => board;
    const [full, integrity] = [healthVerdict("full"), healthVerdict("integrity")];
    h.deps.health = async () => ({ full, integrity, reads: { ok: 1, wanted: 1, unwatched: 0 }, defend_on: false });
    const { body } = await h.get(ALICE, "/");
    const main = body.slice(body.indexOf("<main"), body.indexOf("</main>"));
    return { title: text(/<h1[^>]*>([\s\S]*?)<\/h1>/.exec(main)?.[1] ?? ""), words: text(main) };
  }

  it("says so after a full scan with every read answered, and only then says that nothing was found", async () => {
    const { title, words } = await home([read]);
    expect(words).toContain("Everything it should read was read.");
    expect(title).toBe("No problems found.");
  });

  it.each([
    ["a refused read", [read, refused], {}],
    [
      "a read that stopped at its budget",
      [read, { ...read, collector: "s3", status: "PARTIAL" }],
      { state: "PARTIAL" },
    ],
    ["a step that did not finish", [read], { state: "DEGRADED", degraded_by: ["STEP_VULNS_BREACHED"] }],
  ] as [string, Receipt[], Partial<DashboardInput["run"]>][])("never after %s", async (_name, receipts, run) => {
    const { title, words } = await home(receipts, run);
    expect(title).toBe("No critical problems in what Warden could read.");
    expect(words).not.toContain("No problems found");
    if (receipts.length > 1) expect(words).not.toContain("Everything it should read was read.");
  });
});

describe("Home lists every open critical problem as Findings counts it", () => {
  const rowsOf = (html: string) =>
    [...html.matchAll(/<li class="item fix"[\s\S]*?<\/li>/g)].map(([row]) => text(row).trim());
  const home = (board: DashboardInput, hourly: DashboardInput | null = null) =>
    liveSections({
      page: "now",
      snapshot: null,
      board,
      boardNotice: "",
      ...(hourly === null ? {} : { hourly: { started: hourly.run.started, state: "COMPLETE", board: hourly } }),
      now: new Date("2026-10-19T14:05:00Z"),
    });
  const title = (html: string) => text(/<h1>([\s\S]*?)<\/h1>/.exec(html)?.[1] ?? "");

  it("shows critical rows only, and says how many high ones can wait", () => {
    const rows = [
      { severity: "info", title: "Informational row" },
      { severity: "high", title: "High problem" },
      { severity: "critical", title: "Critical problem" },
    ] as const;
    const html = home(boardWith(rows));
    expect(rowsOf(html)).toHaveLength(1);
    // The name of the thing comes first, so what is wrong goes on in small letters.
    expect(rowsOf(html)[0]).toContain(": critical problem.");
    expect(title(home(boardWith(rows.slice(0, 2))))).toMatch(/1 high problem can wait/);
  });

  it("tells two rows with the same sentence apart by resource, account or Region, never by a rule's code", () => {
    const row = { rule_id: "V-999", severity: "critical", title: "A thing is open", account: ACCOUNT } as const;
    for (const [one, two] of [
      [
        {
          ...row,
          region: "us-east-1",
          resources: [{ type: "ec2_instance", handle: "ec2-1", name: "i-0111111111111" }],
        },
        {
          ...row,
          region: "us-east-1",
          resources: [{ type: "ec2_instance", handle: "ec2-2", name: "i-0222222222222" }],
        },
      ],
      [
        { ...row, account: { id: "111122223333", alias: "prod" }, region: "us-east-1", resources: [] },
        { ...row, account: { id: "444455556666", alias: "staging" }, region: "us-east-1", resources: [] },
      ],
      [
        { ...row, region: "us-east-1", resources: [] },
        { ...row, region: "eu-west-1", resources: [] },
      ],
    ] as [Partial<Finding>, Partial<Finding>][]) {
      const board = boardWith([one, two]);
      board.coverage.accounts = [2, 2];
      const items = rowsOf(home(board));
      expect(items).toHaveLength(2);
      expect(items[0]).not.toBe(items[1]);
      expect(items.join(" ")).not.toContain("V-999");
    }
  });

  it("counts the same problem in seven Regions as seven rows, in the title and in the list", () => {
    const html = home(
      boardWith(
        REGIONS.map((region) => ({
          severity: "critical" as const,
          rule_id: "V-002",
          title: "GuardDuty detector absent in an enabled region",
          account: ACCOUNT,
          region,
          resources: [],
        })),
      ),
    );
    expect(title(html)).toContain("7 critical problems");
    expect(new Set(rowsOf(html)).size).toBe(7);
  });

  it("shows each different problem once before it repeats one, so seven Regions never push another off the page", () => {
    const row = { severity: "critical" as const, rule_id: "V-999", account: ACCOUNT, resources: [] };
    const html = home(
      boardWith([
        ...REGIONS.map((region) => ({ ...row, title: "A thing is off", region })),
        { ...row, title: "A door is open", region: "us-east-1" },
        { ...row, title: "A key is shared", region: "us-east-1" },
      ]),
    );
    expect(rowsOf(html).map((words) => /: (a thing is off|a door is open|a key is shared)\./.exec(words)?.[1])).toEqual(
      ["a thing is off", "a door is open", "a key is shared", ...REGIONS.slice(1).map(() => "a thing is off")],
    );
  });

  it("adds what a change check found since the last full scan", () => {
    const changed = boardWith(
      [
        {
          fid: "f/hour111111",
          rule_id: "V-011",
          severity: "critical",
          title: "Found by a change check",
          account: ACCOUNT,
        },
      ],
      { started: "2026-10-19T14:00:00Z", finished: "2026-10-19T14:01:00Z" },
    );
    const html = home(boardWith([{ severity: "medium", title: "Found by the full scan" }]), changed);
    expect(title(html)).toContain("1 critical problem");
    expect(rowsOf(html)[0]).toContain(": found by a change check.");
  });
});

describe("A problem repeated in several Regions can be told as one", () => {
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
