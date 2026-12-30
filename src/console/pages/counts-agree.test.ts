import { describe, expect, it } from "vitest";
import { LANE_RULE_WHAT } from "../../lane/rules/index.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { loadCatalog } from "../../rules/catalog.js";
import { TITLES as V012_TITLES } from "../../rules/core/V-012.js";
import { RULES } from "../../rules/index.js";
import { estateBoard } from "../model/own-health.js";
import { scanCountsOf } from "../model/scan-counts.js";
import { renderFinding } from "./finding.js";
import { renderFindings } from "./findings.js";
import { renderRulePage } from "./rule.js";
import { buildRuleBook, lastWords, type Observed, renderRulesPage } from "./rules.js";

// The live install of release 0.0.0-beta.74, in miniature: one account, seventeen regions, GuardDuty off in all of them,
// root without MFA, Warden's own self checks and its own gate role on the same board. Findings, Rules and a rule's page
// are drawn from that one stored board, and every number they print about it must be the same number.

type Row = DashboardInput["findings"][number];
const RUN = "01M7SYJETSASMSJVKWVV4YX2EN";
const STARTED = "2026-11-19T13:05:00Z";
const FINISHED = "2026-11-19T13:23:36Z";
const ACCOUNT = "123456789012";
const REGIONS = [
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
let n = 0;
const fid = (): string => `f/${B58.slice(n % 40, (n++ % 40) + 10)}`;

function row(over: Partial<Row> & Pick<Row, "rule_id" | "title" | "severity">): Row {
  return {
    fid: fid(),
    state: "BASELINE",
    age_days: 0,
    first_seen: STARTED,
    last_seen: STARTED,
    account: { id: ACCOUNT },
    resources: [],
    observed: over.title,
    evidence: [`e/${B58.slice(n % 40, (n % 40) + 12)}`],
    ...over,
  };
}

const GD = "GuardDuty detector absent in an enabled region";
const ROOT = "Root account has no MFA";
const findings: Row[] = [
  ...REGIONS.map((region) => row({ rule_id: "V-002", title: GD, severity: "critical", region })),
  row({ rule_id: "V-002", title: "No multi-region trail covers the account", severity: "critical" }),
  row({
    rule_id: "V-009",
    title: "Third-party role trust without sts:ExternalId",
    severity: "critical",
    region: "global",
  }),
  row({ rule_id: "V-022", title: ROOT, severity: "critical", region: "global" }),
  row({ rule_id: "V-014a", title: "EKS API endpoint public to any address", severity: "high", region: "us-east-1" }),
  ...REGIONS.map((region) =>
    row({ rule_id: "V-051", title: "EBS default encryption is off in the region", severity: "low", region }),
  ),
  // Warden's checks on itself, and its own gate role in the chart's shape: never in an estate count.
  row({ rule_id: "V-025", title: "Run coverage gap", severity: "high" }),
  row({ rule_id: "V-025", title: "Run coverage gap", severity: "high" }),
  row({ rule_id: "V-025", title: "Run coverage gap", severity: "medium" }),
  row({ rule_id: "V-012", title: V012_TITLES.self_gate_role, severity: "info", cluster: "demo-eks" }),
];

const base = dashboardInput();
const board = DashboardInput.parse({
  ...base,
  run: { ...base.run, run_id: RUN, started: STARTED, finished: FINISHED, state: "COMPLETE" },
  history: {
    ...base.history,
    runs: base.history.runs.slice(0, 1).map((r) => ({ ...r, run_id: RUN, started: STARTED })),
  },
  findings,
  coverage: {
    ...base.coverage,
    receipts: REGIONS.flatMap((region) => [
      { collector: "guardduty", account: ACCOUNT, region, status: "OK" },
      { collector: "ec2", account: ACCOUNT, region, status: "OK" },
    ]),
  },
});

// The run's own rule summary counts every row of each rule, Warden's own ones included, as the ledger does.
function observed(): Observed[] {
  const byRule = new Map<string, number>();
  for (const f of findings) byRule.set(f.rule_id, (byRule.get(f.rule_id) ?? 0) + 1);
  return [
    {
      at_ms: Date.parse(FINISHED),
      run_id: RUN,
      rules: RULES.map((r) => ({
        rule: r.id,
        version: r.version,
        source: "warden" as const,
        ms: 1,
        checks: [
          {
            id: r.checks?.[0]?.id ?? r.id,
            outcome: "ran" as const,
            unobserved_scopes: 0,
            findings_new: 0,
            findings_open: byRule.get(r.id) ?? 0,
          },
        ],
      })) as never,
    },
  ];
}

const book = buildRuleBook({
  now_ms: Date.parse("2026-11-19T13:41:52Z"),
  catalog: loadCatalog(),
  registry: RULES,
  laneWhat: LANE_RULE_WHAT,
  board,
  runs: observed(),
  lane: [],
  live: { kind: "none" } as never,
  fold: null,
  packs: [],
});
const text = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
const counts = scanCountsOf(board);

describe("one stored board, the same numbers on Findings, Rules and a rule's page", () => {
  it("counts GuardDuty off in seventeen regions separately, and Warden's own rows apart", () => {
    expect(counts.open).toBe(38);
    expect(counts.openBy).toEqual({ critical: 20, high: 1, medium: 0, low: 17, info: 0 });
    expect(board.findings.filter((f) => f.rule_id === "V-025")).toHaveLength(3);
    // The three observations are one open check at its worst grade. The gate role is the other.
    expect(counts.own).toBe(2);
    expect(counts.ownBy).toEqual({ critical: 0, high: 1, medium: 0, low: 0, info: 1 });
  });

  it("states on Findings the total and the severities the counts hold, with one row for the GuardDuty cause", () => {
    const page = renderFindings(estateBoard(board), new URLSearchParams());
    const body = text(page.body);
    expect(body).toContain(`${counts.open} open ·`);
    expect(body).toContain(`${counts.rows} findings · full scan`);
    expect(body).toContain(`${counts.openBy.critical} critical`);
    expect(page.body.split(`data-check="${GD}"`).length - 1).toBe(1);
    expect(body).toContain("17 Regions: ");
    expect(body).not.toContain(V012_TITLES.self_gate_role);
    // Worst first, and within critical the way in comes first: root without MFA leads the list.
    const titles = [...page.body.matchAll(/class="row[^>]*data-check="([^"]+)"/g)].map((m) => m[1]);
    expect(titles[0]).toBe(ROOT);
  });

  it("gives each rule on Rules a count of its own, and the counts add up to the Findings total", () => {
    const warden = book.rows.filter((r) => r.source === "warden");
    const sum = warden.reduce((acc, r) => acc + (r.last?.open ?? 0), 0);
    expect(sum).toBe(counts.open);
    const v002 = warden.find((r) => r.id === "V-002");
    expect(v002?.last?.open).toBe(18);
    // The self checks are named apart, never in a found count.
    const v025 = warden.find((r) => r.id === "V-025");
    expect(v025?.last).toMatchObject({ open: 0, own: 1 });
    expect(lastWords(v025 as never, true)).toContain("1 about Warden itself, kept out of the Findings count");
    const v012 = warden.find((r) => r.id === "V-012");
    expect(v012?.last).toMatchObject({ open: 0, own: 1 });
    const page = text(renderRulesPage(book, new URLSearchParams(), false).body);
    expect(page).toContain(`${counts.open} open findings, as Findings counts them`);
    expect(page).toContain("18 found on the first scan");
    expect(page).not.toContain("Read everywhere");
  });

  it("says on a rule's page the open count Findings lists, and the first scan's findings as found", () => {
    const v002 = book.rows.find((r) => r.id === "V-002");
    if (v002 === undefined) throw new Error("no V-002");
    const page = text(
      renderRulePage(book, v002, { kind: "none" } as never, { keeper: false, turnOffIntent: null }).body,
    );
    expect(page).toContain("18 open findings");
    expect(page).toContain("18 found on the first scan");
    expect(page).not.toContain("0 new");
    expect(page).toContain("No case yet");
    // Every region the run read is a row of the coverage grid.
    for (const region of REGIONS) expect(page).toContain(region);
  });

  it("keeps every regional finding independently reachable", () => {
    const f = board.findings.find((x) => x.title === GD);
    if (f === undefined) throw new Error("no GuardDuty row");
    const page = text(
      renderFinding({ board, finding: f, runs: [], role: "viewer", intent: null, now: new Date(FINISHED) }).body,
    );
    expect(page).toContain(REGIONS[0]);
    const listed = renderFindings(estateBoard(board), new URLSearchParams()).body;
    for (const row of board.findings.filter((x) => x.title === GD)) expect(listed).toContain(`href="/${row.fid}"`);
    const ungrouped = renderFindings(estateBoard(board), new URLSearchParams({ view: "all" })).body;
    expect(ungrouped.split(`data-check="${GD}"`).length - 1).toBe(REGIONS.length);
  });
});
