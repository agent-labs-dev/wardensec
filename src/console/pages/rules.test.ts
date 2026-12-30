import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { LANE_RULE_IDS, LANE_RULE_WHAT } from "../../lane/rules/index.js";
import { stateKeys } from "../../model/manifest.js";
import { ulid } from "../../model/ulid.js";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { loadCatalog, techniquesOf } from "../../rules/catalog.js";
import { CONFIG_ABSENT_TITLE } from "../../rules/core/V-002.js";
import { rule as wdcRule } from "../../rules/custom/__fixtures__/estate.js";
import { PackRule } from "../../rules/custom/types.js";
import { RULES } from "../../rules/index.js";
import { V046 } from "../../rules/vulns/V-046.js";
import { ruleSummary } from "../../run/rule-summary.js";
import { readBakedMap } from "../../selfplay/baked-map.js";
import { parseTechniqueMap } from "../../selfplay/map.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, DAY, NOW, VIEWER } from "../__fixtures__/signing.js";
import type { LiveSnapshot } from "../model/cases.js";
import { liveAudit } from "../model/live-audit.js";
import { scanCountsOf } from "../model/scan-counts.js";
import { entryOf } from "../pages/rule-wizard.js";
import { dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { BOOK_WORDS, LANE_TECHNIQUES } from "../words/rules.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { renderRulePage } from "./rule.js";
import {
  type BookInput,
  buildRuleBook,
  coverageOf,
  coverageWords,
  flowLogsOf,
  laneCoverageHtml,
  lastWords,
  type Observed,
  type PackView,
  parseRuleFilters,
  publicTestWords,
  type RuleBook,
  renderRulesPage,
  ruleMatches,
  SEVERITY_ORDER,
  severityRangeHtml,
  stripHtml,
} from "./rules.js";

// The Rules page. Every row is built from fixtures of what the console reads; nothing is counted twice, and what a
// source did not read is said, not shown as a zero.

const NOW_MS = NOW.getTime();
const catalog = loadCatalog();
const board = sweepDashboardInput(DashboardInput.parse(dashboardInput()));

const IMDS = wdcRule({
  over: "asset",
  kind: "ec2.instance",
  where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
});
const live = entryOf(IMDS, "live", "a".repeat(64)).entry;
const oldField = entryOf(
  wdcRule(
    { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
    { id: "CR-002", fields_sha256: "0".repeat(64), title: "Unversioned buckets" },
  ),
  "shadow",
  "b".repeat(64),
).entry;

function foldOf(packs: readonly string[] = ["core"]): FoldState {
  return {
    policy: { "rules.custom": { "CR-001": live, "CR-002": oldField }, "rules.packs": packs },
    policy_changes: {
      "rules.custom": [
        { change: { key: "rules.custom", op: "set", subject: "CR-001" } },
        { change: { key: "rules.custom", op: "set", subject: "CR-001" } },
        { change: { key: "rules.custom", op: "set", subject: "CR-002" } },
        { change: { key: "rules.custom", op: "set", subject: "CR-003" } },
        { change: { key: "rules.custom", op: "unset", subject: "CR-003" } },
      ],
    },
  } as unknown as FoldState;
}

const packRule = PackRule.parse({
  ...wdcRule({ over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } }),
  id: "P-001",
  severity: "critical",
  title: "Buckets without versioning",
});

const PACKS: PackView[] = [
  {
    serial: 4,
    adopted: true,
    withdrawn: true,
    rules: [packRule],
    changelog: ["Adds a check for unversioned buckets."],
  },
];

const day = (n: number) => NOW_MS - n * DAY;
const [firstRule] = RULES;
if (firstRule === undefined) throw new Error("no rules");
const first = firstRule;

function observed(): Observed[] {
  const rec = (
    id: string,
    fresh: number,
    open: number | null,
    outcome: "ran" | "unobserved" | "skipped",
    unread = 0,
  ) => ({
    rule: id,
    version: null,
    source: "warden" as const,
    ms: 5,
    checks: [{ id, outcome, unobserved_scopes: unread, findings_new: fresh, findings_open: open }],
  });
  return [
    { at_ms: day(0) - 3_600_000, run_id: "run-a", rules: [rec(first.id, 2, 5, "unobserved", 3) as never] },
    { at_ms: day(1), run_id: "run-b", rules: [rec(first.id, 1, 4, "ran") as never] },
    { at_ms: day(12), run_id: "run-c", rules: [rec(first.id, 4, 3, "ran") as never] },
    { at_ms: day(40), run_id: "run-d", rules: [rec(first.id, 9, 1, "ran") as never] },
  ];
}

const lane = (): Observed[] => [
  {
    at_ms: day(0) - 600_000,
    run_id: null,
    rules: [
      {
        rule: "LR-01",
        version: null,
        source: "lane",
        ms: null,
        checks: [{ id: "LR-01", outcome: "ran", unobserved_scopes: 0, findings_new: 2, findings_open: null }],
      } as never,
    ],
  },
];

async function snapshot(): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + 200_000;
  const s = structuredClone(await sc.snapshot());
  const [c0, c1] = s.cases;
  if (c0 === undefined) throw new Error("no case");
  c0.findings = [dashFid(0) as never, dashFid(1) as never];
  if (c1 !== undefined) c1.findings = [dashFid(0) as never];
  s.triage = [
    { unit_key: "rule:V-002|account", finding_ids: [dashFid(0) as never], call: "real", fact: null, contested: false },
  ] as never;
  return s;
}

it.each(["V-005", "V-007", "V-019a", "V-020a"])("shows Not tested on the rule page for %s", async (id) => {
  const bookInput = await input();
  const book = buildRuleBook(bookInput);
  const row = book.rows.find((candidate) => candidate.id === id);
  if (row === undefined) throw new Error(`rule ${id} missing`);
  expect(publicTestWords(row)).toBe("Not tested");
  expect(renderRulePage(book, row, bookInput.live, { keeper: false, turnOffIntent: null }).body).toContain(
    "Tested: Not tested",
  );
});

it("renders the public replay counts for every released rule", async () => {
  const map = parseTechniqueMap(readBakedMap() ?? "");
  if (map === null) throw new Error("public technique map missing");
  const bookInput = await input();
  const book = buildRuleBook(bookInput);
  const rows = book.rows.filter((r) => r.source === "warden" || r.source === "lane");
  const missingOnPage: string[] = [];
  for (const row of rows) {
    const evidence = map.techniques.find((r) => r.rules.includes(row.id));
    const expected =
      evidence?.replay === undefined || evidence.variants === 0 || evidence.replay.total === 0
        ? "Not tested"
        : `${evidence.replay.covered} of ${evidence.replay.total} checks`;
    expect(publicTestWords(row), row.id).toBe(expected);
    const pageBody = renderRulePage(book, row, bookInput.live, { keeper: false, turnOffIntent: null }).body;
    // A rule that could not run here states its missing input instead, scheduled or live-event alike.
    if (row.unavailable !== undefined) expect(pageBody, row.id).not.toContain(`${BOOK_WORDS.col_tested}:`);
    else if (!pageBody.includes(`${BOOK_WORDS.col_tested}: ${expected}`)) missingOnPage.push(row.id);
  }
  expect(missingOnPage).toEqual([]);
  const html = renderRulesPage(book, new URLSearchParams(), false).body;
  expect(html).not.toContain("<th>Tested</th>");
  expect(html).toContain('<th scope="col">Id</th>');
  expect(html).toContain('<th scope="col">Can grade</th>');
});

// Read the severity argument independently of the registry, including both outcomes of a conditional grade.
function emittedLaneGrades(id: string): Set<string> {
  const file = new URL(`../../lane/rules/lr-${id.slice(3)}.ts`, import.meta.url);
  const tree = ts.createSourceFile(file.pathname, readFileSync(file, "utf8"), ts.ScriptTarget.Latest);
  const grades = new Set<string>();
  function collect(grade: ts.Expression): void {
    if (ts.isConditionalExpression(grade)) {
      collect(grade.whenTrue);
      collect(grade.whenFalse);
    } else if (ts.isStringLiteral(grade)) grades.add(grade.text);
    else throw new Error(`Cannot read the severity of ${id}: ${grade.getText(tree)}`);
  }
  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "hit") {
      const [rule, grade] = node.arguments;
      assert(rule && ts.isStringLiteral(rule) && rule.text === id && grade);
      collect(grade);
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return grades;
}

it("match public identifiers and severity ranges", async () => {
  const book = buildRuleBook(await input());
  const code = book.rows.filter((r) => r.source === "warden");
  expect(code.map((r) => r.id).sort()).toEqual(catalog.rules.map((r) => r.id).sort());
  const order: readonly string[] = SEVERITY_ORDER;
  const levels = (from: string, to: string) => {
    const i = order.indexOf(from);
    const j = order.indexOf(to);
    return SEVERITY_ORDER.slice(i, j + 1);
  };
  for (const entry of catalog.rules) {
    expect(code.find((r) => r.id === entry.id)?.severities, entry.id).toEqual(levels(...entry.band));
  }
  const lane = book.rows.filter((r) => r.source === "lane");
  expect(lane.map((r) => r.id)).toEqual([...LANE_RULE_IDS]);
  for (const rule of lane) {
    const emitted = emittedLaneGrades(rule.id);
    const ranked = SEVERITY_ORDER.filter((s) => emitted.has(s));
    const floor = ranked[0];
    const ceiling = ranked.at(-1);
    if (floor === undefined || ceiling === undefined) throw new Error(`No severities read for ${rule.id}`);
    expect(rule.severities, rule.id).toEqual(levels(floor, ceiling));
  }
});

it("gives the worst severity of a rule its own colour, in the list and on the rule's page", async () => {
  expect(severityRangeHtml({ severities: ["critical"] })).toBe('<span class="sev-critical">Critical</span>');
  expect(severityRangeHtml({ severities: ["medium", "high", "critical"] })).toBe(
    'Medium to <span class="sev-critical">Critical</span>',
  );
  expect(severityRangeHtml({ severities: [] })).toBe(BOOK_WORDS.varies);
  const book = buildRuleBook(await input());
  const row = book.rows.find((r) => r.severities.length === 1 && r.severities[0] === "critical");
  assert(row !== undefined);
  const h = await consoleHarness([]);
  expect((await h.get(ALICE, "/rules")).body).toContain('<td><span class="sev-critical">Critical</span></td>');
  expect((await h.get(ALICE, `/rules/${row.id}`)).body).toContain('<span class="sev-critical">Critical</span>.');
});

async function input(over: Partial<BookInput> = {}): Promise<BookInput> {
  const s = await snapshot();
  return {
    now_ms: NOW_MS,
    catalog,
    registry: RULES,
    laneWhat: LANE_RULE_WHAT,
    board,
    runs: observed(),
    lane: lane(),
    live: { kind: "ok", snap: s },
    fold: foldOf(),
    packs: PACKS,
    ...over,
  };
}

const text = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

describe("the book", () => {
  it("names missing advisory knowledge from the run summary", async () => {
    const summary = ruleSummary({
      run_id: ulid(NOW_MS, new Uint8Array(10)),
      rules: [V046],
      engine: { needs: [], skipped: [], unobserved: [], errors: [], evaluated: [] },
      findings: [],
      ms: new Map(),
      vulnKnowledgeMissing: true,
    });
    const book = buildRuleBook(await input({ runs: [{ at_ms: NOW_MS, ...summary }] }));
    const row = book.rows.find((r) => r.id === "V-046");
    if (!row) throw new Error("missing rule");
    const page = renderRulePage(book, row, { kind: "none" }, { keeper: false, turnOffIntent: null });
    expect(text(page.body)).toContain("Unavailable inputs: advisory knowledge.");
    expect(text(page.body)).not.toContain("required input unavailable");
  });

  it("tells LR-01 where the scan read no customer-managed Config recorder", async () => {
    const b = dashboardInput();
    const existing = b.findings[0];
    if (existing === undefined) throw new Error("expected a board row");
    b.findings = [{ ...existing, title: CONFIG_ABSENT_TITLE, rule_id: "V-002", region: "eu-west-1", state: "NEW" }];
    const book = buildRuleBook(await input({ board: b, lane: [] }));
    const lr = book.rows.find((r) => r.id === "LR-01");
    if (lr === undefined) throw new Error("missing lane rule");
    const page = renderRulePage(book, lr, { kind: "none" }, { keeper: false, turnOffIntent: null });
    expect(text(page.body)).toContain("AWS Config has no customer-managed recorder in eu-west-1.");
    expect(text(page.body)).not.toContain("No matches");
  });
  it("has one row per vendor rule, lane rule, pack rule and customer rule, each with its own words", async () => {
    const book = buildRuleBook(await input());
    const bySource = (s: string) => book.rows.filter((r) => r.source === s);
    expect(bySource("warden").map((r) => r.id)).toEqual(RULES.map((r) => r.id));
    expect(bySource("lane").map((r) => r.id)).toEqual(Object.keys(LANE_RULE_WHAT).sort());
    expect(bySource("pack").map((r) => r.id)).toEqual(["P-001"]);
    expect(bySource("yours").map((r) => r.id)).toEqual(["CR-001", "CR-002", "CR-003"]);
    for (const r of book.rows) {
      expect(r.what.length, r.id).toBeGreaterThan(0);
      expect(r.title.length, r.id).toBeGreaterThan(0);
    }
    const v = book.rows.find((r) => r.id === first.id);
    expect(v?.what).toBe(catalog.rules.find((e) => e.id === first.id)?.what);
  });

  // A buyer reads a rule's name before anything else on the row: it says what the rule catches, never a number in a
  // series or how the rule was built.
  it("names every rule for what it catches, with no numbered placeholder and no build word", async () => {
    const book = buildRuleBook(await input());
    const titles = book.rows.map((r) => r.title);
    for (const t of titles) {
      expect(t).not.toMatch(/\bslice\b/i);
      expect(t).not.toMatch(/rule \d+$/i);
    }
    for (const r of book.rows.filter((x) => x.source === "warden")) expect(r.title, r.id).not.toMatch(/\bpack\b/i);
    const lane = book.rows.filter((r) => r.source === "lane");
    expect(new Set(lane.map((r) => r.title)).size).toBe(lane.length);
    expect(Object.keys(BOOK_WORDS.lane_titles).sort()).toEqual(Object.keys(LANE_RULE_WHAT).sort());
    expect(lane.find((r) => r.id === "LR-03")?.title).toBe("Access key or password made for another user");
    // No two rules on the page share a name.
    const vendor = book.rows.filter((r) => r.source !== "yours").map((r) => r.title.toLowerCase());
    expect(vendor.filter((t, i) => vendor.indexOf(t) !== i)).toEqual([]);
  });

  // A log source that is off reads clean: no receipt fails where nothing was there to read. The audit-logging rule's
  // own open findings say where it is off, and a rule that reads that source must not claim it read everywhere.
  it("says a rule reads a log source only where that source is on", async () => {
    const off = structuredClone(board);
    const tmpl = off.findings[0];
    if (tmpl === undefined) throw new Error("board has a finding");
    const row = (fid: string, title: string, at: { cluster?: string; res?: string }) => ({
      ...tmpl,
      fid,
      rule_id: "V-002",
      title,
      state: "PERSISTING" as const,
      ...(at.cluster === undefined ? {} : { cluster: at.cluster }),
    });
    off.coverage.cluster_rows = [
      { account: "111111111111", region: "eu-west-1", name: "a", observation: "aws", observed_from_aws: true },
      { account: "111111111111", region: "eu-west-1", name: "b", observation: "aws", observed_from_aws: true },
      { account: "111111111111", region: "eu-west-1", name: "c", observation: "aws", observed_from_aws: true },
    ];
    off.coverage.receipts = off.coverage.receipts.map((r) => ({ ...r, status: "OK", reason: undefined }));
    off.findings.push(
      row("f/audit00001", "EKS audit logging disabled", { cluster: "b" }) as never,
      row("f/reads00001", "S3 data events not recorded for a sensitive bucket", {}) as never,
      row("f/reads00002", "S3 data events not recorded for a sensitive bucket", {}) as never,
    );
    const book = buildRuleBook(await input({ board: off }));
    const readAll = (r: { coverage: { places: number; unread: number } | null }) =>
      r.coverage !== null && r.coverage.places > 0 && r.coverage.unread === 0;
    const audit = book.rows.filter((r) => r.collectors.includes("eks-audit") && readAll(r));
    expect(audit.length).toBeGreaterThan(0);
    for (const r of audit) {
      expect(coverageWords(r.coverage, true), r.id).toEqual({
        text: "Input reads: Audit log off in 1 of 3 clusters",
        gap: true,
      });
    }
    const reads = book.rows.filter((r) => r.needs.includes("ev:object_data" as never) && readAll(r));
    expect(reads.length).toBeGreaterThan(0);
    for (const r of reads) {
      expect(coverageWords(r.coverage, true).text, r.id).toBe(
        "Input reads: Object reads not logged on 2 sensitive buckets",
      );
    }
    // With the sources on, the same rules read in full, and say where.
    const on = buildRuleBook(await input({ board: { ...off, findings: off.findings.slice(0, -3) } }));
    for (const r of on.rows.filter((x) => x.collectors.includes("eks-audit") && readAll(x))) {
      expect(coverageWords(r.coverage, true), r.id).toMatchObject({ gap: false });
      expect(coverageWords(r.coverage, true).text, r.id).toMatch(/^Input reads: Read in full/);
    }
  });

  // Two clusters may share a name and a region in two accounts: each one whose audit log is off counts.
  it("counts a cluster whose audit log is off once per account, region and name", async () => {
    const off = structuredClone(board);
    const tmpl = off.findings[0];
    if (tmpl === undefined) throw new Error("board has a finding");
    const row = (fid: string, account: string) => ({
      ...tmpl,
      fid,
      rule_id: "V-002",
      title: "EKS audit logging disabled",
      state: "PERSISTING" as const,
      account: { id: account },
      region: "us-east-1",
      cluster: "main",
    });
    off.coverage.cluster_rows = [
      { account: "111111111111", region: "us-east-1", name: "main", observation: "aws", observed_from_aws: true },
      { account: "222222222222", region: "us-east-1", name: "main", observation: "aws", observed_from_aws: true },
      { account: "222222222222", region: "us-east-1", name: "edge", observation: "aws", observed_from_aws: true },
    ];
    off.coverage.receipts = off.coverage.receipts.map((r) => ({ ...r, status: "OK", reason: undefined }));
    off.findings.push(row("f/audit00001", "111111111111") as never, row("f/audit00002", "222222222222") as never);
    const book = buildRuleBook(await input({ board: off }));
    const audit = book.rows.filter(
      (r) =>
        r.collectors.includes("eks-audit") && r.coverage !== null && r.coverage.places > 0 && r.coverage.unread === 0,
    );
    expect(audit.length).toBeGreaterThan(0);
    for (const r of audit)
      expect(coverageWords(r.coverage, true).text, r.id).toBe("Input reads: Audit log off in 2 of 3 clusters");
  });

  // Install names the VPC flow logs off from the same record; a rule that reads addresses from them cannot claim it
  // read everywhere while they are off.
  it("says a rule that reads flow logs cannot see addresses while the flow logs are off", async () => {
    const clean = structuredClone(board);
    clean.coverage.receipts = [
      ...clean.coverage.receipts.map((r) => ({ ...r, status: "OK" as const, reason: undefined })),
      { collector: "cloudtrail-events", account: "111111111111", region: "us-east-1", status: "OK" },
    ] as never;
    const s = await snapshot();
    const withFlows = (state: "on" | "partial" | "off") => ({
      ...s,
      features: [
        ...s.features.filter((f) => f.feature_id !== "vpc-flow-logs"),
        { ...(s.features[0] as (typeof s.features)[number]), feature_id: "vpc-flow-logs", state },
      ],
    });
    const flowRows = (b: RuleBook) =>
      b.rows.filter(
        (r) =>
          r.collectors.includes("flowlogs") && r.coverage !== null && r.coverage.places > 0 && r.coverage.unread === 0,
      );
    const offBook = buildRuleBook(await input({ board: clean, live: { kind: "ok", snap: withFlows("off") } }));
    const v017 = offBook.rows.find((r) => r.id === "V-017");
    expect(v017?.collectors).toContain("flowlogs");
    expect(flowRows(offBook).length).toBeGreaterThan(0);
    for (const r of flowRows(offBook)) {
      expect(coverageWords(r.coverage, true), r.id).toEqual({
        text: "Input reads: Flow logs off: addresses not seen",
        gap: true,
      });
    }
    const partBook = buildRuleBook(await input({ board: clean, live: { kind: "ok", snap: withFlows("partial") } }));
    for (const r of flowRows(partBook)) {
      expect(coverageWords(r.coverage, true).text, r.id).toBe("Input reads: Flow logs on for some networks only");
    }
    const onBook = buildRuleBook(await input({ board: clean, live: { kind: "ok", snap: withFlows("on") } }));
    for (const r of flowRows(onBook))
      expect(coverageWords(r.coverage, true).text, r.id).toMatch(/^Input reads: Read in full/);
    // A rule that does not read flow logs is not touched by their state.
    const iamOnly = offBook.rows.find((r) => r.source === "warden" && !r.collectors.includes("flowlogs"));
    expect(iamOnly?.coverage?.source).toBeUndefined();
  });

  it("computes the summary line from the catalog and the book, never typed", async () => {
    const book = buildRuleBook(await input());
    const vendor = book.rows.filter((r) => r.source !== "yours");
    const checks = RULES.reduce((n, r) => n + (r.checks?.length ?? 1), 0) + 13 + 1;
    expect(book.summary.checks).toBe(checks);
    expect(book.summary.rules).toBe(vendor.length);
    expect(book.summary.yours).toBe(2);
    const techniques = new Set([
      ...catalog.rules.filter((e) => RULES.some((r) => r.id === e.id)).flatMap((e) => techniquesOf(e)),
      ...(packRule.techniques ?? []),
      ...Object.values(LANE_TECHNIQUES).flat(),
    ]);
    expect(book.summary.techniques).toBe(techniques.size);
    const page = renderRulesPage(book, new URLSearchParams(), false);
    expect(text(page.body)).toContain(
      BOOK_WORDS.summary(book.summary.checks, book.summary.rules, book.summary.packs, book.summary.techniques, 2),
    );
  });

  it("states each status from its own source", async () => {
    const book = buildRuleBook(await input({ fold: foldOf(["core"]) }));
    const status = (id: string) => book.rows.find((r) => r.id === id)?.status;
    expect(status("P-001")).toBe("withdrawn");
    expect(status("CR-001")).toBe("live");
    expect(status("CR-002")).toBe("field_changed");
    expect(status("CR-003")).toBe("off");
    const notAdopted = RULES.find((r) => r.pack !== "core");
    if (notAdopted !== undefined) expect(status(notAdopted.id)).toBe("not_adopted");
    const shadowBoard = sweepDashboardInput(
      DashboardInput.parse({
        ...dashboardInput(),
        rules: [
          {
            rule_id: first.id,
            status: "shadow",
            since: "2026-09-10T00:00:00Z",
            because: "introduced",
            shadow_days: 7,
            fired: 0,
            reviewed: 0,
            marked_false: 0,
            precision: null,
          },
        ],
      }),
    );
    const shadow = buildRuleBook(await input({ board: shadowBoard }));
    const row = shadow.rows.find((r) => r.id === first.id);
    expect(row?.status).toBe("shadow");
    expect(row?.shadow_until).toBe("2026-09-17T00:00:00.000Z");
    expect(text(renderRulesPage(shadow, new URLSearchParams(), false).body)).toContain("On trial until 17 Sep 2026");
  });
});

describe("coverage equals the coverage cells", () => {
  it("uses the latest receipt's measured oldest message age", async () => {
    const lane = [
      { at_ms: NOW_MS - 60_000, run_id: null, rules: [], oldestEventSeconds: 228 },
      { at_ms: NOW_MS, run_id: null, rules: [], oldestEventSeconds: 672 },
    ];
    const book = buildRuleBook({ ...(await input()), lane });
    const row = book.rows.find((rule) => rule.source === "lane");
    assert(row);
    expect(laneCoverageHtml(row, true, book.latestLaneCycle)).toContain("UTC waited 672 s");
    expect(laneCoverageHtml(row)).not.toContain("waited");
  });

  const receipts = [
    { collector: "iam", account: "111111111111", region: "global", status: "OK" },
    { collector: "iam", account: "222222222222", region: "global", status: "OK" },
    { collector: "iam", account: "333333333333", region: "global", status: "FAILED", reason: "AccessDenied" },
    { collector: "iam", account: "444444444444", region: "global", status: "SKIPPED", reason: "ByPolicy" },
    { collector: "s3", account: "111111111111", region: "us-east-1", status: "FAILED" },
    { collector: "s3", account: "222222222222", region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
  ];
  const b = sweepDashboardInput(
    DashboardInput.parse({ ...dashboardInput(), coverage: { ...dashboardInput().coverage, receipts } }),
  );

  it("names each unread event Region and withholds a clean first-scan result", () => {
    const receipts = [
      { collector: "cloudtrail-events", account: "111111111111", region: "us-east-1", status: "OK" },
      { collector: "cloudtrail-events", account: "111111111111", region: "eu-west-1", status: "PARTIAL" },
      { collector: "cloudtrail-events", account: "111111111111", region: "us-west-2", status: "FAILED" },
      {
        collector: "cloudtrail-events",
        account: "111111111111",
        region: "eu-central-1",
        status: "SKIPPED",
        reason: "ByPolicy",
      },
    ];
    const board = sweepDashboardInput(
      DashboardInput.parse({ ...dashboardInput(), coverage: { ...dashboardInput().coverage, receipts } }),
    );
    const coverage = coverageOf(board, ["cloudtrail-events"]);
    expect(coverage?.unreadEventRegions).toEqual(["eu-west-1", "us-west-2"]);
    expect(coverageWords(coverage, true).text).toContain("Event history not fully read in eu-west-1, us-west-2");
    const last = { at_ms: NOW_MS, run_id: "run", fresh: 0, open: 0, skipped: 0, unread: 2, first: true };
    expect(lastWords({ id: "V-017", source: "warden", coverage, last }, true)).toContain(BOOK_WORDS.part_evaluated);
    expect(coverageOf(board, ["iam"])?.unreadEventRegions).toBeUndefined();
  });

  it("counts the places a rule reads through its needs, leaving out what a signed decision excluded", () => {
    expect(coverageOf(b, ["iam"])).toEqual({
      runId: b.run.run_id,
      places: 3,
      unread: 1,
      where: { accounts: 2, regions: 0, clusters: 0 },
      unreadPlaces: ["333333333333"],
    });
    expect(coverageOf(b, ["s3"])).toMatchObject({ places: 2, unread: 2, partial: 1 });
    expect(coverageOf(b, ["iam", "s3"])).toMatchObject({ places: 5, unread: 3, partial: 1 });
    expect(coverageOf(null, ["iam"])).toBeNull();
  });

  it("keeps global IAM results separate from an unrelated regional event access denial", () => {
    const account = b.accounts[0]?.id;
    if (account === undefined) throw new Error("missing account fixture");
    const scan = {
      ...b,
      accounts: b.accounts.slice(0, 1),
      coverage: {
        ...b.coverage,
        receipts: [
          { collector: "iam", status: "OK" as const, account },
          {
            collector: "cloudtrail-events",
            status: "FAILED" as const,
            account,
            region: "us-west-2",
            reason: "AccessDenied",
          },
        ],
      },
    };
    const coverage = coverageOf(scan, ["iam"]);
    expect(coverage).toMatchObject({ places: 1, unread: 0, where: { accounts: 1, regions: 0 } });
    expect(coverageWords(coverage, true)).toMatchObject({
      text: "Input reads: Read in full, account-wide, in 1 account",
      gap: false,
    });
    const last = { at_ms: NOW_MS, run_id: scan.run.run_id, open: 0, fresh: 0, unread: 0, skipped: 0, first: true };
    expect(lastWords({ id: "V-003", source: "warden", last, coverage }, true)).not.toContain("not read");
    expect(coverageOf(scan, ["cloudtrail-events"])).toMatchObject({ places: 1, unread: 1 });
  });

  it("says it in the design's three sentences, and says nothing is known when the board is unread", () => {
    // Read in full says where: never "everywhere", which no count supports.
    expect(coverageWords({ places: 3, unread: 0 }, true).text).toBe("Input reads: Read in full in 3 places");
    expect(coverageWords({ places: 18, unread: 0, where: { accounts: 1, regions: 17, clusters: 1 } }, true).text).toBe(
      "Input reads: Read in full: 17 regions and 1 cluster of 1 account",
    );
    // A check the run could not run is said beside the reads, never under "everywhere".
    expect(coverageWords({ places: 3, unread: 0 }, true, { skipped: 8, checks: 40 })).toEqual({
      text: "Partly evaluated; Input reads: Read in full in 3 places; 8 of 40 checks not run: required input unavailable. The result is incomplete. Check the input records in the latest run.",
      gap: true,
    });
    expect(coverageWords({ places: 68, unread: 3 }, true).text).toBe(
      "Input reads: Could not read 3 of 68 places. The result is incomplete. Check the input records in the latest run.",
    );
    expect(coverageWords({ places: 2, unread: 2 }, true).text).toBe(
      "Input reads: Could not read anything this run. The result is incomplete. Check the input records in the latest run.",
    );
    expect(coverageWords({ places: 0, unread: 0 }, true).text).toBe(
      "Input reads: Could not read anything this run. The result is incomplete. Check the input records in the latest run.",
    );
    expect(coverageWords(null, true).text).toBe("Input reads: Not known yet");
  });

  it("is the number each row and its page carry", async () => {
    const book = buildRuleBook(await input({ board: b }));
    for (const r of book.rows) {
      const counts = scanCountsOf(b);
      const unchecked = r.source === "warden" ? counts.uncheckedByRule[r.id] : undefined;
      const earlier = r.source === "warden" ? (counts.uncheckedEarlierByRule[r.id] ?? 0) : undefined;
      const want = coverageOf(b, r.collectors, r.needs, flowLogsOf((await input()).live), unchecked, earlier);
      expect(r.coverage, r.id).toEqual(r.source === "lane" ? null : want);
    }
    const page = text(renderRulesPage(book, new URLSearchParams(), false).body);
    const gap = book.rows.find(
      (r) => r.coverage !== null && r.coverage.unread > 0 && r.coverage.unread < r.coverage.places,
    );
    if (gap?.coverage) expect(page).toContain("Running with gaps:");
  });
});

describe("last result and history come from the run summaries", () => {
  it("shows the newest result, and thirty daily counts that leave out older runs", async () => {
    const book = buildRuleBook(await input());
    const row = book.rows.find((r) => r.id === first.id);
    expect(row?.last).toMatchObject({ at_ms: day(0) - 3_600_000, fresh: 2, open: 5, unread: 3, skipped: 0 });
    expect(row?.daily).toHaveLength(30);
    expect(row?.daily.reduce<number>((a, b) => a + (b ?? 0), 0)).toBe(2 + 1 + 4);
    expect(row?.daily[29]).toBe(2);
    expect(row?.daily[28]).toBe(1);
    expect(row?.daily[17]).toBe(4);
    expect(row?.found7).toBe(true);
    const page = text(renderRulesPage(book, new URLSearchParams(), false).body);
    expect(page).toContain("2 new, 5 open, 3 places not read");
    expect(renderRulesPage(book, new URLSearchParams(), false).body).toContain('aria-label="7 new in 30 days"');
  });

  it("says the install's first full scan found what is open, never 'Nothing new' beside a Runs page that counts it new", async () => {
    const one = board.history.runs.at(-1);
    if (one === undefined) throw new Error("fixture history");
    const withHistory = (ids: readonly string[]) => ({
      ...board,
      history: { ...board.history, runs: ids.map((run_id) => ({ ...one, run_id })) },
    });
    const firstBook = buildRuleBook(await input({ board: withHistory(["run-a"]) }));
    const row = firstBook.rows.find((r) => r.id === first.id);
    expect(row?.last?.first).toBe(true);
    const page = text(renderRulesPage(firstBook, new URLSearchParams(), false).body);
    expect(page).toContain("5 found on the first scan, 3 places not read");
    expect(page).not.toContain("2 new, 5 open");
    // A later scan, or a history that does not hold the first one, says what is new.
    // A history at its cap may have dropped the install's first scan, so its oldest run is not taken for it.
    const full = ["run-a", ...Array.from({ length: 399 }, (_, i) => `run-${i + 1}`)];
    for (const ids of [["run-0", "run-a"], [], full]) {
      const later = buildRuleBook(await input({ board: withHistory(ids) }));
      expect(later.rows.find((r) => r.id === first.id)?.last?.first).toBeUndefined();
      expect(text(renderRulesPage(later, new URLSearchParams(), false).body)).toContain(
        "2 new, 5 open, 3 places not read",
      );
    }
  });

  it("gives a lane rule its hits and no open count", async () => {
    const book = buildRuleBook(await input());
    const row = book.rows.find((r) => r.id === "LR-01");
    expect(row?.last?.fresh).toBe(2);
    expect(row?.last?.open).toBeNull();
  });

  it("says a rule has no result yet, and that unreadable results could not be read", async () => {
    const other = RULES[1];
    const book = buildRuleBook(await input());
    expect(text(renderRulesPage(book, new URLSearchParams(), false).body)).toContain(BOOK_WORDS.last_none);
    const unread = buildRuleBook(await input({ runs: null }));
    expect(unread.runsRead).toBe(false);
    expect(text(renderRulesPage(unread, new URLSearchParams(), false).body)).toContain(BOOK_WORDS.last_unread);
    expect(other).toBeDefined();
  });
});

describe("the event lane's list when no reader answers", () => {
  it("names a missing input Region and never draws a no-match verdict", async () => {
    const book = buildRuleBook(
      await input({
        lane: [],
        audit: liveAudit({ now_ms: NOW_MS, receipts: [], latency: [] }, NOW_MS, {
          status: "folded",
          degraded: null,
          install: { hub_account_id: "111122223333" },
          policy: { "scope.regions": { mode: "only", regions: ["us-west-2"] } },
        } as unknown as FoldState),
      }),
    );
    const row = book.rows.find((r) => r.id === "LR-03");
    expect(row).toMatchObject({ status: "unavailable", audit: { missing: ["us-east-1"] } });
    const page = text(renderRulesPage(book, new URLSearchParams("source=lane"), false).body);
    expect(page).toContain("1 region awaiting live events");
    expect(page).toContain("No recent input receipt in us-east-1");
    expect(page).not.toContain(BOOK_WORDS.lane_no_match);
  });

  it("shows a live rule with last-hour hits as Live with its hit count instead of Not yet receiving", async () => {
    const book = buildRuleBook(
      await input({
        lane: [],
        laneHour: { at: NOW_MS, hits: { "LR-11": 169 } },
        audit: liveAudit({ now_ms: NOW_MS, receipts: [], latency: [] }, NOW_MS, {
          status: "folded",
          degraded: null,
          install: { hub_account_id: "111122223333" },
          genesis: { hub: { home_region: "us-east-1" } },
          policy: { "scope.regions": { mode: "only", regions: ["us-east-1", "us-west-2"] } },
        } as unknown as FoldState),
      }),
    );
    const row = book.rows.find((r) => r.id === "LR-11");
    expect(row).toMatchObject({ status: "live", laneHits: 169 });
    const html = renderRulesPage(book, new URLSearchParams("source=lane"), false).body;
    const tr = html.match(/<tr><th scope="row"><code>LR-11<\/code><\/th>.*?<\/tr>/s)?.[0] ?? "";
    expect(tr).toContain("Running");
    expect(tr).toContain("169 hits in the last hour");
    expect(tr).not.toContain("Not yet receiving");
  });

  it("says a lane rule's results could not be read, never that it has none", async () => {
    const book = buildRuleBook(await input({ lane: null }));
    expect(book.laneRead).toBe(false);
    const page = text(renderRulesPage(book, new URLSearchParams("source=lane"), false).body);
    expect(page).toContain(BOOK_WORDS.last_unread_lane);
    // A lane read that found nothing is another thing: no result yet.
    const none = buildRuleBook(await input({ lane: [] }));
    expect(none.laneRead).toBe(true);
    expect(text(renderRulesPage(none, new URLSearchParams("source=lane"), false).body)).not.toContain(
      BOOK_WORDS.last_unread_lane,
    );
  });

  it("is not read on a console whose deps carry no lane reader or whose reader has no answer", async () => {
    const h = await consoleHarness();
    h.deps.laneHealth = undefined;
    expect(h.deps.laneHealth).toBeUndefined();
    expect((await h.get(ALICE, "/rules?source=lane")).body).toContain(BOOK_WORDS.last_unread_lane);
    h.deps.laneHealth = () => Promise.resolve(null);
    h.deps.regionalAudit = async () => [];
    expect((await h.get(ALICE, "/rules/LR-03")).body).not.toContain("1 Jan 1970");
    expect((await h.get(ALICE, "/rules?source=lane")).body).toContain(BOOK_WORDS.last_unread_lane);
  });
});

describe("what a rule fed equals the casefile links", () => {
  it("counts the cases that hold a finding of the rule and the agent units that cite one", async () => {
    const i = await input();
    const book = buildRuleBook(i);
    if (i.live.kind !== "ok") throw new Error("no snapshot");
    const ruleOf = new Map(board.findings.map((f) => [f.fid, f.rule_id]));
    for (const r of book.rows) {
      const want = i.live.snap.cases
        .filter((c) => c.findings.some((f) => ruleOf.get(f) === r.id))
        .map((c) => c.case_id);
      expect(r.fed.kind, r.id).toBe("ok");
      if (r.fed.kind === "ok") expect(r.fed.cases, r.id).toEqual(want);
    }
    const v002 = book.rows.find((r) => r.id === "V-002");
    expect(v002?.fed.kind === "ok" ? v002.fed.cases.length : -1).toBeGreaterThan(0);
    expect(v002?.fed.kind === "ok" ? v002.fed.agents : -1).toBe(1);
    const page = text(renderRulesPage(book, new URLSearchParams(), false).body);
    expect(page).toContain(`${v002?.fed.kind === "ok" ? v002.fed.cases.length : 0} case`);
    expect(page).toContain("1 agent finding");
  });

  it("says the cases could not be read, never a zero, and shows nothing when no agent runs", async () => {
    const unread = buildRuleBook(await input({ live: { kind: "unread" } }));
    expect(unread.rows.every((r) => r.fed.kind === "unread")).toBe(true);
    expect(text(renderRulesPage(unread, new URLSearchParams(), false).body)).toContain(BOOK_WORDS.fed_unread);
    const none = buildRuleBook(await input({ live: { kind: "none" } }));
    expect(none.rows.every((r) => r.fed.kind === "none")).toBe(true);
  });
});

describe("the filters", () => {
  it("accept only closed values, and an unknown one selects nothing", async () => {
    const book = buildRuleBook(await input());
    expect(
      parseRuleFilters(new URLSearchParams("source=lane&sev=high&status=live&tech=T1098.001&found=7&unread=1")),
    ).toEqual({
      filters: { source: "lane", sev: "high", status: "live", tech: "T1098.001", found: true, unread: true },
      unknown: false,
    });
    expect(parseRuleFilters(new URLSearchParams("source=<script>")).unknown).toBe(true);
    const page = renderRulesPage(book, new URLSearchParams("status=nonsense"), false);
    expect(page.body).not.toContain("nonsense");
    expect(text(page.body)).toContain(BOOK_WORDS.filter_unknown);
    expect(page.body).not.toContain("<tbody>");
  });

  it("select by source, severity, status, technique, recent findings and unread places", async () => {
    const book = buildRuleBook(await input());
    const pick = (q: string) =>
      book.rows.filter((r) => ruleMatches(r, parseRuleFilters(new URLSearchParams(q)).filters));
    expect(pick("source=lane").every((r) => r.source === "lane")).toBe(true);
    expect(pick("source=lane")).toHaveLength(13);
    expect(pick("status=withdrawn").map((r) => r.id)).toEqual(["P-001"]);
    expect(pick("sev=critical").every((r) => r.severities.includes("critical"))).toBe(true);
    expect(
      pick("found=7")
        .map((r) => r.id)
        .sort(),
    ).toEqual(["LR-01", first.id].sort());
    const t = book.rows.find((r) => r.techniques.length > 0)?.techniques[0] ?? "T1098";
    expect(pick(`tech=${t}`).every((r) => r.techniques.includes(t))).toBe(true);
    expect(
      pick("unread=1").every(
        (r) =>
          (r.coverage?.unread ?? 0) > 0 ||
          r.coverage?.inputMissing === true ||
          r.coverage?.source !== undefined ||
          (r.coverage?.unreadEventRegions?.length ?? 0) > 0 ||
          (r.last?.unread ?? 0) > 0 ||
          (r.last?.skipped ?? 0) > 0,
      ),
    ).toBe(true);
  });
});

describe("the page through the console", () => {
  async function harness(
    runs: readonly (readonly [number, number])[] = [
      [0.2, 3],
      [2, 1],
    ],
  ) {
    const h = await consoleHarness();
    const mk = (id: string, fresh: number) => ({
      schema_version: 1 as const,
      run_id: id,
      rules: [
        {
          rule: first.id,
          version: first.version,
          source: "warden" as const,
          ms: 4,
          checks: [
            { id: first.id, outcome: "ran" as const, unobserved_scopes: 0, findings_new: fresh, findings_open: 1 },
          ],
        },
      ],
    });
    for (const [age, fresh] of runs) {
      const id = ulid(NOW_MS - age * DAY);
      h.bucket.putJson(stateKeys.manifest("wardensec", id as never), { run_id: id });
      await h.state.putRuleSummary(id as never, mk(id, fresh) as never);
    }
    return h;
  }

  it("pages results without losing filters or exposing release metadata", async () => {
    const book = buildRuleBook(await input());
    const show = (page: number) => renderRulesPage(book, new URLSearchParams(`source=warden&page=${page}`), false).body;
    expect(show(1).match(/data-rule-status=/g)).toHaveLength(25);
    expect(show(1)).toContain("source=warden&amp;page=2#rule-list");
    expect(show(2)).toContain("source=warden&amp;page=1#rule-list");
    expect(show(2)).not.toContain(`href="/rules/${first.id}"`);
    const withSource = renderRulesPage({ ...book, sourceCommit: "ab12cd34ab12" }, new URLSearchParams(), false).body;
    expect(withSource.slice(0, withSource.indexOf('<div id="rule-list">'))).not.toContain("Release source");
    expect(withSource).toMatch(/<summary>Release details<\/summary>.*<code>ab12cd34ab12<\/code>/);
    expect(show(1)).toContain('scope="col">Action');
  });

  it("lists every rule in Settings' tabs, with an approver's link to write one and a viewer without it", async () => {
    const h = await harness();
    const res = await h.get(ALICE, "/rules");
    expect(res.status).toBe(200);
    expect(res.body).toContain("<title>Rules · Warden AI</title>");
    expect(res.body).toContain('<a href="/rules" aria-current="page">Rules');
    const tabs = res.body.slice(res.body.indexOf('<nav class="section-tabs" aria-label="Settings"'));
    expect(tabs.slice(0, tabs.indexOf("</nav>"))).toMatch(
      /href="\/install"[\s\S]*href="\/rules"[\s\S]*href="\/agents"/,
    );
    expect(res.body).toContain('href="/rules/new"');
    expect(await h.get(VIEWER, "/rules").then((r) => r.body)).not.toContain('href="/rules/new"');
    expect(dumpViolations(res.body)).toEqual([]);
    expect(plainViolations(screenText(res.body), { keepers: 1 })).toEqual([]);
    // A buyer reads rule sets, never the maker's "pack".
    expect(screenText(res.body)).not.toMatch(/\bpacks?\b/i);
    expect(res.body).toContain(`href="/rules/${first.id}"`);
  });

  it("reads the run summaries the scanner wrote, and draws no raw run id, key or JSON at the top level", async () => {
    const h = await harness();
    const res = await h.get(ALICE, "/rules");
    const row = res.body.slice(res.body.indexOf(`href="/rules/${first.id}"`));
    expect(row.slice(0, row.indexOf("</tr>"))).toContain('aria-label="4 new in 30 days"');
    // The script nonce is random base64 and can spell a finding key by chance (a cut's build failed on it): drop it.
    const main = res.body.slice(res.body.indexOf("<main")).replace(/ nonce="[^"]*"/g, "");
    expect(main).not.toMatch(/\b[0-9A-HJKMNP-TV-Z]{26}\b/);
    expect(main).not.toMatch(/f\/[1-9A-HJ-NP-Za-km-z]{10}/);
    expect(main).not.toContain("{&quot;");
    expect(main).not.toContain('{"');
  });

  it("reads every hourly run of the 30 days: a find on day 6 and on day 20 is drawn, and found=7 keeps it", async () => {
    // One run an hour; the rule found one thing in the run 6.5 days ago and one 20.5 days ago.
    const hourly = Array.from(
      { length: 30 * 24 - 1 },
      (_, i) => [(i + 0.5) / 24, i === 155 || i === 491 ? 1 : 0] as const,
    );
    const h = await harness(hourly);
    const res = await h.get(ALICE, "/rules");
    const row = res.body.slice(res.body.indexOf(`href="/rules/${first.id}"`));
    expect(row.slice(0, row.indexOf("</tr>"))).toContain('aria-label="2 new in 30 days"');
    const found = await h.get(ALICE, "/rules?found=7");
    expect(found.body).toContain(`href="/rules/${first.id}"`);
  });

  it("says the days before the oldest run it read are not read, never zero", () => {
    const daily = [null, null, 0, 1, 0];
    const svg = stripHtml(daily);
    expect(svg).toContain(`aria-label="${BOOK_WORDS.history_label_partial(1, 3)}"`);
    expect(svg).toContain('opacity="0.08"');
  });

  it("keeps the wizard's addresses and says an unknown rule is not found", async () => {
    const h = await harness();
    expect((await h.get(ALICE, "/rules/new")).status).not.toBe(404);
    const missing = await h.get(ALICE, "/rules/V-999");
    expect(missing.status).toBe(404);
    expect((await h.get(ALICE, "/rules/not-a-rule")).status).toBe(404);
  });
});

describe("a rule's row beside the case and the scan it fed", () => {
  // A case can hold a finding a change check found after the full scan: its rule is read off that check's board, so
  // the rule of the open case's finding is credited with the case.
  it("credits a case with the finding a change check found since the full scan", async () => {
    const s = await snapshot();
    const [c0] = s.cases;
    if (c0 === undefined) throw new Error("no case");
    const since = "f/HourlyOnly";
    c0.findings = [since as never];
    for (const c of s.cases.slice(1)) c.findings = [];
    const base = board.findings[0] as DashboardInput["findings"][number];
    const hourly = { ...board, findings: [{ ...base, fid: since, rule_id: "V-003" }] };
    const live = { kind: "ok" as const, snap: s };
    const row = (b: RuleBook) => b.rows.find((r) => r.id === "V-003");
    const without = row(buildRuleBook(await input({ live })));
    expect(without?.fed).toMatchObject({ kind: "ok", cases: [] });
    const withCheck = row(buildRuleBook(await input({ live, hourly })));
    expect(withCheck?.fed).toMatchObject({ kind: "ok", cases: [c0.case_id] });
  });

  // An audit log read only within its volume budget is read in part, not unread: the rule found rows from it.
  it("says a place read in part as read in part, never as nothing read", () => {
    const partial = {
      ...board,
      coverage: {
        ...board.coverage,
        receipts: [{ collector: "eks-audit", account: "123456789012", status: "PARTIAL", reason: "HighVolumeSkipped" }],
      },
    };
    const c = coverageOf(partial, ["eks-audit"]);
    expect(c).toMatchObject({ places: 1, unread: 1, partial: 1 });
    expect(coverageWords(c, true).text).toBe("Input reads: Read only in part in 1 of 1 place");
    expect(coverageWords(c, true).text).not.toBe(BOOK_WORDS.read_nothing);
    const failed = {
      ...partial,
      coverage: { ...partial.coverage, receipts: [{ ...partial.coverage.receipts[0], status: "FAILED" }] },
    } as DashboardInput;
    expect(coverageWords(coverageOf(failed, ["eks-audit"]), true).text).toBe(`Input reads: ${BOOK_WORDS.read_nothing}`);
  });

  // Each check of a rule counts the places it missed; the checks read the same places, so the row counts them once.
  it("counts the places a rule missed once, not once per check", async () => {
    const id = "V-030";
    const check = (n: string) => ({
      id: n,
      outcome: "unobserved" as const,
      unobserved_scopes: 1,
      findings_new: 1,
      findings_open: 1,
    });
    const runs = [
      {
        at_ms: day(0),
        run_id: "run-a",
        rules: [
          { rule: id, version: null, source: "warden", ms: 5, checks: [check("a"), check("b"), check("c")] } as never,
        ],
      },
    ];
    const row = buildRuleBook(await input({ runs })).rows.find((r) => r.id === id);
    expect(row?.last?.unread).toBe(1);
  });
});

it("uses incomplete input receipts in the last result", () => {
  const coverage = { runId: "read-1", places: 18, unread: 16 };
  const last = { at_ms: NOW_MS, run_id: "read-1", open: 0, fresh: 0, unread: 0, skipped: 0, first: true };
  const row = { id: "V-003", source: "warden" as const, last, coverage };
  const result = lastWords(row, true);
  expect(result).not.toContain("Nothing found");
  expect(result).toMatch(
    /16 places not read\. The result is incomplete\. Check the input records in the latest run\.$/,
  );
  expect(coverageWords(coverage, true).text).toContain("Could not read 16 of 18 places");
});

it("lists a rule with no evaluated checks as unavailable", async () => {
  const runs = [
    {
      at_ms: NOW_MS,
      run_id: board.run.run_id,
      rules: [
        {
          rule: "V-046",
          version: null,
          source: "warden" as const,
          ms: 1,
          checks: [
            { id: "V-046", outcome: "skipped" as const, findings_new: 0, findings_open: null, unobserved_scopes: 1 },
          ],
        },
      ],
    },
  ];
  const book = buildRuleBook(await input({ runs }));
  const row = book.rows.find((rule) => rule.id === "V-046");
  expect(row?.status).toBe("unavailable");
  const unavailableHtml = renderRulesPage(book, new URLSearchParams("status=unavailable"), false).body;
  const v046Start = unavailableHtml.indexOf('href="/rules/V-046"');
  expect(v046Start).toBeGreaterThan(-1);
  const v046Row = unavailableHtml.slice(v046Start, unavailableHtml.indexOf("</tr>", v046Start));
  expect(v046Row).toContain("Not known yet");
  expect(text(unavailableHtml)).toContain("V-046");
  expect(text(renderRulesPage(book, new URLSearchParams("status=live"), false).body)).not.toContain("V-046");
});

it("reads a live-event rule as Live only with forwarding records and a recent cycle", async () => {
  const lanes = (book: ReturnType<typeof buildRuleBook>) =>
    book.rows.filter((r) => r.source === "lane" && r.id !== "LR-10").map((r) => r.status);
  // Not available yet: no forwarding record reader on this release, so no live-event rule says Live.
  const none = buildRuleBook(await input());
  expect(new Set(lanes(none))).toEqual(new Set(["unavailable"]));
  const lane = none.rows.find((r) => r.id === "LR-01");
  expect(lane && lastWords(lane, true)).toBe(BOOK_WORDS.lane_input_unavailable);
  const proved = buildRuleBook(await input({ laneInput: true }));
  expect(new Set(lanes(proved))).toEqual(new Set(["live"]));
  expect(proved.rows.find((r) => r.id === "LR-10")?.status).toBe("unavailable");
  const selected = buildRuleBook(await input({ laneInput: true, managementReady: true }));
  expect(selected.rows.find((r) => r.id === "LR-10")?.status).toBe("live");
});

it("states the read-count basis beside the rules table", async () => {
  const book = buildRuleBook(await input());
  const html = renderRulesPage(book, new URLSearchParams(), false).body;
  expect(html).toContain(`data-read-basis>${SCAN_READ_WORDS.basis.replaceAll("'", "&#39;")}</p>`);
});
