import { mkdirSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { COUNTED_HITS_RETENTION_DAYS, MAX_COUNTED_HITS_SHOWN } from "../../lane/counted-hits.js";
import { LANE_RULE_WHAT } from "../../lane/rules/index.js";
import { stateKeys } from "../../model/manifest.js";
import { ulid } from "../../model/ulid.js";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { loadCatalog } from "../../rules/catalog.js";
import { rule as wdcRule } from "../../rules/custom/__fixtures__/estate.js";
import { PackRule } from "../../rules/custom/types.js";
import { RULES } from "../../rules/index.js";
import { OPEN_STATES } from "../../run/digest.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, DAY, NOW, VIEWER } from "../__fixtures__/signing.js";
import type { ConsoleDeps } from "../types.js";
import { dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { BOOK_WORDS, LANE_MATCH_WORDS } from "../words/rules.js";
import { K1, Ledger, newKey, run } from "./__fixtures__/authority.js";
import { needWords, renderRulePage } from "./rule.js";
import { entryOf } from "./rule-wizard.js";
import { type BookInput, buildRuleBook, type Observed, type RuleBook } from "./rules.js";

// The rule page, /rules/<id>. It reads the same book as the list.

const NOW_MS = NOW.getTime();
const board = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replaceAll("&#39;", "'")
    .replace(/\s+/g, " ");
const catalog = loadCatalog();

const v002 = RULES.find((r) => r.id === "V-002");
if (v002 === undefined) throw new Error("V-002 missing");

const IMDS = wdcRule(
  { over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "optional"] } },
  { techniques: ["T1078"] as never },
);
const entry = entryOf(IMDS, "live", "a".repeat(64)).entry;
const pack = PackRule.parse({
  ...wdcRule({ over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } }),
  id: "P-001",
  severity: "high",
  title: "Buckets without versioning",
});

const fold = {
  policy: { "rules.custom": { "CR-001": entry }, "rules.packs": ["core"] },
  policy_changes: { "rules.custom": [{ change: { key: "rules.custom", op: "set", subject: "CR-001" } }] },
} as unknown as FoldState;

const observed: Observed[] = [0, 1].map((n) => ({
  at_ms: NOW_MS - n * DAY,
  run_id: `run-${n}`,
  rules: [
    {
      rule: "V-002",
      version: v002.version,
      source: "warden" as const,
      ms: 3,
      checks: [
        {
          id: "V-002",
          outcome: n === 0 ? ("unobserved" as const) : ("ran" as const),
          unobserved_scopes: n === 0 ? 2 : 0,
          findings_new: 1 + n,
          findings_open: 3,
        },
      ],
    },
  ] as never,
}));

async function book(over: Partial<BookInput> = {}): Promise<{ book: RuleBook; live: BookInput["live"] }> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + 200_000;
  const snap = structuredClone(await sc.snapshot());
  const c0 = snap.cases[0];
  if (c0 === undefined) throw new Error("no case");
  c0.findings = [dashFid(0) as never];
  const live = { kind: "ok" as const, snap };
  const input: BookInput = {
    now_ms: NOW_MS,
    catalog,
    registry: RULES,
    laneWhat: LANE_RULE_WHAT,
    board,
    runs: observed,
    lane: [],
    live,
    fold,
    packs: [
      {
        serial: 3,
        adopted: true,
        withdrawn: true,
        rules: [pack],
        changelog: ["Adds a check for unversioned buckets."],
      },
    ],
    ...over,
  };
  return { book: buildRuleBook(input), live };
}

const page = async (id: string, keeper = true) => {
  const { book: b, live } = await book();
  const row = b.rows.find((r) => r.id === id);
  if (row === undefined) throw new Error(id);
  return { b, row, ...renderRulePage(b, row, live, { keeper, turnOffIntent: keeper ? "intent-token" : null }) };
};

describe("a live-event rule's page", () => {
  it("says, by the rule's grades, which matches go to Cases and which are recorded for inspection", async () => {
    const { body, row } = await page("LR-11");
    const own = text(body);
    expect(row.severities).toEqual(["info", "low", "medium", "high", "critical"]);
    expect(own).toContain(BOOK_WORDS.lane_findings);
    expect(own).toContain(BOOK_WORDS.lane_handed("critical"));
    expect(own).toContain(LANE_MATCH_WORDS.none_recorded("info", MAX_COUNTED_HITS_SHOWN, COUNTED_HITS_RETENTION_DAYS));
    expect(own).toContain(BOOK_WORDS.lane_code_only);
    expect(own).not.toContain("only counted");
    const medium = text((await page("LR-09")).body);
    expect(medium).toContain(
      LANE_MATCH_WORDS.none_recorded("medium", MAX_COUNTED_HITS_SHOWN, COUNTED_HITS_RETENTION_DAYS),
    );
    expect(medium).not.toContain("only counted");
    expect(medium).not.toContain("handed to Cases");
    const mixed = text((await page("LR-13")).body);
    expect(mixed).toContain(BOOK_WORDS.lane_handed("high or critical"));
    expect(mixed).toContain(
      LANE_MATCH_WORDS.none_recorded("medium", MAX_COUNTED_HITS_SHOWN, COUNTED_HITS_RETENTION_DAYS),
    );
    expect(mixed).not.toContain("only counted");
    expect(mixed).not.toContain(BOOK_WORDS.lane_code_only);
    expect(text((await page("LR-03")).body)).toContain(BOOK_WORDS.lane_handed("high"));
  });
});

describe("a vendor rule's page", () => {
  it("shows each check with its own sentence and the needs it reads", async () => {
    const { body, row } = await page("V-002");
    const t = text(body);
    expect(row.checks.length).toBeGreaterThan(0);
    for (const c of row.checks) {
      expect(t).toContain(c.what);
      for (const n of c.needs) expect(t).toContain(needWords(n));
    }
    expect(t).toContain(catalog.rules.find((e) => e.id === "V-002")?.what);
  });

  it("draws a coverage grid whose cells are the board's receipts for the rule's needs", async () => {
    const { b, row, body } = await page("V-002");
    const mine = (b.board?.coverage.receipts ?? []).filter((r) => row.collectors.includes(r.collector as never));
    const cells = body.slice(body.indexOf('<table class="grid"') === -1 ? 0 : body.indexOf('<table class="grid"'));
    if (mine.length === 0) {
      expect(text(body)).toContain(BOOK_WORDS.read_nothing);
    } else {
      const read = (cells.match(/>Input read</g) ?? []).length;
      const notRead = (
        cells.match(
          />Input (not read\. The result is incomplete\. Check the input records in the latest run\.|read in part)</g,
        ) ?? []
      ).length;
      expect(read + notRead).toBeGreaterThan(0);
      expect(notRead).toBe(row.coverage?.unread);
    }
  });

  it("lists the run history with the outcome of each run, and links the findings into the grouped drill-down", async () => {
    const { body, row } = await page("V-002");
    const t = text(body);
    expect(t).toContain(BOOK_WORDS.outcome.unobserved);
    expect(t).toContain(BOOK_WORDS.outcome.ran);
    expect(row.last?.fresh).toBe(1);
    const open = board.findings.filter((f) => f.rule_id === "V-002" && OPEN_STATES.has(f.state as never)).length;
    expect(t).toContain(open === 0 ? BOOK_WORDS.findings_none : BOOK_WORDS.findings_open(open));
    if (open > 0) expect(body).toContain('href="/findings?rule=V-002&amp;view=rule"');
  });

  it("lists the cases it fed, as many as the casefile links", async () => {
    const { row, body } = await page("V-002");
    const { live } = await book();
    if (row.fed.kind !== "ok" || live.kind !== "ok") throw new Error("fed");
    expect(row.fed.cases.length).toBeGreaterThan(0);
    for (const id of row.fed.cases) expect(body).toContain(`href="/c/${id}"`);
    expect((body.match(/href="\/c\//g) ?? []).length).toBe(row.fed.cases.length);
  });

  it("names the techniques and the fix, and reads without a raw dump", async () => {
    const { body } = await page("V-002");
    expect(text(body)).toContain(BOOK_WORDS.fix);
    expect(dumpViolations(`<main>${body}</main>`)).toEqual([]);
    expect(plainViolations(screenText(`<main>${body}</main>`), { keepers: 1 })).toEqual([]);
  });
});

describe("a rule of yours", () => {
  it("shows the record, its versions and its preview, with Edit and Turn off for an approver", async () => {
    const { body } = await page("CR-001");
    const t = text(body);
    expect(t).toContain("Version 1");
    expect(t).toContain(BOOK_WORDS.preview_ok);
    expect(body).toContain('href="/rules/CR-001/edit"');
    expect(body).toContain('name="key" value="rules.custom"');
    expect(body).toContain('name="op" value="unset"');
    expect(body).toContain('name="subject" value="CR-001"');
    expect(body).toContain('name="intent" value="intent-token"');
    expect(t).toContain("T1078");
  });

  it("shows a viewer the record and neither control", async () => {
    const { body } = await page("CR-001", false);
    expect(text(body)).toContain(BOOK_WORDS.record);
    expect(body).not.toContain("/edit");
    expect(body).not.toContain('value="unset"');
  });
});

describe("a pack rule", () => {
  it("carries the pack's changelog and says the vendor withdrew the pack and it keeps running", async () => {
    const { body } = await page("P-001");
    const t = text(body);
    expect(t).toContain("Adds a check for unversioned buckets.");
    expect(t).toContain(BOOK_WORDS.withdrawn_note);
    expect(t).toContain("Withdrawn by the vendor");
  });
});

describe("through the console", () => {
  it("answers a vendor rule's page for an approver and a viewer, with Rules marked, and 404 for no such rule", async () => {
    const h = await consoleHarness();
    const id = ulid(NOW_MS - DAY / 5);
    h.bucket.putJson(stateKeys.manifest("wardensec", id as never), { run_id: id });
    await h.state.putRuleSummary(
      id as never,
      {
        schema_version: 1,
        run_id: id,
        rules: [
          {
            rule: "V-002",
            version: v002.version,
            source: "warden",
            ms: 2,
            checks: [{ id: "V-002", outcome: "ran", unobserved_scopes: 0, findings_new: 2, findings_open: 1 }],
          },
        ],
      } as never,
    );
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/rules/V-002");
      expect(res.status, who).toBe(200);
      expect(res.body).toContain('<a href="/rules" aria-current="page">Rules');
      expect(res.body).toContain("<h1>");
      expect(text(res.body)).toContain("2 new");
      expect(dumpViolations(res.body)).toEqual([]);
    }
    const missing = await h.get(ALICE, "/rules/V-777");
    expect(missing.status).toBe(404);
    expect(text(missing.body)).toContain(BOOK_WORDS.not_found);
  });
});

// Saved rule-summary shapes exercise the ordinary authenticated routes without a browser.
describe("evaluation and input receipts through customer routes", () => {
  for (const mode of ["zero", "partial", "full"] as const) {
    it(`keeps ${mode} evaluation distinct from input reads`, async () => {
      const h = await consoleHarness();
      const ledger = new Ledger();
      ledger.genesis([newKey(K1)]);
      h.deps.authority = { fold: async () => run(ledger) } as ConsoleDeps["authority"];
      const id = ulid(NOW_MS - DAY / 5);
      const rule = mode === "partial" ? "V-002" : "V-001";
      const savedBoard = structuredClone(board);
      savedBoard.coverage.receipts = [
        { collector: "iam", account: savedBoard.accounts[0]?.id ?? "123456789012", status: "OK" },
      ];
      h.store.dashboard = () => Promise.resolve(savedBoard);
      h.bucket.putJson(stateKeys.manifest("wardensec", id as never), { run_id: id });
      await h.state.putRuleSummary(
        id as never,
        {
          schema_version: 1,
          run_id: id,
          rules: [
            {
              rule,
              version: RULES.find((r) => r.id === rule)?.version,
              source: "warden",
              ms: 2,
              checks: (mode === "partial" ? ["ran", "skipped"] : [mode === "zero" ? "skipped" : "ran"]).map(
                (outcome, i) => ({
                  id: i === 0 ? rule : "gd_detector_absent",
                  outcome,
                  unobserved_scopes: 0,
                  findings_new: 0,
                  findings_open: 0,
                }),
              ),
            },
          ],
        } as never,
      );
      for (const path of ["/rules", `/rules/${rule}`]) {
        const response = await h.get(VIEWER, path);
        expect(response.status).toBe(200);
        const body =
          path === "/rules"
            ? (response.body.match(new RegExp(`<tr><th scope="row"><code>${rule}</code></th>.*?</tr>`, "s"))?.[0] ?? "")
            : response.body;
        const label =
          mode === "zero"
            ? BOOK_WORDS.not_evaluated
            : mode === "partial"
              ? BOOK_WORDS.part_evaluated
              : BOOK_WORDS.evaluated;
        if (path === "/rules") {
          expect(body).toContain(
            mode === "zero" ? "Not evaluated:" : mode === "partial" ? "Running with gaps:" : BOOK_WORDS.status_running,
          );
        } else {
          expect(body).toContain(label);
          expect(body.indexOf(label)).toBeLessThan(body.indexOf("Input reads:"));
          expect(body).toContain("Input reads:");
          if (mode === "zero") {
            expect(body).toContain("Input reads: Read in full, account-wide, in 1 account");
            expect(body).toContain(">Input read<");
          }
        }
        if (path !== "/rules") {
          if (mode === "zero") {
            // A rule that never ran names its missing input and the next step, never "review and wait".
            expect(body).not.toContain(BOOK_WORDS.fix_nothing_open);
            expect(body).not.toContain(BOOK_WORDS.fix_unknown);
            expect(body).toContain("<p data-rule-unavailable>Needs ");
          } else if (mode !== "full") {
            expect(body).not.toContain(BOOK_WORDS.fix_nothing_open);
            expect(body).toContain(BOOK_WORDS.fix_unknown);
            expect(body).not.toContain(BOOK_WORDS.fix_unavailable);
            expect(body).toContain('href="#checks">Checks</a>');
            expect(body).toContain('href="/settings#watching">Coverage</a>');
          } else expect(body).toContain(BOOK_WORDS.fix_nothing_open);
        }
        if (process.env.WD_TRUTH_EVIDENCE) {
          mkdirSync(process.env.WD_TRUTH_EVIDENCE, { recursive: true });
          writeFileSync(
            `${process.env.WD_TRUTH_EVIDENCE}/${mode}-${path === "/rules" ? "rules" : rule}.html`,
            response.body,
          );
        }
      }
    });
  }
});
