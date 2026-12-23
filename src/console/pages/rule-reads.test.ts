import { describe, expect, it } from "vitest";
import { LANE_RULE_WHAT } from "../../lane/rules/index.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { loadCatalog } from "../../rules/catalog.js";
import { RULES } from "../../rules/index.js";
import { ruleReadsOf } from "../model/completeness.js";
import { BOOK_WORDS } from "../words/rules.js";
import { renderRulePage } from "./rule.js";
import { type BookInput, buildRuleBook, coverageOf, coverageWords, lastWords, type Observed } from "./rules.js";

// A rule's page answers from the same receipts the scan counts: what it read, in part or not at all, and its result
// first.

const NOW_MS = Date.parse("2026-09-10T08:00:00Z");
const ACCOUNT = "123456789012";
type Receipt = DashboardInput["coverage"]["receipts"][number];

function boardWith(receipts: readonly Receipt[]): DashboardInput {
  const raw = dashboardInput() as DashboardInput;
  return sweepDashboardInput(DashboardInput.parse({ ...raw, coverage: { ...raw.coverage, receipts } }));
}

function bookOf(board: DashboardInput, over: Partial<BookInput> = {}) {
  return buildRuleBook({
    now_ms: NOW_MS,
    catalog: loadCatalog(),
    registry: RULES,
    laneWhat: LANE_RULE_WHAT,
    board,
    runs: [],
    lane: [],
    live: { kind: "none" },
    fold: null,
    packs: [],
    ...over,
  });
}

function pageOf(board: DashboardInput, id: string, over: Partial<BookInput> = {}) {
  const book = bookOf(board, over);
  const row = book.rows.find((r) => r.id === id);
  if (row === undefined) throw new Error(id);
  return { row, book, body: renderRulePage(book, row, { kind: "none" }, { keeper: false, turnOffIntent: null }).body };
}

const text = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

describe("a rule's page", () => {
  it("shows the rule's findings before its checks, coverage and history", () => {
    const { body } = pageOf(boardWith([]), "V-002");
    const at = (h: string) => body.indexOf(`<h2>${h}</h2>`);
    expect(at(BOOK_WORDS.findings)).toBeGreaterThan(-1);
    for (const later of [BOOK_WORDS.checks, BOOK_WORDS.coverage, BOOK_WORDS.history])
      expect(at(BOOK_WORDS.findings)).toBeLessThan(at(later));
  });

  it("says a place read in part as read in part, in the grid and in the sentence", () => {
    const board = boardWith([
      { collector: "ec2", account: ACCOUNT, region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
      { collector: "ec2", account: ACCOUNT, region: "us-west-2", status: "FAILED", reason: "AccessDenied" },
      { collector: "ec2", account: ACCOUNT, region: "eu-west-1", status: "FAILED", reason: "AccessDenied" },
      { collector: "ec2", account: ACCOUNT, region: "eu-west-2", status: "OK" },
    ]);
    const { body, row } = pageOf(board, "V-014b");
    expect(body).toContain(`>${BOOK_WORDS.grid_partial}<`);
    expect((body.match(new RegExp(`>${BOOK_WORDS.grid_not_read}<`, "g")) ?? []).length).toBe(2);
    expect(row.coverage).toMatchObject({ places: 4, unread: 3, partial: 1 });
    expect(coverageWords(row.coverage, true).text).toContain(BOOK_WORDS.not_read_part(2, 1, 4));
    expect(text(body)).toContain("Could not read 2 of 4 places and read only in part in 1 more");
  });

  it("counts a rule's input reads as Runs counts them: reads, not the places they share", () => {
    const board = boardWith([
      { collector: "ec2", account: ACCOUNT, region: "us-east-1", status: "OK" },
      { collector: "eks", account: ACCOUNT, region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
    ]);
    const c = coverageOf(board, ["ec2", "eks"], [], null, 1, 1);
    const runs = ruleReadsOf(board, ["ec2", "eks"]);
    expect(runs).toMatchObject({ places: 2, unread: 1 });
    const said = coverageWords(c, true).text;
    expect(said).toContain(BOOK_WORDS.rule_read_counts(runs, runs.leftOut, 1, 1));
    expect(said).toContain("1 of 2 reads did not complete");
  });

  it("keeps a global identity read whole beside a refused regional event read it does not need", () => {
    const board = boardWith([
      { collector: "iam", account: ACCOUNT, status: "OK" },
      {
        collector: "cloudtrail-events",
        account: ACCOUNT,
        region: "us-east-1",
        status: "FAILED",
        reason: "AccessDenied",
      },
    ]);
    const run: Observed = {
      at_ms: NOW_MS - 60_000,
      run_id: board.run.run_id,
      rules: [
        {
          rule: "V-035",
          version: RULES.find((r) => r.id === "V-035")?.version ?? 1,
          source: "warden",
          ms: 1,
          checks: [{ id: "V-035", outcome: "ran", unobserved_scopes: 0, findings_new: 0, findings_open: 0 }],
        },
      ] as never,
    };
    const { row, body } = pageOf(board, "V-035", { runs: [run] });
    expect(row.coverage).toMatchObject({ places: 1, unread: 0 });
    const coverage = text(body.slice(body.indexOf(`<h2>${BOOK_WORDS.coverage}</h2>`)));
    expect(coverage).not.toContain("Could not read");
    expect(coverage).not.toContain(BOOK_WORDS.grid_not_read);
    const last = lastWords(row, true);
    expect(last).not.toContain(BOOK_WORDS.n_places(1));
    expect(last).not.toContain(BOOK_WORDS.result_incomplete);
    // A rule that does read the refused events says that place was not read.
    expect(pageOf(board, "V-003", { runs: [run] }).row.coverage).toMatchObject({ places: 2, unread: 1 });
  });

  it("interleaves full scans, change checks and quick looks newest first, and says when quick looks went unread", () => {
    const board = boardWith([]);
    const entry = (fresh: number) =>
      [
        {
          rule: "V-002",
          version: RULES.find((r) => r.id === "V-002")?.version ?? 1,
          source: "warden",
          ms: 1,
          checks: [{ id: "V-002", outcome: "ran", unobserved_scopes: 0, findings_new: fresh, findings_open: 0 }],
        },
      ] as never;
    const runs: Observed[] = [
      { at_ms: NOW_MS - 3 * 3_600_000, run_id: "full", rules: entry(0) },
      { at_ms: NOW_MS - 2 * 3_600_000, run_id: "check", kind: "change_check", rules: entry(1) },
    ];
    const looks: Observed[] = [{ at_ms: NOW_MS - 3_600_000, run_id: null, kind: "quick_look", rules: entry(2) }];
    const read = text(pageOf(board, "V-002", { runs, quickLooks: looks }).body);
    const at = (s: string) => read.indexOf(s);
    expect(at("Quick look · ")).toBeGreaterThan(-1);
    expect(at("Quick look · ")).toBeLessThan(at("Change check · "));
    expect(read).not.toContain(BOOK_WORDS.history_looks_unread);
    const unread = pageOf(board, "V-002", { runs, quickLooks: null });
    expect(unread.book.quickLooksRead).toBe(false);
    expect(text(unread.body)).toContain(BOOK_WORDS.history_looks_unread);
    // Lane rules are not evaluated by quick looks, and unread runs leave no scan history to distinguish.
    expect(text(pageOf(board, "LR-01", { runs, quickLooks: null }).body)).not.toContain(
      BOOK_WORDS.history_looks_unread,
    );
    expect(text(pageOf(board, "V-002", { runs: null, quickLooks: null }).body)).not.toContain(
      BOOK_WORDS.history_looks_unread,
    );
  });
});
