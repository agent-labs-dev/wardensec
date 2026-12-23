import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { ALICE, consoleHarness, NOW } from "../__fixtures__/signing.js";
import { renderFindings } from "./findings.js";
import { renderOverview } from "./overview.js";

const ROOT = new URL("../../..", import.meta.url).pathname;

const OWNED_PAGES = [
  "src/console/pages/overview.ts",
  "src/console/pages/findings.ts",
  "src/console/pages/finding.ts",
  "src/console/pages/posture.ts",
  "src/console/pages/vulns.ts",
] as const;

const stripHtml = (html: string): string =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();

describe("canonical tile, pill, chip, header, and read-model guards on owned pages", () => {
  it("source-walks every owned page to forbid local tile, pill, header, notice, and coverage-denominator code", () => {
    const violations: string[] = [];
    for (const rel of OWNED_PAGES) {
      const text = readFileSync(join(ROOT, rel), "utf8");
      if (/<(?:div|a)\s+class="card stat"/.test(text)) {
        violations.push(`${rel}: hand-codes a .card.stat tile instead of calling statTile()`);
      }
      if (/<span\s+class="status-pill\b/.test(text)) {
        violations.push(`${rel}: hand-codes a .status-pill chip instead of calling statusPill()`);
      }
      if (
        (rel !== "src/console/pages/finding.ts" && /<div\s+class="page-title\b/.test(text)) ||
        /`<h1>/.test(text) ||
        /'<h1>/.test(text)
      ) {
        violations.push(`${rel}: hand-codes a page title header instead of calling pageShellHeader()`);
      }
      if (/<p\s+class="warn"/.test(text) || /<div\s+class="notice"/.test(text)) {
        violations.push(`${rel}: hand-codes a warning or notice box instead of calling noticeBox()`);
      }
      if (/<p\s+class="coverage-gap"/.test(text)) {
        violations.push(`${rel}: hand-codes a coverage-gap notice instead of calling noticeBox()`);
      }
      if (/\bcompletenessOf\s*\(/.test(text) || /\bscanReadOf\s*\(/.test(text)) {
        violations.push(`${rel}: computes coverage directly instead of reading coverageFactOf() from read-model.ts`);
      }
      if (/board\.coverage\.(?:accounts|regions|clusters|collectors|receipts)/.test(text)) {
        violations.push(`${rel}: reads raw board.coverage denominators directly instead of coverageFactOf()`);
      }
    }
    const overviewSrc = readFileSync(join(ROOT, "src/console/pages/overview.ts"), "utf8");
    if (/<span class="label">/.test(overviewSrc)) {
      violations.push("src/console/pages/overview.ts: uses inline monospace .label span instead of section headings");
    }
    expect(violations).toEqual([]);
  });

  it("renders Overview with one tile component, section headings, linked undecided count, one pill style, and concise empty expiry card", () => {
    const input = dashboardInput();
    input.suppressions_expiring = [];
    const board = sweepDashboardInput(DashboardInput.parse(input));
    const { body } = renderOverview({ board, manifest: null, now: NOW });

    // Both headline and coverage tile rows use .kpis + statTile (.card.stat)
    const kpiGrids = body.match(/<div class="kpis"(?:\s|>)/g) ?? [];
    expect(kpiGrids.length).toBeGreaterThanOrEqual(2);
    expect(body).not.toContain('<div class="grid">');
    expect(body).toContain('aria-label="Open findings by severity"');
    expect(body).toContain('aria-label="Scan coverage"');

    // No inline monospace section label running into a sentence
    expect(body).not.toContain('<span class="label">');
    expect(body).toContain("<h3>Full scan</h3><p>");

    // Could-not-decide / not-re-checked count is a link, never a bordered .warn box
    expect(body).toContain('data-undecided-link><a href="/findings?state=unobserved">');
    expect(body).not.toMatch(/<p class="warn">[^<]*(?:could not decide|could not be re-checked)/);

    // Every status pill uses canonical .status-pill
    const pills = body.match(/<span class="status-pill\b[^>]*>/g) ?? [];
    expect(pills.length).toBeGreaterThanOrEqual(2);

    // Empty Expiring within 30 days card holds 1 sentence of at most 10 words and never describes itself
    const expMatch = /<h2>Expiring within 30 days<\/h2>([\s\S]*?)<\/section>/.exec(body);
    expect(expMatch).not.toBeNull();
    const expText = stripHtml(expMatch?.[1] ?? "");
    expect(expText).not.toContain("that is what this card gives notice of");
    const sentences = expText.split(/[.!?]+/).filter((s) => s.trim().length > 0);
    expect(sentences).toHaveLength(1);
    const words = expText.split(/\s+/).filter(Boolean);
    expect(words.length).toBeLessThanOrEqual(10);

    // No colon-broken paragraphs
    expect(body).not.toMatch(/<p[^>]*>[^<]*:<\/p>\s*<p\b/);
  });

  it("renders Findings and Overview with the same shell header container, left edge, non-swapped top bar, and one canonical view switcher", async () => {
    const board = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const findingsPage = renderFindings(board, new URLSearchParams());
    expect(findingsPage.headRight).toBeUndefined();
    expect(findingsPage.flush).toBeUndefined();
    expect(findingsPage.body).toContain('<div class="page-title" data-shell-header><h1>Findings</h1>');
    expect(findingsPage.body).not.toContain("list-title");
    expect(findingsPage.body).toContain(
      'data-findings-controls><nav class="views" aria-label="Arrange the rows" data-view-tabs>',
    );
    expect(findingsPage.body).toContain("data-findings-chips");

    // Full shell comparison: both /overview and /findings render inside <main id="main" tabindex="-1" class="body">
    const h = await consoleHarness();
    h.deps.store.dashboard = () => Promise.resolve(board);
    const [ovRes, findRes] = await Promise.all([h.get(ALICE, "/overview"), h.get(ALICE, "/findings")]);
    expect(ovRes.status).toBe(200);
    expect(findRes.status).toBe(200);

    const mainOpen = (html: string) => /<main\b[^>]*>/.exec(html)?.[0];
    expect(mainOpen(ovRes.body)).toBe('<main id="main" tabindex="-1" class="body">');
    expect(mainOpen(findRes.body)).toBe('<main id="main" tabindex="-1" class="body">');

    const headerOpen = (html: string) => /<div class="page-title[^"]*"[^>]*>/.exec(html)?.[0];
    expect(headerOpen(ovRes.body)).toBe('<div class="page-title" data-shell-header>');
    expect(headerOpen(findRes.body)).toBe('<div class="page-title" data-shell-header>');
  });
});
