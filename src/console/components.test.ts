import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { calloutBox, pageShellHeader, statTile, statusPill, viewTabs } from "./components.js";
import { glossaryHtml } from "./html.js";
import { run as foldLedger, K1, Ledger, newKey } from "./pages/__fixtures__/authority.js";
import { CONSOLE_GLOSSARY, FINDING_STATE_GLOSSARY, RUN_STATE_GLOSSARY } from "./words/glossary.js";
import { screenText } from "./words/plain.js";

const PAGES_DIR = new URL("./pages/", import.meta.url).pathname;

function walkTs(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "__fixtures__") continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkTs(full));
    else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) out.push(full);
  }
  return out.sort();
}

const ROUTES = [
  "/",
  "/overview",
  "/findings",
  "/runs",
  "/rules",
  "/install",
  "/settings",
  "/cases",
  "/posture",
  "/vulnerabilities",
] as const;

describe("shared console shell chrome and semantic components", () => {
  it("renders canonical component builders with existing semantic classes and escaped text", () => {
    const header = pageShellHeader("Overview", {
      pillHtml: statusPill("Read in full", "ok"),
      subtitle: "All checks passed.",
      controlsHtml: viewTabs("Arrange", [
        { href: "/findings", label: "Grouped", active: true },
        { href: "/findings?view=all", label: "Show every row", active: false },
      ]),
    });
    expect(header).toContain('class="page-title" data-shell-header');
    expect(header).toContain('<span class="status-pill ok">Read in full</span>');
    expect(header).toContain("data-view-tabs");
    expect(header).toContain('aria-current="page">Grouped</a>');

    const linked = statTile({
      href: "/findings?sev=critical",
      valueHtml: "7",
      label: "open critical",
      valueClass: "sev-critical",
    });
    expect(linked).toBe(
      '<a class="card stat" href="/findings?sev=critical"><div class="n sev-critical">7</div><div class="l">open critical</div></a>',
    );

    const staticTile = statTile({ valueHtml: "$12.00", label: "last 7 days" });
    expect(staticTile).toBe('<div class="card stat"><div class="n">$12.00</div><div class="l">last 7 days</div></div>');

    const box = calloutBox("<p>Notice</p>", "warn");
    expect(box).toBe('<div class="warn" role="status"><p>Notice</p></div>');
  });

  it("keeps identical shell header chrome across every scenario page and never swaps Findings top status bar for severity chips", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness();
    h.clock.now = new Date(NOW);
    h.deps.store.dashboard = () => Promise.resolve(dashboardInput());
    h.deps.live = new DemoScenario("attack", { wall: () => NOW.getTime() });
    h.deps.authority = {
      fold: () => Promise.resolve(foldLedger(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };

    for (const path of ROUTES) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const header = res.body.match(/<header class="pagehead">([\s\S]*?)<\/header>/)?.[1] ?? "";
      expect(header, `${path} shell header`).toContain('class="head-right"');
      // No page may replace the top status bar with severity filter chips.
      expect(header, `${path} header must not contain severity chips`).not.toContain('class="chips"');
      expect(header, `${path} header must not contain data-sev chips`).not.toContain('data-sev="critical"');
      // Page-independent Help glossary never leaks state failure or scan-coverage phrases onto unrelated pages.
      expect(glossaryHtml()).not.toContain("failed");
      expect(glossaryHtml()).not.toMatch(/read did not complete|Every planned read finished/);
      // No raw ISO timestamps with milliseconds in visible prose.
      const visible = screenText(res.body);
      expect(visible, `${path} raw ISO ms timestamp`).not.toMatch(/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\b/);
    }

    const findings = await h.get(ALICE, "/findings");
    expect(findings.body).toContain("data-shell-header");
    expect(findings.body).toContain("data-view-tabs");
    expect(findings.body).toContain("data-findings-chips");
    expect(findings.body).toContain("data-state-glossary");
    expect(findings.body).toContain('data-glossary-term="finding-new"');
    expect(findings.body).toContain('data-glossary-term="finding-baseline"');
    expect(CONSOLE_GLOSSARY.length).toBe(Object.keys(FINDING_STATE_GLOSSARY).length + RUN_STATE_GLOSSARY.length);
    const findingsHeader = findings.body.match(/<header class="pagehead">([\s\S]*?)<\/header>/)?.[1] ?? "";
    expect(findingsHeader).toContain("UTC");

    const overview = await h.get(ALICE, "/overview");
    expect(overview.body).toContain("data-shell-header");
    expect(overview.body).toContain('class="card stat"');
    expect(overview.body).toContain('class="status-pill');
  });

  it("forbids page-local utcWords duplicates in console pages", () => {
    const violations: string[] = [];
    for (const file of walkTs(PAGES_DIR)) {
      const text = readFileSync(file, "utf8");
      if (/\b(?:const|function)\s+utcWords\b/.test(text)) {
        violations.push(
          `${relative(PAGES_DIR, file)}: defines a local utcWords helper instead of importing from words/when.ts`,
        );
      }
    }
    expect(violations).toEqual([]);
  });
});
