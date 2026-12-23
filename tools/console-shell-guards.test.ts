import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { CONSOLE_JS } from "../src/console/client.js";
import { CONSOLE_STYLESHEET, glossaryHtml, RAIL, RAIL_OWNER, TABS } from "../src/console/html.js";
import {
  COMMAND_MENU_ROUTES,
  KEYBOARD_GO_MAP,
  KEYBOARD_GO_ROUTES,
  KEYBOARD_SHEET_ROWS,
  KEYBOARD_TRUST_NOTE,
  ROUTE_REGISTRY,
} from "../src/console/route-registry.js";
import { ROUTES } from "../src/console/routes/index.js";
import { NO_UNDERLINE_SELECTORS, SEMANTIC_COLOR_TOKENS, SEMANTIC_STATE_ROOT_CSS } from "../src/console/tokens.js";
import { SHELL_GLOSSARY } from "../src/console/words/glossary.js";

const ROOT = new URL("..", import.meta.url).pathname;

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

describe("console shell architectural guards (registry, notices, colour tokens, underlines, overlays)", () => {
  it("keeps one canonical name per route across ROUTE_REGISTRY, rail, keyboard sheet, and command menu", () => {
    const namesByPath = new Map(ROUTE_REGISTRY.map((r) => [r.path, r.name]));
    const keys = new Set(ROUTE_REGISTRY.map((r) => r.key));
    expect(namesByPath.size).toBe(ROUTE_REGISTRY.length);
    expect(keys.size).toBe(ROUTE_REGISTRY.length);

    // Every rail destination must match its canonical name in ROUTE_REGISTRY.
    for (const row of RAIL) {
      expect(namesByPath.get(row.href), `rail ${row.href}`).toBe(row.label);
    }

    // Every section tab must match its canonical name in ROUTE_REGISTRY.
    for (const group of Object.values(TABS)) {
      for (const [, href, label] of group) {
        expect(namesByPath.get(href), `tab ${href}`).toBe(label);
      }
    }

    // Every non-rail route in ROUTE_REGISTRY has a railOwner in RAIL_OWNER and a parentPath.
    const railKeys = new Set(RAIL.map((r) => r.key));
    for (const entry of ROUTE_REGISTRY) {
      expect(railKeys.has(entry.railOwner), `${entry.path} railOwner`).toBe(true);
      if (!railKeys.has(entry.key)) {
        expect(RAIL_OWNER[entry.key], `${entry.key} in RAIL_OWNER`).toBe(entry.railOwner);
        expect(entry.parentPath, `${entry.path} parentPath`).toBeTruthy();
        expect(namesByPath.has(entry.parentPath as string), `${entry.path} parentPath exists`).toBe(true);
      }
    }

    // Keyboard sheet g-shortcuts and command menu come strictly from ROUTE_REGISTRY with exact canonical names.
    const goRow = KEYBOARD_SHEET_ROWS.find(([keysText]) => keysText.startsWith("g then "));
    expect(goRow).toBeDefined();
    const sheetDescription = goRow?.[1] ?? "";
    const expectedSheetDesc = `go to ${KEYBOARD_GO_ROUTES.map((r) => r.name).join(", ")}`;
    expect(sheetDescription).toBe(expectedSheetDesc);

    // Extract the embedded SHORTCUTS array from CONSOLE_JS to guard against hand-editing a second name in client.ts.
    const shortcutsMatch = /var SHORTCUTS = (\[[\s\S]*?\]);/.exec(CONSOLE_JS);
    expect(shortcutsMatch).not.toBeNull();
    const embeddedShortcuts = JSON.parse(shortcutsMatch?.[1] ?? "[]") as [string, string][];
    expect(embeddedShortcuts).toEqual(KEYBOARD_SHEET_ROWS);
    const embeddedGoRow = embeddedShortcuts.find(([k]) => k.startsWith("g then "));
    expect(embeddedGoRow?.[1]).toBe(expectedSheetDesc);
    expect(embeddedShortcuts.some(([k]) => k === "Esc")).toBe(true);
    expect(CONSOLE_JS).not.toContain("Coverage, Decisions");
    expect(CONSOLE_JS).not.toContain("signing host");
    expect(KEYBOARD_TRUST_NOTE).not.toContain("signing host");

    // Extract embedded GO pairs and CMD_ROUTES from CONSOLE_JS.
    const goMatch = /var GO = \{\};\s*(\[\[[\s\S]*?\]\])\.forEach/.exec(CONSOLE_JS);
    expect(goMatch).not.toBeNull();
    const embeddedGo = Object.fromEntries(JSON.parse(goMatch?.[1] ?? "[]") as [string, string][]);
    expect(embeddedGo).toEqual(KEYBOARD_GO_MAP);

    const cmdMatch = /var CMD_ROUTES = (\[[\s\S]*?\]);/.exec(CONSOLE_JS);
    expect(cmdMatch).not.toBeNull();
    const embeddedCmdRoutes = JSON.parse(cmdMatch?.[1] ?? "[]") as [string, string, string][];
    expect(embeddedCmdRoutes).toEqual(COMMAND_MENU_ROUTES.map((r) => [r.label, r.href, r.hint ?? ""]));
    for (const [label, href] of embeddedCmdRoutes) {
      expect(namesByPath.get(href), `cmd menu ${href}`).toBe(label);
    }

    // No production file under src/console/ still uses "Back to Now".
    const consoleFiles = walkTs(join(ROOT, "src/console"));
    const staleNow: string[] = [];
    for (const file of consoleFiles) {
      const text = readFileSync(file, "utf8");
      if (text.includes("Back to Now")) staleNow.push(relative(ROOT, file));
    }
    expect(staleNow).toEqual([]);
  });

  it("covers every top-level static GET HTML route in ROUTES without orphan pages", () => {
    const registered = new Set(ROUTE_REGISTRY.map((r) => r.path));
    const nonPagePrefixes = [
      "/api/",
      "/live.json",
      "/now/live",
      "/findings/rows",
      "/cases/parts",
      "/signout",
      "/sign-in",
      "/release",
      "/setup",
      "/health",
      "/coverage",
      "/decisions",
      "/clusters",
      "/uninstall",
      "/onboarding",
      "/authority/",
      "/defend/plans",
      "/defend/held",
      "/vulnerabilities/where",
      "/vulnerabilities/long-tail",
      "/posture/readiness.txt",
      "/posture/ranking",
      "/rules/updates",
      "/rules/new",
      "/install/",
      "/settings/",
      "/genesis/",
      "/license",
      "/config",
    ];
    const postTemplates = new Set(ROUTES.filter((r) => r.method === "POST").map((r) => r.template));
    const staticGetPages = ROUTES.filter((r) => r.method === "GET")
      .map((r) => r.template)
      .filter(
        (t) => !t.includes(":") && !postTemplates.has(t) && !nonPagePrefixes.some((p) => t === p || t.startsWith(p)),
      );
    const unregistered = staticGetPages.filter((t) => !registered.has(t));
    expect(unregistered).toEqual([]);
  });

  it("routes shell warnings and errors through the single Notice and Error components", () => {
    const ownedShellFiles = [
      "src/console/html.ts",
      "src/console/display-reads.ts",
      "src/console/defend-deployment.ts",
      "src/console/scanner-ai.ts",
      "src/console/pages/pending.ts",
      "src/console/pages/assurance.ts",
      "src/console/pages/harden.ts",
    ];
    const violations: string[] = [];
    for (const rel of ownedShellFiles) {
      const text = readFileSync(join(ROOT, rel), "utf8");
      // Every hand-coded warning paragraph/banner in shell files must go through noticeBox / data-notice.
      for (const m of text.matchAll(/<p\s+class="[^"]*\b(?:warn|banner|setup-banner)\b[^"]*"[^>]*>/g)) {
        if (!m[0].includes("data-notice=")) {
          violations.push(`${rel}: raw warning markup outside Notice component: ${m[0]}`);
        }
      }
      for (const m of text.matchAll(/<aside\s+class="[^"]*\bwarn\b[^"]*"[^>]*>/g)) {
        if (!m[0].includes("data-notice=")) {
          violations.push(`${rel}: raw warning aside outside Notice component: ${m[0]}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("maps every semantic colour meaning to a distinct CSS token and forbids underlines on headings and counts", () => {
    const distinctMeanings = [
      "severity.critical",
      "state.failing",
      "state.partly_read",
      "state.done_with_limits",
      "state.not_yet",
      "state.stale",
    ] as const;
    const seenTokens = new Set<string>();
    const seenValues = new Set<string>();
    for (const meaning of distinctMeanings) {
      const entry = SEMANTIC_COLOR_TOKENS.find((t) => t.meaning === meaning);
      expect(entry, `missing token for ${meaning}`).toBeDefined();
      if (entry === undefined) continue;
      expect(seenTokens.has(entry.token), `duplicate token ${entry.token} for ${meaning}`).toBe(false);
      expect(seenValues.has(entry.value), `duplicate value ${entry.value} for ${meaning}`).toBe(false);
      seenTokens.add(entry.token);
      seenValues.add(entry.value);
      expect(CONSOLE_STYLESHEET, `${entry.token} defined in stylesheet`).toContain(`${entry.token}:`);
    }

    // Verify no CSS rule underlines headings, counts, or zero counts — including compound selectors and longhand declarations.
    const forbiddenUnderlineTarget =
      /(?:(?:^|[\s>+~])h[1-6](?=$|[\s.#:[>+~])|\.(?:band-head|card-head|page-head|page-title|count|cnt|num)\b|\.stat\b[^,{]*\.n\b|\[data-(?:zero-)?count\])/;
    const stripBalancedNot = (selector: string): string => {
      let out = "";
      let i = 0;
      while (i < selector.length) {
        if (selector.slice(i, i + 5).toLowerCase() === ":not(") {
          let depth = 1;
          let quote: string | null = null;
          i += 5;
          while (i < selector.length && depth > 0) {
            const ch = selector[i];
            if (quote !== null) {
              if (ch === "\\" && i + 1 < selector.length) {
                i += 2;
                continue;
              }
              if (ch === quote) quote = null;
            } else if (ch === '"' || ch === "'") {
              quote = ch;
            } else if (ch === "(") {
              depth += 1;
            } else if (ch === ")") {
              depth -= 1;
            }
            i += 1;
          }
          continue;
        }
        out += selector[i];
        i += 1;
      }
      return out;
    };
    const findUnderlineViolations = (css: string): string[] => {
      const clean = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media print\{[\s\S]*?\}\s*\}/g, "");
      const out: string[] = [];
      for (const m of clean.matchAll(/([^{}@]+)\{([^{}]+)\}/g)) {
        const selector = (m[1] ?? "").trim();
        const body = m[2] ?? "";
        if (!/\btext-decoration(?:-line)?\s*:[^;]*\bunderline\b/i.test(body)) continue;
        // Strip balanced :not(...) arguments BEFORE splitting on top-level selector-list commas.
        const stripped = stripBalancedNot(selector);
        for (const part of stripped.split(",")) {
          const s = part.trim();
          if (s !== "" && forbiddenUnderlineTarget.test(s)) out.push(s);
        }
      }
      return out;
    };
    expect(findUnderlineViolations(CONSOLE_STYLESHEET)).toEqual([]);
    // Multi-argument, nested-paren, and quoted-paren :not(...) negations must not be mis-split.
    expect(
      findUnderlineViolations(
        `${CONSOLE_STYLESHEET}\nmain a:not(h2, .num, .cnt){text-decoration:underline}\nmain a:not(:is(h2, .num), [data-x="a(b)"] ){text-decoration:underline}`,
      ),
    ).toEqual([]);
    // Unbalanced parenthesis inside quotes inside :not(...) must still close at the real ')' and expose trailing violations.
    expect(
      findUnderlineViolations(`${CONSOLE_STYLESHEET}\nmain a:not([data-x="a("]), h2.x{text-decoration:underline}`),
    ).toEqual(["h2.x"]);
    // Compound selectors and text-decoration-line longhands must both be caught.
    expect(
      findUnderlineViolations(
        `${CONSOLE_STYLESHEET}\nmain a.stat .n,main td.num a,main h2.x{text-decoration:underline}\nmain h3.y{text-decoration-line:underline}`,
      ),
    ).toEqual(["main a.stat .n", "main td.num a", "main h2.x", "main h3.y"]);

    // Every semantic state token and non-underlined selector stays synchronized with CONSOLE_STYLESHEET.
    expect(CONSOLE_STYLESHEET).toContain(SEMANTIC_STATE_ROOT_CSS);
    expect(CONSOLE_STYLESHEET).toContain(`${NO_UNDERLINE_SELECTORS.join(",")}{text-decoration:none}`);
  });

  it("carries dialog semantics, visible close controls, visible row filter, and shared Help glossary", () => {
    expect(CONSOLE_JS).toContain("box.setAttribute('role', 'dialog')");
    expect(CONSOLE_JS).toContain("box.setAttribute('aria-modal', 'true')");
    expect(CONSOLE_JS).toContain("panel.setAttribute('role', 'dialog')");
    expect(CONSOLE_JS).toContain("Close command menu");
    expect(CONSOLE_JS).toContain("Close keyboard shortcuts");
    expect(CONSOLE_JS).toContain("Close finding details");
    expect(CONSOLE_JS).toContain("mountSearch();");

    const help = glossaryHtml();
    expect(help).toContain('id="console-help"');
    expect(SHELL_GLOSSARY.length).toBeGreaterThanOrEqual(20);
    for (const entry of SHELL_GLOSSARY) {
      expect(help).toContain(`data-term="${entry.id}"`);
    }
  });
});
