import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { CONSOLE_READ_REGISTRY } from "../src/console/model/read-model.js";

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

describe("console read model architectural guards", () => {
  it("generates first-visit display read table from CONSOLE_READ_REGISTRY without a hand-kept map", () => {
    const firstVisit = readFileSync(join(ROOT, "src/console/pages/first-visit.test.ts"), "utf8");
    expect(firstVisit).not.toContain("const READ_WORDS");
    expect(firstVisit).toContain("registeredMethodsForGroup");
    expect(CONSOLE_READ_REGISTRY.length).toBeGreaterThanOrEqual(60);
  });

  it("forbids raw store.dashboard() finding counts, local OPEN_STATES, local utcWords, or hardcoded unknown-scan copy", () => {
    const pages = walkTs(join(ROOT, "src/console/pages"));
    const routes = walkTs(join(ROOT, "src/console/routes"));
    const violations: string[] = [];
    for (const file of pages) {
      const rel = relative(ROOT, file);
      const text = readFileSync(file, "utf8");
      if (/new Set\(\s*\[[^\]]*"NEW"[^\]]*"BASELINE"/.test(text)) {
        violations.push(`${rel}: defines a local OPEN_STATES set instead of importing OPEN_FINDING_STATES`);
      }
      if (/store\.dashboard\(\)[\s\S]{0,160}\.findings\.filter\(/.test(text)) {
        violations.push(`${rel}: computes finding counts directly from store.dashboard() instead of read-model.ts`);
      }
      if (/\b(?:const|function)\s+utcWords\b/.test(text)) {
        violations.push(`${rel}: defines a page-local utcWords duplicate instead of using words/when.ts`);
      }
      if (/\bconst\s+LAST_SCAN_UNKNOWN\s*=/.test(text) || /"Last scan unknown"/.test(text)) {
        violations.push(`${rel}: hardcodes "Last scan unknown" outside words/read-failures.ts`);
      }
      if (/nextRunAt\s*\(/.test(text)) {
        violations.push(`${rel}: computes next scan via nextRunAt directly instead of nextScheduledRun`);
      }
    }
    for (const file of routes) {
      const rel = relative(ROOT, file);
      const text = readFileSync(file, "utf8");
      if (/\b(?:const|function)\s+utcWords\b/.test(text)) {
        violations.push(`${rel}: defines a local utcWords duplicate instead of using words/when.ts`);
      }
      if (/"Last scan unknown"/.test(text)) {
        violations.push(`${rel}: hardcodes "Last scan unknown" outside words/read-failures.ts`);
      }
      if (/nextRunAt\s*\(/.test(text)) {
        violations.push(`${rel}: computes next scan via nextRunAt directly instead of nextScheduledRun`);
      }
    }
    expect(violations).toEqual([]);
  });

  it("keeps health.ts and now.ts within line budgets", () => {
    const healthLines = readFileSync(join(ROOT, "src/console/pages/health.ts"), "utf8").split("\n").length - 1;
    const nowLines = readFileSync(join(ROOT, "src/console/pages/now.ts"), "utf8").split("\n").length - 1;
    expect(healthLines).toBeLessThanOrEqual(2661);
    expect(nowLines).toBeLessThan(2000);
  });
});
