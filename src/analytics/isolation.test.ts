import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { EventRecord, EvidenceRecord, Finding } from "../model/index.js";
import { HAND_SCAN } from "../replay/hand-scan.js";
import type { ReplayScenario } from "../replay/scenario.js";
import { STOLEN_KEY } from "../replay/stolen-key.js";
import { resetCounters } from "../rules/__fixtures__/estate.js";
import { loadCatalog } from "../rules/catalog.js";
import { RULES, RuleCtxInput, runDetection } from "../rules/index.js";
import { techniquesFromCatalog } from "./dims.js";
import { buildFacts } from "./facts.js";

// Analytics is not in the trust path (isolation suite): removing every analytics object changes no finding, severity or
// policy. Two halves. Nothing that detects, decides, delivers or acts imports src/analytics at all, so the run cannot
// read a fact back; and in every replay scenario, building facts from the run's own findings and records changes none
// of them, and detection run again afterwards gives the same bytes.

const SRC = fileURLToPath(new URL("..", import.meta.url));

// Modules allowed to read analytics: the console pages and the exports, which render facts and never feed a finding.
// None exists yet; each one added adds its directory here.
const READERS: readonly string[] = [];

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === "__fixtures__" ? [] : sources(p);
    return e.name.endsWith(".ts") && !e.name.endsWith(".test.ts") ? [p] : [];
  });
}

const IMPORT = /(?:from\s+|import\s*\(\s*|import\s+)["']([^"']+)["']/g;

describe("analytics is not in the trust path", () => {
  it("no module outside src/analytics imports it", () => {
    const offenders: string[] = [];
    for (const file of sources(SRC)) {
      const rel = relative(SRC, file);
      if (rel.startsWith("analytics/") || READERS.some((r) => rel.startsWith(r))) continue;
      for (const m of readFileSync(file, "utf8").matchAll(IMPORT)) {
        if (/(^|\/)analytics\//.test(m[1] ?? "")) offenders.push(`${rel} -> ${m[1]}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("analytics imports nothing that writes, posts, decides or acts", () => {
    const FORBIDDEN = /\/(sink|notify|defend|policy|authority|state|aws|awslite|net|llm|gate|quarantine|run)\//;
    const bad: string[] = [];
    let seen = 0;
    for (const file of sources(join(SRC, "analytics"))) {
      for (const m of readFileSync(file, "utf8").matchAll(IMPORT)) {
        seen += 1;
        if (FORBIDDEN.test(`/${(m[1] ?? "").replace(/^\.\.\//, "")}`)) bad.push(`${relative(SRC, file)} -> ${m[1]}`);
      }
    }
    expect(seen).toBeGreaterThan(5);
    expect(bad).toEqual([]);
  });

  const SCENARIOS: readonly ReplayScenario[] = [STOLEN_KEY, HAND_SCAN];
  const techniques = techniquesFromCatalog(loadCatalog());

  function detect(s: ReplayScenario): { ctx: ReturnType<typeof RuleCtxInput.parse>; findings: Finding[] } {
    resetCounters();
    const ctx = RuleCtxInput.parse(s.input());
    return { ctx, findings: runDetection({ ctx, rules: RULES }).findings };
  }

  function deepFreeze<T>(v: T): T {
    if (v !== null && typeof v === "object" && !Object.isFrozen(v)) {
      Object.freeze(v);
      for (const x of Object.values(v)) deepFreeze(x);
    }
    return v;
  }

  for (const s of SCENARIOS) {
    it(`${s.id}: building facts changes no finding, severity or record, and detection after it is identical`, () => {
      const before = detect(s);
      expect(before.findings.length).toBeGreaterThan(0);
      const findingsBytes = JSON.stringify(before.findings);
      const ctxBytes = JSON.stringify(before.ctx);
      deepFreeze(before);
      const ev = new Map<string, EvidenceRecord>(before.ctx.evidence.map((r) => [r.eid, r]));
      const evt = new Map<string, EventRecord>(before.ctx.events.map((r) => [r.tid, r]));
      const src = {
        evidence: (e: string) => ev.get(e),
        events: (t: string) => evt.get(t),
        techniques: (r: string) => techniques.get(r),
      };
      const first = buildFacts({
        run_id: "01J9Q0AAAAAAAAAAAAAAAAAAA1",
        profile: "full",
        finished: before.ctx.clock.now,
        board: before.findings,
        prevBoard: null,
        carry: null,
        sources: src,
      });
      // A second run whose board lost every finding: the heaviest path (every episode closes as lost sight).
      const second = buildFacts({
        run_id: "01J9Q0AAAAAAAAAAAAAAAAAAA2",
        profile: "full",
        finished: before.ctx.clock.now,
        board: [],
        prevBoard: before.findings,
        carry: first.carry,
        sources: src,
      });
      expect(first.facts.transitions.length).toBeGreaterThan(0);
      expect(second.facts.episodes_closed.length).toBeGreaterThan(0);
      expect(JSON.stringify(before.findings)).toBe(findingsBytes);
      expect(JSON.stringify(before.ctx)).toBe(ctxBytes);
      const after = detect(s);
      expect(JSON.stringify(after.findings)).toBe(findingsBytes);
      expect(after.findings.map((f) => [f.finding_id, f.severity.assigned, f.state, f.suppression ?? null])).toEqual(
        JSON.parse(findingsBytes).map((f: Finding) => [
          f.finding_id,
          f.severity.assigned,
          f.state,
          f.suppression ?? null,
        ]),
      );
    });
  }
});
