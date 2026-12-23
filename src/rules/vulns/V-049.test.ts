import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { V049_FIXTURES } from "../__fixtures__/V-049.js";
import { cellsWith, facts, packageRecord, platformRecord, updateOf, vulnInput } from "../__fixtures__/vulns.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CODES, TITLES, V049 } from "./V-049.js";

// V-049 AWS security update waiting. The run's clock is 2026-09-08T06:00:00Z.

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V049], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const cache = () => platformRecord({ identity_class: "aws_engine", name: "elasticache/redis", version: "7.1" });
const db = () => platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "16.3" });
const search = () => platformRecord({ identity_class: "aws_engine", name: "opensearch/opensearch", version: "2.11" });

describe("CACHE_SECURITY_UPDATE", () => {
  const sev = (severity: "critical" | "important" | "medium" | "low" | null, by: string | null) => {
    const r = cache();
    const out = run(
      vulnInput([r], {
        updates: [
          updateOf(r, {
            check: "CACHE_SECURITY_UPDATE",
            service: "elasticache",
            severity,
            recommended_apply_by: by as never,
          }),
        ],
      }),
    );
    return out.findings.map((f) => f.severity.assigned);
  };

  it("follows AWS's own severity: critical is high past the apply-by date and medium before it", () => {
    expect(sev("critical", "2026-09-01T00:00:00Z")).toEqual(["high"]);
    expect(sev("critical", "2026-10-01T00:00:00Z")).toEqual(["medium"]);
    expect(sev("critical", null)).toEqual(["medium"]);
  });

  it("important is medium; the rest, and MemoryDB's none, are low", () => {
    expect(sev("important", "2026-09-01T00:00:00Z")).toEqual(["medium"]);
    expect(sev("medium", null)).toEqual(["low"]);
    expect(sev("low", null)).toEqual(["low"]);
    expect(sev(null, null)).toEqual(["low"]);
  });

  it("names the service and the apply-by state, never the update's name", () => {
    const r = cache();
    const f = run(
      vulnInput([r], {
        updates: [
          updateOf(r, {
            check: "CACHE_SECURITY_UPDATE",
            service: "memorydb",
            severity: null,
            recommended_apply_by: null,
          }),
        ],
      }),
    ).findings[0] as Finding;
    expect(f.facts).toMatchObject({
      check: CODES.cache,
      service: "memorydb",
      aws_severity: "none",
      past_apply_by: false,
    });
    expect(f.title).toBe(TITLES.cache);
  });
});

describe("DB_MAINTENANCE_PENDING", () => {
  const sev = (forced: string | null) => {
    const r = db();
    return run(
      vulnInput([r], {
        updates: [
          updateOf(r, { check: "DB_MAINTENANCE_PENDING", action: "system-update", forced_apply_date: forced as never }),
        ],
      }),
    ).findings.map((f) => f.severity.assigned);
  };
  it("is low, and medium once its forced-apply date has passed", () => {
    expect(sev(null)).toEqual(["low"]);
    expect(sev("2026-12-01T00:00:00Z")).toEqual(["low"]);
    expect(sev("2026-09-01T00:00:00Z")).toEqual(["medium"]);
  });
  it("covers the closed action types only", () => {
    const r = db();
    const bad = {
      eid: r.eid,
      check: "DB_MAINTENANCE_PENDING",
      action: "ca-certificate-identifier",
      forced_apply_date: null,
    };
    expect(() => buildRuleCtx(RuleCtxInput.parse(vulnInput([r], { updates: [bad as never] })))).toThrow();
  });
});

describe("SEARCH_SOFTWARE_UPDATE", () => {
  it("is low with an automated update scheduled and medium with none", () => {
    const r = search();
    const at = (d: string | null) =>
      run(
        vulnInput([r], {
          updates: [updateOf(r, { check: "SEARCH_SOFTWARE_UPDATE", automated_update_date: d as never })],
        }),
      ).findings.map((f) => f.severity.assigned);
    expect(at("2026-09-20T00:00:00Z")).toEqual(["low"]);
    expect(at(null)).toEqual(["medium"]);
  });
});

describe("PATCHES_MISSING", () => {
  const inst = () => packageRecord({ resource: "i-0patch0000000001" });
  const patches = (cves: Parameters<typeof facts>[0][], n = cves.length) => {
    const r = inst();
    return run(
      vulnInput([r], {
        updates: [updateOf(r, { check: "PATCHES_MISSING", patches: n, cves: cves.map((c) => facts(c)) })],
      }),
    ).findings;
  };

  it("is ranked by 5.2 through the patch's CVE ids, never below Plan, and never above this rule's band", () => {
    expect(patches([{}]).map((f) => f.severity.assigned)).toEqual(["medium"]);
    expect(patches([], 3).map((f) => f.severity.assigned)).toEqual(["medium"]);
    const wild = patches([{}, { exploited: "wild", strength: "kev", exposure: "internet", power: "admin_or_jewel" }]);
    expect(wild.map((f) => f.severity.assigned)).toEqual(["high"]);
    expect(wild[0]?.facts).toMatchObject({ patches: 2, cves: 2, kev: 1, band: "fix_now" });
  });

  it("raises nothing when Patch Manager reports none", () => {
    expect(patches([], 0)).toEqual([]);
  });
});

describe("V-049 coverage and contract", () => {
  it("no vulnerability result leaves every check UNOBSERVED", () => {
    const none = runEngine([V049], buildRuleCtx(RuleCtxInput.parse({ ...vulnInput([]), vulns: undefined })), "detect");
    expect(none.findings).toEqual([]);
    expect(none.skipped.map((s) => s.check).sort()).toEqual(Object.values(CODES).sort());
  });

  it("a denied data-services read is declared for the cache, database and search checks, not hidden behind SSM's", () => {
    const r = cache();
    const p = packageRecord({ resource: "i-0patch0000000002" });
    const out = run(
      vulnInput([r, p], {
        updates: [updateOf(p, { check: "PATCHES_MISSING", patches: 1, cves: [facts()] })],
        // the data services are three cells (RDS, MSK and MQ under data; the caches; OpenSearch).
        cells: cellsWith("DENIED", ["data", "cache", "search"]),
      }),
    );
    // SSM answered, so the patch finding stands; the data checks run on what was read and declare the gap.
    expect(out.findings.map((f) => f.facts.check)).toEqual([CODES.patches]);
    const gaps = out.unobserved.filter((u) => u.status === "FAILED").map((u) => u.check);
    expect(gaps.sort()).toEqual([CODES.cache, CODES.db, CODES.search].sort());
    expect(out.unobserved.some((u) => u.check === CODES.patches)).toBe(false);
    // A denied RDS read alone is the database check's gap, not the caches' or OpenSearch's.
    const rdsOnly = run(vulnInput([r, p], { updates: [], cells: cellsWith("DENIED", ["data"]) }));
    expect(rdsOnly.unobserved.filter((u) => u.status === "FAILED").map((u) => u.check)).toEqual([CODES.db]);
    void r;
  });

  it("a source with no cell at all is declared for the whole check", () => {
    const out = run(vulnInput([], { updates: [], cells: [] }));
    expect(out.skipped.length).toBeGreaterThan(0);
  });

  it("satisfies the rule contract, is registered, is new in this build and matches its catalog row", () => {
    expect(ruleContractViolations(V049)).toEqual([]);
    expect(RULES).toContain(V049);
    expect(RULES_INTRODUCED_HERE).toContain("V-049");
    expect(catalogMismatches(V049, catalogEntry(loadCatalog(), "V-049"))).toEqual([]);
  });

  it("every fixture file passes, and the files on disk are the scenarios' bytes", () => {
    for (const { path, fixture } of V049_FIXTURES) {
      const result = runFixture(V049, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
      const disk = readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");
      expect(JSON.parse(disk), path).toEqual(JSON.parse(JSON.stringify(fixture)));
    }
  });
});
