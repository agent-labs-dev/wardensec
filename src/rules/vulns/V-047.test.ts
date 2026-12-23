import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { triggerOfForTest } from "../../intel/cases.js";
import { signalKindOf } from "../../intel/status.js";
import type { Finding } from "../../model/index.js";
import { classAcceptable } from "../../policy/bind.js";
import { event, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import { V047_FIXTURES } from "../__fixtures__/V-047.js";
import {
  cellsWith,
  facts,
  guardDutyRecord,
  imageRecord,
  itemOf,
  okCells,
  packageRecord,
  platformRecord,
  vulnInput,
} from "../__fixtures__/vulns.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { V046 } from "./V-046.js";
import { CODES, NO_CLASS_ACCEPTANCE, TITLES, V047 } from "./V-047.js";

// V-047 Exploited or exploitable vulnerability with a path to harm.

function run(input: ReturnType<typeof vulnInput>) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const out = runEngine([V047], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const only = (fs: readonly Finding[], check: string) => fs.filter((f) => f.facts.check === check);

const WILD = { exploited: "wild", strength: "kev" } as const;

describe("V-047 checks", () => {
  it("EXPLOITED_EXPOSED: wild, running and open to the internet is high; critical with admin or jewel reach", () => {
    const a = packageRecord({ resource: "i-aaa" });
    const b = packageRecord({ resource: "i-bbb" });
    const out = run(
      vulnInput([a, b], {
        items: [
          itemOf(a, { facts: { ...WILD, exposure: "internet" } }),
          itemOf(b, { facts: { ...WILD, exposure: "internet", power: "admin_or_jewel" } }),
        ],
      }),
    );
    const fs = only(out.findings, CODES.exposed);
    expect(fs.map((f) => f.severity.assigned).sort()).toEqual(["critical", "high"]);
    expect(fs[0]?.title).toBe(TITLES.exposed);
    expect(out.findings.every((f) => f.severity.floor === f.severity.ceiling)).toBe(true);
  });

  it("an exposure that could not be told counts as internet for a wild flaw, and says so", () => {
    const rec = packageRecord();
    const out = run(
      vulnInput([rec], {
        items: [itemOf(rec, { facts: { ...WILD, exposure: "unknown", exposure_reason: "graph_incomplete" } })],
      }),
    );
    const f = only(out.findings, CODES.exposed)[0];
    expect(f?.facts).toMatchObject({ exposure: "unknown", exposure_unknown: true });
    expect(f?.severity.assigned).toBe("high");
  });

  it("EXPLOITED_POWERFUL: wild, running and an identity that reaches an administrator is critical", () => {
    const rec = packageRecord();
    const out = run(
      vulnInput([rec], { items: [itemOf(rec, { facts: { ...WILD, exposure: "inside", power: "admin_or_jewel" } })] }),
    );
    expect(only(out.findings, CODES.powerful).map((f) => f.severity.assigned)).toEqual(["critical"]);
    expect(only(out.findings, CODES.exposed)).toHaveLength(0);
  });

  it("TAKEOVER_EXPOSED_POWERFUL needs all of public, takeover, internet and admin", () => {
    const rec = packageRecord();
    const full = {
      exploited: "public",
      strength: "public",
      impact: "takeover",
      exposure: "internet",
      power: "admin_or_jewel",
    } as const;
    expect(
      only(run(vulnInput([rec], { items: [itemOf(rec, { facts: full })] })).findings, CODES.takeover),
    ).toHaveLength(1);
    for (const drop of [
      { exposure: "inside" },
      { power: "data" },
      { impact: "partial" },
      { exploited: "none" },
    ] as const) {
      const out = run(vulnInput([rec], { items: [itemOf(rec, { facts: { ...full, ...drop } })] }));
      expect(only(out.findings, CODES.takeover), JSON.stringify(drop)).toHaveLength(0);
    }
  });

  it("EXPLOITATION_HERE cites the post-exploitation evidence and is high, critical with admin reach", () => {
    const rec = packageRecord();
    const gd = guardDutyRecord();
    const out = run(
      vulnInput([rec, gd], {
        items: [itemOf(rec, { facts: { exploited: "here", strength: "here", here: [gd.eid] } })],
      }),
    );
    const f = only(out.findings, CODES.here)[0] as Finding;
    expect(f.severity.assigned).toBe("high");
    expect(f.evidence.map((c) => c.ref)).toEqual([rec.eid, gd.eid]);
    const admin = run(
      vulnInput([rec, gd], {
        items: [
          itemOf(rec, { facts: { exploited: "here", strength: "here", here: [gd.eid], power: "admin_or_jewel" } }),
        ],
      }),
    );
    expect(only(admin.findings, CODES.here)[0]?.severity.assigned).toBe("critical");
  });

  it("EXPLOITATION_HERE with no evidence record to cite is silent: proof or silence", () => {
    const rec = packageRecord();
    const gone = guardDutyRecord();
    const out = run(
      vulnInput([rec], { items: [itemOf(rec, { facts: { exploited: "here", strength: "here", here: [gone.eid] } })] }),
    );
    expect(out.findings).toEqual([]);
  });

  it("MALICIOUS_PACKAGE fires only on artifact evidence on a running resource, and is critical", () => {
    const rec = packageRecord({ ecosystem: "npm", distro: undefined, name: "evil" });
    const artefact = {
      match: { basis: "malicious_artefact_hash", advisory: "MAL-2026-9", reported_by: "scanner", source: "sbom" },
      facts: { malicious: "artefact" },
    } as const;
    const out = run(vulnInput([rec], { items: [itemOf(rec, artefact)] }));
    const f = only(out.findings, CODES.malicious)[0] as Finding;
    expect(f.severity.assigned).toBe("critical");
    expect(f.facts).toMatchObject({ corroborated: false, case_seed: false });
    // A name-only match is V-046's, never this rule's.
    const nameOnly = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            match: { basis: "malicious_name_only", confidence: "name_only", advisory: "MAL-2026-9" },
            facts: { malicious: "name_only" },
          }),
        ],
      }),
    );
    expect(nameOnly.findings).toEqual([]);
    // A registry-only image is V-046 at Plan, not this rule.
    const registry = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            ...artefact,
            facts: { malicious: "artefact", running: "registry_only", exposure: "not_running" },
          }),
        ],
      }),
    );
    expect(registry.findings).toEqual([]);
  });

  it("MALICIOUS_PACKAGE is a case seed only with an estate-side source, and a held head never is", () => {
    const rec = packageRecord({ ecosystem: "npm", distro: undefined, name: "evil" });
    const base = {
      match: { basis: "malicious_artefact_hash", advisory: "MAL-2026-9", reported_by: "scanner", source: "sbom" },
      facts: { malicious: "artefact" },
    } as const;
    const seeded = run(vulnInput([rec], { items: [itemOf(rec, { ...base, corroborated: true })] }));
    expect(only(seeded.findings, CODES.malicious)[0]?.facts).toMatchObject({ corroborated: true, case_seed: true });
    const held = run(vulnInput([rec], { items: [itemOf(rec, { ...base, corroborated: true, held: true })] }));
    expect(held.findings).toEqual([]);
  });

  it("held, undecided and not-affected matches raise nothing", () => {
    const rec = packageRecord();
    const items = [
      itemOf(rec, { held: true, facts: { ...WILD, exposure: "internet" } }),
      itemOf(rec, {
        match: { advisory: "CVE-2026-3", status: "could_not_tell", reason: "version_too_coarse" },
        facts: { ...WILD, exposure: "internet" },
      }),
    ];
    expect(run(vulnInput([rec], { items })).findings).toEqual([]);
  });

  it("an unconfirmed upstream-only match that confidence lowers below high raises nothing here", () => {
    const rec = platformRecord();
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            match: { basis: "kernel_upstream_only", confidence: "unconfirmed", target: "kernel" },
            facts: { ...WILD, exposure: "inside" },
          }),
        ],
      }),
    );
    expect(out.findings).toEqual([]);
  });

  it("a match that is not running is never one of these", () => {
    const rec = imageRecord();
    const out = run(
      vulnInput([rec], {
        items: [itemOf(rec, { facts: { ...WILD, running: "registry_only", exposure: "not_running" } })],
      }),
    );
    expect(out.findings).toEqual([]);
  });
});

describe("V-047 and what it may cause", () => {
  it("feed facts alone never make a case Under attack and seed no case; only a corroborated malicious package does", () => {
    const rec = packageRecord();
    const feedOnly = run(
      vulnInput([rec], { items: [itemOf(rec, { facts: { ...WILD, exposure: "internet", power: "admin_or_jewel" } })] }),
    ).findings[0] as Finding;
    expect(signalKindOf(feedOnly)).toBeUndefined();
    expect(triggerOfForTest(feedOnly)).toBeUndefined();
    const evil = packageRecord({ ecosystem: "npm", distro: undefined, name: "evil" });
    const art = {
      match: { basis: "malicious_artefact_hash", advisory: "MAL-2026-9", reported_by: "scanner", source: "sbom" },
      facts: { malicious: "artefact" },
    } as const;
    const lone = run(vulnInput([evil], { items: [itemOf(evil, art)] })).findings[0] as Finding;
    const corr = run(vulnInput([evil], { items: [itemOf(evil, { ...art, corroborated: true })] }))
      .findings[0] as Finding;
    expect(triggerOfForTest(lone)).toBeUndefined();
    expect(triggerOfForTest(corr)).toBe("new_finding");
    expect(signalKindOf(corr)).toBeUndefined();
  });

  it("V-046 findings seed no case either", () => {
    const rec = packageRecord();
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(vulnInput([rec], { items: [itemOf(rec, { facts: { ...WILD, exposure: "internet" } })] })),
    );
    const f = runEngine([V046], ctx, "detect").findings[0] as Finding;
    expect(f.severity.assigned).toBe("high");
    expect(triggerOfForTest(f)).toBeUndefined();
  });

  it("is never order-eligible: no order clause exists, and no class may accept any check", () => {
    for (const id of ["V-046", "V-047"])
      expect(existsSync(new URL(`../clauses/${id}.ts`, import.meta.url))).toBe(false);
    for (const check of NO_CLASS_ACCEPTANCE) {
      expect(classAcceptable({ rule_id: "V-047", facts: { check } })).toBe(false);
    }
    expect(NO_CLASS_ACCEPTANCE).toEqual(Object.values(CODES));
  });

  it("is not a never-quiet code: its exceptions are the kernel's floor row", async () => {
    const { readFileSync } = await import("node:fs");
    const text = readFileSync(new URL("../../authority/kernel/data/never-quiet.json", import.meta.url), "utf8");
    expect(text).not.toContain("V-047");
  });
});

describe("V-047 coverage", () => {
  it("one denied source never hides behind another that answered: yesterday's finding is held, not resolved", () => {
    // Inspector DENIED in one region while SSM inventory answers there: the need is OK at that scope, and the match
    // that raised yesterday's finding is not in this run.
    const rec = packageRecord();
    const out = run(vulnInput([rec], { items: [], cells: cellsWith("DENIED", ["inspector"]) }));
    expect(out.findings).toEqual([]);
    for (const check of [CODES.exposed, CODES.malicious, CODES.here]) {
      expect(
        out.unobserved.some(
          (u) =>
            u.rule_id === "V-047" &&
            u.check === check &&
            u.status === "FAILED" &&
            u.reason === "AccessDenied" &&
            u.scope !== undefined &&
            "region" in u.scope,
        ),
        check,
      ).toBe(true);
    }
    // Every source read in full, or one never turned on: no gap of the rule's own.
    const clean = run(vulnInput([rec], { items: [], cells: okCells() }));
    expect(clean.unobserved.filter((u) => u.rule_id === "V-047")).toEqual([]);
    const off = run(vulnInput([rec], { items: [], cells: cellsWith("SKIPPED", ["sbom"]) }));
    expect(off.unobserved.filter((u) => u.rule_id === "V-047")).toEqual([]);
  });

  it("with no vulnerability result, or a denied scanner, every check is UNOBSERVED", () => {
    const none = buildRuleCtx(RuleCtxInput.parse({ ...vulnInput([]), vulns: undefined }));
    const out = runEngine([V047], none, "detect");
    expect(out.findings).toEqual([]);
    expect(out.skipped).toHaveLength(Object.values(CODES).length);
    const rec = packageRecord();
    const denied = run(
      vulnInput([rec], {
        items: [itemOf(rec, { facts: { ...WILD, exposure: "internet" } })],
        cells: cellsWith("DENIED", ["inspector", "ecr", "ssm", "sbom", "lambda"]),
      }),
    );
    expect(denied.findings).toEqual([]);
    expect(denied.skipped.map((s) => s.check)).toContain(CODES.exposed);
  });

  it("GuardDuty unread leaves EXPLOITATION_HERE UNOBSERVED while the feed-fact checks still run", () => {
    const rec = packageRecord();
    const input = vulnInput(
      [rec],
      { items: [itemOf(rec, { facts: { ...WILD, exposure: "internet" } })] },
      {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "guardduty"),
          receipt("guardduty", { status: "FAILED", reason: "AccessDenied" }),
        ],
      },
    );
    const out = run(input);
    expect(only(out.findings, CODES.exposed)).toHaveLength(1);
    expect(out.skipped.map((s) => s.check)).toContain(CODES.here);
    expect(out.skipped.map((s) => s.check)).not.toContain(CODES.exposed);
  });
});

// Keeps the unused import honest where the event builder is not needed.
void event;
void facts;

describe("V-047 contract", () => {
  it("satisfies the rule contract, is registered, is new in this build and matches its catalog row", () => {
    expect(ruleContractViolations(V047)).toEqual([]);
    expect(RULES).toContain(V047);
    expect(RULES_INTRODUCED_HERE).toContain("V-047");
    expect(catalogMismatches(V047, catalogEntry(loadCatalog(), "V-047"))).toEqual([]);
  });

  it("every fixture file passes, and the files on disk are the scenarios' bytes", () => {
    for (const { path, fixture } of V047_FIXTURES) {
      const result = runFixture(V047, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
      const disk = readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");
      expect(JSON.parse(disk), path).toEqual(JSON.parse(JSON.stringify(fixture)));
    }
  });
});
