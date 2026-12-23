import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { rank } from "../../vulns/rank.js";
import { factsOfView, inventoryScopes } from "../../vulns/view.js";
import { ACCOUNT, REGION } from "../__fixtures__/estate.js";
import { V046_FIXTURES } from "../__fixtures__/V-046.js";
import {
  cellsWith,
  codeItemOf,
  facts,
  imageRecord,
  inspectorFindingRecord,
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
import { CODES, TITLES, V046 } from "./V-046.js";

// V-046 Known vulnerability in running software. Severity is the decision table of 5.2 through src/vulns/rank.ts,
// pinned: the rule neither adds nor removes a band.

function run(input: ReturnType<typeof vulnInput>, now?: string) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(now === undefined ? input : { ...input, clock: { now } }));
  const out = runEngine([V046], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const by = (fs: readonly Finding[], check: string) => fs.filter((f) => f.facts.check === check);

describe("V-046 checks", () => {
  it("PACKAGE_VULNERABLE: a package match on a running host, low until something makes it matter", () => {
    const rec = packageRecord();
    const out = run(vulnInput([rec], { items: [itemOf(rec)] }));
    const f = out.findings[0] as Finding;
    expect(out.findings).toHaveLength(1);
    expect(f.facts).toMatchObject({
      check: CODES.package,
      advisory: "CVE-2026-1001",
      confidence: "confirmed",
      basis: "distro_advisory",
      band: "long_tail",
      row: "L_rest",
      running: "running",
      fix_available: true,
      package_ecosystem: "deb",
      package_source: "ssm",
    });
    expect(f.title).toBe(TITLES.package);
    expect(f.severity).toMatchObject({ floor: "low", ceiling: "low", assigned: "low" });
    expect(f.evidence[0]?.ref).toBe(rec.eid);
    expect(f.account).toBe(ACCOUNT);
    expect(f.region).toBe(REGION);
  });

  it("cites the match record, the receipt and the graph edges", () => {
    const rec = packageRecord();
    const lb = platformRecord();
    const out = run(
      vulnInput([rec, lb], {
        items: [itemOf(rec, { facts: { exposure: "internet", exploited: "wild", strength: "kev", path: [lb.eid] } })],
      }),
    );
    const f = out.findings[0] as Finding;
    expect(f.facts.feed_sha256).toBe("c".repeat(64));
    expect(f.facts.feed_index).toBe(7);
    expect(typeof f.facts.receipt_h).toBe("string");
    expect(f.evidence.map((c) => c.ref)).toEqual([rec.eid, lb.eid]);
  });

  it("a KEV-listed image behind an internet-facing load balancer is High here and Critical on V-047", () => {
    const rec = packageRecord();
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            match: { target: "image", digest: "sha256:ab" },
            facts: { exploited: "wild", strength: "kev", exposure: "internet", power: "admin_or_jewel" },
          }),
        ],
      }),
    );
    const f = out.findings[0] as Finding;
    // The table says Fix now and critical; V-046's band stops at high.
    expect(f.facts.band).toBe("fix_now");
    expect(f.severity.assigned).toBe("high");
  });

  it("requires the source that actually produced the vulnerable platform or declared image", () => {
    for (const [api, source] of [
      ["eks:DescribeCluster", "eks"],
      ["lambda:ListFunctions", "lambda"],
      ["inspector2:ListCoverage", "lambda"],
      ["elasticbeanstalk:DescribeEnvironments", "beanstalk"],
      ["rds:DescribeDBInstances", "data"],
      ["elasticache:DescribeReplicationGroups", "cache"],
      ["opensearch:DescribeDomains", "search"],
    ] as const) {
      const rec = platformRecord({ identity_class: "aws_engine" });
      const input = vulnInput([{ ...rec, source: { ...rec.source, api } }], {
        items: [
          itemOf(rec, {
            match: { target: "engine", basis: "aws_engine_advisory", reported_by: "aws", source: "platform" },
          }),
        ],
      });
      const f = run(input).findings[0] as Finding;
      expect(inventoryScopes(f, cellsWith("DENIED", [source])), api).toBeNull();
      expect(inventoryScopes(f, okCells()), api).toEqual([`vuln.${source}|${ACCOUNT}|${REGION}`]);
    }
    const image = imageRecord();
    const f = run(
      vulnInput([image], {
        items: [
          itemOf(image, {
            match: {
              target: "image",
              basis: "declared_image",
              confidence: "likely",
              reported_by: "tag",
              source: "declared",
            },
          }),
        ],
      }),
    ).findings[0] as Finding;
    expect(inventoryScopes(f, cellsWith("PARTIAL", ["images"]))).toBeNull();
    expect(inventoryScopes(f, cellsWith("PARTIAL", ["lambda"]))).toEqual([`vuln.images|${ACCOUNT}|${REGION}`]);
  });

  it("PLATFORM_VULNERABLE: a version match on a kernel, engine or cluster component", () => {
    const rec = platformRecord();
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, { match: { target: "k8s", basis: "k8s_advisory", reported_by: "aws", source: "platform" } }),
        ],
      }),
    );
    expect(by(out.findings, CODES.platform)).toHaveLength(1);
    expect(out.findings[0]?.title).toBe(TITLES.platform);
    expect(out.findings[0]?.facts).toMatchObject({ platform_reported_by: "aws", platform_class: "k8s" });
  });

  it("IMAGE_DECLARED_VULNERABLE: a likely match from a tag sits one band below the table", () => {
    const rec = imageRecord();
    const plain = { exploited: "public", strength: "public", impact: "takeover", exposure: "internet" } as const;
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            match: {
              target: "image",
              basis: "declared_image",
              confidence: "likely",
              reported_by: "tag",
              source: "declared",
            },
            facts: plain,
          }),
        ],
      }),
    );
    const f = out.findings[0] as Finding;
    expect(f.facts.check).toBe(CODES.image);
    expect(f.facts).toMatchObject({
      confidence: "likely",
      table_band: "this_week",
      band: "plan",
      image_registry_class: "public_other",
    });
    expect(f.severity.assigned).toBe("medium");
  });

  it("CODE_WEAKNESS: an Inspector code finding, ranked with the impact its CWE gives", () => {
    const rec = inspectorFindingRecord();
    const out = run(vulnInput([rec], { code: [codeItemOf(rec, { exposure: "internet" })] }));
    const f = out.findings[0] as Finding;
    expect(f.facts).toMatchObject({ check: CODES.code, impact: "takeover", exposure: "internet", band: "plan" });
    expect(f.severity.assigned).toBe("medium");
    expect(f.title).toBe(TITLES.code);
  });

  it("MALICIOUS_NAME_MATCH: a name-only match is This week with words for a person, never Fix now", () => {
    const rec = packageRecord({ ecosystem: "npm", distro: undefined, name: "left-pad-internal" });
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            match: {
              basis: "malicious_name_only",
              confidence: "name_only",
              advisory: "MAL-2026-77",
              identity: "purl:pkg:npm/left-pad-internal",
              reported_by: "scanner",
              source: "sbom",
            },
            facts: { malicious: "name_only", exposure: "internet", power: "admin_or_jewel" },
            group: "MAL-2026-77",
          }),
        ],
      }),
    );
    const f = by(out.findings, CODES.name)[0] as Finding;
    expect(f).toBeDefined();
    expect(f.severity.assigned).toBe("high");
    expect(f.facts).toMatchObject({ band: "this_week", confidence: "name_only" });
    expect(by(out.findings, CODES.package)).toHaveLength(0);
  });

  it("NEW_TODAY: one finding per advisory group first seen within 24 hours, at the highest band among its matches", () => {
    const a = packageRecord({ resource: "i-aaa" });
    const b = packageRecord({ resource: "i-bbb" });
    const fresh = "2026-09-08T01:00:00Z";
    const out = run(
      vulnInput([a, b], {
        items: [
          itemOf(a, { first_in_feed: fresh, facts: { exploited: "wild", strength: "kev", exposure: "internet" } }),
          itemOf(b, { first_in_feed: fresh }),
          itemOf(a, {
            match: { advisory: "CVE-2026-2002" },
            group: "CVE-2026-2002",
            first_in_feed: "2026-09-01T00:00:00Z",
          }),
        ],
      }),
    );
    const today = by(out.findings, CODES.today);
    expect(today).toHaveLength(1);
    expect(today[0]?.facts).toMatchObject({ group: "CVE-2026-1001", matches: 2, resources: 2, band: "fix_now" });
    expect(today[0]?.severity.assigned).toBe("high");
    // The older group raises no NEW_TODAY finding; its package finding stays.
    expect(by(out.findings, CODES.package).length).toBeGreaterThanOrEqual(2);
  });
});

describe("V-046 what it will not say", () => {
  it("raises nothing for a held match, a could-not-tell, a not-affected or a will-not-fix", () => {
    const rec = packageRecord();
    const items = [
      itemOf(rec, { held: true }),
      itemOf(rec, { match: { advisory: "CVE-2026-3", status: "could_not_tell", reason: "version_not_understood" } }),
      itemOf(rec, { match: { advisory: "CVE-2026-4", status: "not_affected" } }),
      itemOf(rec, { match: { advisory: "CVE-2026-5", status: "will_not_fix" } }),
    ];
    expect(run(vulnInput([rec], { items })).findings).toEqual([]);
  });

  it("a match whose record is not in the snapshot raises nothing: proof or silence", () => {
    const rec = packageRecord();
    const other = packageRecord({ resource: "i-zzz" });
    expect(run(vulnInput([other], { items: [itemOf(rec)] })).findings).toEqual([]);
  });

  it("a stopped resource is Plan at most, a registry-only one info", () => {
    const rec = packageRecord();
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            facts: { running: "registry_only", exposure: "not_running", exploited: "wild", strength: "kev" },
          }),
        ],
      }),
    );
    expect(out.findings[0]?.facts).toMatchObject({ band: "plan", running: "registry_only" });
    expect(out.findings[0]?.severity.assigned).toBe("medium");
  });

  it("a malicious package with artifact evidence that is only in a registry is a V-046 finding at Plan", () => {
    const rec = packageRecord({ ecosystem: "npm", distro: undefined, name: "evil" });
    const out = run(
      vulnInput([rec], {
        items: [
          itemOf(rec, {
            match: { basis: "malicious_artefact_hash", advisory: "MAL-2026-9", reported_by: "scanner", source: "sbom" },
            facts: { malicious: "artefact", running: "registry_only", exposure: "not_running" },
          }),
        ],
      }),
    );
    expect(by(out.findings, CODES.package)[0]?.severity.assigned).toBe("medium");
  });

  it("carries no estate or feed text: an identity full of control characters never reaches a finding", () => {
    const rec = packageRecord();
    const hostile = 'purl:pkg:deb/ubuntu/%s{{.x}}‮"label=\n';
    const out = run(vulnInput([rec], { items: [itemOf(rec, { match: { identity: hostile } })] }));
    const text = JSON.stringify(out.findings);
    expect(text).not.toContain("{{");
    expect(text).not.toContain("label=");
    expect(text).not.toContain("purl:");
  });

  it("uses the table of 5.2 and nothing else", () => {
    const rec = packageRecord();
    const f = facts({ exploited: "public", strength: "public", impact: "takeover", exposure: "internet" });
    const want = rank(factsOfView(f), { confidence: "confirmed", basis: "distro_advisory" });
    const out = run(vulnInput([rec], { items: [itemOf(rec, { facts: f })] }));
    expect(out.findings[0]?.facts.row).toBe(want.row);
    expect(out.findings[0]?.facts.band).toBe(want.band);
  });
});

describe("V-046 coverage", () => {
  it("one denied source never hides behind another that answered: yesterday's finding is held, not resolved", () => {
    // Inspector DENIED in one region while SSM inventory answers there: the need is OK at that scope, and the match
    // that raised yesterday's finding is not in this run.
    const rec = packageRecord();
    const out = run(vulnInput([rec], { items: [], cells: cellsWith("DENIED", ["inspector"]) }));
    expect(out.findings).toEqual([]);
    for (const check of [CODES.package, CODES.name, CODES.code, CODES.today]) {
      expect(
        out.unobserved.some(
          (u) =>
            u.rule_id === "V-046" &&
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
    expect(clean.unobserved.filter((u) => u.rule_id === "V-046")).toEqual([]);
    const off = run(vulnInput([rec], { items: [], cells: cellsWith("SKIPPED", ["sbom"]) }));
    expect(off.unobserved.filter((u) => u.rule_id === "V-046")).toEqual([]);
  });

  it("a run with no vulnerability result leaves every check UNOBSERVED, never clean", () => {
    const ctx = buildRuleCtx(RuleCtxInput.parse({ ...vulnInput([]), vulns: undefined }));
    const out = runEngine([V046], ctx, "detect");
    expect(out.findings).toEqual([]);
    expect(out.skipped.map((s) => s.check).sort()).toEqual(Object.values(CODES).sort());
  });

  it("a denied package source leaves the package checks UNOBSERVED at that scope", () => {
    const rec = packageRecord();
    const input = vulnInput([rec], {
      items: [itemOf(rec)],
      cells: cellsWith("DENIED", ["inspector", "ecr", "ssm", "sbom", "lambda"]),
    });
    const out = run(input);
    expect(out.findings).toEqual([]);
    expect(out.skipped.map((s) => s.check)).toContain(CODES.package);
    expect(
      out.unobserved.some((u) => u.rule_id === "V-046" && u.check === CODES.package && u.status === "FAILED"),
    ).toBe(true);
    // Platform sources were read: that check still runs.
    expect(out.skipped.map((s) => s.check)).not.toContain(CODES.platform);
  });
});

describe("V-046 fingerprints", () => {
  it("are stable across runs and differ per advisory and per record", () => {
    const rec = packageRecord();
    const one = run(
      vulnInput([rec], {
        items: [itemOf(rec), itemOf(rec, { match: { advisory: "CVE-2026-2" }, group: "CVE-2026-2" })],
      }),
    );
    const again = run(
      vulnInput([rec], {
        items: [itemOf(rec), itemOf(rec, { match: { advisory: "CVE-2026-2" }, group: "CVE-2026-2" })],
      }),
      "2026-09-09T06:00:00Z",
    );
    const ids = one.findings.map((f) => f.fingerprint).sort();
    expect(new Set(ids).size).toBe(ids.length);
    expect(again.findings.map((f) => f.fingerprint).sort()).toEqual(ids);
  });
});

describe("V-046 contract", () => {
  it("satisfies the rule contract, is registered, is new in this build and matches its catalog row", () => {
    expect(ruleContractViolations(V046)).toEqual([]);
    expect(RULES).toContain(V046);
    expect(RULES_INTRODUCED_HERE).toContain("V-046");
    expect(catalogMismatches(V046, catalogEntry(loadCatalog(), "V-046"))).toEqual([]);
  });

  it("every fixture file passes, and the files on disk are the scenarios' bytes", () => {
    for (const { path, fixture } of V046_FIXTURES) {
      const result = runFixture(V046, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
      const disk = readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");
      expect(JSON.parse(disk), path).toEqual(JSON.parse(JSON.stringify(fixture)));
    }
  });
});
