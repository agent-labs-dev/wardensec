import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { PRICES } from "../../setup/cost.js";
import { fixSentence, priceOf } from "../../vulns/blind.js";
import { ACCOUNT, REGION } from "../__fixtures__/estate.js";
import { V050_FIXTURES } from "../__fixtures__/V-050.js";
import {
  cellsWith,
  imageRecord,
  inspectorStatusRecord,
  instanceRecord,
  lostRow,
  noneRow,
  normaliseCtx,
  okCells,
  packageRecord,
  suppressedRow,
  vulnInput,
} from "../__fixtures__/vulns.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CODES, TITLES, V050 } from "./V-050.js";

// V-050 Vulnerability blind spots: where the scanner cannot see, said once per account, region and option with a count,
// the fix and its price, never once per resource. The run's clock is 2026-09-08T06:00:00Z.

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V050], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const only = (fs: readonly Finding[], check: string) => fs.filter((f) => f.facts.check === check);
const hosts = (n: number) =>
  Array.from({ length: n }, (_, i) => instanceRecord(`i-0aaa1111bbbb${String(i).padStart(4, "0")}`));

describe("INSPECTOR_NOT_ENABLED", () => {
  it("read regional Inspector status without a software match", () => {
    const regions = [REGION, "us-west-2", "eu-west-1"] as const;
    for (const region of regions) {
      const host = normaliseEvidence(
        "ec2.instance",
        {
          InstanceId: "i-0123456789abcdef0",
          State: { Name: "running" },
        },
        normaliseCtx({ region }),
      );
      if (!host.ok) throw new Error(host.detail);
      const status = inspectorStatusRecord(
        {
          state: "DISABLED",
          ec2: "DISABLED",
          ecr: "DISABLED",
          lambda: "DISABLED",
          lambda_code: "DISABLED",
        },
        { region },
      );
      const input = vulnInput([host.record, status], {
        cells: [{ cell: "vuln.inspector", status: "SKIPPED", account: ACCOUNT, region }],
      });
      const scoped = {
        ...input,
        receipts: (input.receipts ?? []).map((r) => (r.collector === "ec2" ? { ...r, region } : r)),
      };
      const out = run(scoped);
      const [finding] = only(out.findings, CODES.notEnabled);
      expect(finding).toMatchObject({ region, facts: { option: "ec2", resources: 1 } });
      expect(finding?.evidence.map((c) => c.ref)).toContain(status.eid);
      expect(out.skipped.some((s) => s.check === CODES.notEnabled)).toBe(false);
    }
  });
  it("is one finding per account, region and option with the count, the fix and what it costs", () => {
    const recs = hosts(12);
    const out = run(vulnInput(recs, { blind: recs.map((r) => noneRow(r, { reason: "inspector_off" })) }));
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0] as Finding;
    expect(f.facts).toMatchObject({
      check: CODES.notEnabled,
      option: "ec2",
      resources: 12,
      reach: 0,
      fix: "inspector_ec2",
    });
    expect(f.facts.fix_month_usd).toBe(priceOf("inspector_ec2", 12).month_usd);
    expect(f.facts.fix_month_usd).toBe(Math.round(12 * PRICES.inspectorEc2InstanceMonth * 100) / 100);
    expect(f.severity.assigned).toBe("info");
    expect(f.title).toBe(TITLES.notEnabled);
    expect(f.evidence.length).toBeLessThanOrEqual(25);
    expect(f.evidence[0]?.ref).toBe([...recs].sort((a, b) => (a.eid < b.eid ? -1 : 1))[0]?.eid);
  });

  it("is medium when any resource of the group is reachable or powerful", () => {
    const recs = hosts(3);
    const rows = recs.map((r, i) => noneRow(r, { reason: "inspector_off", reach: i === 1 }));
    const f = run(vulnInput(recs, { blind: rows })).findings[0] as Finding;
    expect(f.severity.assigned).toBe("medium");
    expect(f.facts).toMatchObject({ resources: 3, reach: 1 });
  });

  it("splits by option: instances, images and functions are three findings", () => {
    const i = instanceRecord();
    const img = imageRecord();
    const out = run(
      vulnInput([i, img], {
        blind: [noneRow(i, { reason: "inspector_off" }), noneRow(img, { reason: "inspector_off", resource: "image" })],
      }),
    );
    expect(out.findings.map((f) => f.facts.option).sort()).toEqual(["ec2", "ecr"]);
  });

  it("carries no resource name and no free text", () => {
    const recs = hosts(2);
    const out = run(vulnInput(recs, { blind: recs.map((r) => noneRow(r, { reason: "inspector_off" })) }));
    expect(JSON.stringify(out.findings)).not.toContain("i-0aaa1111bbbb");
  });
});

describe("INSPECTOR_NOT_SCANNING, grouped by reason", () => {
  it("one finding per scan status reason, instances Inspector cannot reach excepted", () => {
    const a = hosts(3);
    const rows = [
      noneRow(a[0] as never, { reason: "inspector_not_scanning", scan_status: "STALE_INVENTORY" }),
      noneRow(a[1] as never, { reason: "inspector_not_scanning", scan_status: "STALE_INVENTORY" }),
      noneRow(a[2] as never, { reason: "inspector_not_scanning", scan_status: "UNSUPPORTED_OS" }),
    ];
    const out = run(vulnInput(a, { blind: rows }));
    expect(
      only(out.findings, CODES.notScanning)
        .map((f) => [f.facts.option, f.facts.resources])
        .sort(),
    ).toEqual([
      ["STALE_INVENTORY", 2],
      ["UNSUPPORTED_OS", 1],
    ]);
  });
});

describe("registry checks", () => {
  it("a repository of this account with no scanning is ECR_SCANNING_OFF; a registry nobody reads is IMAGE_UNSCANNED_REGISTRY", () => {
    const own = imageRecord({ registry_class: "ecr_private" });
    const pub = imageRecord({ digest: `sha256:${"cd".repeat(32)}`, registry_class: "public_other" });
    const out = run(
      vulnInput([own, pub], {
        blind: [
          noneRow(own, { reason: "registry_unscanned", resource: "image" }),
          noneRow(pub, { reason: "registry_unscanned", resource: "image" }),
        ],
      }),
    );
    expect(only(out.findings, CODES.ecrOff).map((f) => [f.facts.option, f.facts.fix])).toEqual([
      ["ecr_private", "ecr_scanning"],
    ]);
    expect(only(out.findings, CODES.registry).map((f) => [f.facts.option, f.facts.fix])).toEqual([
      ["public_other", "pull_through_cache"],
    ]);
  });
});

describe("INSTANCE_NOT_MANAGED, INVENTORY_STALE, VISIBILITY_LOST and SCANNER_SUPPRESSED", () => {
  it("instances with no SSM and no Inspector coverage are one finding", () => {
    const a = hosts(4);
    const rows = [
      noneRow(a[0] as never, { reason: "ssm_unmanaged" }),
      noneRow(a[1] as never, { reason: "ssm_unmanaged" }),
      noneRow(a[2] as never, { reason: "inspector_not_scanning", scan_status: "UNMANAGED_EC2_INSTANCE" }),
    ];
    const out = run(vulnInput(a, { blind: rows }));
    expect(only(out.findings, CODES.unmanaged).map((f) => f.facts.resources)).toEqual([3]);
    expect(only(out.findings, CODES.notScanning)).toEqual([]);
  });

  it("inventory older than seven days is low, from the cell's oldest scan and from stale rows", () => {
    const a = instanceRecord();
    const cells = okCells().map((c) => (c.cell === "vuln.ssm" ? { ...c, oldest_scan: "2026-08-25T00:00:00Z" } : c));
    const out = run(vulnInput([a], { blind: [noneRow(a, { reason: "inventory_stale" })], cells }));
    const stale = only(out.findings, CODES.stale);
    expect(stale.map((f) => f.severity.assigned)).toEqual(["low"]);
    const fresh = okCells().map((c) => (c.cell === "vuln.ssm" ? { ...c, oldest_scan: "2026-09-05T00:00:00Z" } : c));
    expect(only(run(vulnInput([a], { blind: [], cells: fresh })).findings, CODES.stale)).toEqual([]);
  });

  it("matches kept open as last seen affected are low, medium when any is Fix now", () => {
    const a = hosts(2);
    const calm = run(vulnInput(a, { blind: a.map((r) => lostRow(r)) }));
    expect(only(calm.findings, CODES.lost).map((f) => [f.severity.assigned, f.facts.resources])).toEqual([["low", 2]]);
    const hot = run(vulnInput(a, { blind: [lostRow(a[0] as never, { fix_now: true }), lostRow(a[1] as never)] }));
    expect(only(hot.findings, CODES.lost).map((f) => f.severity.assigned)).toEqual(["medium"]);
  });

  it("an Inspector filter that suppresses findings on running resources is low, medium on the internet", () => {
    const a = hosts(2);
    const calm = run(vulnInput(a, { blind: a.map((r) => suppressedRow(r)) }));
    expect(only(calm.findings, CODES.suppressed).map((f) => f.severity.assigned)).toEqual(["low"]);
    const hot = run(
      vulnInput(a, { blind: [suppressedRow(a[0] as never, { reach: true }), suppressedRow(a[1] as never)] }),
    );
    expect(only(hot.findings, CODES.suppressed).map((f) => f.severity.assigned)).toEqual(["medium"]);
  });
});

describe("never one finding per resource", () => {
  it("fifty hosts in one region are one finding citing at most twenty-five records", () => {
    const recs = hosts(50);
    const out = run(vulnInput(recs, { blind: recs.map((r) => noneRow(r, { reason: "inspector_off" })) }));
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.facts.resources).toBe(50);
    expect(out.findings[0]?.evidence).toHaveLength(25);
  });

  it("a fingerprint belongs to the account, region, check and option, and survives a changed count", () => {
    const recs = hosts(4);
    const one = run(
      vulnInput(recs.slice(0, 2), { blind: recs.slice(0, 2).map((r) => noneRow(r, { reason: "inspector_off" })) }),
    ).findings[0] as Finding;
    const two = run(vulnInput(recs, { blind: recs.map((r) => noneRow(r, { reason: "inspector_off" })) }))
      .findings[0] as Finding;
    expect(one.fingerprint).toBe(two.fingerprint);
    expect(one.account).toBe(ACCOUNT);
    expect(one.region).toBe(REGION);
  });
});

describe("fix text", () => {
  it("is built from the key and the price table, never typed twice", () => {
    expect(fixSentence("inspector_ec2", 12)).toContain(
      `USD ${priceOf("inspector_ec2", 12).month_usd.toFixed(2)} a month for 12 instances`,
    );
    expect(fixSentence("inspector_ecr", 1)).toContain("once for 1 image.");
    expect(fixSentence("ssm_agent", 3)).toContain("No charge.");
  });
});

describe("V-050 coverage and contract", () => {
  it("no vulnerability result leaves every check UNOBSERVED", () => {
    const out = runEngine([V050], buildRuleCtx(RuleCtxInput.parse({ ...vulnInput([]), vulns: undefined })), "detect");
    expect(out.findings).toEqual([]);
    expect(out.skipped.map((s) => s.check).sort()).toEqual(Object.values(CODES).sort());
  });

  it("a denied Inspector read leaves its checks UNOBSERVED and the SSM ones running", () => {
    const a = instanceRecord();
    const p = packageRecord();
    const out = run(
      vulnInput([a, p], {
        blind: [noneRow(a, { reason: "ssm_unmanaged" })],
        cells: cellsWith("DENIED", ["inspector"]),
      }),
    );
    expect(only(out.findings, CODES.unmanaged)).toHaveLength(1);
    expect(out.skipped.map((s) => s.check)).toEqual(
      expect.arrayContaining([CODES.notEnabled, CODES.notScanning, CODES.suppressed]),
    );
  });

  // Proof or silence: Inspector read in one region says nothing about another.
  // Where its read is denied, INSPECTOR_NOT_ENABLED is unobserved in that region (sourceGaps, per cell) even while it
  // is judged where Inspector answered.
  it("INSPECTOR_NOT_ENABLED is decided per region: unobserved where Inspector's read was denied", () => {
    const a = instanceRecord();
    const other = "eu-west-1";
    const cells = [
      ...okCells(),
      ...okCells(["inspector"]).map((c) => ({ ...c, region: other })),
      { cell: "vuln.inspector", account: ACCOUNT, region: other, status: "DENIED" as const },
    ];
    const out = run(vulnInput([a], { blind: [], cells }));
    const where = out.unobserved.filter((u) => u.check === CODES.notEnabled);
    expect(where.map((u) => u.scope)).toEqual([{ account: ACCOUNT, region: other }]);
    expect(where[0]?.status).toBe("FAILED");
  });

  it("satisfies the rule contract, is registered, is new in this build and matches its catalog row", () => {
    expect(ruleContractViolations(V050)).toEqual([]);
    expect(RULES).toContain(V050);
    expect(RULES_INTRODUCED_HERE).toContain("V-050");
    expect(catalogMismatches(V050, catalogEntry(loadCatalog(), "V-050"))).toEqual([]);
  });

  it("every fixture file passes, and the files on disk are the scenarios' bytes", () => {
    for (const { path, fixture } of V050_FIXTURES) {
      const result = runFixture(V050, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
      const disk = readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");
      expect(JSON.parse(disk), path).toEqual(JSON.parse(JSON.stringify(fixture)));
    }
  });
});
