import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { advisory, affect, chainItem, deb, lang, packageRecord, vulnInput } from "../__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES, V046 } from "./V-046.js";

// V-046 through the whole chain: raw package rows through the real inventory builders and the real normaliser, the real
// matcher and the real facts, then the rule (the join asks for). Nothing here is hand-set but the advisory feed and the
// estate's graph answers.

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const usn = advisory({
  id: "USN-6900-1",
  aliases: [{ id: "CVE-2026-1000", edge: "distro_feed" }],
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { kev: { added: "2026-08-30", ransomware: false }, refs: [] },
  first_in_feed: "2026-09-08T02:00:00Z",
  affects: [
    affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V046], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-046 joins", () => {
  it("a KEV advisory on a host behind a load balancer: the record's own enums, the match's citation, High", () => {
    const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: deb("openssl", "3.0.13-0ubuntu3.1"),
      identity: U,
      advisory: usn,
      input: { graph: { complete: true, internet: ["load_balancer"] } },
    });
    expect(item).toBeDefined();
    const out = run(vulnInput([record], { items: item === undefined ? [] : [item] }));
    const checks = out.findings.map((f) => f.facts.check).sort();
    expect(checks).toEqual([CODES.package, CODES.today].sort());
    const f = out.findings.find((x) => x.facts.check === CODES.package) as Finding;
    expect(f.facts).toMatchObject({
      advisory: "USN-6900-1",
      basis: "distro_advisory",
      exploited: "wild",
      exposure: "internet",
      band: "fix_now",
      kev: true,
      fix_available: true,
      // Read back from the normalised record by FACT_SOURCE (I12 ran: nothing was rejected).
      package_ecosystem: record.material.purl && (record.material.purl as Record<string, unknown>).ecosystem,
      package_source: record.material.source,
      package_reported_by: record.material.reported_by,
    });
    expect(f.severity.assigned).toBe("high");
    expect(f.evidence[0]?.ahash_at_eval).toBe(record.ahash);
    expect(f.facts.feed_index).toBeTypeOf("number");
  });

  it("a distro backport is no finding at all", () => {
    const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.4" });
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: deb("openssl", "3.0.13-0ubuntu3.4"),
      identity: U,
      advisory: usn,
    });
    expect(item).toBeUndefined();
  });

  it("a private package named like a squatter stays at This week with its own check", () => {
    const squat = advisory({
      id: "MAL-2026-1234",
      kind: "malicious",
      first_in_feed: "2026-08-01T00:00:00Z",
      affects: [
        affect({ purl: "pkg:npm/wd-build-helpers" }, [{ introduced: "0" }], {
          artefacts: [{ registry: "npm", digest: `sha256:${"1".repeat(64)}` }],
        }),
      ],
    });
    const record = packageRecord({
      ecosystem: "npm",
      distro: undefined,
      name: "wd-build-helpers",
      version: "1.0.0",
      repository_url: "https://registry.internal.test/npm/",
      source: "sbom",
      reported_by: "scanner",
    });
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: lang("npm", "wd-build-helpers", "1.0.0", { repository_url: "https://registry.internal.test/npm/" }),
      identity: "purl:pkg:npm/wd-build-helpers",
      advisory: squat,
      input: {
        graph: { complete: true, internet: ["load_balancer"] },
        power: { admin_paths: 2, jewels: 0, data_stores: 0, privileged_workload: false },
      },
    });
    const out = run(vulnInput([record], { items: item === undefined ? [] : [item] }));
    expect(out.findings.map((f) => [f.facts.check, f.severity.assigned])).toEqual([[CODES.name, "high"]]);
    expect(out.findings[0]?.facts).toMatchObject({
      band: "this_week",
      basis: "malicious_name_only",
      confidence: "name_only",
    });
  });

  it("hostile package names and versions never reach a finding", () => {
    const hostile = 'x{{.Env}}%s‮"label=';
    const record = packageRecord({ name: hostile, version: "1.0" });
    const text = JSON.stringify(record) + JSON.stringify(run(vulnInput([record])).findings);
    expect(text).not.toContain("{{");
    expect(text).not.toContain("label=");
  });
});
