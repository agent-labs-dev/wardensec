import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import {
  advisory,
  affect,
  chainItem,
  deb,
  guardDutyRecord,
  lang,
  packageRecord,
  vulnInput,
} from "../__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES, V047 } from "./V-047.js";

// V-047 through the whole chain: real inventory rows and normaliser, the real matcher and facts. The three self-play
// shapes of the brief are here as unit joins: a KEV-listed package behind an internet-facing load balancer, a
// hash-confirmed malicious package running in a pod, and a private package named like a squatter.

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const kev = advisory({
  id: "USN-6900-1",
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { kev: { added: "2026-08-30", ransomware: false }, refs: [] },
  affects: [
    affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});
const HASH = `sha256:${"1".repeat(64)}`;
const mal = advisory({
  id: "MAL-2026-1234",
  kind: "malicious",
  affects: [
    affect({ purl: "pkg:npm/wd-build-helpers" }, [{ introduced: "0" }], {
      artefacts: [{ registry: "npm", digest: HASH }],
    }),
  ],
});

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V047], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const admin = { admin_paths: 1, jewels: 0, data_stores: 0, privileged_workload: false } as const;

describe("V-047 joins", () => {
  it("a KEV-listed image behind an internet-facing load balancer, its identity an administrator: critical", () => {
    const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: deb("openssl", "3.0.13-0ubuntu3.1"),
      identity: U,
      advisory: kev,
      input: { graph: { complete: true, internet: ["load_balancer"] }, power: admin },
    });
    const out = run(vulnInput([record], { items: item === undefined ? [] : [item] }));
    expect(out.findings.map((f) => [f.facts.check, f.severity.assigned]).sort()).toEqual([
      [CODES.exposed, "critical"],
      [CODES.powerful, "critical"],
    ]);
    expect(out.findings[0]?.facts).toMatchObject({ kev: true, exploited: "wild", power: "admin_or_jewel" });
  });

  it("the same host with an incomplete graph says it could not tell exposure, and still counts as reachable", () => {
    const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: deb("openssl", "3.0.13-0ubuntu3.1"),
      identity: U,
      advisory: kev,
      input: { graph: { complete: false, reason: "graph_incomplete" } },
    });
    const f = run(vulnInput([record], { items: item === undefined ? [] : [item] })).findings[0] as Finding;
    expect(f.facts).toMatchObject({ check: CODES.exposed, exposure: "unknown", exposure_unknown: true });
  });

  it("a hash-confirmed malicious package in a running pod is critical and seeds a case only with corroboration", () => {
    const record = packageRecord({
      ecosystem: "npm",
      distro: undefined,
      name: "wd-build-helpers",
      version: "1.0.0",
      source: "sbom",
      reported_by: "scanner",
    });
    const mk = (corroborated: boolean) =>
      chainItem({
        record,
        resource: "i-0aaa1111bbbb2222c",
        component: lang("npm", "wd-build-helpers", "1.0.0", { hash: HASH }),
        identity: "purl:pkg:npm/wd-build-helpers",
        advisory: mal,
        input: { corroborated },
      });
    const alone = mk(false);
    const agreed = mk(true);
    expect(alone?.match.basis).toBe("malicious_artefact_hash");
    const a = run(vulnInput([record], { items: alone === undefined ? [] : [alone] })).findings[0] as Finding;
    const b = run(vulnInput([record], { items: agreed === undefined ? [] : [agreed] })).findings[0] as Finding;
    expect([a.facts.check, a.severity.assigned, a.facts.case_seed]).toEqual([CODES.malicious, "critical", false]);
    expect([b.facts.check, b.facts.case_seed]).toEqual([CODES.malicious, true]);
  });

  it("a private package named like a squatter is not V-047", () => {
    const record = packageRecord({
      ecosystem: "npm",
      distro: undefined,
      name: "wd-build-helpers",
      version: "1.0.0",
      source: "sbom",
      reported_by: "scanner",
    });
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: lang("npm", "wd-build-helpers", "1.0.0", { repository_url: "https://registry.internal.test/npm/" }),
      identity: "purl:pkg:npm/wd-build-helpers",
      advisory: mal,
      input: { graph: { complete: true, internet: ["load_balancer"] }, power: admin },
    });
    expect(item?.match.basis).toBe("malicious_name_only");
    expect(run(vulnInput([record], { items: item === undefined ? [] : [item] })).findings).toEqual([]);
  });

  it("post-exploitation evidence, dated after the version ran, makes EXPLOITATION_HERE and cites it", () => {
    const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
    const gd = guardDutyRecord();
    const item = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: deb("openssl", "3.0.13-0ubuntu3.1"),
      identity: U,
      advisory: kev,
      input: {
        first_seen_running: "2026-09-01T00:00:00Z",
        evidence: [
          { source: "guardduty", type: "Backdoor:EC2/C&CActivity.B", at: "2026-09-05T00:00:00Z", ref: gd.eid },
        ],
      },
    });
    const out = run(vulnInput([record, gd], { items: item === undefined ? [] : [item] }));
    const here = out.findings.find((f) => f.facts.check === CODES.here) as Finding;
    expect(here.evidence.map((c) => c.ref)).toEqual([record.eid, gd.eid]);
    expect(here.severity.assigned).toBe("high");
    // Evidence older than the version running is no evidence.
    const old = chainItem({
      record,
      resource: "i-0aaa1111bbbb2222c",
      component: deb("openssl", "3.0.13-0ubuntu3.1"),
      identity: U,
      advisory: kev,
      input: {
        first_seen_running: "2026-09-06T00:00:00Z",
        evidence: [
          { source: "guardduty", type: "Backdoor:EC2/C&CActivity.B", at: "2026-09-05T00:00:00Z", ref: gd.eid },
        ],
      },
    });
    expect(old?.facts.exploited).toBe("wild");
  });
});
