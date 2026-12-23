import { describe, expect, it } from "vitest";
import { Finding as FindingSchema } from "../../model/index.js";
import { baseInput, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import {
  dbInstanceRecord,
  v014CdnEstate,
  v014Fixtures,
  v014GroupsUnobserved,
  v014PublicDatabase,
} from "../__fixtures__/V-014.js";
import { instanceRecord, securityGroupRecord } from "../__fixtures__/V-014b.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CHECK, CHECKS, openRules, TITLES, V014 } from "./V-014.js";
import { V014B } from "./V-014b.js";

const CDN = { allowlists: { cdn_provider: "cloudflare" } } as Input["policy"];

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V014], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-014 Edge bypass and exposure", () => {
  it("satisfies the rule contract and its catalog row; its checks cover its titles and needs", () => {
    expect(ruleContractViolations(V014)).toEqual([]);
    expect(catalogMismatches(V014, catalogEntry(loadCatalog(), "V-014"))).toEqual([]);
    // V-014 shipped on main; V-045, new since, replaced the list's contents as rules/index.ts asks.
    expect(RULES_INTRODUCED_HERE).not.toContain("V-014");
    expect(CHECKS.flatMap((c) => c.titles ?? []).sort()).toEqual(Object.values(TITLES).sort());
    expect([...new Set(CHECKS.flatMap((c) => c.needs))].sort()).toEqual([...V014.needs].sort());
  });

  it("a public database whose group admits the world on its own port is CRITICAL, citing the database and group", () => {
    const out = run(v014PublicDatabase());
    expect(out.findings).toHaveLength(2);
    for (const f of out.findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(f.title).toBe(TITLES.db_world_open);
      expect(f.exposure.internet).toBe(true);
      expect(f.evidence).toHaveLength(2);
      expect(f.evidence[0]?.fields).toContain("material.PubliclyAccessible");
      expect(f.attack.sources).toEqual(["aws NW-01", "aws PS-09"]);
    }
    // The database whose world-open rule is on another port, and the private one, are silent.
    const ports = out.findings.map((f) => f.facts.endpoint_port);
    expect(ports).toEqual([5432, 5432]);
    expect(out.findings.map((f) => f.facts.groups).sort()).toEqual([1, 2]);
  });

  it("a creating database with no endpoint yet is judged on every database port", () => {
    const out = run({
      evidence: [
        dbInstanceRecord("new", { groups: ["mysql-open"], port: null, status: "creating" }),
        securityGroupRecord("mysql-open", [{ from: 3306, v4: true }]),
      ],
    });
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.facts).toMatchObject({ check: CHECK.db_world_open, db_status: "creating" });
    expect(out.findings[0]?.facts.endpoint_port).toBeUndefined();
  });

  it("a group the read never carried leaves the database UNOBSERVED; every group read and closed is silence", () => {
    const out = run(v014GroupsUnobserved());
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.db_groups_unobserved,
      facts: { decidable: false, groups: 2, groups_missing: 1 },
    });
    // Proof wins over the gap: one open group read decides the database even with another missing.
    const proven = run({
      evidence: [
        dbInstanceRecord("orders", { groups: ["db-open", "elsewhere"] }),
        securityGroupRecord("db-open", [{ from: 5432, v4: true }]),
      ],
    });
    expect(proven.findings.map((f) => [f.title, f.state])).toEqual([[TITLES.db_world_open, "NEW"]]);
  });

  it("a group from another region never joins: the join is per account and region", () => {
    const out = run({
      regions_by_account: { "123456789012": ["us-east-1", "eu-west-1"] },
      receipts: [
        ...healthyReceipts(),
        receipt("ec2", { region: "eu-west-1" }),
        receipt("rds", { region: "eu-west-1" }),
      ],
      evidence: [
        dbInstanceRecord("orders", { groups: ["db-open"], region: "eu-west-1" }),
        securityGroupRecord("db-open", [{ from: 5432, v4: true }]),
      ],
    });
    expect(out.findings.map((f) => f.title)).toEqual([TITLES.db_groups_unobserved]);
  });

  it("with no CDN declared, world-open web origins are not V-014's", () => {
    expect(run(v014CdnEstate()).findings).toEqual([]);
  });

  it("with a CDN declared, each world-open origin is HIGH and capped there; pinned, private and own are silent", () => {
    const out = run({ ...v014CdnEstate(), policy: CDN });
    expect(out.findings.map((f) => f.facts.check).sort()).toEqual([
      CHECK.cdn_bypass_ingress,
      CHECK.cdn_bypass_instance,
      CHECK.cdn_bypass_service,
    ]);
    for (const f of out.findings) {
      expect(f.severity).toMatchObject({ floor: "high", ceiling: "high" });
      expect(f.facts.cdn_provider).toBe("cloudflare");
      expect(f.attack.sources).toEqual(["aws NW-06"]);
    }
  });

  it("emits nothing V-014b already says: no non-web port, no Ingress-without-TLS title", () => {
    const evidence = [
      instanceRecord("bastion", { groups: ["edge"] }),
      securityGroupRecord("edge", [
        { from: 22, v4: true },
        { from: 5432, v4: true },
      ]),
    ];
    expect(run({ evidence, policy: CDN }).findings).toEqual([]);
    const titles = new Set<string>(Object.values(TITLES));
    for (const t of V014B.titles ?? []) expect(titles.has(t)).toBe(false);
  });

  it("is diff when a cited record is new or changed this run, state otherwise", () => {
    const db = dbInstanceRecord("orders", { groups: ["db-open"] });
    const group = securityGroupRecord("db-open", [{ from: 5432, v4: true }]);
    const quiet = run({ evidence: [db, group] });
    expect(quiet.findings[0]?.mode).toBe("state");
    const opened = run({
      evidence: [db, group],
      changes: [
        {
          eid: group.eid,
          kind: "CHANGED",
          changed_paths: [
            {
              path: "material.IpPermissions[0].IpRanges[0].CidrIp",
              from_hash: "0".repeat(64),
              to_hash: "1".repeat(64),
            },
          ],
        },
      ],
    });
    expect(opened.findings[0]?.mode).toBe("diff");
    // The same exposure keeps one fingerprint across the mode change.
    expect(opened.findings[0]?.fingerprint).toBe(quiet.findings[0]?.fingerprint);
    expect(V014.fingerprint(opened.findings[0] as never)).toBe(opened.findings[0]?.fingerprint);
  });

  it("an rds read that failed holds the database checks UNOBSERVED; the CDN checks still run", () => {
    const out = run({
      ...v014PublicDatabase(),
      evidence: [...(v014PublicDatabase().evidence ?? []), ...(v014CdnEstate().evidence ?? [])],
      policy: CDN,
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "rds"),
        receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings.every((f) => String(f.facts.check).startsWith("cdn_bypass_"))).toBe(true);
    expect(out.findings).toHaveLength(3);
    expect(out.unobserved.some((u) => u.rule_id === "V-014")).toBe(true);
  });

  it("reads only the literal any-address ranges as world, and only tcp or every protocol as a port", () => {
    const rules = openRules({
      IpPermissions: [
        { IpProtocol: "icmp", FromPort: -1, ToPort: -1, IpRanges: [{ CidrIp: "0.0.0.0/0" }] },
        { IpProtocol: "udp", FromPort: 5432, ToPort: 5432, IpRanges: [{ CidrIp: "0.0.0.0/0" }] },
        { IpProtocol: "tcp", FromPort: 5432, ToPort: 5432, IpRanges: [{ CidrIp_h: "a".repeat(32) }] },
        { IpProtocol: "tcp", FromPort: 80, ToPort: 443, Ipv6Ranges: [{ CidrIpv6: "::/0" }] },
      ],
    });
    expect(rules).toEqual([
      {
        from: 80,
        to: 443,
        all: false,
        v4: false,
        v6: true,
        fields: [
          "material.IpPermissions[3].Ipv6Ranges[0].CidrIpv6",
          "material.IpPermissions[3].IpProtocol",
          "material.IpPermissions[3].FromPort",
          "material.IpPermissions[3].ToPort",
        ],
      },
    ]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V014.fixtures.positive, ...V014.fixtures.negative, ...V014.fixtures.empty].sort();
    const files = v014Fixtures();
    expect(files.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of files) {
      expect(runFixture(V014, RuleFixture.parse(fixture)).failures, path).toEqual([]);
      expect(runFixture(V014, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});
