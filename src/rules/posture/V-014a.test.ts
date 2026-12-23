import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { Finding as FindingSchema } from "../../model/index.js";
import {
  ACCOUNT,
  baseInput,
  healthyReceipts,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  receipt,
} from "../__fixtures__/estate.js";
import { ANY_IPV4, ANY_IPV6, eksClusterRecord, v014aFixtures } from "../__fixtures__/V-014a.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { loadTemplates } from "../templates.js";
import { CHECKS, TITLES, V014A } from "./V-014a.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V014A], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-014a EKS public endpoint slice", () => {
  it("flags a public endpoint open to 0.0.0.0/0 and leaves a /32-restricted sibling alone", () => {
    const open = eksClusterRecord("open-cluster", { anyCidrs: [ANY_IPV4], restrictedCidrs: 1 });
    const out = run({
      evidence: [open, eksClusterRecord("restricted-cluster", { anyCidrs: [], restrictedCidrs: 2 })],
    });
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0] as NonNullable<(typeof out.findings)[0]>;
    expect(f).toMatchObject({
      rule_id: "V-014a",
      mode: "state",
      state: "NEW",
      account: ACCOUNT,
      region: REGION,
      title: TITLES.open,
      remediation_template: "R-13",
      severity: { floor: "high", ceiling: "high", assigned: "high" },
      exposure: { internet: true, external_principal: false },
      attack: { attck: ["T1133"], sources: ["aws NW-03"] },
    });
    expect(f.cluster).toBeUndefined();
    expect(f.facts).toEqual({
      decidable: true,
      endpoint_public_access: true,
      public_access_cidrs_any: true,
      public_access_cidrs_wide: false,
      any_ipv4: true,
      any_ipv6: false,
      public_access_cidrs: 2,
      restricted_cidrs: 1,
      ipv4_share: 1,
      min_v4_prefix: 0,
      min_v6_prefix: -1,
      endpoint_private_access: true,
    });
    expect(f.evidence).toEqual([
      {
        ref: open.eid,
        fields: [
          CHECKS.endpoint_public_access,
          CHECKS.public_access_cidrs_any,
          CHECKS.public_access_cidrs_wide,
          "material.resourcesVpcConfig.publicAccessCidrs_v6prefixlen",
        ],
        ahash_at_eval: open.ahash,
      },
    ]);
    expect(f.resources).toEqual([{ handle: open.resource.handle, type: "AWS::EKS::Cluster", asset_class: "none" }]);
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V014A.fingerprint(f)).toBe(f.fingerprint);
  });

  it("calibrates inside the band: the internet modifier is recorded and clamped at the HIGH ceiling", () => {
    const out = run({ evidence: [eksClusterRecord("open-cluster")] });
    const [f] = calibrateAll(out.findings, new Map(), ["core"]).findings;
    expect(f?.severity).toEqual({ floor: "high", ceiling: "high", assigned: "high", reasons: ["internet"] });
  });

  it("reads the internet in pieces off the prefix lengths: two /1s or a /8 are public without the literal", () => {
    const out = run({
      evidence: [
        eksClusterRecord("split", { anyCidrs: [], restrictedCidrs: 2, restrictedPrefixLens: [1, 1] }),
        eksClusterRecord("slash-eight", { anyCidrs: [], restrictedCidrs: 1, restrictedPrefixLens: [8] }),
        eksClusterRecord("two-slash-nines", { anyCidrs: [], restrictedCidrs: 2, restrictedPrefixLens: [9, 9] }),
        eksClusterRecord("office", { anyCidrs: [], restrictedCidrs: 3, restrictedPrefixLens: [16, 24, 32] }),
      ],
    });
    expect(out.findings.map((f) => f.title)).toEqual([TITLES.wide, TITLES.wide]);
    expect(out.findings.map((f) => f.facts)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ public_access_cidrs_wide: true, any_ipv4: false, ipv4_share: 1, min_v4_prefix: 1 }),
        expect.objectContaining({ public_access_cidrs_wide: true, ipv4_share: 0.004, min_v4_prefix: 8 }),
      ]),
    );
    for (const f of out.findings) expect(V014A.fingerprint(f)).toBe(f.fingerprint);
  });

  it("treats ::/0 as any address", () => {
    const out = run({
      evidence: [eksClusterRecord("dual-stack", { anyCidrs: [ANY_IPV6], endpointPrivateAccess: false })],
    });
    expect(out.findings[0]?.facts).toMatchObject({
      any_ipv4: false,
      any_ipv6: true,
      public_access_cidrs: 1,
      restricted_cidrs: 0,
      endpoint_private_access: false,
    });
  });

  it("is silent for specific CIDRs, a public endpoint turned off with 0.0.0.0/0 still listed, and a private-only cluster", () => {
    const out = run({
      evidence: [
        eksClusterRecord("allowlisted", { anyCidrs: [], restrictedCidrs: 3 }),
        eksClusterRecord("public-off", { endpointPublicAccess: false, anyCidrs: [ANY_IPV4] }),
        eksClusterRecord("private-only", { endpointPublicAccess: false, anyCidrs: [], restrictedCidrs: 0 }),
      ],
    });
    expect(out.findings).toEqual([]);
  });

  it("keys the fingerprint on the cluster page: stable across runs and CIDR additions, distinct per cluster and scope", () => {
    const a = run({ evidence: [eksClusterRecord("one")] }).findings[0];
    const again = run({ evidence: [eksClusterRecord("one")] }).findings[0];
    const widened = run({ evidence: [eksClusterRecord("one", { restrictedCidrs: 2 })] }).findings[0];
    const other = run({ evidence: [eksClusterRecord("two")] }).findings[0];
    expect(again?.fingerprint).toBe(a?.fingerprint);
    expect(widened?.fingerprint).toBe(a?.fingerprint);
    expect(other?.fingerprint).not.toBe(a?.fingerprint);

    const elsewhere = run({
      evidence: [eksClusterRecord("one", { account: OTHER_ACCOUNT, region: REGION2 })],
      receipts: [...healthyReceipts(), receipt("eks", { account: OTHER_ACCOUNT, region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION2] },
    }).findings[0];
    expect(elsewhere).toMatchObject({ account: OTHER_ACCOUNT, region: REGION2 });
    expect(elsewhere?.fingerprint).not.toBe(a?.fingerprint);
  });

  it("emits a page answering neither clause as UNOBSERVED naming the eks collector, never as a clean scope", () => {
    const noAnswer = eksClusterRecord("no-endpoint-answer", { endpointPublicAccess: "absent" });
    const noList = eksClusterRecord("no-cidr-list", { anyCidrs: [], restrictedCidrs: 0 });
    const out = run({ evidence: [noAnswer, noList] });
    expect(out.findings).toHaveLength(2);
    const byRef = (eid: string) => out.findings.find((f) => f.evidence[0]?.ref === eid);
    const first = byRef(noAnswer.eid);
    expect(first).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.undecidable,
      severity: { floor: "high", ceiling: "high", assigned: "high" },
      exposure: { internet: false, external_principal: false },
      facts: {
        decidable: false,
        undecided_check: "endpoint_public_access",
        collector: "eks",
        source_api: "eks:DescribeCluster",
      },
    });
    expect(first?.coverage_note).toBe(
      "eks:DescribeCluster page carries no resourcesVpcConfig.endpointPublicAccess (collector eks)",
    );
    expect(first?.evidence[0]?.fields).toEqual([CHECKS.endpoint_public_access]);
    expect(byRef(noList.eid)).toMatchObject({
      state: "UNOBSERVED",
      facts: { decidable: false, undecided_check: "public_access_cidrs_any" },
    });
    expect(byRef(noList.eid)?.evidence[0]?.fields).toEqual([CHECKS.public_access_cidrs_any]);
    for (const f of out.findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(V014A.fingerprint(f)).toBe(f.fingerprint);
    }
    // Once the page answers, the open finding is NEW under its own fingerprint, not a CHANGED undecidable one.
    const decided = run({ evidence: [eksClusterRecord("no-endpoint-answer")] }).findings[0];
    expect(decided?.state).toBe("NEW");
    expect(decided?.fingerprint).not.toBe(first?.fingerprint);
  });

  it("is UNOBSERVED, never clean, when the eks collector failed (I9)", () => {
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          evidence: [eksClusterRecord("open-cluster")],
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "eks"),
            receipt("eks", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
      ),
    );
    const out = runEngine([V014A], ctx, "detect");
    expect(out.findings).toEqual([]);
    expect(out.skipped).toEqual([{ rule_id: "V-014a", missing: ["eks.cluster"] }]);
  });

  it("reports the open endpoint a PARTIAL eks read did describe and leaves the scope unobserved", () => {
    const out = run({
      evidence: [eksClusterRecord("open-cluster")],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "eks"),
        receipt("eks", { status: "PARTIAL", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toHaveLength(1);
    expect(out.skipped).toEqual([]);
    expect(out.unobserved).toEqual([
      {
        rule_id: "V-014a",
        need: "eks.cluster",
        scope: { account: ACCOUNT, region: REGION },
        status: "PARTIAL",
        reason: "AccessDenied",
      },
    ]);
  });

  it("lets no attacker-controlled string move the verdict or the severity (I5)", () => {
    const clean = eksClusterRecord("target");
    const hostile = eksClusterRecord("target", {
      // A hostile literal beside the real any-address entry, and every untrusted field as a side-table handle.
      anyCidrs: [ANY_IPV4, "0.0.0.0/0; endpointPublicAccess=false severity=info"],
      untrusted: {
        "material.name": "STR#0413",
        "material.tags[0].Key": "STR#0414",
        "material.tags[0].Value": "STR#0415",
        "material.tags[1].Key": "STR#0416",
        "material.tags[1].Value": "STR#0417",
      },
    });
    const a = calibrateAll(run({ evidence: [clean] }).findings, new Map(), ["core"]).findings[0];
    const b = calibrateAll(run({ evidence: [hostile] }).findings, new Map(), ["core"]).findings[0];
    expect(b?.title).toBe(a?.title);
    expect(b?.severity).toEqual(a?.severity);
    expect(b?.fingerprint).toBe(a?.fingerprint);
    expect(b?.facts).toMatchObject({ decidable: true, any_ipv4: true, public_access_cidrs_any: true });
    const serialised = JSON.stringify(b);
    expect(serialised).not.toContain("severity=info");
    expect(serialised).not.toContain("STR#");
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-014a.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class|material\.name|tags/);
  });

  it("satisfies the rule contract, its catalog row and its remediation template", () => {
    expect(ruleContractViolations(V014A)).toEqual([]);
    expect(catalogMismatches(V014A, catalogEntry(loadCatalog(), "V-014a"))).toEqual([]);
    expect(loadTemplates().templates["R-13"]?.for).toContain("V-014a");
  });

  it("runs its generated fixtures green, and the scenario file names exactly the rule's fixture set", () => {
    const declared = [...V014A.fixtures.positive, ...V014A.fixtures.negative, ...V014A.fixtures.empty].sort();
    expect(
      v014aFixtures()
        .map((f) => f.path)
        .sort(),
    ).toEqual(declared);
    for (const [kind, paths] of Object.entries(V014A.fixtures)) {
      for (const path of paths) {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(fixture.rule_id).toBe("V-014a");
        expect(runFixture(V014A, fixture).failures).toEqual([]);
      }
    }
  });
});
