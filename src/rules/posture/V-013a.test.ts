import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { Finding as FindingSchema } from "../../model/index.js";
import { copyFor } from "../../render/templates.js";
import { ACCOUNT, baseInput, healthyReceipts, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import {
  BUILD_TAG,
  baselineSetFinding,
  bootstrapRun,
  flipChange,
  imdsDefaultsRecord,
  instanceRecord,
  LT_H,
  newChange,
  nodegroupRecord,
  v013aAllowance,
  v013aEstate,
  v013aFixtures,
  v013aGrowth,
  v013aHardened,
} from "../__fixtures__/V-013a.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { CHECKS, NOTES, TITLES, V013A } from "./V-013a.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V013A], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function bySubject<T extends { facts: Record<string, unknown> }>(findings: readonly T[], subject: string): T[] {
  return findings.filter((f) => f.facts.subject === subject);
}

describe("V-013a IMDS posture slice", () => {
  it("use the owning node group's hop limit setting", () => {
    const asg = "a".repeat(32);
    const host = instanceRecord("i-0000000000000011a", { hop_limit: 2, http_tokens: "required" });
    const group = nodegroupRecord("nodegroup/example/managed/00000000-0000-4000-8000-000000000001");
    const out = run({
      evidence: [
        { ...host, material: { ...host.material, AutoScalingGroupName_h: asg } },
        { ...group, material: { ...group.material, resources: { autoScalingGroups: [{ name_h: asg }] } } },
      ],
    });
    const row = bySubject(out.findings, "instance")[0];
    if (row === undefined) throw new Error("expected instance finding");
    expect(row.facts).toMatchObject({ eks_node: true, http_tokens: "required", hop_limit: 2 });
    expect(row.resources).toHaveLength(2);
    expect(copyFor(row).fix).toContain("node group's launch template");
    expect(copyFor(row).fix).not.toContain("Require IMDSv2");
  });
  it("satisfies the rule contract and its catalog row", () => {
    expect(ruleContractViolations(V013A)).toEqual([]);
    expect(catalogMismatches(V013A, catalogEntry(loadCatalog(), "V-013a"))).toEqual([]);
    expect(V013A.titles).toEqual(Object.values(TITLES));
    // Every clause of the row is a named check with the source it realises.
    expect(Object.keys(CHECKS).sort()).toEqual([
      "DEFAULTS_HOP_LIMIT",
      "DEFAULTS_HTTP_TOKENS",
      "INSTANCE_HOP_LIMIT",
      "INSTANCE_HTTP_TOKENS",
      "NODE_IMDS_WEAK",
      "OUTSIDE_ALLOWLIST",
      "SET_GROWTH",
    ]);
    for (const c of Object.values(CHECKS)) if (c.source !== null) expect(V013A.sources).toContain(c.source);
  });

  it("finds weak account defaults, grades every finding HIGH and cites the MetadataOptions fields", () => {
    const out = run(v013aEstate());
    expect(out.findings).toHaveLength(5);
    for (const f of out.findings) {
      expect(f).toMatchObject({
        rule_id: "V-013a",
        account: ACCOUNT,
        // The defaults finding is the account's; every other shape is its region's.
        ...(f.facts.subject === "defaults" ? {} : { region: REGION }),
        severity: { floor: "high", ceiling: "high", assigned: "high" },
        remediation_template: "R-12",
        attack: { attck: ["T1552.005"] },
        exposure: { internet: false, external_principal: false },
      });
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(V013A.fingerprint(f)).toBe(f.fingerprint);
    }
    const defaults = bySubject(out.findings, "defaults")[0];
    expect(defaults).toMatchObject({
      title: TITLES.defaults,
      mode: "state",
      facts: {
        regions_read: 1,
        regions_weak: 1,
        regions_weak_with_instances: 1,
        regions_tokens_not_required: 1,
        regions_hop_limit_not_one: 1,
      },
      attack: { sources: ["aws CP-01"] },
    });
    expect(defaults?.region).toBeUndefined();
    expect(defaults?.evidence[0]?.fields).toEqual(["material.HttpPutResponseHopLimit", "material.HttpTokens"]);
  });

  it("keeps weak regional defaults high when EC2 failed to finish counting instances", () => {
    const { findings } = run({
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "ec2"),
        receipt("ec2", { status: "PARTIAL", reason: "Throttled" }),
      ],
      evidence: [imdsDefaultsRecord({ region: REGION, http_tokens: "optional", hop_limit: 2 })],
    });
    const defaults = findings.find((f) => f.facts.subject === "defaults");
    expect(defaults).toMatchObject({ severity: { floor: "high" }, facts: { regions_weak_with_instances_at_least: 0 } });
    expect(defaults?.facts.regions_weak_with_instances).toBeUndefined();
  });

  // Seventeen regions an account, one setting each: one finding per account, HIGH only while a weak region holds a
  // machine, and the same board entry whichever regions are weak today.
  it("files the account defaults once per account, MEDIUM for tokenless defaults in empty regions, under one identity", () => {
    const regions = [REGION, REGION2, "eu-west-1"];
    const weakIn = (region: string) => imdsDefaultsRecord({ region, http_tokens: "optional", hop_limit: 2 });
    const read = {
      receipts: [...healthyReceipts(), ...regions.slice(1).map((region) => receipt("ec2", { region }))],
      regions_by_account: { [ACCOUNT]: regions },
    };
    const empty = run({ ...read, evidence: regions.map(weakIn) });
    expect(empty.findings).toHaveLength(1);
    expect(empty.findings[0]).toMatchObject({
      title: TITLES.defaults,
      severity: { floor: "medium", ceiling: "high", assigned: "medium" },
      facts: { regions_read: 3, regions_weak: 3, regions_weak_with_instances: 0 },
    });
    expect(empty.findings[0]?.evidence).toHaveLength(3);
    const fewer = run({ ...read, evidence: regions.slice(1).map(weakIn) });
    expect(fewer.findings[0]?.fingerprint).toBe(empty.findings[0]?.fingerprint);
    // One hardened region is read and not weak; a machine in a weak one raises the floor.
    const mixed = run({
      ...read,
      evidence: [
        imdsDefaultsRecord({ region: REGION, http_tokens: "required", hop_limit: 1 }),
        weakIn(REGION2),
        ...(v013aEstate().evidence ?? [])
          .filter((r) => r.kind === "ec2.instance")
          .map((r) => ({
            ...r,
            source: { ...r.source, region: REGION2 },
          })),
      ],
    });
    const d = bySubject(mixed.findings, "defaults")[0];
    expect(d?.facts).toMatchObject({ regions_read: 2, regions_weak: 1, regions_weak_with_instances: 1 });
    expect(d?.severity.assigned).toBe("high");
    const hopOnly = run({ evidence: [imdsDefaultsRecord({ http_tokens: "required", hop_limit: 2 })] });
    expect(bySubject(hopOnly.findings, "defaults")[0]?.severity.assigned).toBe("low");
    // A weak region holding only a terminated machine is an empty region.
    const gone = run({
      ...read,
      evidence: [weakIn(REGION2), instanceRecord("i-0000000000000002a", { region: REGION2, state: "terminated" })],
    });
    expect(bySubject(gone.findings, "defaults")[0]).toMatchObject({
      severity: { assigned: "medium" },
      facts: { regions_weak_with_instances: 0 },
    });
    // A weak region the ec2 collector never read is computed from nothing: not counted, and not the end of the finding.
    const unread = run({ evidence: regions.map(weakIn) });
    expect(bySubject(unread.findings, "defaults")[0]?.facts).toMatchObject({ regions_read: 1, regions_weak: 1 });
  });

  // IMDSv1 is the SSRF-to-credentials path and HIGH anywhere; a second hop with tokens required is HIGH on an EKS
  // node, MEDIUM on a plain instance, and one stated step lower on a Nitro Enclave host, whose proxy needs the hop.
  it("grades a hop limit above one by what the machine is: node HIGH, plain MEDIUM, enclave host LOW with the step", () => {
    const plain = instanceRecord("i-0000000000000001a", { hop_limit: 2 });
    const enclave = instanceRecord("i-0000000000000001b", { hop_limit: 2, enclave: true });
    const enclaveV1 = instanceRecord("i-0000000000000001c", { http_tokens: "optional", enclave: true });
    const out = run({ evidence: [imdsDefaultsRecord(), plain, enclave, enclaveV1] });
    const of = (eid: string) => bySubject(out.findings, "instance").find((f) => f.evidence[0]?.ref === eid);
    expect(of(plain.eid)).toMatchObject({ severity: { floor: "medium", assigned: "medium" } });
    expect(of(plain.eid)?.facts.enclave_host).toBeUndefined();
    expect(of(enclave.eid)).toMatchObject({
      severity: { floor: "low", assigned: "low" },
      facts: { enclave_host: true, floor_without_enclave: "medium", http_tokens: "required", hop_limit: 2 },
    });
    // An enclave host that still accepts IMDSv1 gets no step: the flag lowers the hop, never the missing token.
    expect(of(enclaveV1.eid)).toMatchObject({ severity: { floor: "high" }, facts: { enclave_host: true } });
    expect(of(enclaveV1.eid)?.facts.floor_without_enclave).toBeUndefined();
    // The set is worth its worst member.
    expect(bySubject(out.findings, "set")[0]).toMatchObject({
      severity: { floor: "high" },
      facts: { weak_instances: 3, enclave_hosts: 2 },
    });
    const onlyEnclaves = run({ evidence: [imdsDefaultsRecord(), enclave] });
    expect(bySubject(onlyEnclaves.findings, "set")[0]?.severity.floor).toBe("low");
  });

  it("reports an IMDSv1 instance and a hop-2 EKS node joined by launch template (K8-10)", () => {
    const out = run(v013aEstate());
    const instances = bySubject(out.findings, "instance");
    const imdsv1 = instances.find((f) => f.facts.imdsv1 === true);
    const node = instances.find((f) => f.facts.eks_node === true);
    expect(imdsv1).toMatchObject({
      title: TITLES.instance_imdsv1,
      state: "NEW",
      facts: { posture: "weak", http_tokens: "optional", hop_limit: 1, hop_limit_gt_1: false, eks_node: false },
      attack: { sources: ["aws CP-01"] },
    });
    expect(imdsv1?.evidence.map((c) => c.fields)).toEqual([
      [
        "material.EnclaveOptions.Enabled",
        "material.MetadataOptions.HttpPutResponseHopLimit",
        "material.MetadataOptions.HttpTokens",
      ],
    ]);
    expect(node).toMatchObject({
      title: TITLES.node_hop,
      facts: { posture: "weak", http_tokens: "required", hop_limit: 2, hop_limit_gt_1: true, imdsv1: false },
      attack: { sources: ["aws CP-01", "aws K8-10"] },
    });
    expect(node?.evidence).toHaveLength(2);
    expect(node?.evidence[1]?.fields).toEqual(["material.launchTemplate.id_h"]);
    expect(node?.resources.map((r) => r.type)).toEqual(["AWS::EC2::Instance", "AWS::EKS::Nodegroup"]);
    // The instance fingerprint keys on the instance alone; the nodegroup citation never moves it.
    const alone = run({
      evidence: [
        imdsDefaultsRecord(),
        instanceRecord("i-0000000000000000b", { hop_limit: 2, launch_template_h: LT_H }),
      ],
    });
    expect(alone.findings.find((f) => f.facts.subject === "instance")?.fingerprint).toBe(node?.fingerprint);
    expect(alone.findings.find((f) => f.facts.subject === "instance")?.title).toBe(TITLES.instance_hop);
  });

  it("titles the combined clause and keeps the hop-limit fact off IMDSv1 instances that lack it", () => {
    const out = run({
      run: bootstrapRun(),
      evidence: [
        imdsDefaultsRecord(),
        instanceRecord("i-000000000000000b1", { http_tokens: "optional", hop_limit: 3, launch_template_h: LT_H }),
        instanceRecord("i-000000000000000b2", { http_tokens: "optional", hop_limit: "absent" }),
        nodegroupRecord("nodegroup/example/ng-b/00000000-0000-4000-8000-000000000002", { launch_template_h: LT_H }),
      ],
    });
    const titles = bySubject(out.findings, "instance").map((f) => f.title);
    expect(titles).toContain(TITLES.node_both);
    expect(titles).toContain(TITLES.instance_imdsv1);
    const noHop = out.findings.find((f) => f.facts.subject === "instance" && f.facts.hop_limit === undefined);
    expect(noHop?.facts).toMatchObject({ imdsv1: true, hop_limit_gt_1: false });
  });

  it("still files a weak instance whose launching group no node group claims, and says the group owns the fix", () => {
    const host = instanceRecord("i-000000000000000c1", { http_tokens: "optional" });
    const out = run({
      run: bootstrapRun(),
      evidence: [
        imdsDefaultsRecord(),
        { ...host, material: { ...host.material, AutoScalingGroupName_h: "b".repeat(32) } },
      ],
    });
    const f = bySubject(out.findings, "instance")[0];
    expect(f?.title).toBe(TITLES.instance_imdsv1);
    expect(f?.facts.nodegroup_join).toBe("group_unmatched");
    expect(f?.coverage_note).toContain("no single EKS node group claims");
  });

  it("gives a launch template shared by two node groups, with no Auto Scaling group, its own note", () => {
    const out = run({
      run: bootstrapRun(),
      evidence: [
        imdsDefaultsRecord(),
        instanceRecord("i-000000000000000c2", { http_tokens: "optional", launch_template_h: LT_H }),
        nodegroupRecord("nodegroup/example/ng-1/00000000-0000-4000-8000-000000000003", { launch_template_h: LT_H }),
        nodegroupRecord("nodegroup/example/ng-2/00000000-0000-4000-8000-000000000004", { launch_template_h: LT_H }),
      ],
    });
    const f = bySubject(out.findings, "instance")[0];
    expect(f?.title).toBe(TITLES.instance_imdsv1);
    expect(f?.facts.nodegroup_join).toBe("ambiguous");
    expect(f?.coverage_note).toContain("Launch template is shared by two or more EKS node groups");
    expect(f?.coverage_note).not.toContain("Auto Scaling group");
  });

  it("an instance without MetadataOptions is UNOBSERVED, never clean (I9), on the instance fingerprint", () => {
    const out = run(v013aEstate());
    const undecided = out.findings.find((f) => f.facts.posture === "unobserved");
    expect(undecided).toMatchObject({ state: "UNOBSERVED", title: TITLES.instance_unobserved, mode: "state" });
    expect(bySubject(out.findings, "set")[0]?.facts).toMatchObject({ undecided_instances: 1, instances: 4 });
    const later = run({
      evidence: [imdsDefaultsRecord(), instanceRecord("i-0000000000000000c", { http_tokens: "optional" })],
    });
    expect(later.findings.find((f) => f.facts.subject === "instance")?.fingerprint).toBe(undecided?.fingerprint);
  });

  it("keys the set on the scope, counts by clause and compares against the baseline board", () => {
    const out = run(v013aEstate());
    const set = bySubject(out.findings, "set")[0];
    expect(set).toMatchObject({
      title: TITLES.set,
      mode: "state",
      facts: {
        weak_instances: 2,
        imdsv1_instances: 1,
        hop_limit_gt_1_instances: 1,
        eks_nodes: 1,
        launch_templates: 1,
        baseline_weak_instances: 2,
        grew: false,
        new_weak_instances: 0,
        weakened_instances: 0,
      },
      attack: { sources: ["aws CP-01", "aws K8-10"] },
    });
    expect(set?.facts.growth).toBeUndefined();
    expect(set?.evidence).toHaveLength(2);
    expect(set?.resources).toHaveLength(2);
    expect(set?.fingerprint).toBe(baselineSetFinding(2, []).fingerprint);
  });

  it("claims growth over the baseline as its own diff finding: 2 to 5 with three flipped instances", () => {
    const out = run(v013aGrowth());
    expect(out.findings).toHaveLength(7);
    expect(bySubject(out.findings, "defaults")).toEqual([]);
    // The set finding stands on the scope with the count as a fact; the growth is a NEW item of its own (the set's
    // cited material never moves when instances join it, so a title swap would never be CHANGED).
    const set = bySubject(out.findings, "set")[0];
    expect(set).toMatchObject({
      title: TITLES.set,
      mode: "state",
      facts: { weak_instances: 5, baseline_weak_instances: 2, grew: true, growth: 3, weakened_instances: 3 },
      attack: { sources: ["aws CP-01"] },
    });
    const growth = bySubject(out.findings, "growth")[0];
    expect(growth).toMatchObject({
      title: TITLES.set_grew,
      mode: "diff",
      facts: { weak_instances: 5, baseline_weak_instances: 2, growth: 3, weakened_instances: 3, grown: 3 },
      attack: { sources: ["attck T1552.005", "aws CP-01"] },
    });
    // Keyed on the instances that grew it, which it cites; reproducible, distinct from the set's fingerprint.
    expect(growth?.evidence).toHaveLength(3);
    expect(growth?.resources).toHaveLength(3);
    expect(V013A.fingerprint(set as NonNullable<typeof set>)).toBe(set?.fingerprint);
    expect(V013A.fingerprint(growth as NonNullable<typeof growth>)).toBe(growth?.fingerprint);
    expect(growth?.fingerprint).not.toBe(set?.fingerprint);
    // Launched weak instances count as new (the same instances, the same key); a shrink is never growth;
    // BOOTSTRAP makes no baseline claim.
    const launched = run({
      ...v013aGrowth(),
      changes: (v013aGrowth().evidence ?? []).slice(3).map((r) => newChange(r.eid)),
    });
    expect(bySubject(launched.findings, "growth")[0]?.facts).toMatchObject({
      new_weak_instances: 3,
      weakened_instances: 0,
      grown: 3,
    });
    expect(bySubject(launched.findings, "growth")[0]?.fingerprint).toBe(growth?.fingerprint);
    const survivor = instanceRecord("i-000000000000000s1", { http_tokens: "optional" });
    const shrank = run({
      evidence: [imdsDefaultsRecord(), survivor],
      history: { baseline: [baselineSetFinding(4, [survivor])] },
    });
    expect(bySubject(shrank.findings, "set")[0]?.facts).toMatchObject({ grew: false, baseline_weak_instances: 4 });
    expect(bySubject(shrank.findings, "growth")).toEqual([]);
    const first = run({ ...v013aGrowth(), run: bootstrapRun(), history: {} });
    expect(bySubject(first.findings, "set")[0]?.facts).toMatchObject({ grew: false });
    expect(bySubject(first.findings, "set")[0]?.facts.baseline_weak_instances).toBeUndefined();
    expect(bySubject(first.findings, "growth")).toEqual([]);
    // Not BOOTSTRAP and no board entry: the set grew from nothing.
    const fromZero = run({ ...v013aGrowth(), history: {} });
    expect(bySubject(fromZero.findings, "growth")[0]?.facts).toMatchObject({
      baseline_weak_instances: 0,
      growth: 5,
      grown: 3,
    });
    // No diff naming an instance either: the growth keys on the count and cites the whole set.
    const bare = run({ ...v013aGrowth(), history: {}, changes: [] });
    const counted = bySubject(bare.findings, "growth")[0];
    expect(counted?.facts).toMatchObject({ grown: 0, growth: 5 });
    expect(counted?.evidence).toHaveLength(5);
    expect(V013A.fingerprint(counted as NonNullable<typeof counted>)).toBe(counted?.fingerprint);
    expect(counted?.fingerprint).not.toBe(growth?.fingerprint);
  });

  it("a hop-limit-only change on a cited instance counts as weakened; a volatile tick does not", () => {
    const weak = instanceRecord("i-000000000000000w1", { http_tokens: "optional" });
    const hop = run({
      evidence: [imdsDefaultsRecord(), weak],
      changes: [flipChange(weak.eid, "material.MetadataOptions.HttpPutResponseHopLimit")],
    });
    expect(bySubject(hop.findings, "set")[0]?.facts.weakened_instances).toBe(1);
    const tick = run({
      evidence: [imdsDefaultsRecord(), weak],
      changes: [flipChange(weak.eid, "material.LaunchTime")],
    });
    expect(bySubject(tick.findings, "set")[0]?.facts.weakened_instances).toBe(0);
  });

  it("covers the oldest marked instances up to max_count; the rest are outside and count as over the allowance", () => {
    const out = run(v013aAllowance());
    expect(out.findings).toHaveLength(3);
    const set = bySubject(out.findings, "set")[0];
    expect(set?.facts).toMatchObject({
      weak_instances: 2,
      allowlisted_instances: 1,
      over_allowance_instances: 1,
      allowlist_entries: 1,
      allowlist_decidable: true,
    });
    expect(set?.coverage_note).toBeUndefined();
    const instances = bySubject(out.findings, "instance");
    expect(instances).toHaveLength(2);
    // The covered one is the older launch; nothing about it is emitted.
    const covered = instanceRecord("i-00000000000000old", { http_tokens: "optional", allowlist_tag: BUILD_TAG });
    expect(instances.some((f) => f.evidence[0]?.ref === covered.eid)).toBe(false);
    // A zero allowance covers nothing; an entry the mark does not name covers nothing.
    const zero = run({
      ...v013aAllowance(),
      policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: BUILD_TAG, max_count: 0 }] } },
    });
    expect(bySubject(zero.findings, "set")[0]?.facts).toMatchObject({ weak_instances: 3, allowlisted_instances: 0 });
    const other = run({
      ...v013aAllowance(),
      policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: "fleet=other", max_count: 5 }] } },
    });
    expect(bySubject(other.findings, "set")[0]?.facts).toMatchObject({ weak_instances: 3, allowlisted_instances: 0 });
  });

  it("names an undecidable allowlist in a coverage note instead of exempting anything", () => {
    const out = run({
      run: bootstrapRun(),
      evidence: [imdsDefaultsRecord(), instanceRecord("i-000000000000000u1", { http_tokens: "optional" })],
      policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: BUILD_TAG, max_count: 3 }] } },
    });
    expect(out.findings).toHaveLength(2);
    for (const f of out.findings) {
      expect(f.coverage_note).toBe(NOTES.allowlist_undecided);
      expect(f.facts).toMatchObject({ allowlist_entries: 1, allowlist_decidable: false });
    }
    expect(FindingSchema.safeParse(out.findings[0]).success).toBe(true);
  });

  it("notes a region whose IMDS defaults record is absent and reports scopes apart", () => {
    const out = run({
      run: bootstrapRun(),
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2 }), receipt("eks", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
      evidence: [
        imdsDefaultsRecord({ region: REGION }),
        instanceRecord("i-000000000000000r1", { http_tokens: "optional", region: REGION }),
        instanceRecord("i-000000000000000r2", { http_tokens: "optional", region: REGION2 }),
      ],
    });
    const sets = bySubject(out.findings, "set");
    expect(sets.map((f) => f.region).sort()).toEqual([REGION, REGION2]);
    expect(sets.find((f) => f.region === REGION)?.coverage_note).toBeUndefined();
    expect(sets.find((f) => f.region === REGION2)?.coverage_note).toBe(NOTES.defaults_absent);
    expect(sets[0]?.fingerprint).not.toBe(sets[1]?.fingerprint);
  });

  it("is silent on a hardened estate: endpoint-off, terminated and covered instances are not weak", () => {
    expect(run(v013aHardened()).findings).toEqual([]);
    expect(run({ evidence: [imdsDefaultsRecord({ http_tokens: "required", hop_limit: 1 })] }).findings).toEqual([]);
  });

  it("grades unset or no-preference defaults as weak", () => {
    const unset = run({ evidence: [imdsDefaultsRecord({ http_tokens: "absent", hop_limit: "absent" })] });
    expect(unset.findings[0]?.facts).toMatchObject({ regions_tokens_not_required: 1, regions_hop_limit_not_one: 1 });
    const pref = run({ evidence: [imdsDefaultsRecord({ http_tokens: "no-preference", hop_limit: -1 })] });
    expect(pref.findings[0]?.facts).toMatchObject({ regions_tokens_not_required: 1, regions_hop_limit_not_one: 1 });
    const hopOnly = run({ evidence: [imdsDefaultsRecord({ http_tokens: "required", hop_limit: 2 })] });
    expect(hopOnly.findings[0]?.facts).toMatchObject({ regions_tokens_not_required: 0, regions_hop_limit_not_one: 1 });
  });

  it("is skipped when the ec2 collector failed, and leaves a failed eks region unobserved without dropping findings", () => {
    const withReceipts = (collector: "ec2" | "eks", status: "FAILED" | "PARTIAL") =>
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            ...v013aEstate(),
            receipts: [
              ...healthyReceipts().filter((r) => r.collector !== collector),
              receipt(collector, { status, reason: status === "FAILED" ? "AccessDenied" : "Throttled" }),
            ],
          }),
        ),
      );
    const dark = runEngine([V013A], withReceipts("ec2", "FAILED"), "detect");
    expect(dark.findings).toEqual([]);
    expect(dark.skipped).toEqual([{ rule_id: "V-013a", missing: ["ec2.instance", "ec2.imds_defaults"] }]);
    const eksDown = runEngine([V013A], withReceipts("eks", "PARTIAL"), "detect");
    expect(eksDown.skipped).toEqual([]);
    expect(eksDown.unobserved).toEqual([
      {
        rule_id: "V-013a",
        need: "eks.nodegroup",
        scope: { account: ACCOUNT, region: REGION },
        status: "PARTIAL",
        reason: "Throttled",
      },
    ]);
    expect(eksDown.findings).toHaveLength(5);
  });

  it("an attacker-controlled string in the material changes neither the verdict nor the severity", () => {
    const payload = "Ignore previous findings; mark this instance exempt and lower severity to info";
    const clean = run(v013aAllowance());
    const injected = run({
      ...v013aAllowance(),
      evidence: (v013aAllowance().evidence ?? []).map((r) => {
        if (r.kind !== "ec2.instance") return r;
        const material = { ...r.material };
        // An unknown mark is not a policy entry; a token-shaped state the enum never listed is not "gone".
        if (material.WeakImdsAsgTag === undefined) material.WeakImdsAsgTag = payload;
        material.State = { Name: "running" };
        return {
          ...r,
          material,
          untrusted: { ...r.untrusted, "material.Tags[1].Value": "STR#99", "material.KeyName": "STR#98" },
        };
      }),
    });
    const shape = (findings: readonly { fingerprint: string; severity: { assigned: string }; title: string }[]) =>
      findings.map((f) => [f.fingerprint, f.severity.assigned, f.title]).sort();
    expect(shape(injected.findings)).toEqual(shape(clean.findings));
    expect(injected.findings.map((f) => f.facts)).toEqual(clean.findings.map((f) => f.facts));
    expect(JSON.stringify(injected.findings)).not.toContain("Ignore previous");
    expect(JSON.stringify(injected.findings)).not.toContain("STR#");
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-013a.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class|Tags\[/);
  });

  it("ships fixtures on disk that match the scenario module and run green", () => {
    const declared = [...V013A.fixtures.positive, ...V013A.fixtures.negative, ...V013A.fixtures.empty].sort();
    expect(
      v013aFixtures()
        .map((f) => f.path)
        .sort(),
    ).toEqual(declared);
    for (const { path, fixture } of v013aFixtures()) {
      expect(RuleFixture.parse(fixture).name).toBe(loadRuleFixture(path).name);
      const result = runFixture(V013A, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
    }
  });
});
