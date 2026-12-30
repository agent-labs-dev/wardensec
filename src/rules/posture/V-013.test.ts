import { describe, expect, it } from "vitest";
import { Finding as FindingSchema } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import {
  BUILD_TAG,
  baselineTemplateFinding,
  LT_H,
  LT_H2,
  LT_H3,
  NODEGROUP,
  templateInstance,
  v013Allowance,
  v013Estate,
  v013Fixtures,
  v013Growth,
  v013Hardened,
} from "../__fixtures__/V-013.js";
import { flipChange, nodegroupRecord } from "../__fixtures__/V-013a.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { CHECKS, TEMPLATE_FIELDS, TITLES, V013 } from "./V-013.js";
import { V013A } from "./V-013a.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V013], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const NG_EID = nodegroupRecord(NODEGROUP, { launch_template_h: LT_H }).eid;

const bySubject = <T extends { facts: Record<string, unknown> }>(fs: readonly T[], s: string): T[] =>
  fs.filter((f) => f.facts.subject === s);

describe("V-013 IMDS posture", () => {
  it("satisfies the rule contract and its catalog row, every check naming a cited source", () => {
    expect(ruleContractViolations(V013)).toEqual([]);
    expect(catalogMismatches(V013, catalogEntry(loadCatalog(), "V-013"))).toEqual([]);
    expect(V013.titles).toEqual(Object.values(TITLES));
    expect(Object.keys(CHECKS).sort()).toEqual([
      "OUTSIDE_ALLOWLIST",
      "TEMPLATE_FLEET_GROWTH",
      "TEMPLATE_IMDSV1",
      "TEMPLATE_NODE_HOP_LIMIT",
    ]);
    for (const c of Object.values(CHECKS)) if (c.source !== null) expect(V013.sources).toContain(c.source);
  });

  it("finds the node template and the IMDSv1 template, grading hop two MEDIUM and tokenless launches HIGH, citing the version each instance launched from", () => {
    const out = run(v013Estate());
    expect(out.findings.map((f) => f.title).sort()).toEqual([TITLES.node_hop, TITLES.imdsv1].sort());
    for (const f of out.findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(f.mode).toBe("state");
      for (const c of f.evidence.filter((e) => e.ref !== NG_EID)) expect(c.fields).toEqual(TEMPLATE_FIELDS);
    }
    const node = out.findings.find((f) => f.title === TITLES.node_hop);
    expect(node?.severity.assigned).toBe("medium");
    expect(node?.facts).toMatchObject({ launch_template_h: LT_H, eks_node: true, hop_limit_gt_1: true, imdsv1: false });
    expect(node?.attack.sources).toEqual(["aws K8-10"]);
    // The nodegroup that launches from the template is cited beside its nodes.
    expect(node?.evidence.map((e) => e.ref)).toContain(NG_EID);
    const v1 = out.findings.find((f) => f.title === TITLES.imdsv1);
    expect(v1?.severity.assigned).toBe("high");
    // Only the newest launch's version is the template's current behaviour: one cohort instance, two weak overall.
    expect(v1?.facts).toMatchObject({ launch_template_h: LT_H2, cohort_instances: 1, weak_instances: 2 });
    expect(v1?.evidence).toHaveLength(1);
    expect(v1?.attack.sources).toEqual(["aws CP-01"]);
    // LT_H3 (fixed at its newest version), LT_H4 (container hop, MEDIUM) and the stray instance are not V-013's.
    expect(out.findings.some((f) => f.facts.launch_template_h === LT_H3)).toBe(false);
  });

  it("emits nothing the slice already says: no per-instance, defaults or region-set finding", () => {
    const out = run(v013Estate());
    expect(new Set(out.findings.map((f) => f.facts.subject))).toEqual(new Set(["launch_template"]));
    const slice = runEngine([V013A], buildRuleCtx(RuleCtxInput.parse(baseInput(v013Estate()))), "detect");
    const sliceTitles = new Set(slice.findings.map((f) => f.title));
    for (const t of Object.values(TITLES)) expect(sliceTitles.has(t)).toBe(false);
  });

  it("stays silent on a lone override: one instance of the newest version is weak, its sibling is hardened", () => {
    const out = run({
      evidence: [
        templateInstance("i-00000000000000c1", LT_H2, { version: "5" }),
        templateInstance("i-00000000000000c2", LT_H2, {
          http_tokens: "optional",
          version: "5",
          launch_time: "2026-08-09T00:00:00Z",
        }),
      ],
    });
    expect(out.findings).toEqual([]);
  });

  it("stays silent when the cohort holds an undecided instance: proof or silence", () => {
    const out = run({
      evidence: [
        templateInstance("i-00000000000000d1", LT_H2, { http_tokens: "optional" }),
        templateInstance("i-00000000000000d2", LT_H2, {
          http_tokens: "absent",
          hop_limit: "absent",
          launch_time: "2026-08-09T00:00:00Z",
        }),
      ],
    });
    expect(out.findings).toEqual([]);
  });

  it("grades a plain hop-2 template as nothing and the same template on a nodegroup as HIGH", () => {
    const plain = run({ evidence: [templateInstance("i-00000000000000e1", LT_H, { hop_limit: 2 })] });
    expect(plain.findings).toEqual([]);
    const node = run({
      evidence: [
        templateInstance("i-00000000000000e1", LT_H, { hop_limit: 2 }),
        nodegroupRecord(NODEGROUP, { launch_template_h: LT_H }),
      ],
    });
    expect(node.findings.map((f) => f.title)).toEqual([TITLES.node_hop]);
  });

  it("is silent while the allowlist covers every weak instance of the template, and speaks past the allowance", () => {
    expect(run(v013Allowance()).findings).toEqual([]);
    const over = v013Allowance();
    const out = run({
      ...over,
      policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: BUILD_TAG, max_count: 1 }] } },
    });
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.facts).toMatchObject({ allowlisted_instances: 1, weak_instances: 1, allowlist_entries: 1 });
  });

  it("reports fleet growth over the board's count as its own HIGH diff finding keyed on the scaled-out instances", () => {
    const input = v013Growth();
    const out = run(input);
    const [state] = bySubject(out.findings, "launch_template");
    const [growth] = bySubject(out.findings, "growth");
    expect(state?.facts).toMatchObject({ weak_instances: 4, baseline_weak_instances: 2, grew: true });
    expect(growth).toMatchObject({ title: TITLES.grew, mode: "diff", severity: { floor: "high" } });
    expect(growth?.facts).toMatchObject({ growth: 2, new_weak_instances: 2, grown: 2, launch_template_h: LT_H2 });
    const grown = (input.changes ?? []).map((c) => c.eid).sort();
    expect(growth?.evidence.map((e) => e.ref).sort()).toEqual(grown);
    expect(growth?.attack.sources).toEqual(["aws CP-01"]);
    for (const f of out.findings) expect(V013.fingerprint(f)).toBe(f.fingerprint);
  });

  it("counts an instance weakened in place as growth, on the cited MetadataOptions paths only", () => {
    const input = v013Growth();
    const flipped = (input.changes ?? []).map((c) => flipChange(c.eid));
    const out = run({ ...input, changes: flipped });
    expect(bySubject(out.findings, "growth")[0]?.facts).toMatchObject({ weakened_instances: 2, new_weak_instances: 0 });
    const tagOnly = (input.changes ?? []).map((c) => flipChange(c.eid, "material.InstanceType"));
    const quiet = run({ ...input, changes: tagOnly });
    // Growth still stands on the count, keyed on the count since no instance grew it.
    expect(bySubject(quiet.findings, "growth")[0]?.facts).toMatchObject({ grown: 0, growth: 2 });
  });

  it("claims no growth for a template the board does not hold, nor when the fleet did not grow", () => {
    const { evidence, changes } = v013Growth();
    expect(bySubject(run({ evidence, changes }).findings, "growth")).toEqual([]);
    const same = v013Growth();
    const known = ["i-0000000000000020a", "i-0000000000000020b"].map((id) =>
      templateInstance(id, LT_H2, { http_tokens: "optional", version: "2" }),
    );
    const board = baselineTemplateFinding(LT_H2, 4, known);
    expect(bySubject(run({ ...same, history: { baseline: [board] } }).findings, "growth")).toEqual([]);
    const resolved = {
      ...baselineTemplateFinding(LT_H2, 2, known),
      state: "RESOLVED" as const,
      resolved_at: "2026-09-07T06:00:00Z",
    };
    expect(bySubject(run({ ...same, history: { baseline: [resolved] } }).findings, "growth")).toEqual([]);
  });

  it("keys templates per account and region, and round-trips every fingerprint", () => {
    const out = run({
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2 }), receipt("eks", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
      evidence: [
        templateInstance("i-00000000000000f1", LT_H2, { http_tokens: "optional" }),
        templateInstance("i-00000000000000f2", LT_H2, { http_tokens: "optional", region: REGION2 }),
      ],
    });
    expect(out.findings).toHaveLength(2);
    expect(new Set(out.findings.map((f) => f.fingerprint)).size).toBe(2);
    for (const f of out.findings) expect(V013.fingerprint(f)).toBe(f.fingerprint);
    // The board finding the fixtures build is the fingerprint the rule computes.
    const solo = run({ evidence: [templateInstance("i-00000000000000f1", LT_H2, { http_tokens: "optional" })] });
    expect(solo.findings[0]?.fingerprint).toBe(baselineTemplateFinding(LT_H2, 1, []).fingerprint);
  });

  it("caps cited evidence on a large fleet and says so", () => {
    const evidence = Array.from({ length: 30 }, (_, i) =>
      templateInstance(`i-0000000000000${String(i).padStart(4, "0")}`, LT_H2, { http_tokens: "optional" }),
    );
    const [f] = run({ evidence }).findings;
    expect(f?.evidence).toHaveLength(25);
    expect(f?.facts).toMatchObject({ cohort_instances: 30, evidence_joined: 30, evidence_truncated: true });
  });

  it("produces nothing on hardened, unreachable or undecided templates", () => {
    expect(run(v013Hardened()).findings).toEqual([]);
  });

  it("is UNOBSERVED, never clean, when the ec2 read failed", () => {
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          ...v013Estate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "ec2"),
            receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
      ),
    );
    const out = runEngine([V013], ctx, "detect");
    expect(out.findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("reads no name or tag: the stray untrusted handles never reach a finding", () => {
    const out = run(v013Estate());
    const serialised = JSON.stringify(out.findings);
    for (const h of ["STR#11", "STR#12", "STR#13", "STR#14"]) expect(serialised).not.toContain(h);
  });

  it("matches its generated fixture files", () => {
    const declared = [...V013.fixtures.positive, ...V013.fixtures.negative, ...V013.fixtures.empty].sort();
    expect(
      v013Fixtures()
        .map((f) => f.path)
        .sort(),
    ).toEqual(declared);
    for (const { path, fixture } of v013Fixtures()) {
      expect(RuleFixture.parse(fixture).name).toBe(loadRuleFixture(path).name);
      expect(runFixture(V013, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});

describe("V-013 growth of a managed node group's own template", () => {
  type Opts = Parameters<typeof templateInstance>[2];
  // The board holds one node; today two more launched from the same template version.
  const scaled = (added: Opts, material = {}, nodegroup = true, over = {}, uncovered: Opts[] = []) => {
    const hop = { http_tokens: "required", hop_limit: 2 } as const;
    const known = [templateInstance("i-0000000000000030a", LT_H, hop)];
    const fresh = ["i-0000000000000030b", "i-0000000000000030c"].map((id) => {
      const r = templateInstance(id, LT_H, { ...hop, ...added, launch_time: "2026-09-08T00:00:00Z" });
      return { ...r, ...over, material: { ...r.material, ...material } };
    });
    // Instances the board did not count and today's change list does not name: an allowance for them ended.
    const old = uncovered.map((o, i) => templateInstance(`i-0000000000000040${i}`, LT_H, { version: "1", ...o }));
    const out = run({
      evidence: [
        ...known,
        ...old,
        ...fresh,
        ...(nodegroup ? [nodegroupRecord(NODEGROUP, { launch_template_h: LT_H })] : []),
      ],
      changes: fresh.map((r) => ({ eid: r.eid, kind: "NEW" as const, changed_paths: [] })),
      history: { baseline: [baselineTemplateFinding(LT_H, 1, known)] },
    });
    return bySubject(out.findings, "growth")[0]?.severity.floor;
  };

  it("is MEDIUM where every added node requires the token at the default hop limit of two", () => {
    expect(scaled({})).toBe("medium");
  });

  it("stays HIGH where the added nodes explain only part of the growth and the rest take the old protocol", () => {
    expect(scaled({}, {}, true, {}, [{ http_tokens: "optional" }, { http_tokens: "optional" }])).toBe("high");
  });

  it("stays HIGH where an added node takes the old protocol, a higher hop limit, or has a public address", () => {
    expect(scaled({ http_tokens: "optional" })).toBe("high");
    expect(scaled({ hop_limit: 3 })).toBe("high");
    expect(scaled({}, { PublicIpAddress_h: "ab".repeat(16) })).toBe("high");
    expect(scaled({}, { has_public_ipv6: true })).toBe("high");
    const second = { NetworkInterfaces: [{}, { Association: { PublicIp_h: "ab".repeat(16) } }] };
    expect(scaled({}, {}, true, { volatile: second })).toBe("high");
  });
});
