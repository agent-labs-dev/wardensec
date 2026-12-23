import { describe, expect, it } from "vitest";
import { sha256Hex } from "../../model/index.js";
import { protectedInputs } from "../__fixtures__/finding-admission.js";
import { runDetectStep, runEngine } from "../engine.js";
import { RULES } from "../index.js";
import { ctxWith, entry } from "./__fixtures__/ctx.js";
import { accessKey, bucket, instance, keyed, norm, role, rule, user } from "./__fixtures__/estate.js";
import { customBoardFinding } from "./effective.js";
import { type CustomEntry, runCustomRules } from "./engine.js";
import type { Wdc1Rule } from "./types.js";

// the written rules in the rules step. Pack first then customer, each on its own budget, after the vendor code rules
// and never at their expense; the output cap; findings with their provenance; CUSTOM_RULE_INVALID.

const IMDS1 = rule({ over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "optional"] } });
const NO_VERSIONING = rule(
  { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
  { id: "P-001" as never, severity: "high" },
);
const pack = (body: Wdc1Rule): CustomEntry => entry(body, { provenance: "pack" });

function estate() {
  return [
    instance(1, { tokens: "optional", profile: 1 }),
    instance(2, { tokens: "required" }),
    role(1, { profiles: [1] }),
    user(1),
    accessKey(1, { user: 1 }),
    bucket(1, { versioning: "Suspended" }),
    bucket(2, { versioning: "Enabled" }),
  ];
}

function step(over: Partial<Parameters<typeof runCustomRules>[0]> = {}, records = estate()) {
  const ctx = ctxWith(records);
  return runCustomRules({
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: ctx.clock.now,
    hub_account: ctx.run.hub_account,
    keyed,
    pack: [],
    custom: [],
    ...over,
  });
}

describe("written rules in the rules step", () => {
  it.each(protectedInputs)("admits the custom and pack evidence before publishing candidates", (raw) => {
    const rec = bucket(1, { versioning: "Suspended" });
    const record = {
      ...rec,
      source: { ...rec.source, cluster: raw },
      material: { ...rec.material, Versioning: { Status: raw } },
    };
    const packEntry = pack(NO_VERSIONING);
    const customEntry = entry({ ...NO_VERSIONING, id: "CR-002" });
    const records = [record];
    const result = step({ pack: [packEntry], custom: [customEntry] }, records);
    expect(result.findings.map((f) => f.provenance)).toEqual(["pack", "custom"]);
    for (const f of result.findings) {
      expect(f.facts["Versioning.Status"]?.[0]).toMatch(/^wd-withheld-/);
      expect(JSON.stringify(f)).not.toContain(raw);
      const ctx = ctxWith(records);
      const board = customBoardFinding(f, [packEntry, customEntry], ctx.snapshot, ctx.clock.now);
      expect(board?.cluster).toBe(f.cluster);
      expect(JSON.stringify(board)).not.toContain(raw);
    }
  });

  it("raises findings that carry provenance, rule id and version, the enabling record, the handle and plain facts", () => {
    const r = step({ custom: [entry(IMDS1)], pack: [pack(NO_VERSIONING)] });
    expect(r.signals).toEqual([]);
    expect(r.pack.evaluated).toEqual(["P-001"]);
    expect(r.custom.evaluated).toEqual(["CR-001"]);
    const imds = r.findings.filter((f) => f.rule_id === "CR-001");
    expect(imds).toHaveLength(1);
    const f = imds[0];
    const rec = estate()[0];
    expect(f).toMatchObject({
      provenance: "custom",
      rule_version: 1,
      enabled_by: "a".repeat(64),
      severity: "medium",
      kind: "ec2.instance",
      eid: rec?.eid,
      facts: { "MetadataOptions.HttpTokens": ["optional"] },
    });
    expect(f?.handle).toMatch(/^res-\d+$/);
    expect(f?.fingerprint).toBe(sha256Hex(`CR-001|1|${rec?.eid}`));
    const packed = r.findings.filter((x) => x.rule_id === "P-001");
    expect(packed.map((x) => x.provenance)).toEqual(["pack"]);
    expect(packed[0]?.severity).toBe("high");
  });

  it("runs the pack's group before the customer group, each counted apart", () => {
    const r = step({ custom: [entry(IMDS1)], pack: [pack(NO_VERSIONING)] });
    expect(r.findings[0]?.provenance).toBe("pack");
    // Two records, one node and one value read on each (review: a value read is a visit).
    expect(r.pack.visits).toBe(4);
    expect(r.custom.visits).toBe(4);
  });

  it("raises CUSTOM_RULE_INVALID for a body the scanner refuses and for a severity that is not the entry's", () => {
    const bad = rule({ over: "asset", kind: "ec2.instance", where: { eq: ["NoSuchField", "x"] } }, { id: "CR-002" });
    const r = step({ custom: [entry(bad), entry(IMDS1, { severity: "high" })] });
    expect(r.findings).toEqual([]);
    expect(r.signals.map((s) => [s.code, s.subject, s.facts?.refusal])).toEqual([
      ["CUSTOM_RULE_INVALID", "CR-002", "WDC_FIELD"],
      ["CUSTOM_RULE_INVALID", "CR-001", "SEVERITY_MISMATCH"],
    ]);
    // A critical customer rule is refused; a critical pack rule is not.
    expect(step({ custom: [entry({ ...IMDS1, severity: "critical" as never })] }).signals[0]?.code).toBe(
      "CUSTOM_RULE_INVALID",
    );
    expect(step({ pack: [pack({ ...NO_VERSIONING, severity: "critical" as never })] }).signals).toEqual([]);
  });

  it("marks a rule whose kind had no usable read UNOBSERVED and raises nothing, never clean", () => {
    const records = estate();
    const ctx = ctxWith(records, (rs) =>
      rs.map((r) => (r.collector === "ec2" ? { ...r, status: "FAILED", reason: "AccessDenied" } : r)),
    );
    const r = runCustomRules({
      snapshot: ctx.snapshot,
      coverage: ctx.coverage,
      now: ctx.clock.now,
      hub_account: ctx.run.hub_account,
      keyed,
      pack: [],
      custom: [entry(IMDS1), entry({ ...NO_VERSIONING, id: "CR-002", severity: "medium" })],
    });
    // The rule over the unread kind is held; the next rule of the group, over a kind that was read, still runs.
    expect(r.findings.map((f) => f.rule_id)).toEqual(["CR-002"]);
    expect(r.custom.evaluated).toEqual(["CR-002"]);
    expect(r.unobserved).toEqual([{ rule_id: "CR-001", provenance: "custom", need: "ec2.instance", status: "FAILED" }]);
  });

  it("caps a rule at 200 new findings and raises one grouped CUSTOM_RULE_NOISY with the rest counted", () => {
    const many = Array.from({ length: 250 }, (_, i) => instance(i, { tokens: "optional" }));
    const first = step({ custom: [entry(IMDS1)] }, many);
    expect(first.findings).toHaveLength(200);
    expect(first.signals).toEqual([
      expect.objectContaining({
        code: "CUSTOM_RULE_NOISY",
        subject: "CR-001",
        facts: expect.objectContaining({ count: 50 }),
      }),
    ]);
    // Findings already on the board are not new: they pass, and the cap counts only the rest.
    const previous = new Set(first.findings.map((f) => f.fingerprint));
    const second = step({ custom: [entry(IMDS1)], previous }, many);
    expect(second.findings).toHaveLength(250);
    expect(second.signals).toEqual([]);
  });

  it("skips a rule over its own budget with CUSTOM_RULE_BUDGET and its scopes UNOBSERVED", () => {
    const r = step({ custom: [entry(IMDS1)], budgets: { rule_visits: 1 } });
    expect(r.findings).toEqual([]);
    expect(r.signals[0]).toMatchObject({
      code: "CUSTOM_RULE_BUDGET",
      subject: "CR-001",
      facts: { reason: "rule_visits" },
    });
    expect(r.unobserved).toEqual([{ rule_id: "CR-001", provenance: "custom", need: "ec2.instance", status: "BUDGET" }]);
  });

  it("a customer group over its budget never skips a pack rule; the pack's budget is its own", () => {
    let t = 0;
    const cpu = () => t;
    const heavy = Array.from({ length: 5 }, (_, i) => entry({ ...IMDS1, id: `CR-00${i + 1}` }));
    // The clock jumps 3 s as the customer group starts its first rule: the rest of that group is skipped. The pack group
    // reads the clock five times (start, before its rule, once per bucket, end).
    let calls = 0;
    const r = step({
      pack: [pack(NO_VERSIONING)],
      custom: heavy,
      cpu_ms: () => {
        calls += 1;
        if (calls > 6) t = 3_000;
        return cpu();
      },
      budgets: { group_visits: 5 },
    });
    expect(r.pack.evaluated).toEqual(["P-001"]);
    expect(r.findings.some((f) => f.rule_id === "P-001")).toBe(true);
    expect(r.signals.every((s) => s.code === "CUSTOM_RULE_BUDGET")).toBe(true);
    expect(r.signals.length).toBeGreaterThan(0);
    expect(r.custom.evaluated.length).toBeLessThan(5);
  });

  // The CPU cap was checked only before a rule started. A rule still running when its group's CPU is
  // spent is abandoned whole: no partial findings, its scopes UNOBSERVED, the rest of the group skipped.
  it("abandons a rule whose group's CPU runs out mid-rule, with no partial findings", () => {
    let calls = 0;
    let t = 0;
    const two = [entry(IMDS1), entry({ ...IMDS1, id: "CR-002" })];
    const r = step({
      pack: [pack(NO_VERSIONING)],
      custom: two,
      // Pack: five reads. Custom: start (6), before CR-001 (7), its first record (8) and second record (9).
      cpu_ms: () => {
        calls += 1;
        if (calls === 9) t = 3_000;
        return t;
      },
    });
    expect(r.pack.evaluated).toEqual(["P-001"]);
    expect(r.custom.evaluated).toEqual([]);
    expect(r.findings.filter((f) => f.provenance === "custom")).toEqual([]);
    expect(r.signals).toEqual([
      expect.objectContaining({
        code: "CUSTOM_RULE_BUDGET",
        subject: "CR-001",
        facts: expect.objectContaining({ reason: "group_cpu" }),
      }),
      expect.objectContaining({
        code: "CUSTOM_RULE_BUDGET",
        subject: "CR-002",
        facts: expect.objectContaining({ reason: "group_cpu" }),
      }),
    ]);
    expect(r.unobserved).toEqual(
      expect.arrayContaining([{ rule_id: "CR-001", provenance: "custom", need: "ec2.instance", status: "BUDGET" }]),
    );
  });

  // A list an attacker can lengthen raises the estimate with it, so a rule over long lists is refused
  // before it starts instead of running far past its estimate.
  it("refuses, before it runs, a rule whose fields hold long lists, and counts every value read", () => {
    // The review's shape, scaled down: any of three cidr_in atoms over every ingress range of every group.
    const group = (n: number, ranges: number) =>
      norm("ec2.security_group", {
        GroupId: `sg-${String(n).padStart(17, "0")}`,
        VpcId: "vpc-0000000000000000a",
        OwnerId: "123456789012",
        GroupName: `group-${n}`,
        IpPermissions: [
          {
            IpProtocol: "tcp",
            FromPort: 443,
            ToPort: 443,
            IpRanges: Array.from({ length: ranges }, (_, i) => ({ CidrIp: `10.${i >> 8}.${i & 255}.0/24` })),
          },
        ],
      });
    const cidrs = Array.from({ length: 32 }, (_, i) => `192.168.${i}.0/24`);
    const allow = rule({
      over: "asset",
      kind: "ec2.security_group",
      where: { any: Array.from({ length: 3 }, () => ({ cidr_in: ["IpPermissions[].IpRanges[].CidrIp", cidrs] })) },
    });
    const estate = (ranges: number) => Array.from({ length: 20 }, (_, n) => group(n + 1, ranges));
    // 20 groups of 300 ranges: per group the any node, and three atoms each reading 300 values.
    const long = step({ custom: [entry(allow)] }, estate(300));
    expect(long.custom.visits).toBe(20 * (1 + 3 * (1 + 300)));
    // The estimate grows with the lists, so a budget the short lists fit refuses the long ones before they run.
    const budget = { rule_visits: 2_000 };
    expect(step({ custom: [entry(allow)], budgets: budget }, estate(10)).custom.evaluated).toEqual(["CR-001"]);
    const refused = step({ custom: [entry(allow)], budgets: budget }, estate(300));
    expect(refused.custom).toMatchObject({ evaluated: [], visits: 0 });
    expect(refused.signals).toEqual([
      expect.objectContaining({
        code: "CUSTOM_RULE_BUDGET",
        facts: expect.objectContaining({ reason: "rule_visits" }),
      }),
    ]);
  });

  it("skips customer rules past the hundredth enabled one", () => {
    const rules = Array.from({ length: 101 }, (_, i) =>
      entry({ ...IMDS1, id: `CR-${String(i + 1).padStart(3, "0")}` }),
    );
    const r = step({ custom: rules });
    expect(r.custom.evaluated).toHaveLength(100);
    expect(r.signals).toEqual([expect.objectContaining({ code: "CUSTOM_RULE_BUDGET", subject: "CR-101" })]);
  });

  it("hands event rules to the lane and evaluates none here", () => {
    const ev = rule({ over: "event", calls: ["iam.amazonaws.com|CreateUser"], where: { eq: ["mfa", false] } });
    const r = step({ custom: [entry(ev)] });
    expect(r.lane).toEqual(["CR-001"]);
    expect(r.findings).toEqual([]);
  });

  it("leaves the vendor code rules' result exactly as it is without written rules, even with a customer group over budget", () => {
    const records = estate();
    const ctx = ctxWith(records);
    const alone = runEngine(RULES, ctx, "detect");
    const over = Array.from({ length: 120 }, (_, i) => entry({ ...IMDS1, id: `CR-${String(i + 1).padStart(3, "0")}` }));
    const withCustom = runDetectStep(RULES, ctxWith(records), {
      keyed,
      pack: [pack(NO_VERSIONING)],
      custom: over,
      budgets: { group_visits: 10 },
    });
    expect(withCustom.engine).toEqual(alone);
    expect(withCustom.custom?.pack.evaluated).toEqual(["P-001"]);
    expect(withCustom.custom?.signals.some((s) => s.code === "CUSTOM_RULE_BUDGET")).toBe(true);
    expect(runDetectStep(RULES, ctxWith(records), undefined).custom).toBeNull();
  });
});
