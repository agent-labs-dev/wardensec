import type { EvidenceRecord } from "../../src/model/evidence.js";
import { ctxWith } from "../../src/rules/custom/__fixtures__/ctx.js";
import { instance, keyed, NOW, norm, role, rule } from "../../src/rules/custom/__fixtures__/estate.js";
import { type CustomEntry, type CustomStepResult, runCustomRules } from "../../src/rules/custom/engine.js";
import type { P, Wdc1Rule } from "../../src/rules/custom/types.js";

// The written-rule budgets, held by a benchmark: a full customer group (100 rules) and a full pack (100 rules), each
// rule as large as WDC1 admits that still fits the per-rule budget over the estate, run over one snapshot.

export interface BenchResult {
  readonly records: number;
  readonly result: CustomStepResult;
  readonly wall_ms: number;
  // Both groups' CPU, measured around the call (the engine's own clock is replaced when `enforce_cpu` is false).
  readonly cpu_ms: number;
}

// A 12-node predicate over an instance's plain fields: an all of four any-groups of two atoms each, plus one more atom.
const WHERE: P = {
  all: [
    { any: [{ eq: ["MetadataOptions.HttpTokens", "optional"] }, { exists: "PublicIpAddress" }] },
    { any: [{ ge: ["LaunchTime", 30] }, { eq: ["EnaSupport", true] }] },
    { any: [{ exists: "IamInstanceProfile.Arn" }, { eq: ["SourceDestCheck", false] }] },
    { eq: ["account", "123456789012"] },
  ],
};

export function benchEstate(instances: number): EvidenceRecord[] {
  const out: EvidenceRecord[] = [];
  for (let i = 0; i < instances; i += 1)
    out.push(
      instance(i, { tokens: i % 3 === 0 ? "optional" : "required", ...(i % 2 === 0 ? { profile: i % 50 } : {}) }),
    );
  for (let i = 0; i < 50; i += 1) out.push(role(i, { profiles: [i] }));
  return out;
}

export function benchRule(id = "CR-001"): Wdc1Rule {
  return rule(
    {
      over: "asset",
      kind: "ec2.instance",
      where: WHERE,
      join: { via: "instance_role", where: { lt: ["CreateDate", 30] }, mode: "none" },
    },
    { id: id as never },
  );
}

function group(n: number, provenance: "custom" | "pack"): CustomEntry[] {
  return Array.from({ length: n }, (_, i) => {
    const body: Wdc1Rule = benchRule(
      provenance === "pack" ? `P-${String(i).padStart(3, "0")}` : `CR-${String(i).padStart(3, "0")}`,
    );
    return { body, provenance, enabled_by: "b".repeat(64), severity: body.severity };
  });
}

export function benchCustomRules(instances: number, rules = 100, enforce_cpu = true): BenchResult {
  const records = benchEstate(instances);
  const ctx = ctxWith(records);
  const t0 = performance.now();
  const c0 = process.cpuUsage();
  const result = runCustomRules({
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: NOW,
    hub_account: ctx.run.hub_account,
    keyed,
    pack: group(rules, "pack"),
    custom: group(rules, "custom"),
    // Every match is already on the board: the bench measures evaluation, not the output cap.
    previous: new Set(),
    budgets: { max_new_findings: Number.MAX_SAFE_INTEGER },
    ...(enforce_cpu ? {} : { cpu_ms: () => 0 }),
  });
  const c = process.cpuUsage(c0);
  return { records: records.length, result, wall_ms: performance.now() - t0, cpu_ms: (c.user + c.system) / 1000 };
}

// List fields an attacker can lengthen.
export function longListEstate(groups: number, ranges: number): EvidenceRecord[] {
  return Array.from({ length: groups }, (_, n) =>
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
          IpRanges: Array.from({ length: ranges }, (_, i) => ({ CidrIp: `10.${(i >> 8) & 255}.${i & 255}.0/24` })),
        },
      ],
    }),
  );
}

export function longListRule(blocks: number, atoms: number): Wdc1Rule {
  const cidrs = Array.from({ length: 4 }, (_, i) => `192.168.${i}.0/24`);
  const atom: P = { cidr_in: ["IpPermissions[].IpRanges[].CidrIp", cidrs] };
  return rule({
    over: "asset",
    kind: "ec2.security_group",
    where: { all: Array.from({ length: blocks }, () => ({ any: Array.from({ length: atoms }, () => atom) })) },
  });
}

export function benchLongLists(groups: number, ranges: number, blocks: number, atoms: number): BenchResult {
  const records = longListEstate(groups, ranges);
  const ctx = ctxWith(records);
  const body = longListRule(blocks, atoms);
  const t0 = performance.now();
  const c0 = process.cpuUsage();
  const result = runCustomRules({
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: NOW,
    hub_account: ctx.run.hub_account,
    keyed,
    pack: [],
    custom: [{ body, provenance: "custom", enabled_by: "b".repeat(64), severity: body.severity }],
  });
  const c = process.cpuUsage(c0);
  return { records: records.length, result, wall_ms: performance.now() - t0, cpu_ms: (c.user + c.system) / 1000 };
}
