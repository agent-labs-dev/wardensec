import { describe, expect, it } from "vitest";
import { type EvidenceRecord, sha256Hex } from "../../model/index.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { type GlobRegistries, newGlobRegistries } from "../../normalise/globs.js";
import { protectedInputs } from "../__fixtures__/finding-admission.js";
import { runDetectStep, runEngine } from "../engine.js";
import { RULES } from "../index.js";
import { ctxWith, entry } from "./__fixtures__/ctx.js";
import {
  accessKey,
  bucket,
  ctxFor,
  instance,
  keyed,
  norm,
  role,
  rule,
  securityGroup,
  user,
} from "./__fixtures__/estate.js";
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

  describe("a rule over none of the joined records", () => {
    const LONELY_GROUP = rule({
      over: "asset",
      kind: "ec2.security_group",
      where: { exists: "GroupId" },
      join: { via: "security_group_instances", where: { exists: "id" }, mode: "none" },
    } as Wdc1Rule["match"]);
    const LONELY_KEY = rule({
      over: "asset",
      kind: "iam.access_key",
      where: { exists: "UserId" },
      join: { via: "access_key_user", where: { exists: "id" }, mode: "none" },
    } as Wdc1Rule["match"]);
    const UNKEYED = rule({
      over: "asset",
      kind: "s3.bucket",
      where: { exists: "Encryption.Rules[].ApplyServerSideEncryptionByDefault.KMSMasterKeyID" },
      join: { via: "bucket_kms_key", where: { exists: "Arn" }, mode: "none" },
    } as Wdc1Rule["match"]);
    type Receipts = Parameters<typeof ctxWith>[1];
    const at = <T extends { source: object }>(r: T, region: string): T => ({ ...r, source: { ...r.source, region } });
    const over = (body: Wdc1Rule, records: Parameters<typeof ctxWith>[0], receipts?: Receipts) => {
      const ctx = ctxWith(records, receipts);
      return runCustomRules({
        snapshot: ctx.snapshot,
        coverage: ctx.coverage,
        now: ctx.clock.now,
        hub_account: ctx.run.hub_account,
        keyed,
        pack: [],
        custom: [entry(body)],
      });
    };
    const has =
      (collector: string, region: string, change: Record<string, unknown>): Receipts =>
      (rs) =>
        rs.flatMap((r) => (r.collector === collector ? [r, { ...r, region, ...change }] : [r]));

    it("fires where the joined kind was read whole, whichever scope it is read in", () => {
      expect(over(LONELY_GROUP, [securityGroup(1)]).findings).toHaveLength(1);
      // Users are read account-wide, beside a key of any Region.
      expect(over(LONELY_KEY, [accessKey(1, { user: 1 })]).findings).toHaveLength(1);
      expect(over(LONELY_KEY, [accessKey(1, { user: 1 }), user(1)]).findings).toEqual([]);
      expect(over(UNKEYED, [bucket(1, { key: 1 })]).findings).toHaveLength(1);
    });

    it.each<[string, Record<string, unknown>]>([
      ["PARTIAL", { status: "PARTIAL", reason: "Throttled", next_token_exhausted: false }],
      ["FAILED", { status: "FAILED", reason: "AccessDenied" }],
    ])("holds a record whose own Region was read %s, and still judges the others", (status, change) => {
      const far = at(securityGroup(2), "eu-west-1");
      const r = over(LONELY_GROUP, [securityGroup(1), far], has("ec2", "eu-west-1", change));
      expect(r.findings.map((f) => f.eid)).toEqual([securityGroup(1).eid]);
      expect(r.unobserved.filter((u) => u.need === "ec2.instance")).toEqual([
        expect.objectContaining({ scope: { account: far.source.account, region: "eu-west-1" }, status }),
      ]);
    });

    it("holds a record whose Region has no receipt, and names the scope once", () => {
      const far = [at(securityGroup(2), "eu-west-1"), at(securityGroup(3), "eu-west-1")];
      const r = over(LONELY_GROUP, far);
      expect(r.findings).toEqual([]);
      expect(r.unobserved).toEqual([
        {
          rule_id: "CR-001",
          provenance: "custom",
          need: "ec2.instance",
          scope: { account: far[0]?.source.account, region: "eu-west-1" },
          status: "ABSENT",
        },
      ]);
    });

    it("holds a bucket whose keys, read in the bucket's own Region, were not", () => {
      const b = bucket(1, { key: 1 });
      const abroad = { ...b, material: { ...b.material, Location: "eu-west-1" } };
      const r = over(UNKEYED, [abroad]);
      expect(r.findings).toEqual([]);
      // Named where the bucket's row stands on the board, so the row is held.
      expect(r.unobserved).toEqual([
        expect.objectContaining({ need: "kms.key", scope: { account: b.source.account, region: b.source.region } }),
      ]);
      expect(over(UNKEYED, [abroad], has("kms", "eu-west-1", {})).findings).toHaveLength(1);
    });

    it("holds a record while a declared gap leaves the joined kind unread", () => {
      const gap = { code: "KeyPolicyRefusedRead", subject: "keys", counted: 1, total: 1, members_hash: "0".repeat(64) };
      const declared: Receipts = (rs) => rs.map((r) => (r.collector === "kms" ? { ...r, declared: [gap] } : r));
      const r = over(UNKEYED, [bucket(1, { key: 1 })], declared);
      expect(r.findings).toEqual([]);
      expect(r.unobserved).toEqual([expect.objectContaining({ need: "kms.key", status: "PARTIAL" })]);
    });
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

describe("a network inside another", () => {
  const V4 = "IpPermissions[].IpRanges[].CidrIp";
  const V6 = "IpPermissions[].Ipv6Ranges[].CidrIpv6";
  const inside = (field: string, ...nets: string[]) =>
    rule({ over: "asset", kind: "ec2.security_group", where: { cidr_in: [field, nets] } });
  // One group whose ranges are these, read by this run: its registry holds what each stored hash stands for.
  const read = (globs: GlobRegistries, ...ranges: string[]) => {
    const v6 = ranges.filter((r) => r.includes(":"));
    const v4 = ranges.filter((r) => !r.includes(":"));
    const r = normaliseEvidence(
      "ec2.security_group",
      {
        GroupId: "sg-0000000000000000a",
        VpcId: "vpc-0000000000000000a",
        OwnerId: "123456789012",
        GroupName: "group-a",
        IpPermissions: [
          {
            IpProtocol: "tcp",
            FromPort: 443,
            ToPort: 443,
            IpRanges: v4.map((CidrIp) => ({ CidrIp })),
            Ipv6Ranges: v6.map((CidrIpv6) => ({ CidrIpv6 })),
          },
        ],
      },
      { ...ctxFor(), globs },
    );
    if (!r.ok) throw new Error(r.reason);
    return r.record;
  };
  const run = (body: Wdc1Rule, ...ranges: string[]) => {
    const globs = newGlobRegistries();
    const record = read(globs, ...ranges);
    return step({ custom: [entry(body)], networkOf: (h) => globs.networks.networkOf(h) }, [record]);
  };

  it.each([
    // The network itself, its first and last addresses, and a narrower network in it.
    ["10.20.0.0/16", "10.20.0.0/16", true],
    ["10.20.0.0/16", "10.20.0.0/32", true],
    ["10.20.0.0/16", "10.20.255.255/32", true],
    ["10.20.0.0/16", "10.20.128.0/17", true],
    // The address before, the address after, a network that holds it, and one that only shares its start.
    ["10.20.0.0/16", "10.19.255.255/32", false],
    ["10.20.0.0/16", "10.21.0.0/32", false],
    ["10.20.0.0/16", "10.0.0.0/8", false],
    ["10.20.0.0/16", "10.20.0.0/15", false],
    // The any-address is stored as text, and everything of its family is inside it.
    ["10.20.0.0/16", "0.0.0.0/0", false],
    ["0.0.0.0/0", "10.20.0.0/16", true],
    ["0.0.0.0/0", "0.0.0.0/0", true],
    // A literal of one address.
    ["192.0.2.7", "192.0.2.7/32", true],
    ["192.0.2.7", "192.0.2.6/31", false],
  ])("IPv4: of %s, a group open to %s is %s", (net, range, held) => {
    const r = run(inside(V4, net), range);
    expect(r.findings).toHaveLength(held ? 1 : 0);
    expect(r.unobserved).toEqual([]);
  });

  it.each([
    ["2001:db8::/32", "2001:db8::/32", true],
    ["2001:db8::/32", "2001:db8:1::/48", true],
    ["2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128", true],
    // The same network written out in full.
    ["2001:db8::/32", "2001:0db8:0000:0000:0000:0000:0000:0000/32", true],
    ["2001:db8::/32", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff/128", false],
    ["2001:db8::/32", "2001:db9::/128", false],
    ["2001:db8::/32", "2001:d00::/24", false],
    ["2001:db8::/32", "::/0", false],
    ["::/0", "2001:db8::/32", true],
  ])("IPv6: of %s, a group open to %s is %s", (net, range, held) => {
    expect(run(inside(V6, net), range).findings).toHaveLength(held ? 1 : 0);
  });

  it("never puts one family inside the other", () => {
    expect(run(inside(V6, "0.0.0.0/0"), "2001:db8::/32").findings).toEqual([]);
    expect(run(inside(V4, "::/0"), "10.0.0.0/8").findings).toEqual([]);
  });

  it("holds when any range of the record is inside any network of the rule", () => {
    expect(run(inside(V4, "192.0.2.0/24", "10.0.0.0/8"), "198.51.100.0/24", "10.1.2.0/24").findings).toHaveLength(1);
    expect(run(inside(V4, "192.0.2.0/24", "10.0.0.0/8"), "198.51.100.0/24").findings).toEqual([]);
  });

  it("refuses a network it cannot read, and a rule that lists none", () => {
    for (const nets of [["10.0.0.0/33"], ["10.0.0/8"], ["10.0.0.0/-1"], ["2001:db8::/129"], ["office"], [""], []]) {
      const r = run({ ...inside(V4, "10.0.0.0/8"), ...{ match: inside(V4, ...nets).match } }, "10.1.0.0/16");
      expect(r.findings, String(nets)).toEqual([]);
      expect(
        r.signals.map((s) => s.code),
        String(nets),
      ).toEqual(["CUSTOM_RULE_INVALID"]);
    }
  });

  // A record of an earlier run carries only the hash of its networks.
  describe("whose record this run did not read", () => {
    const old = (...ranges: string[]) => read(newGlobRegistries(), ...ranges);
    const held = (body: Wdc1Rule, record: EvidenceRecord) =>
      step({ custom: [entry(body)], networkOf: () => undefined }, [record]);
    const PLACE = { need: "ec2.security_group", status: "PARTIAL" };

    it("still finds the network the rule names itself", () => {
      const r = held(inside(V4, "10.1.0.0/16"), old("10.1.0.0/16"));
      expect(r.findings).toHaveLength(1);
      expect(r.unobserved).toEqual([]);
    });

    it("says it cannot tell, so the row standing on the board is held", () => {
      const r = held(inside(V4, "10.0.0.0/8"), old("10.1.0.0/16"));
      expect(r.findings).toEqual([]);
      expect(r.unobserved).toMatchObject([PLACE]);
    });

    it("never takes what it cannot tell for a no, under a not either", () => {
      const not = rule({
        over: "asset",
        kind: "ec2.security_group",
        where: { not: { cidr_in: [V4, ["10.0.0.0/8"]] } },
      });
      const r = held(not, old("10.1.0.0/16"));
      expect(r.findings).toEqual([]);
      expect(r.unobserved).toMatchObject([PLACE]);
      expect(held(not, old("0.0.0.0/0")).findings).toHaveLength(1);
    });

    it("answers no when another condition settles it", () => {
      const both = rule({
        over: "asset",
        kind: "ec2.security_group",
        where: { all: [{ cidr_in: [V4, ["10.0.0.0/8"]] }, { eq: ["IpPermissions[].FromPort", 22] }] },
      });
      const r = held(both, old("10.1.0.0/16"));
      expect(r.findings).toEqual([]);
      expect(r.unobserved).toEqual([]);
    });
  });
});
