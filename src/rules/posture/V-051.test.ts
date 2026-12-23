import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { Finding } from "../../model/index.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { decideAllowlists } from "../../policy/allowlists.js";
import { copyFor } from "../../render/templates.js";
import { baseInput, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { h } from "../__fixtures__/V-010.js";
import { nodegroupRecord } from "../__fixtures__/V-013a.js";
import {
  accessKey,
  database,
  ebsDefaults,
  FRESH,
  group,
  instance,
  kmsKey,
  OLD,
  recorder,
  V051_FIXTURES,
  v051Receipts,
  volume,
} from "../__fixtures__/V-051.js";
import { normaliseCtx } from "../__fixtures__/vulns.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { GroupMaterial, openRules, V014B } from "./V-014b.js";
import { TITLES, V051 } from "./V-051.js";

function run(evidence: Input["evidence"], over: Partial<Input> = {}): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, receipts: v051Receipts(), ...over })));
  const out = runEngine([V051], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  const decided = decideAllowlists(out.findings, ctx.events, {
    policy: ctx.policy.policy,
    allowlists: ctx.policy.allowlists,
  });
  return calibrateAll(out.findings, decided.decisions, ["core"]).findings;
}

const checks = (fs: readonly Finding[]): string[] => fs.map((f) => String(f.facts.check)).sort();
const only = (fs: readonly Finding[], check: string): Finding => {
  const f = fs.find((x) => x.facts.check === check);
  if (f === undefined) throw new Error(`no ${check}`);
  return f;
};

describe("V-051 baseline posture checks", () => {
  it.each([
    { active: 0, expected: [REGION, REGION2] },
    { active: 1, expected: [] },
  ])("require active external access in each Region ($active)", ({ active, expected }) => {
    const regions = [REGION, REGION2];
    const evidence = regions.map((region) => {
      const result = normaliseEvidence(
        "accessanalyzer.inventory",
        {
          page: 1,
          active_external: active,
          complete: true,
          classified: true,
        },
        normaliseCtx({ region }),
      );
      if (!result.ok) throw new Error("expected inventory evidence");
      return result.record;
    });
    const receipts = regions.map((region) => receipt("accessanalyzer", { region }));
    const gaps = run(evidence, { receipts }).filter((f) => f.facts.check === "external_analyzer_missing");
    expect(gaps.map((f) => f.region).sort()).toEqual([...expected].sort());
    expect(run(evidence, { receipts: [] })).toEqual([]);
  });

  it("targets a managed node group's subnet when a node has a public IP", () => {
    const groupHash = h("managed");
    const node = instance("managed-node", [], { public: true });
    const group = nodegroupRecord("nodegroup/example/managed/00000000-0000-4000-8000-000000000001");
    const finding = only(
      run([
        { ...node, material: { ...node.material, AutoScalingGroupName_h: groupHash } },
        { ...group, material: { ...group.material, resources: { autoScalingGroups: [{ name_h: groupHash }] } } },
      ]),
      "instance_public_address",
    );
    expect(finding.title).toBe("EKS node has a public address");
    expect(finding.evidence.map((c) => c.ref)).toContain(group.eid);
    expect(copyFor(finding).fix).toContain("private subnets for the node group");
    expect(copyFor(finding).fix).not.toContain("Move the instance");
  });
  it("still files a public node whose launching group no single node group claims, and says the group owns the fix", () => {
    const groupHash = h("managed");
    const node = instance("orphan-node", [], { public: true });
    const group = nodegroupRecord("nodegroup/example/managed/00000000-0000-4000-8000-000000000001");
    const other = nodegroupRecord("nodegroup/example/other/00000000-0000-4000-8000-000000000002");
    const claim = (g: typeof group) => ({
      ...g,
      material: { ...g.material, resources: { autoScalingGroups: [{ name_h: groupHash }] } },
    });
    const launched = { ...node, material: { ...node.material, AutoScalingGroupName_h: groupHash } };
    for (const evidence of [[launched], [launched, claim(group), claim(other)]]) {
      const finding = only(run(evidence), "instance_public_address");
      expect(finding.title).toBe("EC2 instance has a public address");
      expect(finding.facts.nodegroup_join).toBe(evidence.length === 1 ? "group_unmatched" : "ambiguous");
      expect(finding.coverage_note).toContain("no single EKS node group claims");
    }
    const plain = only(run([instance("plain", [], { public: true })]), "instance_public_address");
    expect(plain.facts.nodegroup_join).toBe("none");
    expect(plain.coverage_note).toBeUndefined();
  });

  it("names a shared launch template when two node groups share a public instance's template without an ASG claim", () => {
    const templateHash = h("shared-lt");
    const node = instance("shared-lt-node", [], { public: true });
    const group = nodegroupRecord("nodegroup/example/one/00000000-0000-4000-8000-000000000001");
    const other = nodegroupRecord("nodegroup/example/two/00000000-0000-4000-8000-000000000002");
    const withTemplate = (g: typeof group) => ({
      ...g,
      material: { ...g.material, launchTemplate: { id_h: templateHash } },
    });
    const launched = {
      ...node,
      material: { ...node.material, LaunchTemplate: { LaunchTemplateId_h: templateHash } },
    };
    const finding = only(run([launched, withTemplate(group), withTemplate(other)]), "instance_public_address");
    expect(finding.title).toBe("EC2 instance has a public address");
    expect(finding.facts.nodegroup_join).toBe("ambiguous");
    expect(finding.coverage_note).toContain("Launch template is shared by two or more EKS node groups");
    expect(finding.coverage_note).not.toContain("no single EKS node group claims");
  });

  it("is registered with a contract the engine accepts and a catalog row that agrees", () => {
    expect(RULES).toContain(V051);
    expect(ruleContractViolations(V051)).toEqual([]);
    expect(catalogMismatches(V051, catalogEntry(loadCatalog(), "V-051"))).toEqual([]);
  });

  it("files each world-open class once per group, graded by what uses the group", () => {
    const fs = run([
      group("ssh", [{ from: 22 }, { from: 3389 }]),
      group("db", [{ from: 3306 }, { from: 22 }]),
      instance("web", ["ssh", "db"], { public: true }),
    ]);
    expect(checks(fs)).toEqual(["instance_public_address", "sg_admin_world", "sg_admin_world", "sg_database_world"]);
    // The public instance carries the reachable grade (V-014b); the group takes the higher floor, not the modifier.
    const db = only(fs, "sg_database_world");
    expect(db.severity.floor).toBe("high");
    expect(db.severity.assigned).toBe("high");
    expect(db.exposure.internet).toBe(false);
    expect(db.facts).toMatchObject({ port_class: "database", public_users: 1, instances: 1 });
    expect(db.evidence).toHaveLength(2);
  });

  it("grades a group only private instances use below one a public instance or database uses", () => {
    const priv = only(run([group("ssh", [{ from: 22 }]), instance("a", ["ssh"])]), "sg_admin_world");
    expect(priv.severity.assigned).toBe("medium");
    expect(priv.exposure.internet).toBe(false);
    const viaDb = run([group("pg", [{ from: 5432 }]), database("d", { groups: ["pg"], public: true })]);
    expect(only(viaDb, "sg_database_world").severity.assigned).toBe("high");
    expect(only(run([group("odd", [{ from: 8443 }])]), "sg_port_world").severity.assigned).toBe("low");
  });

  it("files a group open on every port once, as the all class, above its other classes", () => {
    const fs = run([group("wide", [{ proto: "-1" }, { from: 22 }]), instance("w", ["wide"], { public: true })]);
    const all = only(fs, "sg_all_world");
    expect(all.facts).toMatchObject({ port_class: "all", public_users: 1 });
    expect(all.severity.assigned).toBe("high");
    expect(checks(fs)).toEqual(["instance_public_address", "sg_admin_world", "sg_all_world"]);
    expect(only(run([group("range", [{ from: 0, to: 65535 }])]), "sg_all_world").severity.assigned).toBe("medium");
  });

  it("lowers a group every public user of which the policy lists as public by design, and not one with another", () => {
    const policy = {
      policy: { assets: { public_by_design: ["arn:aws:ec2:us-east-1:123456789012:instance/bastion"] } },
      public_by_design_h: [h("i|bastion")],
    };
    const listed = run([group("db", [{ from: 5432 }]), instance("bastion", ["db"], { public: true })], {
      policy,
    } as Partial<Input>);
    const g = only(listed, "sg_database_world");
    expect(g.facts.public_by_design).toBe(true);
    expect(g.severity.assigned).toBe("medium");
    const mixed = run(
      [
        group("db", [{ from: 5432 }]),
        instance("bastion", ["db"], { public: true }),
        instance("web", ["db"], { public: true }),
      ],
      { policy } as Partial<Input>,
    );
    expect(only(mixed, "sg_database_world").facts.public_by_design).toBe(false);
    expect(only(mixed, "sg_database_world").severity.assigned).toBe("high");
  });

  it("reads IPv6 any-address rules and leaves the web ports and narrow ranges alone", () => {
    expect(only(run([group("v6", [{ from: 22, v4: false, v6: true }])]), "sg_admin_world").facts.ipv6).toBe(true);
    expect(run([group("web", [{ from: 80 }, { from: 443 }]), group("narrow", [{ from: 22, v4: false }])])).toEqual([]);
  });

  it("flags the default group by its rules in either direction, never another group's", () => {
    expect(checks(run([group("default", [], { isDefault: true, egress: 1 })]))).toEqual(["default_sg_open"]);
    expect(run([group("default", [], { isDefault: true })])).toEqual([]);
    expect(run([group("other", [], { egress: 1 })])).toEqual([]);
    const used = run([group("default", [], { isDefault: true, egress: 1 }), instance("x", ["default"])]);
    expect(only(used, "default_sg_open").severity.assigned).toBe("medium");
  });

  it("names an active key past 90 days and not a fresh, inactive or decoy one", () => {
    const old = accessKey("old", OLD);
    expect(
      only(run([old, accessKey("new", FRESH), accessKey("off", OLD, "Inactive")]), "key_unrotated").facts.age_days,
    ).toBe(200);
    const embers = {
      key_coverage: [],
      state: [{ kind: "access_key" as const, h: "e".repeat(64), eid: old.eid, found: true }],
    };
    expect(run([old], { embers } as Partial<Input>)).toEqual([]);
  });

  it("grades customer keys by whether a database or volume is encrypted with them", () => {
    const fs = run([
      kmsKey("used", { state: "PendingDeletion" }),
      kmsKey("idle", { rotation: false }),
      volume("v", { key: "used" }),
      kmsKey("aws", { manager: "AWS", state: "PendingDeletion" }),
    ]);
    expect(checks(fs)).toEqual(["kms_pending_deletion", "kms_rotation_off"]);
    expect(only(fs, "kms_pending_deletion").severity).toMatchObject({ assigned: "high", ceiling: "critical" });
    const unlinked = run([kmsKey("unlinked", { state: "PendingDeletion" })]);
    expect(only(unlinked, "kms_pending_deletion").severity).toMatchObject({ assigned: "medium", ceiling: "high" });
    expect(only(fs, "kms_rotation_off")).toMatchObject({
      facts: { in_use: "unknown" },
      severity: { assigned: "medium" },
    });
    const viaDb = run([kmsKey("db", { rotation: false }), database("d", { key: "db" })]);
    expect(only(viaDb, "kms_rotation_off").facts.in_use).toBe(true);
    expect(only(viaDb, "kms_rotation_off").severity.assigned).toBe("medium");
  });

  it("asks rotation only of keys that can rotate: not asymmetric, imported or replica keys", () => {
    expect(
      run([
        kmsKey("sign", { spec: "RSA_2048", rotation: false }),
        kmsKey("imported", { origin: "EXTERNAL", rotation: false }),
        kmsKey("replica", { replica: true, rotation: false }),
      ]),
    ).toEqual([]);
    expect(checks(run([kmsKey("primary", { replica: false, rotation: false })]))).toEqual(["kms_rotation_off"]);
    // A replica scheduled for deletion is still named: its deletion is its own.
    expect(checks(run([kmsKey("replica", { replica: true, state: "PendingDeletion" })]))).toEqual([
      "kms_pending_deletion",
    ]);
  });

  it("raises a database without minor upgrades when it is publicly accessible", () => {
    expect(only(run([database("p", { minor: false })]), "rds_minor_upgrades_off").severity.assigned).toBe("medium");
    expect(only(run([database("p", { minor: false, public: true })]), "rds_minor_upgrades_off").severity.assigned).toBe(
      "high",
    );
  });

  it("leaves RDS Custom alone: AWS requires its minor upgrades off", () => {
    expect(run([database("c", { minor: false, engine: "custom-sqlserver-se" })])).toEqual([]);
  });

  it("holds a recording recorder to every resource type and leaves a stopped one to V-024", () => {
    expect(checks(run([recorder({ exclusions: 3 })]))).toEqual(["config_scope_partial"]);
    expect(run([recorder({ recording: false, allSupported: false })])).toEqual([]);
    const inclusion = only(run([recorder({ allSupported: false })]), "config_scope_partial");
    expect(inclusion.facts).toMatchObject({ all_supported: false, exclusions: 0 });
  });

  it("accepts the global IAM types excluded where another recorder of the account records them", () => {
    const west = recorder({ name: "west", region: "us-west-2", exclusions: 4, other: 0 });
    expect(run([recorder(), west])).toEqual([]);
    // Excluded everywhere: nothing records IAM, so every excluding recorder is named.
    const nowhere = run([recorder({ exclusions: 4, other: 0 }), west]);
    expect(checks(nowhere)).toEqual(["config_scope_partial", "config_scope_partial"]);
    expect(nowhere[0]?.facts).toMatchObject({ exclusions_other: 0, iam_recorded_elsewhere: false });
    // The home region records every type but the global ones: IAM is recorded nowhere.
    expect(checks(run([recorder({ globals: false }), west]))).toEqual(["config_scope_partial"]);
    // Another type excluded beside IAM is partial wherever it is.
    const other = only(
      run([recorder(), recorder({ name: "w", region: "us-west-2", exclusions: 5, other: 1 })]),
      "config_scope_partial",
    );
    expect(other.facts).toMatchObject({ exclusions_other: 1, iam_recorded_elsewhere: true });
  });

  it("grades volumes by attachment and the region default by the instances it runs", () => {
    const fs = run([volume("a", { encrypted: false, attachedTo: "h" }), ebsDefaults(false)]);
    expect(only(fs, "ebs_volume_unencrypted").severity.assigned).toBe("medium");
    expect(only(fs, "ebs_default_unencrypted").severity.assigned).toBe("low");
    const live = run([ebsDefaults(false), instance("h", []), instance("old", [], { state: "terminated" })]);
    expect(only(live, "ebs_default_unencrypted").facts.instances).toBe(1);
    expect(only(live, "ebs_default_unencrypted").severity.assigned).toBe("medium");
    const gone = run([
      ebsDefaults(false),
      instance("a", [], { state: "terminated" }),
      instance("b", [], { state: "shutting-down" }),
    ]);
    expect(only(gone, "ebs_default_unencrypted").severity.assigned).toBe("low");
  });

  it("lowers an unencrypted volume only when its attachment list was read and empty", () => {
    const record = volume("v", { encrypted: false });
    const unattached = only(run([record]), "ebs_volume_unencrypted");
    expect(unattached.severity.assigned).toBe("low");
    expect(unattached.facts.attached).toBe(false);

    delete record.material.Attachments;
    const unread = only(run([record]), "ebs_volume_unencrypted");
    expect(unread.severity.assigned).toBe("medium");
    expect(unread.facts.attached).toBeUndefined();
    expect(unread.coverage_note).toBe("Volume attachments were not read");
  });

  it("leaves volumes that are going or gone", () => {
    for (const state of ["deleting", "deleted", "error"])
      expect(run([volume("v", { encrypted: false, state })]), state).toEqual([]);
    expect(checks(run([volume("v", { encrypted: false, state: "creating" })]))).toEqual(["ebs_volume_unencrypted"]);
  });

  it("declares every title it emits", () => {
    expect(new Set(V051.titles)).toEqual(new Set([...Object.values(TITLES), "EKS node has a public address"]));
  });

  it.each(V051_FIXTURES.map((f) => [f.path]))("passes %s", (path) => {
    expect(runFixture(V051, loadRuleFixture(path)).failures).toEqual([]);
  });
});

it("retains both witnesses for split world ranges and joins public IPv6 interfaces", () => {
  const ctx = normaliseCtx();
  const sg = normaliseEvidence(
    "ec2.security_group",
    {
      GroupId: "sg-1",
      IpPermissions: [
        { IpProtocol: "6", FromPort: 22, ToPort: 22, Ipv6Ranges: [{ CidrIpv6: "::/1" }, { CidrIpv6: "8000::/1" }] },
        { IpProtocol: "17", FromPort: 53, ToPort: 53, IpRanges: [{ CidrIp: "0.0.0.0/1" }] },
        { IpProtocol: "udp", FromPort: 53, ToPort: 53, IpRanges: [{ CidrIp: "128.0.0.0/1" }] },
        { IpProtocol: "6", FromPort: 80, ToPort: 80, IpRanges: [{ CidrIp: "0.0.0.0/1" }] },
      ],
    },
    ctx,
  );
  const host = (address: string) => {
    const result = normaliseEvidence(
      "ec2.instance",
      {
        InstanceId: "i-1",
        State: { Name: "running" },
        SecurityGroups: [{ GroupId: "sg-1" }],
        NetworkInterfaces: [{ Ipv6Addresses: [{ Ipv6Address: address }] }],
      },
      ctx,
    );
    if (!result.ok) throw new Error(result.detail);
    expect(JSON.stringify(result.record)).not.toContain(address);
    return result.record;
  };
  if (!sg.ok) throw new Error(sg.detail);
  const rules = openRules(GroupMaterial.parse(sg.record.material));
  expect(rules.map((r) => r.protocol).sort()).toEqual(["tcp", "udp"]);
  for (const r of rules) expect(r.fields.filter((f) => f.includes("Cidr"))).toHaveLength(2);
  const ipv6 = host("2600:1f18::2");
  expect(host("fd00::2").material.has_public_ipv6).toBeUndefined();
  expect(only(run([ipv6]), "instance_public_address").evidence[0]?.fields).toContain("material.has_public_ipv6");
  const input = RuleCtxInput.parse(baseInput({ evidence: [sg.record, ipv6], receipts: v051Receipts() }));
  const out = runEngine([V014B], buildRuleCtx(input), "detect");
  expect(out.errors).toEqual([]);
  expect(out.findings.map((f) => f.facts.world_ipv6)).toEqual([true]);
});
