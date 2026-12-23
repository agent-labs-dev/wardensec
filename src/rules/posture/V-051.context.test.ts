import { describe, expect, it } from "vitest";
import type { CollectorReceipt, EventRecord, EvidenceRecord, Finding } from "../../model/index.js";
import { eidFor } from "../../model/index.js";
import { ACCOUNT, baseInput, event, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { h } from "../__fixtures__/V-010.js";
import { database, group, instance, kmsKey, v051Receipts, volume } from "../__fixtures__/V-051.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V051 } from "./V-051.js";

// What V-051 cannot prove, it does not lower. Regional storage reads cover only some key users.

function run(evidence: EvidenceRecord[], events: EventRecord[] = [], receipts = v051Receipts()): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, events, receipts })));
  const out = runEngine([V051], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

// An interface as the collector's filtered read returns it: an endpoint's, carrying some other group.
function eni(id: string, groups: readonly string[]): EvidenceRecord {
  const base = instance(`eni-host-${id}`, []);
  return {
    ...base,
    source: {
      ...base.source,
      api: "ec2:DescribeNetworkInterfaces",
      request: { Filter: "description", Prefixes: "control_plane+endpoint" },
    },
    eid: eidFor("ec2.eni", ACCOUNT, REGION, `eni|${id}`),
    kind: "ec2.eni",
    resource: { ...base.resource, type: "AWS::EC2::NetworkInterface" },
    material: { InterfaceType: "vpc_endpoint", Groups: groups.map((g) => ({ GroupId_h: h(`sg|${g}`) })) },
  };
}

const only = (fs: readonly Finding[], check: string) => fs.find((f) => f.facts.check === check);

const outcomes = ["missing", "PARTIAL", "FAILED"] as const;
function incomplete(collector: "ec2" | "rds", status: (typeof outcomes)[number]): CollectorReceipt[] {
  return [
    ...v051Receipts().filter((r) => r.collector !== collector),
    receipt(collector, { region: REGION2 }),
    ...(status === "missing" ? [] : [receipt(collector, { status })]),
  ];
}

describe("V-051 keeps its grade where the context is unproven", () => {
  it("never calls a group open on every port unused from a filtered interface read", () => {
    const f = only(run([group("idle", [{ proto: "-1" }]), eni("endpoint", ["elsewhere"])]), "sg_all_world");
    expect(f?.severity.assigned).toBe("medium");
    expect(f?.facts.lowered_by).toBeUndefined();
    expect(f?.facts.interfaces).toBeUndefined();
  });

  it("requires an unfiltered, complete inventory and every group link before saying unused", () => {
    const open = group("idle", [{ proto: "-1" }]);
    const all = (id: string, groups: string[]) => {
      const row = eni(id, groups);
      return {
        ...row,
        source: { ...row.source, api: "ec2:DescribeNetworkInterfaces" as const, request: { Scope: "all_interfaces" } },
      };
    };
    const other = all("endpoint", ["other"]);
    expect(only(run([open, other]), "sg_all_world")).toMatchObject({
      severity: { floor: "low" },
      facts: { interfaces: 0, lowered_by: "no_interface_users" },
      coverage_note: expect.stringContaining("no network interface"),
    });
    for (const rows of [[all("task", ["idle"])], [{ ...other, material: {} }], [eni("old", ["other"])]]) {
      expect(only(run([open, other, ...rows]), "sg_all_world")?.facts.interfaces).toBeUndefined();
    }
    expect(
      only(run([open, other], [], incomplete("ec2", "PARTIAL")), "sg_all_world")?.facts.interfaces,
    ).toBeUndefined();
  });

  it("lowers scheduled deletion only after complete regional storage reads and explains why", () => {
    const scheduled: EventRecord = {
      ...event({ name: "ScheduleKeyDeletion", source: "kms.amazonaws.com", is_deployer: true, type: "AssumedRole" }),
      resources: [{ type: "AWS::KMS::Key", arn_h: h("kms|old"), handle: "res-10" }],
    };
    const f = only(run([kmsKey("old", { state: "PendingDeletion" })], [scheduled]), "kms_pending_deletion");
    expect(f?.severity.assigned).toBe("medium");
    expect(f?.facts.lowered_by).toBe("no_regional_storage_references");
    expect(f?.coverage_note).toContain("Lower grade");
    expect(f?.facts.regional_storage_references).toBe(0);
    expect(f?.coverage_note).toContain("Other uses remain unknown");
  });

  it.each(outcomes)("does not treat a %s storage read as an absence of key references", (status) => {
    for (const collector of ["ec2", "rds"] as const) {
      const f = only(
        run([kmsKey("old", { state: "PendingDeletion" })], [], incomplete(collector, status)),
        "kms_pending_deletion",
      );
      expect(f?.severity.assigned).toBe("high");
      expect(f?.facts.regional_storage_references).toBeUndefined();
    }
  });

  it.each(outcomes)("keeps unproved storage use at Medium when the regional volume read is %s", (status) => {
    const f = only(run([kmsKey("rotation", { rotation: false })], [], incomplete("ec2", status)), "kms_rotation_off");
    expect(f).toMatchObject({ facts: { in_use: "unknown" }, severity: { floor: "medium" } });
  });

  it.each(outcomes)("keeps the database group High when its regional RDS read is %s", (status) => {
    const evidence = [group("open", [{ from: 5432 }], { isDefault: true })];
    const findings = run(evidence, [], incomplete("rds", status));
    const db = only(findings, "sg_database_world");
    const defaultGroup = only(findings, "default_sg_open");
    expect(db).toMatchObject({ severity: { floor: "high" }, facts: { databases_at_least: 0 } });
    expect(defaultGroup).toMatchObject({ severity: { floor: "medium" } });
    expect(db?.facts.databases).toBeUndefined();
  });

  it("keeps a readable world-open database group High when its regional EC2 inventory is partial", () => {
    const evidence = [group("open", [{ from: 5432 }])];
    const f = only(run(evidence, [], incomplete("ec2", "PARTIAL")), "sg_database_world");
    expect(f).toMatchObject({ severity: { floor: "high" }, facts: { instances_at_least: 0 } });
    expect(f?.facts.instances).toBeUndefined();
  });

  it.each(["missing", "FAILED"] as const)("leaves group use unknown when the regional EC2 receipt is %s", (status) => {
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ receipts: incomplete("ec2", status) })));
    const use = ctx.facts.use.securityGroupUsers(ACCOUNT, REGION, h("sg|open"));
    expect(use).toMatchObject({ status: "unknown", unread: ["security groups", "EC2"] });
  });

  it.each([instance("host", []), database("db")])(
    "keeps group use unknown when a %s record omits its links",
    (user) => {
      const a = { ...user, material: { ...user.material } };
      delete a.material.SecurityGroups;
      delete a.material.VpcSecurityGroups;
      const f = only(run([group("open", [{ from: 5432 }]), a]), "sg_database_world");
      expect(f).toMatchObject({ severity: { floor: "high" }, facts: { public_users_at_least: 0 } });
      expect(f?.facts.public_users).toBeUndefined();
    },
  );

  it("only lowers a volume with a complete inventory and an explicit empty attachment list", () => {
    const disk = volume("disk", { encrypted: false });
    const withoutList = { ...disk, material: { ...disk.material } };
    delete withoutList.material.Attachments;
    const complete = only(run([disk]), "ebs_volume_unencrypted");
    const partial = only(run([disk], [], incomplete("ec2", "PARTIAL")), "ebs_volume_unencrypted");
    const omitted = only(run([withoutList]), "ebs_volume_unencrypted");
    expect(complete).toMatchObject({ severity: { floor: "low" }, facts: { attached: false } });
    for (const f of [partial, omitted]) {
      expect(f).toMatchObject({ severity: { floor: "medium" }, coverage_note: "Volume attachments were not read" });
      expect(f?.facts.attached).toBeUndefined();
    }
  });
});
