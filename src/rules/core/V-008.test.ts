import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  Allowlists,
  EVENT_FAMILIES,
  EVENT_FAMILY_KEYS,
  type EventRequest,
  type Finding,
  Finding as FindingSchema,
  PolicyFile,
  sha256Hex,
} from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { eventFamilyOf, normaliseCloudTrailRecord, plainRequest } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { decideAllowlists } from "../../policy/allowlists.js";
import {
  ACCOUNT,
  healthyReceipts,
  NOW as NOW_ISO,
  OTHER_ACCOUNT,
  PRINCIPAL_H,
  PRINCIPAL_H2,
  REGION,
  REGION2,
  receipt,
} from "../__fixtures__/estate.js";
import {
  amiRecord,
  blockPublicAccessRecord,
  createKeyChainEvents,
  ebsSnapshotRecord,
  ec2Event,
  KEY_ARN_H,
  KEY_ARN_H2,
  KNOWN_EXTERNAL,
  KNOWN_EXTERNAL_ACCOUNT,
  kmsEvent,
  kmsKeyRecord,
  orgEstate,
  rdsClusterRecord,
  rdsEvent,
  rdsExportTaskRecord,
  rdsInstanceRecord,
  rdsSnapshotRecord,
  SHARE_EBS_REQUEST,
  SHARE_RDS_PUBLIC_REQUEST,
  SIBLING_ACCOUNT,
  SNAPSHOT_ARN_H,
  SNAPSHOT_ARN_H2,
  s3Event,
  snapshotEvent,
  snsEvent,
  T_MINUS_10M,
  T_MINUS_30M,
  v008Input,
} from "../__fixtures__/V-008.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { CHECKS, EXPOSURE_INVERSES, TITLES, UNPAIRED_EXPOSURE, UNPROVEN_REWRITES, V008 } from "./V-008.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(v008Input(input)));
  const out = runEngine([V008], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function byCheck(findings: readonly Finding[], check: keyof typeof CHECKS): Finding[] {
  return findings.filter((f) => f.facts.check === check);
}

function one(findings: readonly Finding[], check: keyof typeof CHECKS): Finding {
  const list = byCheck(findings, check);
  expect(list).toHaveLength(1);
  return list[0] as Finding;
}

describe("V-008 snapshot / export exfil: sharing permissions", () => {
  it("flags an EBS snapshot shared with an out-of-org account as CRITICAL with external exposure", () => {
    const out = run({
      evidence: [
        ...orgEstate(),
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60001", { permissions: [{ UserId: OTHER_ACCOUNT }], encrypted: true }),
      ],
    });
    const f = one(out.findings, "ebs_snapshot_shared");
    expect(f).toMatchObject({
      rule_id: "V-008",
      mode: "state",
      region: REGION,
      title: TITLES.ebs_external,
      severity: { floor: "critical", ceiling: "critical", assigned: "critical" },
      exposure: { internet: false, external_principal: true },
      remediation_template: "R-06",
    });
    expect(f.facts).toMatchObject({
      check: "ebs_snapshot_shared",
      check_source: "DT-04",
      public: false,
      targets: 1,
      external_accounts: 1,
      org_accounts: 0,
      org_set: "orgs",
      encrypted: true,
    });
    expect(f.evidence).toHaveLength(1);
    expect(f.evidence[0]?.fields).toEqual(["material.CreateVolumePermissions", "material.Encrypted"]);
    expect(f.resources).toHaveLength(1);
    expect(f.coverage_note).toBeUndefined();
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
  });

  it("grades a public (all) share as internet-exposed and notes the unobserved block-public-access state", () => {
    const out = run({
      evidence: [ebsSnapshotRecord("snap-0a1b2c3d4e5f60002", { permissions: [{ Group: "all" }] })],
    });
    const f = one(out.findings, "ebs_snapshot_shared");
    expect(f.title).toBe(TITLES.ebs_public);
    expect(f.exposure).toEqual({ internet: true, external_principal: false });
    expect(f.facts).toMatchObject({ public: true, targets: 0, block_public_access: "unobserved" });
    expect(f.coverage_note).toMatch(/block-public-access state unobserved.*GetSnapshotBlockPublicAccessState/);
  });

  it("states the region's block-public-access state beside a public share once it is read, with no coverage note", () => {
    const out = run({
      evidence: [
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60002", { permissions: [{ Group: "all" }] }),
        blockPublicAccessRecord("block-new-sharing"),
      ],
    });
    const f = one(out.findings, "ebs_snapshot_shared");
    expect(f.facts).toMatchObject({ public: true, block_public_access: "block-new-sharing" });
    expect(f.severity.assigned).toBe("critical");
    expect(f.coverage_note).toBeUndefined();
  });

  it("treats in-org and unexpired known-external targets as allowed, an expired entry as out-of-org", () => {
    const evidence = [
      ...orgEstate(),
      ebsSnapshotRecord("snap-0a1b2c3d4e5f60003", { permissions: [{ UserId: SIBLING_ACCOUNT }] }),
      ebsSnapshotRecord("snap-0a1b2c3d4e5f60004", { permissions: [{ UserId: KNOWN_EXTERNAL_ACCOUNT }] }),
    ];
    expect(byCheck(run({ evidence }).findings, "ebs_snapshot_shared")).toEqual([]);
    const expired = run({
      evidence,
      policy: { allowlists: { known_external_accounts: [{ ...KNOWN_EXTERNAL, expires: "2026-01-01" }] } },
    });
    const f = one(expired.findings, "ebs_snapshot_shared");
    expect(f.facts).toMatchObject({ external_accounts: 1, known_external_accounts: 0, org_accounts: 0 });
  });

  it("reports undecided membership when the orgs read failed, and scope accounts only when the org was skipped", () => {
    const evidence = [ebsSnapshotRecord("snap-0a1b2c3d4e5f60005", { permissions: [{ UserId: SIBLING_ACCOUNT }] })];
    const failed = run({
      evidence,
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    const f = one(failed.findings, "ebs_snapshot_shared");
    expect(f.facts).toMatchObject({ unknown_accounts: 1, external_accounts: 0, org_set: "unobserved" });
    expect(f.exposure.external_principal).toBe(false);
    expect(f.title).toBe(TITLES.share_unknown);
    expect(f.coverage_note).toMatch(/orgs receipt not OK/);

    const skipped = run({
      evidence: [...evidence, ebsSnapshotRecord("snap-0a1b2c3d4e5f60006", { permissions: [{ UserId: ACCOUNT }] })],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" }),
      ],
    });
    const g = one(skipped.findings, "ebs_snapshot_shared");
    expect(g.facts).toMatchObject({ external_accounts: 1, unknown_accounts: 0, org_set: "scope" });
    expect(g.coverage_note).toBeUndefined();
  });

  it("flags AMIs by the Public flag or launch permissions, and RDS snapshots by restore values", () => {
    const out = run({
      evidence: [
        ...orgEstate(),
        amiRecord("ami-0a1b2c3d4e5f60007", { public: true }),
        amiRecord("ami-0a1b2c3d4e5f60008", { permissions: [{ UserId: OTHER_ACCOUNT }] }),
        amiRecord("ami-0a1b2c3d4e5f60009", { permissions: [{ UserId: SIBLING_ACCOUNT }] }),
        rdsSnapshotRecord("arn:rds:snapshot:0010", { restore: ["all"], encrypted: true }),
        rdsSnapshotRecord("arn:rds:snapshot:0011", { restore: [SIBLING_ACCOUNT] }),
        rdsSnapshotRecord("arn:rds:snapshot:0012", { restore: [] }),
      ],
    });
    const amis = byCheck(out.findings, "ami_shared");
    expect(amis.map((f) => f.title).sort()).toEqual([TITLES.ami_external, TITLES.ami_public].sort());
    expect(amis.find((f) => f.facts.public === true)?.evidence[0]?.fields).toEqual(["material.Public"]);
    const rds = one(out.findings, "rds_snapshot_shared");
    expect(rds).toMatchObject({ title: TITLES.rds_snapshot_public, exposure: { internet: true } });
    expect(rds.facts).toMatchObject({ public: true, encrypted: true, org_accounts: 0 });
    expect(rds.evidence[0]?.fields).toEqual(["material.Encrypted", "material.Restore"]);
  });

  it("emits nothing for block-public-access while every region read blocks all sharing", () => {
    const out = run({
      evidence: [
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60040"),
        blockPublicAccessRecord("block-all-sharing"),
        blockPublicAccessRecord("block-all-sharing", { region: REGION2 }),
      ],
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    });
    expect(out.findings).toEqual([]);
  });

  it("an unblocked region holding a snapshot is one MEDIUM finding for the account, citing that region's record", () => {
    const unblocked = blockPublicAccessRecord("unblocked", { region: REGION2 });
    const out = run({
      evidence: [
        blockPublicAccessRecord("block-all-sharing"),
        unblocked,
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60041", { region: REGION2 }),
      ],
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    });
    expect(out.findings).toHaveLength(1);
    const f = one(out.findings, "block_public_access");
    expect(f).toMatchObject({
      state: "NEW",
      title: TITLES.block_public_access_unblocked,
      account: ACCOUNT,
      severity: { floor: "medium", ceiling: "medium", assigned: "medium" },
      exposure: { internet: false, external_principal: false },
      remediation_template: "R-06",
    });
    // The account's finding, not a region's.
    expect(f.region).toBeUndefined();
    expect(f.facts).toEqual({
      check: "block_public_access",
      check_source: "DT-04",
      regions_read: 2,
      regions_unblocked: 1,
      regions_unblocked_with_snapshots: 1,
      regions_block_new_only: 0,
    });
    expect(f.evidence.map((c) => [c.ref, c.fields])).toEqual([[unblocked.eid, ["material.State"]]]);
    expect(f.coverage_note).toBeUndefined();
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
  });

  it("grades an unblocked region LOW while it holds no snapshot, and block-new-sharing LOW wherever it is", () => {
    // The snapshot sits in the region that blocks everything: the unblocked one is empty.
    const empty = run({
      evidence: [
        blockPublicAccessRecord("block-all-sharing"),
        blockPublicAccessRecord("unblocked", { region: REGION2 }),
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60042"),
      ],
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    });
    const low = one(empty.findings, "block_public_access");
    expect(low.title).toBe(TITLES.block_public_access_unblocked);
    expect(low.severity).toMatchObject({ floor: "low", ceiling: "medium", assigned: "low" });
    expect(low.facts).toMatchObject({ regions_unblocked: 1, regions_unblocked_with_snapshots: 0 });

    const newOnly = run({
      evidence: [blockPublicAccessRecord("block-new-sharing"), ebsSnapshotRecord("snap-0a1b2c3d4e5f60043")],
    });
    const g = one(newOnly.findings, "block_public_access");
    expect(g.title).toBe(TITLES.block_public_access_new_only);
    expect(g.severity).toMatchObject({ floor: "low", assigned: "low" });
    expect(g.facts).toMatchObject({ regions_read: 1, regions_unblocked: 0, regions_block_new_only: 1 });
    // One identity per account whatever the membership: a region hardening is CHANGED or RESOLVED, never a new row.
    expect(g.fingerprint).toBe(low.fingerprint);
  });

  it("skips a region whose ec2 read left no usable receipt (I9), without costing the account its finding", () => {
    const out = run({
      evidence: [
        blockPublicAccessRecord("block-new-sharing"),
        blockPublicAccessRecord("unblocked", { region: REGION2 }),
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60044", { region: REGION2 }),
      ],
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2, status: "FAILED", reason: "AccessDenied" })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    });
    const f = one(out.findings, "block_public_access");
    expect(f.severity.assigned).toBe("low");
    expect(f.facts).toMatchObject({ regions_read: 1, regions_unblocked: 0, regions_block_new_only: 1 });
    expect(f.evidence).toHaveLength(1);
    expect(out.unobserved).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          need: "ec2.snapshot_block_public_access",
          scope: { account: ACCOUNT, region: REGION2 },
        }),
      ]),
    );
  });

  it("is one finding per account, and cites at most 25 weak regions while counting them all", () => {
    // Region-shaped tokens, none of them a real region: only their number matters here.
    const regions = Array.from(
      { length: 27 },
      (_, i) => `eu-zone${String.fromCharCode(97 + (i % 26))}${i >= 26 ? "x" : ""}-1`,
    );
    const out = run({
      evidence: [
        ...regions.map((region) => blockPublicAccessRecord("unblocked", { region })),
        blockPublicAccessRecord("unblocked", { account: OTHER_ACCOUNT }),
      ],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "ec2"),
        ...regions.map((region) => receipt("ec2", { region })),
        receipt("ec2", { account: OTHER_ACCOUNT }),
      ],
      regions_by_account: { [ACCOUNT]: regions, [OTHER_ACCOUNT]: [REGION] },
    });
    const findings = byCheck(out.findings, "block_public_access");
    expect(findings.map((f) => f.account).sort()).toEqual([ACCOUNT, OTHER_ACCOUNT].sort());
    const wide = findings.find((f) => f.account === ACCOUNT) as Finding;
    expect(wide.evidence).toHaveLength(25);
    expect(wide.facts).toMatchObject({
      regions_read: 27,
      regions_unblocked: 27,
      evidence_joined: 27,
      evidence_truncated: true,
    });
    expect(findings.find((f) => f.account === OTHER_ACCOUNT)?.facts.evidence_truncated).toBeUndefined();
  });

  it("no region read: one UNOBSERVED finding per account that owns snapshots, naming the ec2 collector and API", () => {
    const out = run({
      evidence: [
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60013"),
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60014"),
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60015", { region: REGION2 }),
      ],
      receipts: [...healthyReceipts(), receipt("ec2", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    });
    expect(out.findings).toHaveLength(1);
    const f = one(out.findings, "block_public_access");
    expect(f).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.block_public_access_unobserved,
      account: ACCOUNT,
      // The worst the observed form could be for an account that owns snapshots, and never the rule's CRITICAL.
      severity: { floor: "medium", ceiling: "medium", assigned: "medium" },
      exposure: { internet: false, external_principal: false },
    });
    expect(f.region).toBeUndefined();
    expect(f.facts).toMatchObject({
      check: "block_public_access",
      check_source: "DT-04",
      collector: "ec2",
      api: "ec2:GetSnapshotBlockPublicAccessState",
      observed: false,
      regions: 2,
      snapshots: 3,
    });
    expect(f.evidence).toHaveLength(2);
    expect(f.coverage_note).toMatch(/GetSnapshotBlockPublicAccessState left no record in any region/);
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
    // An account with no snapshots has nothing the setting governs to anchor on: the ec2 receipts speak for it.
    expect(run({ evidence: [amiRecord("ami-0a1b2c3d4e5f60016")] }).findings).toEqual([]);
    // A record whose State this build's spec dropped is a region not read, never a region blocked.
    const stateless = run({ evidence: [ebsSnapshotRecord("snap-0a1b2c3d4e5f60013"), blockPublicAccessRecord(null)] });
    expect(one(stateless.findings, "block_public_access").state).toBe("UNOBSERVED");
  });
});

describe("V-008 RDS publicly accessible", () => {
  it("flags public instances and clusters; public-by-design is decided only when the policy lists nothing", () => {
    const evidence = [
      rdsInstanceRecord("db-PUBLIC00000000017", { publiclyAccessible: true }),
      rdsClusterRecord("cluster-PRIVATE00018", { publiclyAccessible: false }),
      rdsClusterRecord("cluster-PUBLIC000019", { publiclyAccessible: true }),
    ];
    const decided = byCheck(run({ evidence }).findings, "rds_public");
    expect(decided).toHaveLength(2);
    for (const f of decided) {
      expect(f).toMatchObject({ title: TITLES.rds_public, exposure: { internet: true, external_principal: false } });
      expect(f.facts).toMatchObject({ check_source: "NW-02", public_by_design: false, public_by_design_entries: 0 });
      expect(f.coverage_note).toBeUndefined();
      expect(V008.fingerprint(f)).toBe(f.fingerprint);
    }
    expect(decided.map((f) => f.facts.resource_kind).sort()).toEqual(["rds.cluster", "rds.instance"]);

    // The policy's ARNs arrive keyed the way the evidence is: the listed database is public by design, the other
    // is not, and the −1 is calibration's alone.
    const publicByDesign = ["arn:aws:rds:us-east-1:123456789012:db:db-PUBLIC00000000017"];
    const listed = run({
      evidence,
      policy: {
        policy: { assets: { public_by_design: publicByDesign } },
        public_by_design_h: [sha256Hex("arn|db-PUBLIC00000000017").slice(0, 32)],
      },
    });
    const ofKind = (kind: string) =>
      byCheck(listed.findings, "rds_public").find((f) => f.facts.resource_kind === kind) as Finding;
    expect(ofKind("rds.instance").facts).toMatchObject({ public_by_design: true, public_by_design_entries: 1 });
    expect(ofKind("rds.cluster").facts).toMatchObject({ public_by_design: false, public_by_design_entries: 1 });
    expect(listed.findings.every((f) => f.coverage_note === undefined)).toBe(true);
    const decisions = decideAllowlists(listed.findings, [], {
      policy: PolicyFile.parse({ assets: { public_by_design: publicByDesign } }),
      allowlists: Allowlists.parse({}),
    }).decisions;
    expect(decisions.get(ofKind("rds.instance").finding_id)?.public_by_design).toBe(true);
    expect(decisions.get(ofKind("rds.cluster").finding_id)?.public_by_design).toBe(false);
    // A record without an ARN hash leaves membership undecided while entries exist.
    const bare = rdsInstanceRecord("db-NOARN000000000018", { publiclyAccessible: true });
    const stripped = {
      ...bare,
      material: Object.fromEntries(Object.entries(bare.material).filter(([k]) => k !== "DBInstanceArn_h")),
    };
    const undecided = run({
      evidence: [stripped],
      policy: { policy: { assets: { public_by_design: publicByDesign } }, public_by_design_h: [] },
    }).findings[0] as Finding;
    expect(undecided.facts).toMatchObject({ public_by_design_decided: false });
    expect(undecided.facts.public_by_design).toBeUndefined();
    expect(undecided.coverage_note).toMatch(/no ARN hash/);
  });
});

describe("V-008 log clauses", () => {
  it("reports sharing-attribute events by non-deployers, grouping repeats on one resource; deployers and removals do not count", () => {
    const share = (arn_h = SNAPSHOT_ARN_H, extra = {}) =>
      ec2Event({
        name: "ModifySnapshotAttribute",
        request: SHARE_EBS_REQUEST,
        resources: [{ type: "AWS::EC2::Snapshot", arn_h }],
        ...extra,
      });
    const out = run({
      events: [
        share(),
        share(SNAPSHOT_ARN_H, { time: T_MINUS_10M }),
        share(SNAPSHOT_ARN_H2),
        share(SNAPSHOT_ARN_H2, { is_deployer: true }),
        ec2Event({ name: "ModifyImageAttribute", request: { operationType: "remove" } }),
        ec2Event({ name: "ModifyImageAttribute", request: { attribute: "launchPermission" } }),
        rdsEvent({ name: "ModifyDBSnapshotAttribute", request: SHARE_RDS_PUBLIC_REQUEST }),
        rdsEvent({ name: "ModifyDBSnapshotAttribute", request: SHARE_RDS_PUBLIC_REQUEST, error_code: "AccessDenied" }),
      ],
    });
    const shares = byCheck(out.findings, "share_event");
    expect(shares).toHaveLength(3);
    const grouped = shares.find((f) => f.facts.subject_h === SNAPSHOT_ARN_H) as Finding;
    expect(grouped).toMatchObject({
      mode: "log",
      title: TITLES.share_event,
      severity: { assigned: "critical" },
      exposure: { internet: false, external_principal: true },
    });
    expect(grouped.facts).toMatchObject({
      check_source: "DT-04",
      event: "ModifySnapshotAttribute",
      events: 2,
      public: false,
      targets: 2,
      target_org: "external",
      external_accounts: 2,
      deployer: false,
      principal_type: "IAMUser",
    });
    expect(grouped.evidence).toHaveLength(2);
    expect(grouped.evidence.every((c) => c.ref.startsWith("t/"))).toBe(true);
    expect(grouped.resources).toHaveLength(1);
    const single = shares.find((f) => f.facts.subject_h === SNAPSHOT_ARN_H2) as Finding;
    expect(single.facts.events).toBe(1);
    expect(grouped.fingerprint).not.toBe(single.fingerprint);
    const rdsPublic = shares.find((f) => f.facts.event === "ModifyDBSnapshotAttribute") as Finding;
    expect(rdsPublic.exposure.internet).toBe(true);
    expect(rdsPublic.facts).toMatchObject({ public: true, target_org: "unspecified" });
    expect(rdsPublic.facts.anchor_tid).toMatch(/^t\//);
    for (const f of shares) expect(V008.fingerprint(f)).toBe(f.fingerprint);
  });

  it("keeps cross-account snapshot operations critical while membership is unread", () => {
    for (const name of ["CopySnapshot", "CopyDBSnapshot", "RestoreDBInstanceFromDBSnapshot", "StartExportTask"]) {
      const e = (name === "CopySnapshot" ? ec2Event : rdsEvent)({
        name,
        principal_account: OTHER_ACCOUNT,
        in_org: false,
      });
      const row = { ...e, principal: { ...e.principal, org_membership_unknown: true as const } };
      expect(run({ events: [row] }).findings[0]?.severity.floor, name).toBe("critical");
    }
  });

  it("only lowers fully classified internal sharing requests", () => {
    const share = (request: Parameters<typeof ec2Event>[0]) =>
      run({ events: [ec2Event({ name: "ModifySnapshotAttribute", ...request })] }).findings[0];
    const unverified: EventRequest[] = [
      { operationType: "add" },
      { "createVolumePermission.add.count": 1 },
      { "createVolumePermission.add.count": 2, "createVolumePermission.add.userId": ACCOUNT },
    ];
    for (const request of unverified) expect(share({ request })?.severity.floor).toBe("critical");
    expect(
      share({ request: { "createVolumePermission.add.count": 1, "createVolumePermission.add.userId": ACCOUNT } })
        ?.severity.floor,
    ).toBe("low");
  });

  it("does not call a private same-account backup copy critical", () => {
    const copy = rdsEvent({ name: "CopyDBSnapshot", type: "AssumedRole", request: { encrypted: true } });
    const backup = { ...copy, invoked_by: "backup.amazonaws.com" };
    const rows = run({ events: [backup] }).findings;
    expect(rows.some((f) => f.severity.assigned === "critical")).toBe(false);
    const ordinary = run({ events: [copy] }).findings;
    expect(ordinary[0]).toMatchObject({
      facts: { operation: "copy", destination: "unknown" },
      severity: { assigned: "low" },
    });
  });

  it("reports copies, exports and restores by non-deployers; CopySnapshot only when the caller is another account", () => {
    const out = run({
      events: [
        rdsEvent({ name: "StartExportTask" }),
        rdsEvent({ name: "RestoreDBInstanceFromDBSnapshot", request: { publiclyAccessible: true } }),
        rdsEvent({ name: "CopyDBSnapshot", request: { encrypted: true } }),
        rdsEvent({ name: "CopyDBSnapshot", error_code: "AccessDenied", time: T_MINUS_10M }),
        rdsEvent({ name: "StartExportTask", is_deployer: true, time: T_MINUS_10M }),
        ec2Event({ name: "CopySnapshot", request: { sourceRegion: REGION, destinationRegion: REGION2 } }),
        ec2Event({
          name: "CopySnapshot",
          request: { sourceRegion: REGION, destinationRegion: REGION2 },
          principal_account: OTHER_ACCOUNT,
          in_org: false,
          principal_h: PRINCIPAL_H2,
        }),
      ],
    });
    const copies = byCheck(out.findings, "copy_export_event");
    expect(copies.map((f) => f.facts.event).sort()).toEqual([
      "CopyDBSnapshot",
      "CopySnapshot",
      "RestoreDBInstanceFromDBSnapshot",
      "StartExportTask",
    ]);
    const restore = copies.find((f) => f.facts.event === "RestoreDBInstanceFromDBSnapshot") as Finding;
    expect(restore.exposure.internet).toBe(true);
    expect(restore.facts.publicly_accessible).toBe(true);
    const copy = copies.find((f) => f.facts.event === "CopySnapshot") as Finding;
    expect(copy.facts).toMatchObject({
      cross_account_principal: true,
      in_org_principal: false,
      destination_region_differs: true,
    });
    expect(copy.exposure).toEqual({ internet: false, external_principal: true });
    expect(copies.find((f) => f.facts.event === "CopyDBSnapshot")?.facts.encrypted).toBe(true);
    for (const f of copies) {
      expect(f.title).toBe(TITLES.copy_export_event);
      expect(f.facts.check_source).toBe("DT-05");
      expect(V008.fingerprint(f)).toBe(f.fingerprint);
    }
  });

  it("reports ModifyDBInstance(publiclyAccessible) by any principal, deployers included", () => {
    const out = run({
      events: [
        rdsEvent({ name: "ModifyDBInstance", request: { publiclyAccessible: true }, is_deployer: true }),
        rdsEvent({ name: "ModifyDBInstance", request: { publiclyAccessible: false }, time: T_MINUS_10M }),
        rdsEvent({ name: "ModifyDBInstance", request: { deletionProtection: false }, time: T_MINUS_30M }),
      ],
    });
    const f = one(out.findings, "rds_public_event");
    expect(f).toMatchObject({ title: TITLES.rds_public_event, exposure: { internet: true } });
    expect(f.facts).toMatchObject({ check_source: "NW-02", deployer: true, publicly_accessible: true, events: 1 });
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
  });

  it("joins CreateKey by a non-deployer to a later copy or export by the same principal with that key (kms.key)", () => {
    const key = kmsKeyRecord("1234abcd-12ab-34cd-56ef-1234567890ab", { arnH: KEY_ARN_H, manager: "CUSTOMER" });
    const task = rdsExportTaskRecord("export-0001", { kmsKeyH: KEY_ARN_H });
    const out = run({ evidence: [key, task], events: createKeyChainEvents() });
    const f = one(out.findings, "create_key_chain");
    expect(f).toMatchObject({
      mode: "log",
      title: TITLES.create_key_chain,
      severity: { assigned: "critical" },
      exposure: { internet: false, external_principal: false },
    });
    expect(f.facts).toMatchObject({
      check_source: "DT-05",
      key_resolved: true,
      key_record_observed: true,
      key_manager: "CUSTOMER",
      key_uses: 1,
      follow_ups: 1,
      minutes_to_first_use: 20,
      subject_h: KEY_ARN_H,
      events: 2,
    });
    expect(f.evidence.map((c) => c.ref)).toEqual(expect.arrayContaining([key.eid, task.eid]));
    expect(f.evidence.filter((c) => c.ref.startsWith("t/"))).toHaveLength(2);
    expect(f.coverage_note).toBeUndefined();
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
    // The export itself is its own DT-05 finding.
    expect(byCheck(out.findings, "copy_export_event")).toHaveLength(1);
  });

  it("needs the key to have been used: a resolved key with no copy or export under it is not a chain", () => {
    const evidence = [
      kmsKeyRecord("k1", { arnH: KEY_ARN_H }),
      rdsExportTaskRecord("export-0002", { kmsKeyH: KEY_ARN_H2 }),
    ];
    const out = run({ evidence, events: createKeyChainEvents() });
    expect(byCheck(out.findings, "create_key_chain")).toEqual([]);
    expect(byCheck(out.findings, "copy_export_event")).toHaveLength(1);
    // A copied snapshot encrypted under the key is a use as much as an export task.
    const copied = run({
      evidence: [
        kmsKeyRecord("k1", { arnH: KEY_ARN_H }),
        rdsSnapshotRecord("arn:rds:snapshot:0020", { kmsKeyH: KEY_ARN_H }),
      ],
      events: createKeyChainEvents(),
    });
    expect(one(copied.findings, "create_key_chain").facts.key_uses).toBe(1);
  });

  it("requires the same principal and a follow-up after the CreateKey; a deployer CreateKey never joins", () => {
    const evidence = [
      kmsKeyRecord("k1", { arnH: KEY_ARN_H }),
      rdsExportTaskRecord("export-0003", { kmsKeyH: KEY_ARN_H }),
    ];
    const [create, follow] = createKeyChainEvents() as [ReturnType<typeof kmsEvent>, ReturnType<typeof rdsEvent>];
    const other = run({
      evidence,
      events: [create, { ...follow, principal: { ...follow.principal, arn_h: PRINCIPAL_H2 } }],
    });
    expect(byCheck(other.findings, "create_key_chain")).toEqual([]);
    const before = run({
      evidence,
      events: [
        { ...create, time: T_MINUS_10M },
        { ...follow, time: T_MINUS_30M },
      ],
    });
    expect(byCheck(before.findings, "create_key_chain")).toEqual([]);
    const deployer = run({
      evidence,
      events: [{ ...create, principal: { ...create.principal, is_deployer: true } }, follow],
    });
    expect(byCheck(deployer.findings, "create_key_chain")).toEqual([]);
  });

  it("reports a same-principal follow-up even when the CreateKey record names no key, marked unresolved", () => {
    const out = run({
      evidence: [rdsExportTaskRecord("export-0004", { kmsKeyH: KEY_ARN_H })],
      events: [
        kmsEvent({ name: "CreateKey", time: T_MINUS_30M }),
        rdsEvent({ name: "CopyDBSnapshot", time: T_MINUS_10M }),
      ],
    });
    const f = one(out.findings, "create_key_chain");
    expect(f.facts).toMatchObject({ key_resolved: false, key_record_observed: false, key_uses: 0, follow_ups: 1 });
    expect(f.facts.anchor_tid).toMatch(/^t\//);
    expect(f.coverage_note).toMatch(/key join unresolved/);
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
  });

  it("keeps a fingerprint across runs for the same (principal, resource) and separates resources", () => {
    const events = [
      ec2Event({
        name: "ModifySnapshotAttribute",
        request: SHARE_EBS_REQUEST,
        resources: [{ type: "AWS::EC2::Snapshot", arn_h: SNAPSHOT_ARN_H }],
      }),
      ec2Event({
        name: "ModifySnapshotAttribute",
        request: SHARE_EBS_REQUEST,
        resources: [{ type: "AWS::EC2::Snapshot", arn_h: SNAPSHOT_ARN_H2 }],
      }),
    ];
    const a = byCheck(run({ events }).findings, "share_event")
      .map((f) => f.fingerprint)
      .sort();
    const b = byCheck(run({ events }).findings, "share_event")
      .map((f) => f.fingerprint)
      .sort();
    expect(a).toEqual(b);
    expect(new Set(a).size).toBe(2);
  });
});

// an exposure-family write and its inverse on the same resource within 24 hours, by anyone. The pair is the finding: a
// window opened and closed between two snapshots leaves no state to read.
describe("V-008 EXPOSED_THEN_REVERTED (exposure family)", () => {
  const BUCKET_H = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
  const BUCKET_H2 = "efefefefefefefefefefefefefefefef";
  const bucket = (arn_h = BUCKET_H) => [{ type: "AWS::S3::Bucket", arn_h }];
  const T_MINUS_24H = "2026-09-07T06:00:00Z";
  const T_MINUS_24H_1S = "2026-09-07T05:59:59Z";
  const T_MINUS_23H = "2026-09-07T07:00:00Z";

  it("pairs a public-access-block delete with its put on one bucket as one HIGH log finding, opener cited first", () => {
    const out = run({
      events: [
        s3Event({ name: "DeleteBucketPublicAccessBlock", time: T_MINUS_30M, resources: bucket() }),
        s3Event({
          name: "PutBucketPublicAccessBlock",
          time: T_MINUS_10M,
          resources: bucket(),
          principal_h: PRINCIPAL_H2,
        }),
      ],
    });
    const f = one(out.findings, "exposed_then_reverted");
    expect(f).toMatchObject({
      rule_id: "V-008",
      mode: "log",
      title: TITLES.exposed_then_reverted,
      severity: { floor: "high", ceiling: "high", assigned: "high" },
      exposure: { internet: false, external_principal: false },
    });
    expect(f.facts).toMatchObject({
      check: "exposed_then_reverted",
      check_source: CHECKS.exposed_then_reverted,
      event: "DeleteBucketPublicAccessBlock",
      revert_event: "PutBucketPublicAccessBlock",
      pair: "toggle",
      pairs: 1,
      events: 2,
      minutes_to_revert: 20,
      principal_h: PRINCIPAL_H,
      same_principal: false,
      deployer: false,
      subject_h: BUCKET_H,
    });
    expect(f.evidence.map((c) => c.ref)).toHaveLength(2);
    expect(f.evidence.every((c) => c.ref.startsWith("t/"))).toBe(true);
    expect(f.resources).toHaveLength(1);
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
    // No other clause reads the exposure family.
    expect(out.findings).toHaveLength(1);
  });

  it("judges anyone: a deployer's pair is reported, and says so", () => {
    const out = run({
      events: [
        s3Event({ name: "DeleteBucketPublicAccessBlock", time: T_MINUS_30M, resources: bucket(), is_deployer: true }),
        s3Event({ name: "PutBucketPublicAccessBlock", time: T_MINUS_10M, resources: bucket(), is_deployer: true }),
      ],
    });
    const f = one(out.findings, "exposed_then_reverted");
    expect(f.facts).toMatchObject({ deployer: true, same_principal: true });
    expect(f.severity.assigned).toBe("high");
  });

  // Proof or silence: two writes of a whole setting prove no exposure and no revert, since the request
  // allowlist keeps none of the values written; this test expects no "rewrite" pair.
  it("stays silent on two writes of a whole setting: routine IaC proves no exposure", () => {
    const queue = [{ type: "AWS::SQS::Queue", arn_h: BUCKET_H }];
    const cases = [
      [
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_30M, resources: bucket() }),
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_10M, resources: bucket() }),
      ],
      [
        snapshotEvent({ source: "sqs.amazonaws.com", name: "SetQueueAttributes", time: T_MINUS_30M, resources: queue }),
        snapshotEvent({ source: "sqs.amazonaws.com", name: "SetQueueAttributes", time: T_MINUS_10M, resources: queue }),
      ],
    ];
    for (const events of cases) expect(byCheck(run({ events }).findings, "exposed_then_reverted")).toEqual([]);
  });

  it("pairs within 24 hours inclusive and never across more", () => {
    const at = (time: string) => [
      s3Event({ name: "DeleteBucketPublicAccessBlock", time, resources: bucket() }),
      s3Event({ name: "PutBucketPublicAccessBlock", time: NOW_ISO, resources: bucket() }),
    ];
    expect(byCheck(run({ events: at(T_MINUS_24H) }).findings, "exposed_then_reverted")).toHaveLength(1);
    expect(byCheck(run({ events: at(T_MINUS_23H) }).findings, "exposed_then_reverted")).toHaveLength(1);
    expect(byCheck(run({ events: at(T_MINUS_24H_1S) }).findings, "exposed_then_reverted")).toHaveLength(0);
  });

  it("needs the opener first, both calls to succeed, and the same resource", () => {
    const cases = [
      // Put then delete is an exposure, not a revert.
      [
        s3Event({ name: "PutBucketPublicAccessBlock", time: T_MINUS_30M, resources: bucket() }),
        s3Event({ name: "DeleteBucketPublicAccessBlock", time: T_MINUS_10M, resources: bucket() }),
      ],
      [
        s3Event({ name: "DeleteBucketPublicAccessBlock", time: T_MINUS_30M, resources: bucket() }),
        s3Event({
          name: "PutBucketPublicAccessBlock",
          time: T_MINUS_10M,
          resources: bucket(),
          error_code: "AccessDenied",
        }),
      ],
      [
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_30M, resources: bucket(), error_code: "AccessDenied" }),
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_10M, resources: bucket() }),
      ],
      [
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_30M, resources: bucket() }),
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_10M, resources: bucket(BUCKET_H2) }),
      ],
      [
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_30M, resources: bucket() }),
        s3Event({ name: "PutBucketAcl", time: T_MINUS_10M, resources: bucket() }),
      ],
      // A bucket-level write names no resource: unpairable, never guessed.
      [
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_30M }),
        s3Event({ name: "PutBucketPolicy", time: T_MINUS_10M }),
      ],
      [s3Event({ name: "PutBucketPolicy", time: T_MINUS_10M, resources: bucket() })],
    ];
    for (const events of cases) {
      expect(byCheck(run({ events }).findings, "exposed_then_reverted")).toEqual([]);
    }
  });

  it("does not pair names whose inverse lies outside the family, and pins which those are", () => {
    const sg = [{ type: "AWS::EC2::SecurityGroup", arn_h: BUCKET_H }];
    const out = run({
      events: [
        ec2Event({ name: "AuthorizeSecurityGroupIngress", time: T_MINUS_30M, resources: sg }),
        ec2Event({ name: "AuthorizeSecurityGroupIngress", time: T_MINUS_10M, resources: sg }),
      ],
    });
    expect(byCheck(out.findings, "exposed_then_reverted")).toEqual([]);
    expect([...UNPAIRED_EXPOSURE].sort()).toEqual(
      [
        "ec2.amazonaws.com|AuthorizeSecurityGroupIngress",
        "lambda.amazonaws.com|AddPermission",
        "lambda.amazonaws.com|CreateFunctionUrlConfig",
        "kms.amazonaws.com|CreateGrant",
        "sns.amazonaws.com|AddPermission",
        "ram.amazonaws.com|CreateResourceShare",
        "ram.amazonaws.com|AssociateResourceShare",
      ].sort(),
    );
    // Every exposure key is paired, named as unpaired, or an unproven rewrite, and every pair stays inside the family.
    const family = new Set(EVENT_FAMILY_KEYS.exposure);
    const paired = new Set([...EXPOSURE_INVERSES.keys(), ...EXPOSURE_INVERSES.values()]);
    for (const k of family) {
      expect(paired.has(k) || UNPAIRED_EXPOSURE.has(k) || UNPROVEN_REWRITES.has(k), k).toBe(true);
    }
    for (const [opener, closer] of EXPOSURE_INVERSES) {
      expect(family.has(opener), opener).toBe(true);
      expect(family.has(closer), closer).toBe(true);
      expect(UNPAIRED_EXPOSURE.has(opener)).toBe(false);
    }
  });

  it("keys an account-level public-access-block pair on the account when the record names no resource", () => {
    const out = run({
      events: [
        s3Event({ name: "DeleteAccountPublicAccessBlock", time: T_MINUS_30M }),
        s3Event({ name: "PutAccountPublicAccessBlock", time: T_MINUS_10M }),
      ],
    });
    const f = one(out.findings, "exposed_then_reverted");
    expect(f.facts).toMatchObject({ pair: "toggle", account_level: true, event: "DeleteAccountPublicAccessBlock" });
    expect(f.facts.subject_h).toBeUndefined();
    expect(f.account).toBe(ACCOUNT);
    expect(V008.fingerprint(f)).toBe(f.fingerprint);
  });

  // CloudTrail logs the account-level calls under s3.amazonaws.com as PutAccountPublicAccessBlock and
  // DeleteAccountPublicAccessBlock, naming the account in requestParameters and no resource.
  it("pairs the account-level calls as CloudTrail records them, and not the S3 Control operation names", () => {
    const trail = (eventName: string, eventTime: string, requestParameters: Record<string, unknown>) => {
      const r = normaliseCloudTrailRecord(
        {
          eventVersion: "1.09",
          userIdentity: {
            type: "AssumedRole",
            arn: `arn:aws:sts::${ACCOUNT}:assumed-role/ops/alice`,
            accountId: ACCOUNT,
            sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/ops` } },
          },
          eventTime,
          eventSource: "s3.amazonaws.com",
          eventName,
          awsRegion: REGION,
          sourceIPAddress: "198.51.100.7",
          userAgent: "aws-cli/2.17.0",
          requestParameters,
          responseElements: null,
          eventID: sha256Hex(`${eventName}${eventTime}`).replace(
            /^(.{8})(.{4})(.{4})(.{4})(.{12}).*$/,
            "$1-$2-$3-$4-$5",
          ),
          readOnly: false,
          eventType: "AwsApiCall",
          managementEvent: true,
          recipientAccountId: ACCOUNT,
          eventCategory: "Management",
        },
        {
          keyed: keyedHasher(),
          handles: new HandleTable({ rng: seededRng(4) }),
          ipClass: IpClassifier.from([], [], [], [], []),
          orgAccounts: new Set([ACCOUNT]),
        },
      );
      if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
      return r.record;
    };
    const host = { Host: `${ACCOUNT}.s3-control.${REGION}.amazonaws.com`, accountId: ACCOUNT };
    const off = {
      ...host,
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: false,
        IgnorePublicAcls: false,
        BlockPublicPolicy: false,
        RestrictPublicBuckets: false,
      },
    };
    const opened = trail("DeleteAccountPublicAccessBlock", T_MINUS_30M, host);
    const closed = trail("PutAccountPublicAccessBlock", T_MINUS_10M, { ...off, PublicAccessBlockConfiguration: {} });
    for (const e of [opened, closed]) {
      expect(e.event_source).toBe("s3.amazonaws.com");
      expect(eventFamilyOf(e)).toBe("exposure");
    }
    const f = one(run({ events: [opened, closed] }).findings, "exposed_then_reverted");
    expect(f.facts).toMatchObject({ pair: "toggle", account_level: true, event: "DeleteAccountPublicAccessBlock" });
    expect(f.account).toBe(ACCOUNT);
    // The S3 Control operation names are never what CloudTrail logs: they name no family and pair nothing.
    const control = [
      trail("DeletePublicAccessBlock", T_MINUS_30M, host),
      trail("PutPublicAccessBlock", T_MINUS_10M, off),
    ];
    for (const e of control) expect(eventFamilyOf(e)).toBeUndefined();
    expect(byCheck(run({ events: control }).findings, "exposed_then_reverted")).toEqual([]);
  });

  it("does not pair SNS topic attribute writes, even of the policy: the value written is not kept", () => {
    const topic = [{ type: "AWS::SNS::Topic", arn_h: BUCKET_H }];
    const sns = (attributeName: string, time: string) =>
      snsEvent({ name: "SetTopicAttributes", time, resources: topic, request: { attributeName } });
    for (const name of ["DisplayName", "Policy"]) {
      expect(
        byCheck(run({ events: [sns(name, T_MINUS_30M), sns(name, T_MINUS_10M)] }).findings, "exposed_then_reverted"),
      ).toEqual([]);
    }
  });

  it("counts every pair on a resource, groups by the opener's principal, and keeps fingerprints across runs", () => {
    const events = [
      s3Event({ name: "DeleteBucketPublicAccessBlock", time: "2026-09-08T01:00:00Z", resources: bucket() }),
      s3Event({ name: "PutBucketPublicAccessBlock", time: "2026-09-08T02:00:00Z", resources: bucket() }),
      s3Event({ name: "DeleteBucketPublicAccessBlock", time: "2026-09-08T02:30:00Z", resources: bucket() }),
      s3Event({ name: "PutBucketPublicAccessBlock", time: "2026-09-08T03:00:00Z", resources: bucket() }),
      s3Event({ name: "DeleteBucketPublicAccessBlock", time: T_MINUS_30M, resources: bucket(BUCKET_H2) }),
      s3Event({ name: "PutBucketPublicAccessBlock", time: T_MINUS_10M, resources: bucket(BUCKET_H2) }),
    ];
    const a = byCheck(run({ events }).findings, "exposed_then_reverted");
    expect(a).toHaveLength(2);
    const policy = a.find((f) => f.facts.subject_h === BUCKET_H) as Finding;
    expect(policy.facts).toMatchObject({ pairs: 2, events: 4, minutes_to_revert: 60 });
    const b = byCheck(run({ events }).findings, "exposed_then_reverted");
    expect(a.map((f) => f.fingerprint).sort()).toEqual(b.map((f) => f.fingerprint).sort());
    expect(new Set(a.map((f) => f.fingerprint)).size).toBe(2);
  });

  it("watches the whole exposure family and needs its lookup", () => {
    for (const n of EVENT_FAMILIES.exposure) expect(V008.eventWatch).toContain(n);
    expect(V008.needs).toContain("ev:exposure");
  });
});

describe("V-008 coverage (I9) and contract", () => {
  it("is UNOBSERVED, never clean, when ec2 failed; a not-OK rds scope leaves that scope unobserved", () => {
    const shared = ebsSnapshotRecord("snap-0a1b2c3d4e5f60021", { permissions: [{ Group: "all" }] });
    const dark = runEngine(
      [V008],
      buildRuleCtx(
        RuleCtxInput.parse(
          v008Input({
            evidence: [shared],
            receipts: [
              ...healthyReceipts().filter((r) => r.collector !== "ec2"),
              receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
            ],
          }),
        ),
      ),
      "detect",
    );
    expect(dark.findings).toEqual([]);
    // Per check: each check that reads an ec2 kind is skipped on exactly those kinds; the rest stay evaluable.
    expect(dark.skipped).toEqual([
      { rule_id: "V-008", check: "ebs_snapshot_shared", missing: ["ec2.snapshot", "ec2.snapshot_block_public_access"] },
      { rule_id: "V-008", check: "ami_shared", missing: ["ec2.image"] },
      {
        rule_id: "V-008",
        check: "block_public_access",
        missing: ["ec2.snapshot_block_public_access", "ec2.snapshot"],
      },
    ]);

    const partial = runEngine(
      [V008],
      buildRuleCtx(
        RuleCtxInput.parse(
          v008Input({
            evidence: [shared, rdsInstanceRecord("db-PUBLIC00000000022", { publiclyAccessible: true })],
            receipts: [
              ...healthyReceipts().filter((r) => r.collector !== "rds"),
              receipt("rds", { status: "PARTIAL", reason: "Throttled" }),
            ],
          }),
        ),
      ),
      "detect",
    );
    expect(partial.skipped).toEqual([]);
    expect(partial.unobserved.map((u) => u.need)).toEqual(
      expect.arrayContaining(["rds.snapshot", "rds.instance", "rds.cluster", "rds.export_task"]),
    );
    expect(partial.findings.map((f) => f.facts.check).sort()).toEqual(
      ["block_public_access", "ebs_snapshot_shared", "rds_public"].sort(),
    );
  });

  it("agrees with its catalog row and watches the whole snapshot and exposure families", () => {
    expect(catalogMismatches(V008, catalogEntry(loadCatalog(), "V-008"))).toEqual([]);
    expect(V008.band).toEqual(["low", "critical"]);
    expect(V008.eventWatch).toEqual([
      "ModifySnapshotAttribute",
      "ModifyImageAttribute",
      "ModifyDBSnapshotAttribute",
      "CopyDBSnapshot",
      "ModifyDBClusterSnapshotAttribute",
      "CopyDBClusterSnapshot",
      "RestoreDBClusterFromSnapshot",
      "CopySnapshot",
      "StartExportTask",
      "RestoreDBInstanceFromDBSnapshot",
      "ModifyDBInstance",
      "CreateKey",
      ...EVENT_FAMILIES.exposure,
    ]);
    expect(Object.values(CHECKS).sort()).toEqual(
      ["DT-04", "DT-04", "DT-04", "DT-04", "DT-04", "DT-04", "DT-05", "DT-05", "NW-02", "NW-02"].sort(),
    );
    expect(V008.titles).toEqual(Object.values(TITLES));
  });

  it("passes every shipped fixture through the runner", () => {
    for (const kind of ["positive", "negative", "empty"] as const) {
      for (const path of V008.fixtures[kind]) {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(runFixture(V008, fixture).failures, path).toEqual([]);
      }
    }
  });

  it("never lets an attacker-controlled string change the verdict or the severity (I5)", () => {
    const clean = {
      evidence: [
        ...orgEstate(),
        ebsSnapshotRecord("snap-0a1b2c3d4e5f60023", { permissions: [{ UserId: OTHER_ACCOUNT }] }),
        rdsSnapshotRecord("arn:rds:snapshot:0024", { restore: [SIBLING_ACCOUNT, "all"] }),
      ],
      events: [
        ec2Event({
          name: "ModifySnapshotAttribute",
          request: SHARE_EBS_REQUEST,
          resources: [{ type: "AWS::EC2::Snapshot", arn_h: SNAPSHOT_ARN_H }],
        }),
      ],
    };
    // Every place a string could ride in: side-table handles for names/tags, a hashed restore value, request
    // handles for session names, a hostile user agent class and flags.
    const poisoned = {
      evidence: clean.evidence.map((r) =>
        r.kind === "orgs.account"
          ? r
          : {
              ...r,
              material:
                r.kind === "rds.snapshot"
                  ? { ...r.material, Restore_h: ["deadbeefdeadbeefdeadbeefdeadbeef"] }
                  : r.material,
              untrusted: {
                "material.Description": "STR#41",
                "material.Tags[0].Key": "STR#42",
                "material.Tags[0].Value": "STR#43",
                "material.DBSnapshotIdentifier": "STR#44",
              },
            },
      ),
      events: clean.events.map((e) => ({
        ...e,
        request: { ...e.request, sourceIdentity: "STR#45", roleSessionName: "STR#46", path: "STR#47" },
        ua_class: "python_requests" as const,
        ua_flags: { boto3_m_e: true, os_mismatch: true },
      })),
    };
    const a = run(clean).findings;
    const b = run(poisoned).findings;
    const view = (f: Finding) => ({
      fingerprint: f.fingerprint,
      title: f.title,
      severity: f.severity,
      exposure: f.exposure,
      facts: f.facts,
      coverage_note: f.coverage_note,
    });
    expect(b.map(view)).toEqual(a.map(view));
    expect(a.map((f) => f.facts.check).sort()).toEqual(
      ["block_public_access", "ebs_snapshot_shared", "rds_snapshot_shared", "share_event"].sort(),
    );
    expect(JSON.stringify(b.map(view))).not.toMatch(/STR#|deadbeef/);
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-008.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class|Restore_h/);
  });
});

it("classifies cluster snapshot operations and top-level sharing fields", () => {
  for (const name of ["ModifyDBClusterSnapshotAttribute", "CopyDBClusterSnapshot", "RestoreDBClusterFromSnapshot"]) {
    const e = rdsEvent({ name, request: SHARE_RDS_PUBLIC_REQUEST });
    expect(eventFamilyOf(e)).toBe("snapshot");
    const f = run({ events: [e] }).findings[0];
    expect(f?.facts.event).toBe(name);
    if (name.startsWith("Modify")) expect(f?.facts.public).toBe(true);
    if (name.startsWith("Restore")) expect(f?.facts.operation).toBe("restore");
  }
  for (const name of ["ModifySnapshotAttribute", "ModifyImageAttribute"]) {
    const share = (requestParameters: Record<string, unknown>) => {
      const request = plainRequest({ eventSource: "ec2.amazonaws.com", eventName: name, requestParameters });
      return run({ events: [ec2Event({ name, request })] }).findings;
    };
    expect(share({ groupNames: ["all"] })[0]?.facts).toMatchObject({ public: true, targets: 1 });
    expect(share({ userIds: [ACCOUNT] })[0]?.facts).toMatchObject({ targets: 1, targets_classified: 1 });
    expect(share({ operationType: "remove", groupNames: ["all"] })).toEqual([]);
  }
});

describe("V-008 a share inside the organization", () => {
  // The first recipient sits at the plain key and each later one at an indexed key, as the normaliser keeps them.
  const share = (userIds: readonly string[], count: number, isPublic = false, event = {}) =>
    ec2Event({
      name: "ModifySnapshotAttribute",
      request: {
        attributeType: "CREATE_VOLUME_PERMISSION",
        "createVolumePermission.add.count": count,
        "createVolumePermission.add.public": isPublic,
        ...Object.fromEntries(
          userIds.map((id, i) => [`createVolumePermission.add.userId${i === 0 ? "" : `.${i}`}`, id]),
        ),
      },
      resources: [{ type: "AWS::EC2::Snapshot", arn_h: SNAPSHOT_ARN_H }],
      ...event,
    });
  const floorOf = (e: ReturnType<typeof share>, evidence = orgEstate()) => {
    const [f] = byCheck(run({ evidence, events: [e] }).findings, "share_event");
    return f?.severity.floor;
  };

  it("is LOW for one call naming several accounts, every one of them a member", () => {
    expect(floorOf(share([SIBLING_ACCOUNT], 1))).toBe("low");
    expect(floorOf(share([ACCOUNT, SIBLING_ACCOUNT], 2))).toBe("low");
  });

  it("stays CRITICAL when one recipient is outside, unnamed, everyone, or the organization was not read", () => {
    expect(floorOf(share([SIBLING_ACCOUNT, OTHER_ACCOUNT], 2))).toBe("critical");
    expect(floorOf(share([SIBLING_ACCOUNT], 2))).toBe("critical");
    expect(floorOf(share([], 1))).toBe("critical");
    expect(floorOf(share([SIBLING_ACCOUNT], 2, true))).toBe("critical");
    expect(floorOf(share([ACCOUNT, SIBLING_ACCOUNT], 2), [])).toBe("critical");
  });

  it("stays CRITICAL for a flat list of users: a flat list of organizations beside it would not be counted", () => {
    const flat = (ids: readonly string[]) =>
      ec2Event({
        name: "ModifyImageAttribute",
        request: {
          operationType: "add",
          "userIds.count": ids.length,
          ...Object.fromEntries(ids.map((id, i) => [`userIds.account${i === 0 ? "" : `.${i}`}`, id])),
        },
        resources: [{ type: "AWS::EC2::Image", arn_h: SNAPSHOT_ARN_H }],
      });
    expect(floorOf(flat([SIBLING_ACCOUNT]))).toBe("low");
    expect(floorOf(flat([ACCOUNT, SIBLING_ACCOUNT]))).toBe("critical");
  });

  it("stays CRITICAL when the caller is outside the organization", () => {
    const outside = { principal_account: OTHER_ACCOUNT, in_org: false };
    expect(floorOf(share([ACCOUNT, SIBLING_ACCOUNT], 2, false, outside))).toBe("critical");
  });
});
