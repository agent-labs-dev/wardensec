// V-051 scenarios for src/rules/posture/V-051.test.ts and the generated fixtures/rules/V-051/* files. Records are shaped
// as the normaliser leaves them: booleans, enums, counts and keyed hashes; names only as untrusted handles.
import type { z } from "zod";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import { h } from "./V-010.js";

interface RecOpts {
  kind: EvidenceRecord["kind"];
  type: string;
  api: string;
  id: string;
  material: Record<string, JsonValue>;
  region?: string;
}

function rec(o: RecOpts): EvidenceRecord {
  const region = o.region ?? REGION;
  return {
    eid: eidFor(o.kind, ACCOUNT, region, o.id),
    ahash: ahashOf(o.material, {}),
    vhash: sha256Hex(`v|${o.id}`),
    kind: o.kind,
    source: {
      api: o.api,
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${o.id}`),
      request: {},
    },
    resource: { type: o.type, stable_id_h: h(o.id), handle: nextHandle() },
    observed_at: NOW,
    material: o.material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface Rule {
  proto?: string;
  from?: number;
  to?: number;
  v4?: boolean;
  v6?: boolean;
}

const permission = (r: Rule): Record<string, JsonValue> => ({
  IpProtocol: r.proto ?? "tcp",
  ...(r.proto === "-1" ? {} : { FromPort: r.from ?? 22, ToPort: r.to ?? r.from ?? 22 }),
  ...(r.v6 === true ? { Ipv6Ranges: [{ CidrIpv6: "::/0" }] } : {}),
  ...(r.v4 === false ? {} : { IpRanges: [{ CidrIp: "0.0.0.0/0" }] }),
});

export const group = (
  name: string,
  rules: readonly Rule[],
  o: { isDefault?: boolean; egress?: number; inbound?: readonly Record<string, JsonValue>[] } = {},
): EvidenceRecord =>
  rec({
    kind: "ec2.security_group",
    type: "AWS::EC2::SecurityGroup",
    api: "ec2:DescribeSecurityGroups",
    id: `sg|${name}`,
    material: {
      GroupId_h: h(`sg|${name}`),
      DefaultGroup: o.isDefault ?? false,
      IpPermissions: [...rules.map(permission), ...(o.inbound ?? [])],
      ...(o.egress === undefined
        ? {}
        : { IpPermissionsEgress: Array.from({ length: o.egress }, () => ({ IpProtocol: "-1" })) }),
    },
  });

export const instance = (name: string, groups: readonly string[], o: { public?: boolean; state?: string } = {}) =>
  rec({
    kind: "ec2.instance",
    type: "AWS::EC2::Instance",
    api: "ec2:DescribeInstances",
    id: `i|${name}`,
    material: {
      State: { Name: o.state ?? "running" },
      SecurityGroups: groups.map((g) => ({ GroupId_h: h(`sg|${g}`) })),
      ...(o.public === true ? { PublicIpAddress_h: h(`ip|${name}`) } : {}),
    },
  });

export const database = (
  name: string,
  o: { groups?: readonly string[]; public?: boolean; minor?: boolean; key?: string; engine?: string } = {},
): EvidenceRecord =>
  rec({
    kind: "rds.instance",
    type: "AWS::RDS::DBInstance",
    api: "rds:DescribeDBInstances",
    id: `db|${name}`,
    material: {
      DBInstanceStatus: "available",
      Engine: o.engine ?? "postgres",
      PubliclyAccessible: o.public ?? false,
      AutoMinorVersionUpgrade: o.minor ?? true,
      VpcSecurityGroups: (o.groups ?? []).map((g) => ({ VpcSecurityGroupId_h: h(`sg|${g}`) })),
      ...(o.key === undefined ? {} : { KmsKeyId_h: h(`kms|${o.key}`) }),
    },
  });

export const accessKey = (name: string, created: string, status: "Active" | "Inactive" = "Active"): EvidenceRecord =>
  rec({
    kind: "iam.access_key",
    type: "AWS::IAM::AccessKey",
    api: "iam:ListAccessKeys",
    id: `key|${name}`,
    region: "global",
    material: { AccessKeyId_h: h(`key|${name}`), Status: status, CreateDate: created },
  });

export const kmsKey = (
  name: string,
  o: {
    state?: string;
    rotation?: boolean;
    manager?: "CUSTOMER" | "AWS";
    spec?: string;
    origin?: string;
    replica?: boolean;
  } = {},
): EvidenceRecord =>
  rec({
    kind: "kms.key",
    type: "AWS::KMS::Key",
    api: "kms:DescribeKey",
    id: `kms|${name}`,
    material: {
      Arn_h: h(`kms|${name}`),
      KeyManager: o.manager ?? "CUSTOMER",
      KeySpec: o.spec ?? "SYMMETRIC_DEFAULT",
      KeyState: o.state ?? "Enabled",
      Origin: o.origin ?? "AWS_KMS",
      ...(o.replica === undefined
        ? {}
        : { MultiRegion: true, MultiRegionConfiguration: { MultiRegionKeyType: o.replica ? "REPLICA" : "PRIMARY" } }),
      ...(o.rotation === undefined ? {} : { RotationEnabled: o.rotation }),
      ...(o.state === "PendingDeletion" ? { PendingDeletionWindowInDays: 7 } : {}),
    },
  });

// A recorder as AWS shapes it: an exclusion list sets allSupported false. `other` is how many of the exclusions are not
// the four global IAM types (all of them unless given).
export const recorder = (
  o: {
    name?: string;
    region?: string;
    recording?: boolean;
    allSupported?: boolean;
    globals?: boolean;
    exclusions?: number;
    other?: number;
  } = {},
) => {
  const excluding = (o.exclusions ?? 0) > 0;
  return rec({
    kind: "config.recorder",
    type: "AWS::Config::ConfigurationRecorder",
    api: "config:DescribeConfigurationRecorders",
    id: `recorder|${o.name ?? "default"}`,
    ...(o.region === undefined ? {} : { region: o.region }),
    material: {
      StatusRead: "present",
      recording: o.recording ?? true,
      recordingGroup: {
        allSupported: o.allSupported ?? !excluding,
        includeGlobalResourceTypes: o.globals ?? !excluding,
        strategy: excluding
          ? "EXCLUSION_BY_RESOURCE_TYPES"
          : o.allSupported === false
            ? "INCLUSION_BY_RESOURCE_TYPES"
            : "ALL_SUPPORTED_RESOURCE_TYPES",
        exclusionsCount: o.exclusions ?? 0,
        exclusionsOtherCount: o.other ?? o.exclusions ?? 0,
      },
    },
  });
};

export const volume = (
  name: string,
  o: { encrypted?: boolean; attachedTo?: string; key?: string; state?: string } = {},
) =>
  rec({
    kind: "ec2.volume",
    type: "AWS::EC2::Volume",
    api: "ec2:DescribeVolumes",
    id: `vol|${name}`,
    material: {
      Encrypted: o.encrypted ?? true,
      State: o.state ?? (o.attachedTo === undefined ? "available" : "in-use"),
      Attachments: o.attachedTo === undefined ? [] : [{ InstanceId_h: h(`i|${o.attachedTo}`), State: "attached" }],
      ...(o.key === undefined ? {} : { KmsKeyId_h: h(`kms|${o.key}`) }),
    },
  });

export const ebsDefaults = (on: boolean): EvidenceRecord =>
  rec({
    kind: "ec2.ebs_defaults",
    type: "AWS::EC2::EbsEncryptionByDefault",
    api: "ec2:GetEbsEncryptionByDefault",
    id: "ebs-encryption-by-default",
    material: { EbsEncryptionByDefault: on },
  });

export const v051Receipts = (): ReturnType<typeof healthyReceipts> => [
  ...healthyReceipts(),
  receipt("config"),
  receipt("config", { region: "us-west-2" }),
  receipt("accessanalyzer"),
  receipt("accessanalyzer", { region: "us-west-2" }),
];

// NOW less 200 and less 30 days.
export const OLD = "2026-02-20T06:00:00Z";
export const FRESH = "2026-08-09T06:00:00Z";

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V051_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-051/pos/groups-open-to-the-world.json",
    fixture: {
      name: "groups open to the world on a public instance, on a private one and on nothing, and a default group in use",
      rule_id: "V-051",
      kind: "positive",
      input: baseInput({
        evidence: [
          group("web-admin", [{ from: 22 }, { from: 443 }]),
          group("private-ssh", [{ from: 22, v4: false, v6: true }]),
          group("db", [{ from: 5432 }]),
          group("wide", [{ proto: "-1" }]),
          group("odd", [{ from: 8080 }]),
          group("default", [], { isDefault: true, egress: 1, inbound: [{ IpProtocol: "-1" }] }),
          instance("web", ["web-admin", "default"], { public: true }),
          instance("worker", ["private-ssh"]),
        ],
        receipts: v051Receipts(),
      }),
      expect: {
        findings: 7,
        severities: {
          "check=sg_all_world": "medium",
          "check=sg_database_world": "medium",
          "check=sg_port_world": "low",
          "check=default_sg_open": "medium",
          "check=instance_public_address": "medium",
        },
        facts: [
          { check: "sg_admin_world", public_users: 1, ipv4: true },
          { check: "sg_admin_world", public_users: 0, ipv6: true, instances: 1 },
          { check: "default_sg_open", inbound_rules: 1, outbound_rules: 1 },
        ],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-051/pos/keys-databases-and-recorders.json",
    fixture: {
      name: "an old access key, keys pending deletion and without rotation, a public database without upgrades, a narrow recorder",
      rule_id: "V-051",
      kind: "positive",
      input: baseInput({
        evidence: [
          accessKey("old", OLD),
          kmsKey("going", { state: "PendingDeletion" }),
          kmsKey("stale", { rotation: false }),
          database("public", { public: true, minor: false, key: "stale" }),
          recorder({ allSupported: false }),
        ],
        receipts: v051Receipts(),
      }),
      expect: {
        findings: 5,
        severities: {
          "check=key_unrotated": "medium",
          "check=kms_pending_deletion": "medium",
          "check=kms_rotation_off": "medium",
          "check=rds_minor_upgrades_off": "high",
          "check=config_scope_partial": "medium",
        },
        facts: [
          { check: "kms_pending_deletion", lowered_by: "no_regional_storage_references" },
          { check: "kms_rotation_off", in_use: true },
          { check: "key_unrotated", age_days: 200 },
        ],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-051/pos/volumes-and-defaults.json",
    fixture: {
      name: "an unencrypted volume attached and one loose, and default volume encryption off in a region with an instance",
      rule_id: "V-051",
      kind: "positive",
      input: baseInput({
        evidence: [
          volume("root", { encrypted: false, attachedTo: "host" }),
          volume("spare", { encrypted: false }),
          ebsDefaults(false),
          instance("host", []),
        ],
        receipts: v051Receipts(),
      }),
      expect: {
        findings: 3,
        severities: { "check=ebs_default_unencrypted": "medium", "attached=true": "medium", "attached=false": "low" },
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-051/neg/hardened-estate.json",
    fixture: {
      name: "web-only groups, closed defaults, private instances, fresh and rotating keys, settings AWS requires or advises",
      rule_id: "V-051",
      kind: "negative",
      input: baseInput({
        evidence: [
          group("web", [{ from: 443 }, { from: 80 }]),
          group("internal", [{ from: 22, v4: false }]),
          group("default", [], { isDefault: true }),
          instance("app", ["web", "default"]),
          instance("gone", ["web"], { public: true, state: "terminated" }),
          accessKey("fresh", FRESH),
          accessKey("parked", OLD, "Inactive"),
          kmsKey("good", { rotation: true }),
          kmsKey("managed", { manager: "AWS", rotation: false }),
          kmsKey("signing", { spec: "ECC_NIST_P256", rotation: false }),
          kmsKey("imported", { origin: "EXTERNAL", rotation: false }),
          kmsKey("replica", { replica: true, rotation: false }),
          database("private"),
          database("custom", { engine: "custom-oracle-ee", minor: false }),
          recorder(),
          recorder({ name: "stopped", recording: false, allSupported: false }),
          // AWS's advice: the global IAM types recorded in one region (the one above), excluded in the others.
          recorder({ name: "west", region: "us-west-2", exclusions: 4, other: 0 }),
          volume("root", { attachedTo: "app" }),
          volume("gone", { encrypted: false, state: "deleted" }),
          ebsDefaults(true),
        ],
        receipts: v051Receipts(),
      }),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-051/empty/receipts-failed.json",
    fixture: {
      name: "the ec2, iam, kms, rds and config receipts failed",
      rule_id: "V-051",
      kind: "empty",
      input: baseInput({
        evidence: [group("wide", [{ proto: "-1" }]), accessKey("old", OLD), volume("v", { encrypted: false })],
        receipts: [
          ...healthyReceipts().filter((r) => !["ec2", "iam", "kms", "rds"].includes(r.collector)),
          receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          receipt("iam", { region: "global", status: "FAILED", reason: "AccessDenied" }),
          receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
          receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
          receipt("config", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
