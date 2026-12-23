// V-008 scenarios: builders shaped as the ec2/rds/kms/orgs arms and normalise/kinds.ts emit the kinds the rule
// reads, plus the fixture set fixtures/rules/V-008/* is generated from. Nothing here names a real estate.
import type { z } from "zod";
import type {
  EventRecord,
  EventRequest,
  EvidenceKind,
  EvidenceRecord,
  JsonValue,
  KeyedHash,
} from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  PRINCIPAL_H2,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

export type RuleFixtureInput = z.input<typeof RuleFixture>;

export const SIBLING_ACCOUNT = "111122223333";
export const KNOWN_EXTERNAL_ACCOUNT = "444455556666";
export const KEY_ARN_H: KeyedHash = "77777777777777777777777777777777";
export const KEY_ARN_H2: KeyedHash = "88888888888888888888888888888888";
export const SNAPSHOT_ARN_H: KeyedHash = "99999999999999999999999999999999";
export const SNAPSHOT_ARN_H2: KeyedHash = "abababababababababababababababab";
export const T_MINUS_30M = "2026-09-08T05:30:00Z";
export const T_MINUS_10M = "2026-09-08T05:50:00Z";

export const KNOWN_EXTERNAL = { id: KNOWN_EXTERNAL_ACCOUNT, reason: "managed backup vendor", expires: "2027-01-01" };

interface RecordOpts {
  account?: string;
  region?: string;
  volatile?: Record<string, JsonValue>;
}

function record(
  kind: EvidenceKind,
  stableId: string,
  api: string,
  type: string,
  material: Record<string, JsonValue>,
  opts: RecordOpts = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? (kind.startsWith("orgs.") ? "global" : REGION);
  return {
    eid: eidFor(kind, account, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: { api, account, region, page: 1, response_sha256: sha256Hex(`page|${stableId}`), request: {} },
    resource: { type, stable_id_h: sha256Hex(stableId).slice(0, 32), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: opts.volatile ?? {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface Permission {
  Group?: "all";
  UserId?: string;
}

// A permission list leaves the ec2/rds join only after its attribute read; an empty list has no key in material
// (normalise/evidence.ts resolves nothing for an empty array), so "no key" is "read, nobody authorised".
function permissionList(perms: readonly Permission[] | undefined): Record<string, JsonValue> {
  if (perms === undefined || perms.length === 0) return {};
  return {
    list: perms.map((p) => ({
      ...(p.Group !== undefined ? { Group: p.Group } : {}),
      ...(p.UserId !== undefined ? { UserId: p.UserId } : {}),
    })),
  };
}

export function ebsSnapshotRecord(
  id: string,
  opts: RecordOpts & { permissions?: Permission[]; encrypted?: boolean; kmsKeyH?: KeyedHash } = {},
): EvidenceRecord {
  const perms = permissionList(opts.permissions);
  const material: Record<string, JsonValue> = {
    Encrypted: opts.encrypted ?? false,
    State: "completed",
    OwnerId: opts.account ?? ACCOUNT,
    StartTime: "2026-08-01T00:00:00.000Z",
    VolumeSize: 8,
    VolumeId_h: sha256Hex(`vol|${id}`).slice(0, 32),
    ...(opts.kmsKeyH !== undefined ? { KmsKeyId_h: opts.kmsKeyH } : {}),
    ...(perms.list !== undefined ? { CreateVolumePermissions: perms.list } : {}),
  };
  return record("ec2.snapshot", id, "ec2:DescribeSnapshots", "AWS::EC2::Snapshot", material, opts);
}

export type BlockPublicAccessState = "block-all-sharing" | "block-new-sharing" | "unblocked";

// One record per account x region, as run/pages/ec2.ts emits the GetSnapshotBlockPublicAccessState answer. `null`
// is an answer whose State the kind spec dropped: a record, and no state to read.
export function blockPublicAccessRecord(state: BlockPublicAccessState | null, opts: RecordOpts = {}): EvidenceRecord {
  const material: Record<string, JsonValue> = { ...(state !== null ? { State: state } : {}), ManagedBy: "account" };
  return record(
    "ec2.snapshot_block_public_access",
    "snapshot-block-public-access",
    "ec2:GetSnapshotBlockPublicAccessState",
    "AWS::EC2::SnapshotBlockPublicAccess",
    material,
    opts,
  );
}

export function amiRecord(
  id: string,
  opts: RecordOpts & { public?: boolean; permissions?: Permission[] } = {},
): EvidenceRecord {
  const perms = permissionList(opts.permissions);
  const material: Record<string, JsonValue> = {
    Public: opts.public ?? false,
    State: "available",
    OwnerId: opts.account ?? ACCOUNT,
    CreationDate: "2026-08-01T00:00:00.000Z",
    Architecture: "x86_64",
    ...(perms.list !== undefined ? { LaunchPermissions: perms.list } : {}),
  };
  return record("ec2.image", id, "ec2:DescribeImages", "AWS::EC2::Image", material, opts);
}

export function rdsSnapshotRecord(
  id: string,
  opts: RecordOpts & { restore?: string[]; encrypted?: boolean; kmsKeyH?: KeyedHash } = {},
): EvidenceRecord {
  const restore = [...(opts.restore ?? [])].sort();
  const material: Record<string, JsonValue> = {
    DBSnapshotArn_h: sha256Hex(`arn|${id}`).slice(0, 32),
    SnapshotType: "manual",
    Encrypted: opts.encrypted ?? false,
    Engine: "postgres",
    Status: "available",
    SnapshotCreateTime: "2026-08-01T00:00:00.000Z",
    IAMDatabaseAuthenticationEnabled: false,
    ...(opts.kmsKeyH !== undefined ? { KmsKeyId_h: opts.kmsKeyH } : {}),
    ...(restore.length > 0 ? { Restore: restore } : {}),
  };
  return record("rds.snapshot", id, "rds:DescribeDBSnapshots", "AWS::RDS::DBSnapshot", material, opts);
}

export function rdsInstanceRecord(
  id: string,
  opts: RecordOpts & { publiclyAccessible?: boolean } = {},
): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    DBInstanceArn_h: sha256Hex(`arn|${id}`).slice(0, 32),
    Engine: "postgres",
    EngineVersion: "16.3",
    DBInstanceClass: "db.t4g.medium",
    DBInstanceStatus: "available",
    PubliclyAccessible: opts.publiclyAccessible ?? false,
    StorageEncrypted: true,
    MultiAZ: false,
    DeletionProtection: true,
    IAMDatabaseAuthenticationEnabled: true,
    BackupRetentionPeriod: 7,
    InstanceCreateTime: "2026-08-01T00:00:00.000Z",
  };
  return record("rds.instance", id, "rds:DescribeDBInstances", "AWS::RDS::DBInstance", material, opts);
}

export function rdsClusterRecord(id: string, opts: RecordOpts & { publiclyAccessible?: boolean } = {}): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    DBClusterArn_h: sha256Hex(`arn|${id}`).slice(0, 32),
    Engine: "aurora-postgresql",
    EngineMode: "provisioned",
    EngineVersion: "16.3",
    Status: "available",
    StorageEncrypted: true,
    DeletionProtection: true,
    IAMDatabaseAuthenticationEnabled: true,
    PubliclyAccessible: opts.publiclyAccessible ?? false,
    BackupRetentionPeriod: 7,
    ClusterCreateTime: "2026-08-01T00:00:00.000Z",
  };
  return record("rds.cluster", id, "rds:DescribeDBClusters", "AWS::RDS::DBCluster", material, opts);
}

export function rdsExportTaskRecord(id: string, opts: RecordOpts & { kmsKeyH?: KeyedHash } = {}): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    SourceArn_h: sha256Hex(`src|${id}`).slice(0, 32),
    S3Bucket_h: sha256Hex(`bucket|${id}`).slice(0, 32),
    IamRoleArn_h: sha256Hex(`role|${id}`).slice(0, 32),
    ...(opts.kmsKeyH !== undefined ? { KmsKeyId_h: opts.kmsKeyH } : {}),
    Status: "COMPLETE",
    SourceType: "SNAPSHOT",
    TaskStartTime: T_MINUS_10M,
    SnapshotTime: "2026-08-01T00:00:00.000Z",
  };
  return record("rds.export_task", id, "rds:DescribeExportTasks", "AWS::RDS::ExportTask", material, opts);
}

export function kmsKeyRecord(
  keyId: string,
  opts: RecordOpts & { arnH?: KeyedHash; manager?: "AWS" | "CUSTOMER" } = {},
): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    Arn_h: opts.arnH ?? KEY_ARN_H,
    KeyUsage: "ENCRYPT_DECRYPT",
    KeySpec: "SYMMETRIC_DEFAULT",
    KeyState: "Enabled",
    Enabled: true,
    KeyManager: opts.manager ?? "CUSTOMER",
    Origin: "AWS_KMS",
    MultiRegion: false,
    CreationDate: T_MINUS_30M,
    AWSAccountId: opts.account ?? ACCOUNT,
  };
  return record("kms.key", keyId, "kms:DescribeKey", "AWS::KMS::Key", material, opts);
}

export function orgsAccountRecord(id: string, status: "ACTIVE" | "SUSPENDED" = "ACTIVE"): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    Id: id,
    Status: status,
    JoinedMethod: "CREATED",
    JoinedTimestamp: "2024-01-01T00:00:00.000Z",
  };
  return record("orgs.account", id, "organizations:ListAccounts", "AWS::Organizations::Account", material, {
    account: ACCOUNT,
    region: "global",
  });
}

export interface SnapshotEventOpts extends EventOpts {
  request?: EventRequest;
  resources?: { type: string; arn_h: KeyedHash }[];
  // The caller's account when it differs from the event's (a cross-account principal).
  principal_account?: string;
  in_org?: boolean;
}

export function snapshotEvent(opts: SnapshotEventOpts = {}): EventRecord {
  const { request, resources, principal_account, in_org, ...rest } = opts;
  const e = event(rest);
  return {
    ...e,
    principal: {
      ...e.principal,
      ...(principal_account !== undefined ? { account: principal_account } : {}),
      ...(in_org !== undefined ? { in_org } : {}),
    },
    request: request ?? {},
    resources: (resources ?? []).map((r, i) => ({ type: r.type, arn_h: r.arn_h, handle: `res-${900 + i}` })),
  };
}

export const ec2Event = (opts: SnapshotEventOpts = {}): EventRecord =>
  snapshotEvent({ source: "ec2.amazonaws.com", ...opts });
export const rdsEvent = (opts: SnapshotEventOpts = {}): EventRecord =>
  snapshotEvent({ source: "rds.amazonaws.com", ...opts });
export const kmsEvent = (opts: SnapshotEventOpts = {}): EventRecord =>
  snapshotEvent({ source: "kms.amazonaws.com", ...opts });
export const s3Event = (opts: SnapshotEventOpts = {}): EventRecord =>
  snapshotEvent({ source: "s3.amazonaws.com", ...opts });
export const snsEvent = (opts: SnapshotEventOpts = {}): EventRecord =>
  snapshotEvent({ source: "sns.amazonaws.com", ...opts });

export const SHARE_EBS_REQUEST: EventRequest = {
  attributeType: "CREATE_VOLUME_PERMISSION",
  "createVolumePermission.add.count": 1,
  "createVolumePermission.add.public": false,
  "createVolumePermission.add.userId": OTHER_ACCOUNT,
};

export const SHARE_RDS_PUBLIC_REQUEST: EventRequest = {
  attributeName: "restore",
  "valuesToAdd.count": 1,
  "valuesToAdd.public": true,
};

// A CreateKey by a non-deployer 30 m before T and the same principal's StartExportTask 10 m before T.
export function createKeyChainEvents(arnH: KeyedHash = KEY_ARN_H): EventRecord[] {
  return [
    kmsEvent({ name: "CreateKey", time: T_MINUS_30M, resources: [{ type: "AWS::KMS::Key", arn_h: arnH }] }),
    rdsEvent({ name: "StartExportTask", time: T_MINUS_10M }),
  ];
}

export function orgEstate(): EvidenceRecord[] {
  return [orgsAccountRecord(ACCOUNT), orgsAccountRecord(SIBLING_ACCOUNT)];
}

export function v008Input(overrides: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ policy: { allowlists: { known_external_accounts: [KNOWN_EXTERNAL] } }, ...overrides });
}

const failedEc2 = () => [
  ...healthyReceipts().filter((r) => r.collector !== "ec2"),
  receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
];

// The generated fixture set (tools/gen-rule-fixtures.ts writes each `fixture` to `path`).
export function v008Fixtures(): { path: string; fixture: RuleFixtureInput }[] {
  return [
    {
      path: "fixtures/rules/V-008/pos/snapshots-shared-out-of-org.json",
      fixture: {
        name: "EBS snapshot, AMI and RDS snapshot shared out of the org, in a region that does not block public sharing",
        rule_id: "V-008",
        kind: "positive",
        input: v008Input({
          evidence: [
            ...orgEstate(),
            ebsSnapshotRecord("snap-0a1b2c3d4e5f60001", { permissions: [{ UserId: OTHER_ACCOUNT }], encrypted: true }),
            ebsSnapshotRecord("snap-0a1b2c3d4e5f60002", { permissions: [{ UserId: KNOWN_EXTERNAL_ACCOUNT }] }),
            amiRecord("ami-0a1b2c3d4e5f60003", { public: true }),
            rdsSnapshotRecord("arn:rds:snapshot:0004", { restore: [SIBLING_ACCOUNT, OTHER_ACCOUNT] }),
            rdsInstanceRecord("db-PRIVATE0000000005", { publiclyAccessible: false }),
            blockPublicAccessRecord("unblocked"),
          ],
        }),
        expect: {
          findings: 4,
          severities: {
            "check=ebs_snapshot_shared": "critical",
            "check=ami_shared": "critical",
            "check=rds_snapshot_shared": "critical",
            "check=block_public_access": "medium",
          },
          facts: [
            { check: "ebs_snapshot_shared", public: false, external_accounts: 1, org_set: "orgs", encrypted: true },
            { check: "ami_shared", public: true },
            { check: "rds_snapshot_shared", public: false, org_accounts: 1, external_accounts: 1 },
            {
              check: "block_public_access",
              regions_read: 1,
              regions_unblocked: 1,
              regions_unblocked_with_snapshots: 1,
              regions_block_new_only: 0,
            },
          ],
          titles: [
            "EBS snapshot shared with an out-of-org account",
            "AMI shared publicly",
            "RDS snapshot shared with an out-of-org account",
            "EBS snapshot public sharing not blocked",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-008/pos/block-public-access-guard-rail.json",
      fixture: {
        name: "one account blocks new sharing only, in a region holding nothing; the other owns snapshots and had no state read",
        rule_id: "V-008",
        kind: "positive",
        input: v008Input({
          evidence: [
            blockPublicAccessRecord("block-all-sharing"),
            blockPublicAccessRecord("block-new-sharing", { region: REGION2 }),
            ebsSnapshotRecord("snap-0a1b2c3d4e5f60031"),
            ebsSnapshotRecord("snap-0a1b2c3d4e5f60032", { account: OTHER_ACCOUNT }),
          ],
          receipts: [
            ...healthyReceipts(),
            receipt("ec2", { region: REGION2 }),
            receipt("ec2", { account: OTHER_ACCOUNT }),
          ],
          regions_by_account: { [ACCOUNT]: [REGION, REGION2], [OTHER_ACCOUNT]: [REGION] },
        }),
        expect: {
          findings: 2,
          severities: { "regions_read=2": "low", "observed=false": "medium" },
          facts: [
            {
              check: "block_public_access",
              regions_read: 2,
              regions_unblocked: 0,
              regions_unblocked_with_snapshots: 0,
              regions_block_new_only: 1,
            },
            { check: "block_public_access", observed: false, collector: "ec2", regions: 1, snapshots: 1 },
          ],
          titles: [
            "EBS snapshot block-public-access blocks new sharing only",
            "EBS snapshot block-public-access state unobserved",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-008/pos/share-copy-export-events.json",
      fixture: {
        name: "sharing, export and restore events by non-deployers; ModifyDBInstance(publiclyAccessible) by a deployer",
        rule_id: "V-008",
        kind: "positive",
        input: v008Input({
          events: [
            ec2Event({
              name: "ModifySnapshotAttribute",
              request: SHARE_EBS_REQUEST,
              resources: [{ type: "AWS::EC2::Snapshot", arn_h: SNAPSHOT_ARN_H }],
            }),
            rdsEvent({ name: "ModifyDBSnapshotAttribute", request: SHARE_RDS_PUBLIC_REQUEST }),
            ec2Event({ name: "ModifySnapshotAttribute", request: SHARE_EBS_REQUEST, is_deployer: true }),
            ec2Event({ name: "ModifyImageAttribute", request: { operationType: "remove" } }),
            rdsEvent({ name: "StartExportTask" }),
            rdsEvent({ name: "RestoreDBInstanceFromDBSnapshot", request: { publiclyAccessible: true } }),
            ec2Event({ name: "CopySnapshot", request: { sourceRegion: REGION, destinationRegion: REGION } }),
            rdsEvent({ name: "ModifyDBInstance", request: { publiclyAccessible: true }, is_deployer: true }),
            rdsEvent({ name: "CopyDBSnapshot", error_code: "AccessDenied" }),
          ],
        }),
        expect: {
          findings: 5,
          severities: { "*": "critical" },
          facts: [
            {
              check: "share_event",
              event: "ModifySnapshotAttribute",
              public: false,
              target_org: "external",
              deployer: false,
            },
            { check: "share_event", event: "ModifyDBSnapshotAttribute", public: true },
            { check: "copy_export_event", event: "RestoreDBInstanceFromDBSnapshot", publicly_accessible: true },
            { check: "copy_export_event", event: "StartExportTask", publicly_accessible: false },
            { check: "rds_public_event", event: "ModifyDBInstance", deployer: true, publicly_accessible: true },
          ],
          titles: [
            "Snapshot or image sharing attribute modified",
            "Snapshot copied, exported or restored",
            "RDS instance modified to publicly accessible",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-008/pos/create-key-then-export-with-key.json",
      fixture: {
        name: "CreateKey by a non-deployer, then StartExportTask by the same principal with that key (kms.key join)",
        rule_id: "V-008",
        kind: "positive",
        input: v008Input({
          evidence: [
            kmsKeyRecord("1234abcd-12ab-34cd-56ef-1234567890ab", { arnH: KEY_ARN_H, manager: "CUSTOMER" }),
            rdsExportTaskRecord("export-0001", { kmsKeyH: KEY_ARN_H }),
          ],
          events: createKeyChainEvents(),
        }),
        expect: {
          findings: 2,
          severities: { "*": "critical" },
          facts: [
            {
              check: "create_key_chain",
              key_resolved: true,
              key_record_observed: true,
              key_manager: "CUSTOMER",
              key_uses: 1,
              follow_ups: 1,
              minutes_to_first_use: 20,
            },
            { check: "copy_export_event", event: "StartExportTask" },
          ],
          titles: ["Customer key created then used for a snapshot copy or export by the same principal"],
        },
      },
    },
    {
      path: "fixtures/rules/V-008/pos/rds-public-and-public-by-design.json",
      fixture: {
        name: "two public databases; the policy lists one by ARN (keyed at load), which stands on the board as public by design",
        rule_id: "V-008",
        kind: "positive",
        input: v008Input({
          evidence: [
            ...orgEstate(),
            rdsInstanceRecord("db-PUBLIC00000000021", { publiclyAccessible: true }),
            rdsClusterRecord("cluster-PUBLIC000022", { publiclyAccessible: true }),
            rdsInstanceRecord("db-PRIVATE0000000023", { publiclyAccessible: false }),
          ],
          policy: {
            allowlists: { known_external_accounts: [KNOWN_EXTERNAL] },
            policy: { assets: { public_by_design: ["arn:aws:rds:us-east-1:123456789012:db:db-PUBLIC00000000021"] } },
            public_by_design_h: [sha256Hex("arn|db-PUBLIC00000000021").slice(0, 32)],
          },
        }),
        expect: {
          findings: 2,
          severities: { "check=rds_public": "critical" },
          facts: [
            { check: "rds_public", resource_kind: "rds.instance", public_by_design: true, public_by_design_entries: 1 },
            { check: "rds_public", resource_kind: "rds.cluster", public_by_design: false, public_by_design_entries: 1 },
          ],
          titles: ["RDS database publicly accessible"],
        },
      },
    },
    {
      path: "fixtures/rules/V-008/neg/in-org-known-external-and-deployer.json",
      fixture: {
        name: "in-org and known-external shares, a region that blocks all public sharing, deployer or failed events: nothing",
        rule_id: "V-008",
        kind: "negative",
        input: v008Input({
          evidence: [
            ...orgEstate(),
            amiRecord("ami-0a1b2c3d4e5f60011", { permissions: [{ UserId: SIBLING_ACCOUNT }] }),
            rdsSnapshotRecord("arn:rds:snapshot:0012", { restore: [KNOWN_EXTERNAL_ACCOUNT] }),
            rdsInstanceRecord("db-PRIVATE0000000013", { publiclyAccessible: false }),
            rdsClusterRecord("cluster-PRIVATE00014", { publiclyAccessible: false }),
            kmsKeyRecord("1234abcd-12ab-34cd-56ef-1234567890ab", { arnH: KEY_ARN_H }),
            ebsSnapshotRecord("snap-0a1b2c3d4e5f60015"),
            blockPublicAccessRecord("block-all-sharing"),
          ],
          events: [
            ec2Event({ name: "ModifySnapshotAttribute", request: SHARE_EBS_REQUEST, is_deployer: true }),
            ec2Event({ name: "ModifyImageAttribute", request: { operationType: "remove" } }),
            kmsEvent({
              name: "CreateKey",
              time: T_MINUS_30M,
              is_deployer: true,
              resources: [{ type: "AWS::KMS::Key", arn_h: KEY_ARN_H }],
            }),
            rdsEvent({ name: "StartExportTask", time: T_MINUS_10M, is_deployer: true }),
            rdsEvent({ name: "ModifyDBInstance", request: { publiclyAccessible: false } }),
            ec2Event({ name: "CopySnapshot", request: { sourceRegion: REGION, destinationRegion: "us-west-2" } }),
            rdsEvent({ name: "CopyDBSnapshot", error_code: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-008/empty/ec2-receipt-failed.json",
      fixture: {
        name: "ec2 collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: "V-008",
        kind: "empty",
        input: v008Input({
          evidence: [ebsSnapshotRecord("snap-0a1b2c3d4e5f60021", { permissions: [{ Group: "all" }] })],
          receipts: failedEc2(),
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
    {
      path: "fixtures/rules/V-008/pos/exposed-then-reverted.json",
      fixture: {
        name: "a bucket public access block deleted then put back by another principal within the hour (exposure family)",
        rule_id: "V-008",
        kind: "positive",
        input: v008Input({
          events: [
            s3Event({
              name: "DeleteBucketPublicAccessBlock",
              time: T_MINUS_30M,
              resources: [{ type: "AWS::S3::Bucket", arn_h: SNAPSHOT_ARN_H }],
            }),
            s3Event({
              name: "PutBucketPublicAccessBlock",
              time: T_MINUS_10M,
              principal_h: PRINCIPAL_H2,
              resources: [{ type: "AWS::S3::Bucket", arn_h: SNAPSHOT_ARN_H }],
            }),
          ],
        }),
        expect: {
          findings: 1,
          severities: { "*": "high" },
          facts: [
            {
              check: "exposed_then_reverted",
              event: "DeleteBucketPublicAccessBlock",
              revert_event: "PutBucketPublicAccessBlock",
              pair: "toggle",
              pairs: 1,
              minutes_to_revert: 20,
              same_principal: false,
            },
          ],
          titles: ["Exposure setting written then reverted on one resource within 24 hours"],
        },
      },
    },
  ];
}
