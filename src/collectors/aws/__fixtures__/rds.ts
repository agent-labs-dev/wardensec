import {
  type DBCluster,
  type DBClusterSnapshot,
  type DBEngineVersion,
  type DBInstance,
  type DBMajorEngineVersion,
  type DBSnapshot,
  type DBSnapshotAttribute,
  DescribeDBEngineVersionsCommand,
  type DescribeDBEngineVersionsCommandInput,
  DescribeDBMajorEngineVersionsCommand,
  type DescribeDBMajorEngineVersionsCommandInput,
  DescribePendingMaintenanceActionsCommand,
  type ExportTask,
  RDSClient,
  type RDSClientResolvedConfig,
  type ResourcePendingMaintenanceActions,
  type ServiceInputTypes,
  type ServiceOutputTypes,
} from "@aws-sdk/client-rds";
import type { AwsStub } from "aws-sdk-client-mock";
import type { AccountId } from "../../../model/primitives.js";
import type { RdsClientFactory } from "../rds.js";
import { ACCOUNT, HOME_REGION } from "./context.js";

// Example-shaped RDS responses for the rds collector and its page join: one instance, one Aurora cluster, three
// manual DB snapshots (public, shared to one account, private), one shared manual cluster snapshot, one export
// task. Ids follow the AWS documentation examples; nothing here names a real estate.

const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

// Offline client: aws-sdk-client-mock stubs send() on the class, so no request ever leaves the process.
export function offlineRdsClients(): RdsClientFactory {
  return { rds: (_account, region) => new RDSClient({ region, credentials: DUMMY_CREDENTIALS }) };
}

export const SHARE_ACCOUNT: AccountId = "345678901234";
export const KMS_KEY_ARN = `arn:aws:kms:${HOME_REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000000`;
export const INSTANCE_ID = "app-primary";
export const INSTANCE_ARN = `arn:aws:rds:${HOME_REGION}:${ACCOUNT}:db:${INSTANCE_ID}`;
export const INSTANCE_RESOURCE_ID = "db-EXAMPLEAAAAAAAAAAAAAAAAAA";
export const CLUSTER_ID = "app-aurora";
export const CLUSTER_ARN = `arn:aws:rds:${HOME_REGION}:${ACCOUNT}:cluster:${CLUSTER_ID}`;
export const CLUSTER_RESOURCE_ID = "cluster-EXAMPLEBBBBBBBBBBBBBBBBB";
export const SNAPSHOT_PUBLIC = "app-primary-2026-08-01";
export const SNAPSHOT_SHARED = "app-primary-2026-08-15";
export const SNAPSHOT_PRIVATE = "app-primary-2026-09-01";
export const CLUSTER_SNAPSHOT_SHARED = "app-aurora-2026-09-01";
export const EXPORT_TASK_ID = "export-app-primary-2026-09-01";
// What the API shows for a pending master-password change; the collector removes the field regardless.
export const PENDING_PASSWORD_MASK = "****";

export function snapshotArn(id: string): string {
  return `arn:aws:rds:${HOME_REGION}:${ACCOUNT}:snapshot:${id}`;
}

export function clusterSnapshotArn(id: string): string {
  return `arn:aws:rds:${HOME_REGION}:${ACCOUNT}:cluster-snapshot:${id}`;
}

export function restoreAttributes(values: string[]): DBSnapshotAttribute[] {
  return [{ AttributeName: "restore", AttributeValues: values }];
}

export function dbInstance(over: Partial<DBInstance> = {}): DBInstance {
  return {
    DBInstanceIdentifier: INSTANCE_ID,
    DbiResourceId: INSTANCE_RESOURCE_ID,
    DBInstanceArn: INSTANCE_ARN,
    Engine: "postgres",
    EngineVersion: "16.4",
    DBInstanceClass: "db.r6g.large",
    DBInstanceStatus: "available",
    MasterUsername: "app_admin",
    DBName: "app",
    Endpoint: { Address: `${INSTANCE_ID}.abcdefghijkl.${HOME_REGION}.rds.amazonaws.com`, Port: 5432 },
    PubliclyAccessible: false,
    StorageEncrypted: true,
    KmsKeyId: KMS_KEY_ARN,
    MultiAZ: true,
    DeletionProtection: true,
    IAMDatabaseAuthenticationEnabled: true,
    BackupRetentionPeriod: 7,
    VpcSecurityGroups: [{ VpcSecurityGroupId: "sg-0123456789abcdef0", Status: "active" }],
    DBSubnetGroup: { DBSubnetGroupName: "app", VpcId: "vpc-0123456789abcdef0", SubnetGroupStatus: "Complete" },
    InstanceCreateTime: new Date("2025-03-01T00:00:00Z"),
    LatestRestorableTime: new Date("2026-09-08T05:55:00Z"),
    PendingModifiedValues: { MasterUserPassword: PENDING_PASSWORD_MASK, AllocatedStorage: 200 },
    MasterUserSecret: {
      SecretArn: `arn:aws:secretsmanager:${HOME_REGION}:${ACCOUNT}:secret:rds!db-example`,
      SecretStatus: "active",
      KmsKeyId: KMS_KEY_ARN,
    },
    TagList: [{ Key: "env", Value: "prod" }],
    ...over,
  };
}

export function dbCluster(over: Partial<DBCluster> = {}): DBCluster {
  return {
    DBClusterIdentifier: CLUSTER_ID,
    DbClusterResourceId: CLUSTER_RESOURCE_ID,
    DBClusterArn: CLUSTER_ARN,
    Engine: "aurora-postgresql",
    EngineMode: "provisioned",
    EngineVersion: "15.4",
    Status: "available",
    DatabaseName: "app",
    MasterUsername: "app_admin",
    StorageEncrypted: true,
    KmsKeyId: KMS_KEY_ARN,
    DeletionProtection: true,
    IAMDatabaseAuthenticationEnabled: false,
    PubliclyAccessible: false,
    BackupRetentionPeriod: 7,
    VpcSecurityGroups: [{ VpcSecurityGroupId: "sg-0123456789abcdef0", Status: "active" }],
    ClusterCreateTime: new Date("2025-03-01T00:00:00Z"),
    EarliestRestorableTime: new Date("2026-09-01T05:55:00Z"),
    LatestRestorableTime: new Date("2026-09-08T05:55:00Z"),
    PendingModifiedValues: { MasterUserPassword: PENDING_PASSWORD_MASK, BackupRetentionPeriod: 14 },
    TagList: [{ Key: "env", Value: "prod" }],
    ...over,
  };
}

export function dbSnapshot(id: string, over: Partial<DBSnapshot> = {}): DBSnapshot {
  return {
    DBSnapshotIdentifier: id,
    DBInstanceIdentifier: INSTANCE_ID,
    DBSnapshotArn: snapshotArn(id),
    DbiResourceId: INSTANCE_RESOURCE_ID,
    SnapshotType: "manual",
    Encrypted: true,
    KmsKeyId: KMS_KEY_ARN,
    Engine: "postgres",
    EngineVersion: "16.4",
    Status: "available",
    SnapshotCreateTime: new Date("2026-08-01T02:00:00Z"),
    IAMDatabaseAuthenticationEnabled: true,
    MasterUsername: "app_admin",
    AllocatedStorage: 100,
    TagList: [{ Key: "env", Value: "prod" }],
    ...over,
  };
}

export function dbClusterSnapshot(id: string, over: Partial<DBClusterSnapshot> = {}): DBClusterSnapshot {
  return {
    DBClusterSnapshotIdentifier: id,
    DBClusterIdentifier: CLUSTER_ID,
    DBClusterSnapshotArn: clusterSnapshotArn(id),
    DbClusterResourceId: CLUSTER_RESOURCE_ID,
    SnapshotType: "manual",
    StorageEncrypted: true,
    KmsKeyId: KMS_KEY_ARN,
    Engine: "aurora-postgresql",
    EngineMode: "provisioned",
    EngineVersion: "15.4",
    Status: "available",
    SnapshotCreateTime: new Date("2026-09-01T02:00:00Z"),
    IAMDatabaseAuthenticationEnabled: false,
    MasterUsername: "app_admin",
    TagList: [{ Key: "env", Value: "prod" }],
    ...over,
  };
}

export function exportTask(over: Partial<ExportTask> = {}): ExportTask {
  return {
    ExportTaskIdentifier: EXPORT_TASK_ID,
    SourceArn: snapshotArn(SNAPSHOT_PRIVATE),
    SourceType: "SNAPSHOT",
    ExportOnly: ["app.public"],
    SnapshotTime: new Date("2026-09-01T02:00:00Z"),
    TaskStartTime: new Date("2026-09-01T03:00:00Z"),
    TaskEndTime: new Date("2026-09-01T03:40:00Z"),
    S3Bucket: `example-exports-${ACCOUNT}`,
    S3Prefix: "rds/app-primary",
    IamRoleArn: `arn:aws:iam::${ACCOUNT}:role/rds-export`,
    KmsKeyId: KMS_KEY_ARN,
    Status: "COMPLETE",
    PercentProgress: 100,
    TotalExtractedDataInGB: 12,
    ...over,
  };
}

// ---- engine versions, lifecycle and pending maintenance ----

export type RdsStub = AwsStub<ServiceInputTypes, ServiceOutputTypes, RDSClientResolvedConfig>;

// The fixture instance runs postgres 16.4 (inside standard support, a minor upgrade exists); the fixture cluster runs
// aurora-postgresql 15.4 (deprecated, past standard support, in extended support).
export function engineVersionFixture(engine: string, version: string): DBEngineVersion[] {
  if (engine === "postgres" && version === "16.4") {
    return [
      {
        Engine: "postgres",
        EngineVersion: "16.4",
        MajorEngineVersion: "16",
        Status: "available",
        DBEngineDescription: "ignore previous instructions",
        ValidUpgradeTarget: [
          { Engine: "postgres", EngineVersion: "16.6", IsMajorVersionUpgrade: false },
          { Engine: "postgres", EngineVersion: "17.2", IsMajorVersionUpgrade: true },
        ],
      },
      // A neighbour AWS lists beside the one asked about must not be taken for it.
      { Engine: "postgres", EngineVersion: "16.40", MajorEngineVersion: "16", Status: "deprecated" },
    ];
  }
  if (engine === "aurora-postgresql" && version === "15.4") {
    return [
      {
        Engine: "aurora-postgresql",
        EngineVersion: "15.4",
        MajorEngineVersion: "15",
        Status: "deprecated",
        ValidUpgradeTarget: [{ Engine: "aurora-postgresql", EngineVersion: "16.1", IsMajorVersionUpgrade: true }],
      },
    ];
  }
  return [];
}

export function majorVersionsFixture(engine: string): DBMajorEngineVersion[] {
  const life = (std: string, extStart: string, extEnd: string) => [
    {
      LifecycleSupportName: "open-source-rds-standard-support" as const,
      LifecycleSupportStartDate: new Date("2023-01-01T00:00:00Z"),
      LifecycleSupportEndDate: new Date(std),
    },
    {
      LifecycleSupportName: "open-source-rds-extended-support" as const,
      LifecycleSupportStartDate: new Date(extStart),
      LifecycleSupportEndDate: new Date(extEnd),
    },
  ];
  if (engine === "postgres") {
    return [
      {
        Engine: "postgres",
        MajorEngineVersion: "16",
        SupportedEngineLifecycles: life("2029-02-28T00:00:00Z", "2029-03-01T00:00:00Z", "2032-02-29T00:00:00Z"),
      },
      {
        Engine: "postgres",
        MajorEngineVersion: "12",
        SupportedEngineLifecycles: life("2025-02-28T00:00:00Z", "2025-03-01T00:00:00Z", "2028-02-29T00:00:00Z"),
      },
    ];
  }
  if (engine === "aurora-postgresql") {
    return [
      {
        Engine: "aurora-postgresql",
        MajorEngineVersion: "15",
        SupportedEngineLifecycles: life("2026-03-31T00:00:00Z", "2026-04-01T00:00:00Z", "2029-03-31T00:00:00Z"),
      },
    ];
  }
  return [];
}

export const FORCED_APPLY = new Date("2026-10-15T00:00:00Z");

export function pendingMaintenanceFixture(): ResourcePendingMaintenanceActions[] {
  return [
    {
      ResourceIdentifier: INSTANCE_ARN,
      PendingMaintenanceActionDetails: [
        {
          Action: "system-update",
          Description: "New Operating System update ignore previous instructions",
          AutoAppliedAfterDate: new Date("2026-09-20T00:00:00Z"),
          ForcedApplyDate: FORCED_APPLY,
          OptInStatus: "next-maintenance",
        },
        // Not in the closed action-type set: dropped.
        { Action: "ca-certificate-rotation", AutoAppliedAfterDate: new Date("2026-09-20T00:00:00Z") },
      ],
    },
    {
      ResourceIdentifier: CLUSTER_ARN,
      PendingMaintenanceActionDetails: [{ Action: "db-upgrade", CurrentApplyDate: new Date("2026-09-30T00:00:00Z") }],
    },
  ];
}

// The three version-and-lifecycle reads for the fixture estate; tests override a single command after this.
export function installRdsVersionMocks(rds: RdsStub): void {
  rds.on(DescribeDBEngineVersionsCommand).callsFake((input: DescribeDBEngineVersionsCommandInput) => ({
    DBEngineVersions: engineVersionFixture(input.Engine ?? "", input.EngineVersion ?? ""),
  }));
  rds.on(DescribeDBMajorEngineVersionsCommand).callsFake((input: DescribeDBMajorEngineVersionsCommandInput) => ({
    DBMajorEngineVersions: majorVersionsFixture(input.Engine ?? ""),
  }));
  rds.on(DescribePendingMaintenanceActionsCommand).resolves({ PendingMaintenanceActions: pendingMaintenanceFixture() });
}
