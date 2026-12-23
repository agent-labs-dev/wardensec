// V-011a scenarios: builders that push SDK-shaped orgs/ec2/eks/rds items through the real normaliser (so the
// material V-011a reads is exactly what normalise/kinds.ts emits), the canned estates the tests and the generated
// fixtures/rules/V-011a/* files share, and the fixture list tools/gen-rule-fixtures.ts writes. Example-shaped ids
// only; nothing here names a real estate.
import type { z } from "zod";
import type { AccountId, CollectorReceipt, EvidenceKind, EvidenceRecord, Region } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable, type KeyedHasher } from "../../normalise/handles.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, NOW, OTHER_ACCOUNT, REGION, REGION2, RUN_ID, receipt } from "./estate.js";

export const ORG_ID = "o-exampleorg1";
export const ROOT_ID = "r-exmp";
export const OU_ID = "ou-exmp-example1";
export const FULL_ACCESS_SCP = "p-FullAWSAccess";
export const FULL_ACCESS_RCP = "p-RCPFullAWSAccess";

export type PolicyKind = "SCP" | "RCP";
export type TargetKind = "ROOT" | "OU" | "ACCOUNT";
type Raw = Record<string, unknown>;
export type RuleFixtureInput = z.input<typeof RuleFixture>;

const POLICY_TYPE: Record<PolicyKind, string> = {
  SCP: "SERVICE_CONTROL_POLICY",
  RCP: "RESOURCE_CONTROL_POLICY",
};

export const GUARDED_ACTION_SET = [
  "kms:DisableKey",
  "kms:PutKeyPolicy",
  "cloudtrail:StopLogging",
  "ec2:ModifyInstanceMetadataOptions",
  "organizations:LeaveOrganization",
  "cloudtrail:DeleteTrail",
  "cloudtrail:UpdateTrail",
  "cloudtrail:PutEventSelectors",
  "cloudtrail:DeleteEventDataStore",
  "guardduty:DeleteDetector",
  "config:StopConfigurationRecorder",
  "iam:CreateAccessKey",
  "iam:UpdateAssumeRolePolicy",
] as const;

export function denyStatement(actions: readonly string[], condition?: Raw, sid?: string): Raw {
  return {
    ...(sid === undefined ? {} : { Sid: sid }),
    Effect: "Deny",
    Action: [...actions],
    Resource: "*",
    ...(condition === undefined ? {} : { Condition: condition }),
  };
}

export const ALLOW_ALL_STATEMENT: Raw = { Effect: "Allow", Action: "*", Resource: "*" };

// The org-perimeter RCP shape: every principal outside the organisation is refused.
export function orgPinStatement(orgId = ORG_ID, sid = "EnforceOrgIdentities"): Raw {
  return {
    Sid: sid,
    Effect: "Deny",
    Principal: "*",
    Action: ["s3:*", "sqs:*", "kms:*", "secretsmanager:*", "sts:AssumeRole"],
    Resource: "*",
    Condition: { StringNotEqualsIfExists: { "aws:PrincipalOrgID": orgId } },
  };
}

export interface OrganizationOpts {
  id?: string;
  management?: AccountId;
  // The account whose session read Organizations (the hub, or the delegated administrator).
  reader?: AccountId;
  scp?: boolean;
  rcp?: boolean;
}

export interface PolicyOpts {
  id: string;
  kind: PolicyKind;
  targets: readonly TargetKind[];
  statements: readonly Raw[];
  awsManaged?: boolean;
  name?: string;
  description?: string;
  reader?: AccountId;
}

export interface WorkloadOpts {
  account?: AccountId;
  region?: Region;
  tags?: { Key: string; Value: string }[];
}

export interface Builders {
  keyed: KeyedHasher;
  handles: HandleTable;
  organization(opts?: OrganizationOpts): EvidenceRecord;
  policy(opts: PolicyOpts): EvidenceRecord;
  instance(id: string, opts?: WorkloadOpts & { state?: string }): EvidenceRecord;
  eksCluster(name: string, opts?: WorkloadOpts): EvidenceRecord;
  rdsInstance(resourceId: string, opts?: WorkloadOpts): EvidenceRecord;
  rdsCluster(resourceId: string, opts?: WorkloadOpts): EvidenceRecord;
}

// One handle table per estate so handles never collide inside a fixture; seeded so a regenerated file is byte-stable.
export function v011aBuilders(seed = 11): Builders {
  const handles = new HandleTable({ rng: seededRng(seed) });
  const keyed = keyedHasher();
  const normalise = (
    kind: EvidenceKind,
    raw: Raw,
    account: AccountId,
    region: Region | "global",
    api: string,
    id: string,
  ): EvidenceRecord => {
    const ctx: NormaliseContext = {
      run_id: RUN_ID,
      account,
      region,
      observed_at: NOW,
      source: { api, page: 1, response_sha256: sha256Hex(`${api}|${id}`), request: {} },
      keyed,
      handles,
    };
    const r = normaliseEvidence(kind, raw, ctx);
    if (!r.ok) throw new Error(`${kind} ${id}: ${r.reason} ${r.detail}`);
    return r.record;
  };
  const targetOf = (t: TargetKind, reader: AccountId): Raw => {
    const id = t === "ROOT" ? ROOT_ID : t === "OU" ? OU_ID : OTHER_ACCOUNT;
    const kind = t === "ROOT" ? "root" : t === "OU" ? "ou" : "account";
    return {
      TargetId: id,
      Arn: `arn:aws:organizations::${reader}:${kind}/${ORG_ID}/${id}`,
      Name: t === "ROOT" ? "Root" : t === "OU" ? "Workloads" : "workloads",
      Type: t === "ROOT" ? "ROOT" : t === "OU" ? "ORGANIZATIONAL_UNIT" : "ACCOUNT",
    };
  };
  return {
    keyed,
    handles,
    organization(opts = {}) {
      const id = opts.id ?? ORG_ID;
      const management = opts.management ?? OTHER_ACCOUNT;
      const types: Raw[] = [];
      if (opts.scp !== false) types.push({ Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" });
      if (opts.rcp !== false) types.push({ Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" });
      return normalise(
        "orgs.organization",
        {
          Id: id,
          Arn: `arn:aws:organizations::${management}:organization/${id}`,
          FeatureSet: "ALL",
          MasterAccountArn: `arn:aws:organizations::${management}:account/${id}/${management}`,
          MasterAccountId: management,
          AvailablePolicyTypes: types,
          DelegatedAdministrators: [],
          EnabledServicePrincipals: ["cloudtrail.amazonaws.com", "guardduty.amazonaws.com"],
        },
        opts.reader ?? ACCOUNT,
        "global",
        "organizations:DescribeOrganization",
        id,
      );
    },
    policy(opts) {
      const reader = opts.reader ?? ACCOUNT;
      const managed = opts.awsManaged ?? false;
      const kind = opts.kind === "SCP" ? "service_control_policy" : "resource_control_policy";
      return normalise(
        "orgs.policy",
        {
          PolicySummary: {
            Id: opts.id,
            Arn: `arn:aws:organizations::${managed ? "aws" : reader}:policy/${managed ? "" : `${ORG_ID}/`}${kind}/${opts.id}`,
            Name: opts.name ?? opts.id,
            Description: opts.description ?? `${opts.id} for the example organization`,
            Type: POLICY_TYPE[opts.kind],
            AwsManaged: managed,
          },
          Content: JSON.stringify({ Version: "2012-10-17", Statement: opts.statements }),
          Targets: opts.targets.map((t) => targetOf(t, reader)),
        },
        reader,
        "global",
        "organizations:DescribePolicy",
        opts.id,
      );
    },
    instance(id, opts = {}) {
      const account = opts.account ?? ACCOUNT;
      const region = opts.region ?? REGION;
      return normalise(
        "ec2.instance",
        {
          InstanceId: id,
          InstanceType: "t3.small",
          State: { Code: 16, Name: opts.state ?? "running" },
          ImageId: "ami-0123456789abcdef0",
          LaunchTime: "2026-03-01T00:00:00Z",
          MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 1, HttpEndpoint: "enabled" },
          SubnetId: "subnet-0123456789abcdef0",
          VpcId: "vpc-0123456789abcdef0",
          SecurityGroups: [{ GroupId: "sg-0123456789abcdef0", GroupName: "default" }],
          Tags: opts.tags ?? [{ Key: "Name", Value: id }],
        },
        account,
        region,
        "ec2:DescribeInstances",
        id,
      );
    },
    eksCluster(name, opts = {}) {
      const account = opts.account ?? ACCOUNT;
      const region = opts.region ?? REGION;
      return normalise(
        "eks.cluster",
        {
          arn: `arn:aws:eks:${region}:${account}:cluster/${name}`,
          name,
          version: "1.33",
          status: "ACTIVE",
          roleArn: `arn:aws:iam::${account}:role/eks-cluster`,
          createdAt: "2026-02-01T00:00:00Z",
          resourcesVpcConfig: { endpointPublicAccess: false, endpointPrivateAccess: true, publicAccessCidrs: [] },
          tags: Object.fromEntries((opts.tags ?? []).map((t) => [t.Key, t.Value])),
        },
        account,
        region,
        "eks:DescribeCluster",
        name,
      );
    },
    rdsInstance(resourceId, opts = {}) {
      const account = opts.account ?? ACCOUNT;
      const region = opts.region ?? REGION;
      return normalise(
        "rds.instance",
        {
          DbiResourceId: resourceId,
          DBInstanceArn: `arn:aws:rds:${region}:${account}:db:${resourceId}`,
          DBInstanceIdentifier: resourceId,
          Engine: "postgres",
          EngineVersion: "16.3",
          DBInstanceClass: "db.t4g.medium",
          DBInstanceStatus: "available",
          PubliclyAccessible: false,
          StorageEncrypted: true,
          InstanceCreateTime: "2026-02-01T00:00:00Z",
          TagList: opts.tags ?? [],
        },
        account,
        region,
        "rds:DescribeDBInstances",
        resourceId,
      );
    },
    rdsCluster(resourceId, opts = {}) {
      const account = opts.account ?? ACCOUNT;
      const region = opts.region ?? REGION;
      return normalise(
        "rds.cluster",
        {
          DbClusterResourceId: resourceId,
          DBClusterArn: `arn:aws:rds:${region}:${account}:cluster:${resourceId}`,
          DBClusterIdentifier: resourceId,
          Engine: "aurora-postgresql",
          EngineMode: "provisioned",
          Status: "available",
          StorageEncrypted: true,
          PubliclyAccessible: false,
          ClusterCreateTime: "2026-02-01T00:00:00Z",
          TagList: opts.tags ?? [],
        },
        account,
        region,
        "rds:DescribeDBClusters",
        resourceId,
      );
    },
  };
}

// The receipts a spoke session leaves in one account × region (orgs is estate-level and k8s cluster-level).
export function spokeReceipts(account: AccountId, region: Region = REGION): CollectorReceipt[] {
  return [
    receipt("iam", { account }),
    receipt("cloudtrail-posture", { account, region }),
    receipt("cloudtrail-events", { account, region }),
    receipt("kms", { account, region }),
    receipt("s3", { account, region }),
    receipt("ec2", { account, region }),
    receipt("rds", { account, region }),
    receipt("eks", { account, region }),
    receipt("guardduty", { account, region }),
  ];
}

// A hub in the member account ACCOUNT reading an organisation whose management account (OTHER_ACCOUNT) is not in the
// scan scope: the recommended posture (#9), so the management clauses have nothing to say.
export function memberHubReceipts(): CollectorReceipt[] {
  return [receipt("orgs"), ...spokeReceipts(ACCOUNT), receipt("k8s", { cluster: "reference-cluster" })];
}

export function hardenedPolicies(b: Builders, reader: AccountId = ACCOUNT): EvidenceRecord[] {
  return [
    b.policy({
      id: FULL_ACCESS_SCP,
      kind: "SCP",
      targets: ["ROOT", "OU"],
      statements: [ALLOW_ALL_STATEMENT],
      awsManaged: true,
      reader,
    }),
    b.policy({
      id: "p-guardrails1",
      kind: "SCP",
      targets: ["ROOT"],
      reader,
      statements: [
        denyStatement(["kms:Disable*", "kms:PutKeyPolicy"], undefined, "ProtectKeys"),
        // An exact principal: the one shape that carves out a deployer and still denies the organisation.
        denyStatement(
          ["cloudtrail:StopLogging", "organizations:LeaveOrganization"],
          { ArnNotLike: { "aws:PrincipalArn": [`arn:aws:iam::${reader}:role/iac-deploy`] } },
          "ProtectAuditAndMembership",
        ),
        denyStatement(["ec2:ModifyInstanceMetadataOptions"], undefined, "PinImds"),
        denyStatement(
          [
            "cloudtrail:DeleteTrail",
            "cloudtrail:UpdateTrail",
            "cloudtrail:PutEventSelectors",
            "cloudtrail:DeleteEventDataStore",
            "guardduty:DeleteDetector",
            "config:StopConfigurationRecorder",
            "iam:CreateAccessKey",
            "iam:UpdateAssumeRolePolicy",
          ],
          undefined,
          "ProtectTrailAndIdentity",
        ),
      ],
    }),
    b.policy({
      id: FULL_ACCESS_RCP,
      kind: "RCP",
      targets: ["ROOT"],
      statements: [ALLOW_ALL_STATEMENT],
      awsManaged: true,
      reader,
    }),
    b.policy({ id: "p-orgperimeter1", kind: "RCP", targets: ["ROOT"], statements: [orgPinStatement()], reader }),
  ];
}

// Positive: the org-pinned RCP sits on an OU only; the root SCP covers three of the five guarded actions and an OU
// SCP covers all five (below the root, so it protects nothing at the root). The management account is unscanned.
export function v011aPerimeterGaps(): Partial<RuleCtxInput> {
  const b = v011aBuilders(11);
  return {
    receipts: memberHubReceipts(),
    evidence: [
      b.organization(),
      b.policy({
        id: FULL_ACCESS_SCP,
        kind: "SCP",
        targets: ["ROOT", "OU"],
        statements: [ALLOW_ALL_STATEMENT],
        awsManaged: true,
      }),
      b.policy({
        id: "p-partialguard1",
        kind: "SCP",
        targets: ["ROOT"],
        statements: [
          denyStatement(["kms:DisableKey", "kms:PutKeyPolicy", "cloudtrail:StopLogging"], undefined, "PartialGuard"),
        ],
      }),
      b.policy({
        id: "p-ouguard1",
        kind: "SCP",
        targets: ["OU"],
        statements: [denyStatement(GUARDED_ACTION_SET, undefined, "OuGuard")],
      }),
      b.policy({
        id: FULL_ACCESS_RCP,
        kind: "RCP",
        targets: ["ROOT"],
        statements: [ALLOW_ALL_STATEMENT],
        awsManaged: true,
      }),
      b.policy({ id: "p-ouperimeter1", kind: "RCP", targets: ["OU"], statements: [orgPinStatement()] }),
    ],
  };
}

// Positive: an exemption on `*` exempts everyone and denies nobody; an org pin on `*` or on another organisation's
// id pins nothing.
export function v011aVacuousPerimeter(): Partial<RuleCtxInput> {
  const b = v011aBuilders(15);
  return {
    receipts: memberHubReceipts(),
    evidence: [
      b.organization(),
      b.policy({
        id: FULL_ACCESS_SCP,
        kind: "SCP",
        targets: ["ROOT", "OU"],
        statements: [ALLOW_ALL_STATEMENT],
        awsManaged: true,
      }),
      b.policy({
        id: "p-vacuousguard1",
        kind: "SCP",
        targets: ["ROOT"],
        statements: [
          denyStatement(
            ["kms:DisableKey", "kms:PutKeyPolicy", "ec2:ModifyInstanceMetadataOptions"],
            undefined,
            "Guard",
          ),
          denyStatement(
            ["cloudtrail:StopLogging", "organizations:LeaveOrganization"],
            { ArnNotLike: { "aws:PrincipalArn": ["*"] } },
            "ExemptEveryone",
          ),
        ],
      }),
      b.policy({
        id: FULL_ACCESS_RCP,
        kind: "RCP",
        targets: ["ROOT"],
        statements: [ALLOW_ALL_STATEMENT],
        awsManaged: true,
      }),
      b.policy({ id: "p-wildpin1", kind: "RCP", targets: ["ROOT"], statements: [orgPinStatement("*")] }),
      b.policy({ id: "p-otherpin1", kind: "RCP", targets: ["ROOT"], statements: [orgPinStatement("o-someoneelse")] }),
    ],
  };
}

// Positive: the hub runs in the management account (ACCOUNT), which also hosts two instances (one terminated), an EKS
// cluster and an Aurora cluster; the member account's instance is not counted. Policies are hardened.
export function v011aManagementHosts(): Partial<RuleCtxInput> {
  const b = v011aBuilders(12);
  return {
    run: { run_id: RUN_ID, hub_account: ACCOUNT },
    receipts: [...memberHubReceipts(), ...spokeReceipts(OTHER_ACCOUNT)],
    regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
    evidence: [
      b.organization({ management: ACCOUNT }),
      ...hardenedPolicies(b),
      b.instance("i-0aaaaaaaaaaaaaaa1"),
      b.instance("i-0aaaaaaaaaaaaaaa2", { state: "terminated" }),
      b.eksCluster("reference-cluster"),
      b.rdsCluster("cluster-EXAMPLE0000001"),
      b.instance("i-0bbbbbbbbbbbbbbb1", { account: OTHER_ACCOUNT }),
    ],
  };
}

// Negative: hardened policies, a member-account hub, workloads only in the member account.
export function v011aHardened(): Partial<RuleCtxInput> {
  const b = v011aBuilders(13);
  return {
    receipts: memberHubReceipts(),
    evidence: [
      b.organization(),
      ...hardenedPolicies(b),
      b.instance("i-0ccccccccccccccc1"),
      b.eksCluster("reference-cluster"),
      b.rdsInstance("db-EXAMPLE00000000000001"),
    ],
  };
}

export function v011aOrgsFailed(): Partial<RuleCtxInput> {
  return {
    ...v011aPerimeterGaps(),
    receipts: [
      ...memberHubReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { status: "FAILED", reason: "AccessDenied" }),
    ],
  };
}

// org.mode = none: the orgs collector never called anything; the receipt is the finding-less record of it.
export function v011aNoOrganization(): Partial<RuleCtxInput> {
  const b = v011aBuilders(14);
  return {
    receipts: [
      ...memberHubReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" }),
    ],
    evidence: [b.instance("i-0ddddddddddddddd1"), b.eksCluster("reference-cluster")],
  };
}

export interface FixtureFile {
  path: string;
  fixture: RuleFixtureInput;
}

function base(over: Partial<RuleCtxInput>): RuleCtxInput {
  return {
    clock: { now: NOW },
    run: { run_id: RUN_ID, hub_account: ACCOUNT },
    regions_by_account: { [ACCOUNT]: [REGION] },
    clusters: [{ account: ACCOUNT, region: REGION2, name: "reference-cluster", resident: true }],
    ...over,
  };
}

// fixtures/rules/V-011a/{pos,neg,empty}/*.json, in the shape tools/gen-rule-fixtures.ts writes.
export const V011A_FIXTURES: readonly FixtureFile[] = [
  {
    path: "fixtures/rules/V-011a/pos/perimeter-gaps.json",
    fixture: {
      name: "org-pinned RCP below the root only; root SCP deny set short of ten guarded actions",
      rule_id: "V-011a",
      kind: "positive",
      input: base(v011aPerimeterGaps()),
      expect: {
        findings: 2,
        severities: { "clause=rcp_root_org_pin": "medium", "clause=scp_tamper_deny": "high" },
        facts: [
          {
            clause: "rcp_root_org_pin",
            rcp_type_enabled: true,
            rcp_count: 2,
            rcp_root_count: 1,
            rcp_org_pinned_below_root: true,
            management_account_observed: false,
          },
          {
            clause: "scp_tamper_deny",
            scp_type_enabled: true,
            scp_root_count: 2,
            scp_missing_actions: 10,
            scp_below_root_only: 10,
            scp_conditional_only: 0,
            scp_denies_kms_disable_key: true,
            scp_denies_kms_put_key_policy: true,
            scp_denies_cloudtrail_stop_logging: true,
            scp_denies_ec2_modify_instance_metadata_options: false,
            scp_denies_organizations_leave_organization: false,
          },
        ],
        titles: [
          "No root-attached resource control policy requires aws:PrincipalOrgID",
          "Root-attached service control policies do not deny every guarded tamper action",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-011a/pos/vacuous-exemptions.json",
    fixture: {
      name: "a root SCP exemption on *, and root RCP pins on * and on another organization's id, protect nothing",
      rule_id: "V-011a",
      kind: "positive",
      input: base(v011aVacuousPerimeter()),
      expect: {
        findings: 2,
        severities: { "*": "high" },
        facts: [
          {
            clause: "rcp_root_org_pin",
            rcp_type_enabled: true,
            rcp_root_count: 3,
            rcp_org_pinned_below_root: false,
            rcp_pins_other_org: true,
          },
          {
            clause: "scp_tamper_deny",
            scp_missing_actions: 10,
            scp_conditional_only: 2,
            scp_denies_cloudtrail_stop_logging: false,
            scp_denies_organizations_leave_organization: false,
            scp_denies_kms_disable_key: true,
          },
        ],
        titles: [
          "No root-attached resource control policy requires aws:PrincipalOrgID",
          "Root-attached service control policies do not deny every guarded tamper action",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-011a/pos/management-hosts-workloads.json",
    fixture: {
      name: "hub in the management account, which hosts an instance, an EKS cluster and an Aurora cluster",
      rule_id: "V-011a",
      kind: "positive",
      input: base(v011aManagementHosts()),
      expect: {
        findings: 2,
        severities: { "*": "high" },
        facts: [
          {
            clause: "management_workloads",
            ec2_instances: 1,
            eks_clusters: 1,
            rds_instances: 0,
            rds_clusters: 1,
            workloads: 3,
            regions: 1,
            hub_in_management: true,
            spoke_in_management: false,
          },
          { clause: "management_scanner", hub_in_management: true, spoke_in_management: false },
        ],
        titles: [
          "Management account hosts EC2, EKS or RDS workloads",
          "Scanner hub or watched account session in the management account",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-011a/neg/hardened-perimeter.json",
    fixture: {
      name: "org-pinned RCP at the root, every guarded action denied by a root SCP, workloads outside the management account",
      rule_id: "V-011a",
      kind: "negative",
      input: base(v011aHardened()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-011a/empty/orgs-receipt-failed.json",
    fixture: {
      name: "orgs collector FAILED: the rule is UNOBSERVED, never clean",
      rule_id: "V-011a",
      kind: "empty",
      input: base(v011aOrgsFailed()),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-011a/empty/org-mode-none.json",
    fixture: {
      name: "org.mode none: SKIPPED(NoOrganization) is a finding-less receipt, not a pass",
      rule_id: "V-011a",
      kind: "empty",
      input: base(v011aNoOrganization()),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
