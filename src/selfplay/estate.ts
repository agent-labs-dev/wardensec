// The self-play estate: one synthetic account, region and cluster, held as the raw objects the cloud and the API server
// would answer with — users, roles and policies as GetAccountAuthorizationDetails lists them, trail records as a trail
// delivers them, pods and bindings as the API server serves them.

import { projectionOfCredentials, projectionOfProjects } from "../collectors/aws/cicd-identity.js";
import { projectionOfPool } from "../collectors/aws/cognito-pools.js";
import {
  projectionOfAssignments,
  projectionOfInstances,
  projectionOfPermissionSet,
  projectionOfPolicySet,
} from "../collectors/aws/identity-center.js";
import { projectionOfParameters, projectionOfSecrets } from "../collectors/aws/secrets.js";
import type { RawPage } from "../collectors/aws/types.js";
import type { CollectorId, ControlResult, ReceiptReason } from "../model/index.js";
import type { FullPipeDay, FullPipeEstate, FullPipeVulns, ScopeOutcome } from "../replay/fullpipe.js";
import { RESOURCE_POLICY_KINDS } from "../run/pages/resource-policies.js";

export const ACCOUNT = "123456789012";
export const REGION = "us-east-1";
export const CLUSTER = "selfplay-cluster";
export const FOREIGN_ACCOUNT = "999988887777";
export const ORG_ID = "o-selfplay001";
export const TRAIL_ARN = `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/org-trail`;
export const CLUSTER_ARN = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`;
export const DEPLOYER_ROLE = `arn:aws:iam::${ACCOUNT}:role/deployer`;
export const DAY_MS = 86_400_000;
export const CLOUD_RANGE = "192.0.2.0/24";
export const LISTED_NAT = "198.18.0.77";

export const GITOPS_ACCOUNT = "system:serviceaccount:gitops:application-controller";

export const ESTATE: FullPipeEstate = {
  hub_account: ACCOUNT,
  accounts: [ACCOUNT],
  regions_by_account: { [ACCOUNT]: [REGION] },
  clusters: [{ account: ACCOUNT, region: REGION, name: CLUSTER }],
  fingerprint_key: new Uint8Array(32).fill(0x5e),
  deployer_principals: [DEPLOYER_ROLE],
  // The cognito, crypto-signing and edge packs run too: a quiet day reads no pool, key or distribution, so they add no finding to the benign corpus.
  packs: ["core", "cognito", "crypto-signing", "edge"],
  // The GitOps identity the admission policy admits: the one service account whose workload writes are not drift (V-030).
  admission_managers: [GITOPS_ACCOUNT],
  org_egress_cidrs: ["198.18.0.0/24"],
  // the cloud's published ranges (a block of documentation space standing in for them), and a reputation list that has
  // caught one of the estate's own NAT addresses. Only the benign generators call from these.
  cloud_cidrs: [CLOUD_RANGE],
  known_bad: [`${LISTED_NAT}/32`],
  // V-045: one decoy key and one decoy secret, registered by hash; no other technique names them.
  embers: {
    salt: "e5".repeat(32),
    secret: [
      { kind: "access_key", id: "AKIASELFPLAYEMBER045" },
      { kind: "secret", id: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:legacy/root-db-Qw12Er` },
    ],
  },
};

type Obj = Record<string, unknown>;

export const doc = (statement: Obj[]): string =>
  encodeURIComponent(JSON.stringify({ Version: "2012-10-17", Statement: statement }));

// One day of the estate, as raw objects. Every list is the whole answer of its read.
export const GUARDDUTY_DETECTOR_ID = "5e1fd00000000000000000000000d019";

export interface RawEstate {
  users: Obj[];
  roles: Obj[];
  groups: Obj[];
  policies: Obj[];
  access_keys: Obj[];
  report_rows: Record<string, string>[];
  org: { organization: Obj; accounts: Obj[]; roots: Obj[]; policies: Obj[]; targets: Record<string, Obj[]> };
  trails: { trail: Obj; status: Obj; selectors: Obj }[];
  instances: Obj[];
  security_groups: Obj[];
  imds_defaults: Obj;
  eks_clusters: Obj[];
  // The ai-surface collector's function URL pages (collectors/aws/ai-surface.ts), one per classified function, in the
  // body shape it emits: `{Tooling, Endpoints}`. Empty on the quiet day, whose pages then carry none.
  ai_endpoints: Obj[];
  access_entries: Obj[];
  db_snapshots: { snapshot: Obj; restore: string[] }[];
  // DescribeDBInstances items; empty on the quiet day, whose pages then carry no instances page at all.
  db_instances: Obj[];
  // GetFindings items: what GuardDuty raised; empty on the quiet day, whose pages then carry none.
  guardduty_findings: Obj[];
  // BatchGetProjects items and ListSourceCredentials infos (as the SDK answers them); empty on the quiet day, whose
  // pages then carry none.
  codebuild_projects: Obj[];
  codebuild_credentials: Obj[];
  // ListInstances items, each permission set with the SDK answers its reads returned, and ListAccountAssignments items
  // (as sso-admin answers them: PascalCase); empty on the quiet day, whose pages then carry none.
  idc_instances: Obj[];
  idc_permission_sets: { arn: string; describe: Obj; managed: string[]; customer: number; inline?: string }[];
  idc_assignments: Obj[];
  // ListSecrets entries and DescribeParameters entries (as the SDK answers them); empty on the quiet day, whose pages
  // then carry none. The page bodies are the collector's own projection, so the replay cannot be kinder than a run.
  secrets: Obj[];
  ssm_parameters: Obj[];
  // Queues and topics as their listing and policy reads name them: the ARN, and the policy text or null when AWS
  // answers that there is none. Empty on the quiet day, whose pages then carry none.
  cognito_pools: { id: string; pool: Obj; clients: Obj[] }[];
  queue_policies: { arn: string; policy: string | null }[];
  topic_policies: { arn: string; policy: string | null }[];
  // KMS keys as ListKeys, DescribeKey and GetKeyPolicy answer them: the DescribeKey metadata and the policy document as
  // text; and ListInstanceProfiles items. Empty on the quiet day, whose pages then carry none.
  kms_keys: { metadata: Obj; policy: string }[];
  instance_profiles: Obj[];
  account_pab: Obj;
  // Buckets as ListBuckets lists them, each with the detail reads the s3 collector answered for it (the bodies its
  // pages carry): a technique opens one the way an operator in a hurry would.
  buckets: RawBucket[];
  // Raw CloudTrail records delivered for the day.
  trail: Obj[];
  // Raw Kubernetes objects by list path.
  k8s: Record<string, Obj[]>;
  // The eks-audit collector's GetQueryResults pages for the cluster, as it emits them: `{query, rows}` with each row in
  // the collector's body shape (collectors/aws/eks-audit.ts). Empty on the quiet day.
  audit: { query: string; rows: Obj[] }[];
  // The vulnerability scanner's day (replay/vulns-stage.ts); null on the quiet day, which runs no scanner.
  vulns: FullPipeVulns | null;
  scopes: ScopeOutcome[];
  controls: { collector: CollectorId; result: ControlResult; on_fail?: ReceiptReason }[];
}

export interface RawBucket {
  listing: Obj;
  // GetPublicAccessBlock / GetBucketPolicyStatus / GetBucketPolicy / GetBucketOwnershipControls / GetBucketAcl bodies;
  // null = the API answered "none" (NoSuch…), which the pages arm spells out as the AWS default.
  public_access_block: Obj | null;
  policy_status: Obj | null;
  policy: string | null;
  ownership_controls: Obj | null;
  acl: Obj;
}

export const user = (name: string, id: string, extra: Obj = {}): Obj => ({
  UserName: name,
  UserId: id,
  Arn: `arn:aws:iam::${ACCOUNT}:user/${name}`,
  Path: "/",
  CreateDate: "2024-01-10T00:00:00.000Z",
  GroupList: [],
  AttachedManagedPolicies: [],
  UserPolicyList: [],
  // Owned by the platform team: the baseline estate has no unclaimed credential (V-035).
  Tags: [{ Key: "owner", Value: "platform" }],
  ...extra,
});

export const reportRow = (name: string, arn: string, extra: Record<string, string> = {}): Record<string, string> => ({
  user: name,
  arn,
  user_creation_time: "2024-01-10T00:00:00+00:00",
  password_enabled: "false",
  password_last_used: "N/A",
  mfa_active: "false",
  access_key_1_active: "false",
  access_key_1_last_used_date: "N/A",
  access_key_2_active: "false",
  access_key_2_last_used_date: "N/A",
  ...extra,
});

const pass = (control_id: ControlResult["control_id"], scope: ControlResult["scope"]): ControlResult => ({
  control_id,
  scope,
  status: "PASS",
  observed: { reason: "selfplay_estate" },
  expected: {},
});

// A small, hardened estate: one platform user with read-only access, one console user with MFA, a workload role
// trusting EC2, an organization with a resource control policy pinning identities to it, a logging multi-region trail,
// a private cluster endpoint, IMDSv2 required, the account public access block on.
export function baseEstate(at: number): RawEstate {
  const recent = new Date(at - 3 * 3600_000).toISOString();
  const rcp = {
    PolicySummary: {
      Id: "p-selfplayrcp1",
      Arn: `arn:aws:organizations::${ACCOUNT}:policy/${ORG_ID}/resource_control_policy/p-selfplayrcp1`,
      Name: "org-identities-only",
      Type: "RESOURCE_CONTROL_POLICY",
      AwsManaged: false,
    },
    Content: JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Deny",
          Principal: "*",
          Action: ["s3:*", "sts:*", "kms:*", "sqs:*", "secretsmanager:*"],
          Resource: "*",
          Condition: {
            StringNotEqualsIfExists: { "aws:PrincipalOrgID": ORG_ID },
            BoolIfExists: { "aws:PrincipalIsAWSService": "false" },
          },
        },
      ],
    }),
  };
  return {
    users: [
      user("svc-api", "AIDASELFPLAY00000001", {
        AttachedManagedPolicies: [
          { PolicyName: "ReadOnlyAccess", PolicyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
        ],
      }),
      user("alice", "AIDASELFPLAY00000002", { GroupList: ["readers"] }),
    ],
    roles: [
      {
        RoleName: "app-role",
        RoleId: "AROASELFPLAY00000001",
        Arn: `arn:aws:iam::${ACCOUNT}:role/app-role`,
        Path: "/",
        CreateDate: "2024-02-01T00:00:00.000Z",
        AssumeRolePolicyDocument: doc([
          { Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" },
        ]),
        AttachedManagedPolicies: [],
        RolePolicyList: [],
        InstanceProfileList: [],
        RoleLastUsed: { LastUsedDate: recent, Region: REGION },
      },
      {
        RoleName: "deployer",
        RoleId: "AROASELFPLAY00000002",
        Arn: DEPLOYER_ROLE,
        Path: "/",
        CreateDate: "2024-02-01T00:00:00.000Z",
        AssumeRolePolicyDocument: doc([
          {
            Effect: "Allow",
            Principal: { Federated: `arn:aws:iam::${ACCOUNT}:oidc-provider/token.actions.example.test` },
            Action: "sts:AssumeRoleWithWebIdentity",
            Condition: {
              StringEquals: {
                "token.actions.example.test:sub": "repo:platform/infra:ref:refs/heads/main",
                "token.actions.example.test:aud": "sts.amazonaws.com",
              },
            },
          },
        ]),
        AttachedManagedPolicies: [],
        RolePolicyList: [],
        InstanceProfileList: [],
        RoleLastUsed: { LastUsedDate: recent, Region: REGION },
      },
    ],
    groups: [
      {
        GroupName: "readers",
        GroupId: "AGPASELFPLAY00000001",
        Arn: `arn:aws:iam::${ACCOUNT}:group/readers`,
        Path: "/",
        CreateDate: "2024-01-10T00:00:00.000Z",
        AttachedManagedPolicies: [],
        GroupPolicyList: [
          {
            PolicyName: "list-buckets",
            PolicyDocument: doc([{ Effect: "Allow", Action: "s3:ListAllMyBuckets", Resource: "*" }]),
          },
        ],
      },
    ],
    policies: [],
    access_keys: [
      {
        UserName: "svc-api",
        AccessKeyId: "AKIASELFPLAYKEY00001",
        Status: "Active",
        CreateDate: new Date(at - 20 * DAY_MS).toISOString(),
      },
    ],
    report_rows: [
      reportRow("<root_account>", `arn:aws:iam::${ACCOUNT}:root`, {
        password_enabled: "not_supported",
        mfa_active: "true",
      }),
      reportRow("svc-api", `arn:aws:iam::${ACCOUNT}:user/svc-api`, {
        access_key_1_active: "true",
        access_key_1_last_used_date: recent,
      }),
      reportRow("alice", `arn:aws:iam::${ACCOUNT}:user/alice`, {
        password_enabled: "true",
        password_last_used: recent,
        mfa_active: "true",
      }),
    ],
    org: {
      organization: {
        Id: ORG_ID,
        Arn: `arn:aws:organizations::${ACCOUNT}:organization/${ORG_ID}`,
        FeatureSet: "ALL",
        MasterAccountArn: `arn:aws:organizations::${ACCOUNT}:account/${ORG_ID}/${ACCOUNT}`,
        MasterAccountId: ACCOUNT,
        AvailablePolicyTypes: [
          { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
          { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
        ],
      },
      accounts: [
        {
          Id: ACCOUNT,
          Arn: `arn:aws:organizations::${ACCOUNT}:account/${ORG_ID}/${ACCOUNT}`,
          Name: "management",
          Email: "management@example.test",
          Status: "ACTIVE",
          State: "ACTIVE",
          JoinedMethod: "CREATED",
          JoinedTimestamp: "2024-01-01T00:00:00.000Z",
        },
      ],
      roots: [
        {
          Id: "r-self",
          Arn: `arn:aws:organizations::${ACCOUNT}:root/${ORG_ID}/r-self`,
          Name: "Root",
          PolicyTypes: [
            { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
            { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
          ],
        },
      ],
      policies: [rcp],
      targets: { "p-selfplayrcp1": [{ TargetId: "r-self", Type: "ROOT", Name: "Root" }] },
    },
    trails: [
      {
        trail: {
          Name: "org-trail",
          TrailARN: TRAIL_ARN,
          HomeRegion: REGION,
          IsMultiRegionTrail: true,
          IsOrganizationTrail: true,
          LogFileValidationEnabled: true,
          IncludeGlobalServiceEvents: true,
          S3BucketName: "selfplay-trail-bucket",
        },
        status: {
          IsLogging: true,
          LatestDeliveryTime: new Date(at - 8 * 60_000).toISOString(),
        },
        selectors: {
          TrailARN: TRAIL_ARN,
          AdvancedEventSelectors: [
            { Name: "mgmt", FieldSelectors: [{ Field: "eventCategory", Equals: ["Management"] }] },
          ],
        },
      },
    ],
    instances: [],
    security_groups: [],
    imds_defaults: { HttpTokens: "required", HttpPutResponseHopLimit: 1 },
    eks_clusters: [
      {
        name: CLUSTER,
        arn: CLUSTER_ARN,
        version: "1.31",
        status: "ACTIVE",
        createdAt: "2024-03-01T00:00:00.000Z",
        resourcesVpcConfig: { endpointPublicAccess: false, endpointPrivateAccess: true, publicAccessCidrs: [] },
        accessConfig: { authenticationMode: "API" },
        logging: {
          clusterLogging: [{ types: ["api", "audit", "authenticator"], enabled: true }],
        },
      },
    ],
    ai_endpoints: [],
    access_entries: [],
    db_snapshots: [],
    db_instances: [],
    guardduty_findings: [],
    codebuild_projects: [],
    codebuild_credentials: [],
    idc_instances: [],
    idc_permission_sets: [],
    idc_assignments: [],
    secrets: [],
    ssm_parameters: [],
    cognito_pools: [],
    queue_policies: [],
    topic_policies: [],
    kms_keys: [],
    instance_profiles: [],
    buckets: [],
    account_pab: {
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: true,
        RestrictPublicBuckets: true,
      },
    },
    trail: [],
    audit: [],
    vulns: null,
    k8s: {
      "/api/v1/nodes": [{ apiVersion: "v1", kind: "Node", metadata: { name: "node-1", uid: "node-uid-1" } }],
      "/api/v1/pods": [
        {
          apiVersion: "v1",
          kind: "Pod",
          metadata: { name: "coredns-1", namespace: "kube-system", uid: "pod-uid-coredns", resourceVersion: "1" },
          spec: { containers: [{ name: "coredns", image: "registry.example.test/coredns:1.11" }] },
          status: { phase: "Running" },
        },
      ],
    },
    scopes: [],
    // The footprint controls a real run reads from its own previous calls in the trail: this estate's trail shows them,
    // so it states them PASS; a technique that hides the footprint states them FAIL.
    controls: [
      { collector: "cloudtrail-events", result: pass("C2", { account: ACCOUNT, region: REGION }) },
      { collector: "cloudtrail-events", result: pass("C1b", { account: ACCOUNT, region: REGION }) },
      { collector: "cloudtrail-posture", result: pass("C9", { account: ACCOUNT, region: REGION }) },
      { collector: "guardduty", result: pass("C6", { account: ACCOUNT, region: REGION }) },
    ],
  };
}

function page(collector: CollectorId, api: string, region: string, at: string, body: Obj, items: number): RawPage {
  return {
    collector,
    source: { api, account: ACCOUNT, region, page: 1, response_sha256: "0".repeat(64), request: {} },
    observed_at: at,
    items,
    body: body as RawPage["body"],
  };
}

// A listing page and one policy page per resource, in the bodies the resource-policy collector's pages carry
// (run/pages/resource-policies.ts).
function resourcePolicyPages(
  service: "sqs" | "sns",
  items: readonly { arn: string; policy: string | null }[],
  t: string,
): RawPage[] {
  if (items.length === 0) return [];
  const spec = RESOURCE_POLICY_KINDS[service];
  return [
    page(
      service,
      spec.list,
      REGION,
      t,
      { Resources: items.map((i) => ({ Arn: i.arn, Name: i.arn.split(":").pop() ?? "resource" })) },
      items.length,
    ),
    ...items.map((i) =>
      page(
        service,
        spec.policy,
        REGION,
        t,
        i.policy === null ? { Arn: i.arn, PolicyAbsent: true } : { Arn: i.arn, Policy: i.policy },
        0,
      ),
    ),
  ];
}

function auditPage(at: string, query: string, rows: Obj[]): RawPage {
  return {
    collector: "eks-audit",
    source: {
      api: "logs:GetQueryResults",
      account: ACCOUNT,
      region: REGION,
      cluster: CLUSTER,
      page: 1,
      response_sha256: "0".repeat(64),
      request: { query, hours: 24 },
    },
    observed_at: at,
    items: rows.length,
    body: { query, clusterName: CLUSTER, rows } as RawPage["body"],
  };
}

// One day's raw estate as the pages, records and objects the harness takes.
export function render(e: RawEstate, run_id: string, at: number): FullPipeDay {
  const t = new Date(at).toISOString();
  const g = "global";
  const pages: RawPage[] = [
    page(
      "iam",
      "iam:GetAccountAuthorizationDetails",
      g,
      t,
      {
        UserDetailList: e.users,
        GroupDetailList: e.groups,
        RoleDetailList: e.roles,
        Policies: e.policies,
        IsTruncated: false,
      },
      e.users.length + e.groups.length + e.roles.length + e.policies.length,
    ),
    page(
      "iam",
      "iam:GetCredentialReport",
      g,
      t,
      { ReportFormat: "text/csv", Rows: e.report_rows },
      e.report_rows.length,
    ),
    ...e.users.map((u) =>
      page(
        "iam",
        "iam:ListAccessKeys",
        g,
        t,
        { AccessKeyMetadata: e.access_keys.filter((k) => k.UserName === u.UserName) },
        1,
      ),
    ),
    page("orgs", "organizations:DescribeOrganization", g, t, { Organization: e.org.organization }, 1),
    page("orgs", "organizations:ListAccounts", g, t, { Accounts: e.org.accounts }, e.org.accounts.length),
    page("orgs", "organizations:ListRoots", g, t, { Roots: e.org.roots }, e.org.roots.length),
    ...e.org.policies.map((p) => page("orgs", "organizations:DescribePolicy", g, t, { Policy: p }, 1)),
    ...Object.entries(e.org.targets).map(([id, targets]) =>
      page("orgs", "organizations:ListTargetsForPolicy", g, t, { PolicyId: id, Targets: targets }, targets.length),
    ),
    page("cloudtrail-posture", "cloudtrail:DescribeTrails", REGION, t, { trailList: e.trails.map((x) => x.trail) }, 1),
    ...e.trails.map((x) =>
      page(
        "cloudtrail-posture",
        "cloudtrail:GetTrailStatus",
        REGION,
        t,
        { TrailARN: x.trail.TrailARN, ...x.status },
        1,
      ),
    ),
    ...e.trails.map((x) => page("cloudtrail-posture", "cloudtrail:GetEventSelectors", REGION, t, x.selectors, 1)),
    page("ec2", "ec2:GetInstanceMetadataDefaults", REGION, t, { AccountLevel: e.imds_defaults }, 1),
    page("ec2", "ec2:DescribeInstances", REGION, t, { Reservations: [{ Instances: e.instances }] }, e.instances.length),
    page(
      "ec2",
      "ec2:DescribeSecurityGroups",
      REGION,
      t,
      { SecurityGroups: e.security_groups },
      e.security_groups.length,
    ),
    ...e.eks_clusters.map((c) => page("eks", "eks:DescribeCluster", REGION, t, { cluster: c }, 1)),
    ...e.ai_endpoints.map((a) =>
      page(
        "ai-surface",
        "lambda:ListFunctionUrlConfigs",
        REGION,
        t,
        a,
        Array.isArray(a.Endpoints) ? a.Endpoints.length : 0,
      ),
    ),
    ...e.access_entries.map((a) => page("eks", "eks:DescribeAccessEntry", REGION, t, { accessEntry: a }, 1)),
    ...(e.db_instances.length === 0
      ? []
      : [page("rds", "rds:DescribeDBInstances", REGION, t, { DBInstances: e.db_instances }, e.db_instances.length)]),
    ...(e.guardduty_findings.length === 0
      ? []
      : [
          page(
            "guardduty",
            "guardduty:GetFindings",
            REGION,
            t,
            { DetectorId: GUARDDUTY_DETECTOR_ID, Findings: e.guardduty_findings },
            e.guardduty_findings.length,
          ),
        ]),
    ...(e.codebuild_projects.length === 0
      ? []
      : [
          page(
            "cicd-identity",
            "codebuild:BatchGetProjects",
            REGION,
            t,
            projectionOfProjects(e.codebuild_projects) as Obj,
            e.codebuild_projects.length,
          ),
        ]),
    ...(e.codebuild_credentials.length === 0
      ? []
      : [
          page(
            "cicd-identity",
            "codebuild:ListSourceCredentials",
            REGION,
            t,
            projectionOfCredentials(e.codebuild_credentials) as Obj,
            e.codebuild_credentials.length,
          ),
        ]),
    ...(e.idc_instances.length === 0
      ? []
      : [
          page(
            "identity-center",
            "sso:ListInstances",
            REGION,
            t,
            projectionOfInstances(e.idc_instances) as Obj,
            e.idc_instances.length,
          ),
        ]),
    ...e.idc_permission_sets.flatMap((ps) => {
      const instance = String(e.idc_instances[0]?.InstanceArn ?? "");
      return [
        page(
          "identity-center",
          "sso:DescribePermissionSet",
          REGION,
          t,
          projectionOfPermissionSet(instance, ps.arn, ps.describe) as Obj,
          1,
        ),
        page(
          "identity-center",
          "sso:GetInlinePolicyForPermissionSet",
          REGION,
          t,
          projectionOfPolicySet(ps.arn, ps.managed, ps.customer, ps.inline) as Obj,
          1,
        ),
      ];
    }),
    ...(e.idc_assignments.length === 0
      ? []
      : [
          page(
            "identity-center",
            "sso:ListAccountAssignments",
            REGION,
            t,
            projectionOfAssignments(e.idc_assignments) as Obj,
            e.idc_assignments.length,
          ),
        ]),
    ...(e.secrets.length === 0
      ? []
      : [
          page(
            "secretsmanager",
            "secretsmanager:ListSecrets",
            REGION,
            t,
            projectionOfSecrets(e.secrets).list as Obj,
            e.secrets.length,
          ),
          ...projectionOfSecrets(e.secrets).policies.map((p) =>
            page("secretsmanager", "secretsmanager:GetResourcePolicy", REGION, t, p as Obj, 0),
          ),
        ]),
    ...(e.kms_keys.length === 0
      ? []
      : [
          page(
            "kms",
            "kms:ListKeys",
            REGION,
            t,
            { Keys: e.kms_keys.map((k) => ({ KeyId: k.metadata.KeyId as string })) },
            e.kms_keys.length,
          ),
          ...e.kms_keys.flatMap((k) => [
            page("kms", "kms:DescribeKey", REGION, t, { KeyMetadata: k.metadata }, 1),
            page("kms", "kms:GetKeyPolicy", REGION, t, { KeyId: k.metadata.KeyId as string, Policy: k.policy }, 1),
          ]),
        ]),
    ...(e.instance_profiles.length === 0
      ? []
      : [
          page(
            "iam",
            "iam:ListInstanceProfiles",
            g,
            t,
            { InstanceProfiles: e.instance_profiles },
            e.instance_profiles.length,
          ),
        ]),
    ...(e.ssm_parameters.length === 0
      ? []
      : [
          page(
            "ssm-parameters",
            "ssm:DescribeParameters",
            REGION,
            t,
            projectionOfParameters(e.ssm_parameters, { account: ACCOUNT, region: REGION }) as Obj,
            e.ssm_parameters.length,
          ),
        ]),
    page(
      "rds",
      "rds:DescribeDBSnapshots",
      REGION,
      t,
      { DBSnapshots: e.db_snapshots.map((s) => s.snapshot) },
      e.db_snapshots.length,
    ),
    ...e.db_snapshots.map((s) =>
      page(
        "rds",
        "rds:DescribeDBSnapshotAttributes",
        REGION,
        t,
        {
          DBSnapshotArn: s.snapshot.DBSnapshotArn,
          DBSnapshotAttributesResult: {
            DBSnapshotIdentifier: s.snapshot.DBSnapshotIdentifier,
            DBSnapshotAttributes: [{ AttributeName: "restore", AttributeValues: s.restore }],
          },
        },
        1,
      ),
    ),
    page("s3", "s3control:GetPublicAccessBlock", REGION, t, e.account_pab, 1),
    ...e.audit.map((a) => auditPage(t, a.query, a.rows)),
    ...bucketPages(e.buckets, t),
    ...e.cognito_pools.flatMap((p) => {
      const arn = `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${p.id}`;
      const projected = projectionOfPool(p.pool, arn, p.clients);
      return [
        page("cognito", "cognito-idp:DescribeUserPool", REGION, t, projected.pool as Obj, 1),
        ...projected.clients.map((c) => page("cognito", "cognito-idp:DescribeUserPoolClient", REGION, t, c as Obj, 1)),
      ];
    }),
    ...resourcePolicyPages("sqs", e.queue_policies, t),
    ...resourcePolicyPages("sns", e.topic_policies, t),
  ];
  return {
    run_id,
    pages,
    trail: e.trail,
    k8s: { [CLUSTER]: e.k8s },
    scopes: e.scopes,
    controls: e.controls,
    ...(e.vulns === null ? {} : { vulns: e.vulns }),
  };
}

// The listing and each bucket's detail pages, as the s3 collector streams them (bodies carry `Bucket`, and an answered
// absence `Exists: false`).
function bucketPages(buckets: readonly RawBucket[], t: string): RawPage[] {
  if (buckets.length === 0) return [];
  const out: RawPage[] = [
    page("s3", "s3:ListBuckets", REGION, t, { Buckets: buckets.map((b) => b.listing) }, buckets.length),
  ];
  for (const b of buckets) {
    const Bucket = String(b.listing.Name);
    const answer = (api: string, field: string, body: Obj | string | null) =>
      page(
        "s3",
        api,
        REGION,
        t,
        body === null ? { [field]: null, Bucket, Exists: false } : { [field]: body, Bucket, Exists: true },
        1,
      );
    out.push(
      page("s3", "s3:GetBucketLocation", REGION, t, { LocationConstraint: null, Region: REGION, Bucket }, 1),
      answer("s3:GetPublicAccessBlock", "PublicAccessBlockConfiguration", b.public_access_block),
      answer("s3:GetBucketPolicyStatus", "PolicyStatus", b.policy_status),
      answer("s3:GetBucketPolicy", "Policy", b.policy),
      answer("s3:GetBucketOwnershipControls", "OwnershipControls", b.ownership_controls),
      page("s3", "s3:GetBucketAcl", REGION, t, { ...b.acl, Bucket }, 1),
    );
  }
  return out;
}

// A raw CloudTrail record, in the shape a trail delivers. `identity` is the userIdentity block.
export function trailRecord(o: {
  id: string;
  at: number;
  name: string;
  source: string;
  identity: Obj;
  request?: Obj | null;
  response?: Obj | null;
  ip?: string;
  agent?: string;
  error?: { code: string; message: string };
  extra?: Obj;
}): Obj {
  return {
    eventVersion: "1.08",
    eventID: o.id,
    eventTime: new Date(o.at).toISOString(),
    eventName: o.name,
    eventSource: o.source,
    awsRegion: REGION,
    readOnly: false,
    sourceIPAddress: o.ip ?? "198.18.0.10",
    userAgent: o.agent ?? "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: ACCOUNT,
    userIdentity: o.identity,
    requestParameters: o.request ?? null,
    responseElements: o.response ?? null,
    ...(o.error === undefined ? {} : { errorCode: o.error.code, errorMessage: o.error.message }),
    ...o.extra,
  };
}

export const IDENTITY = {
  alice: {
    type: "IAMUser",
    principalId: "AIDASELFPLAY00000002",
    arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
    accountId: ACCOUNT,
    accessKeyId: "AKIASELFPLAYALICE001",
  },
  // The holder of the decoy key, as AWS writes it when the key signs a call.
  ember_holder: {
    type: "IAMUser",
    principalId: "AIDASELFPLAYEMBER045",
    arn: `arn:aws:iam::${ACCOUNT}:user/legacy-batch`,
    accountId: ACCOUNT,
    accessKeyId: "AKIASELFPLAYEMBER045",
  },
  root: { type: "Root", principalId: ACCOUNT, arn: `arn:aws:iam::${ACCOUNT}:root`, accountId: ACCOUNT },
  // the pipeline's session on the deployer role, as a web-identity federation writes it.
  deployer: {
    type: "AssumedRole",
    principalId: "AROASELFPLAY00000002:pipeline-run",
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/deployer/pipeline-run`,
    accountId: ACCOUNT,
    accessKeyId: "ASIASELFPLAYDEPLOY01",
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: "AROASELFPLAY00000002",
        arn: DEPLOYER_ROLE,
        accountId: ACCOUNT,
        userName: "deployer",
      },
      webIdFederationData: {
        federatedProvider: `arn:aws:iam::${ACCOUNT}:oidc-provider/token.actions.example.test`,
        attributes: {},
      },
      attributes: { mfaAuthenticated: "false" },
    },
  },
  // the workload role's session as the instance metadata service delivers it to a machine.
  app_instance: {
    type: "AssumedRole",
    principalId: "AROASELFPLAY00000001:i-0selfplay00000001",
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/app-role/i-0selfplay00000001`,
    accountId: ACCOUNT,
    accessKeyId: "ASIASELFPLAYAPPROLE1",
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: "AROASELFPLAY00000001",
        arn: `arn:aws:iam::${ACCOUNT}:role/app-role`,
        accountId: ACCOUNT,
        userName: "app-role",
      },
      attributes: { mfaAuthenticated: "false" },
      ec2RoleDelivery: "2.0",
    },
  },
  foreign: {
    type: "IAMUser",
    principalId: "AIDASELFPLAYFOREIGN1",
    arn: `arn:aws:iam::${FOREIGN_ACCOUNT}:user/probe`,
    accountId: FOREIGN_ACCOUNT,
    accessKeyId: "AKIASELFPLAYFOREIGN1",
  },
} as const;
