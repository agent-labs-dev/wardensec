import type { CapabilityArea } from "./index.js";

// The scanner: its prefix of the state bucket, its ledger group, the hosts its proxy admits, and the in-process sink
// that posts the digest (one proxy, the `aws` acl for the scanner and `ext` for the sink).
export const SCANNER_AREA: CapabilityArea = {
  area: "scanner",
  // the advisory fetch function writes the bucket the scanner reads its feed from.
  who: ["scanner", "sink", "advisories", "sbom"],
  dial: ["scanner_proxy", "sink"],
  rows: ({ facts }) => ({
    write: [
      { who: "scanner", where: `s3://wardensec-spool-${facts.account}-${facts.instance}/exports/*` },
      { who: "scanner", where: `events:${facts.region}:${facts.account}:event-bus/default (opt-in)` },
      {
        who: "scanner",
        where: `securityhub:${facts.region}:${facts.account}:product/${facts.account}/default (opt-in)`,
      },
      { who: "scanner", where: `s3://${facts.stateBucket}/wardensec/${facts.instance}/*` },
      { who: "scanner", where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-advisories-")}-n/r` },
      { who: "scanner", where: `logs:${facts.ledgerLogGroup}` },
      { who: "scanner", where: `sqs:${facts.region}:${facts.account}:wardensec-lane` },
      { who: "scanner", where: `sqs:${facts.region}:${facts.account}:wardensec-lane-priority` },
      // The fetch function's verified feed files, in the one bucket it writes (wardensec-hub.yaml AdvisoriesBucket).
      {
        who: "advisories",
        where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-advisories-")}/*`,
      },
      {
        who: "sbom",
        where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-advisories-")}/sbom/report-state.json`,
      },
    ],
    dial: { scanner_proxy: facts.dial.scanner_proxy, sink: facts.dial.sink },
    receive: [],
    read: scannerCapabilityActions(),
  }),
};

// The AWS reads the vulnerability collectors make (2.5; to), one row per collector, each action exactly as the
// collector's receipt names it.
export interface ScannerRead {
  collector: string;
  slice: string;
  actions: readonly string[];
}

export const SCANNER_READS: readonly ScannerRead[] = [
  {
    collector: "inspector2",
    slice: "VU-02",
    actions: [
      "inspector2:BatchGetAccountStatus",
      "inspector2:GetConfiguration",
      "inspector2:GetDelegatedAdminAccount",
      "inspector2:ListCoverage",
      "inspector2:ListCoverageStatistics",
      "inspector2:ListFilters",
      "inspector2:ListFindingAggregations",
      "inspector2:ListFindings",
    ],
  },
  {
    collector: "ecr",
    slice: "VU-03",
    actions: [
      "ecr:DescribeImageScanFindings",
      "ecr:DescribeImages",
      "ecr:DescribePullThroughCacheRules",
      "ecr:DescribeRegistry",
      "ecr:DescribeRepositories",
      "ecr:GetRegistryScanningConfiguration",
    ],
  },
  { collector: "ecs", slice: "VU-03", actions: ["ecs:DescribeTasks", "ecs:ListClusters", "ecs:ListTasks"] },
  {
    collector: "ssm",
    slice: "VU-04",
    actions: [
      "ssm:DescribeInstanceInformation",
      "ssm:DescribeInstancePatchStates",
      "ssm:DescribeInstancePatches",
      "ssm:GetInventory",
    ],
  },
  { collector: "lambda", slice: "VU-04", actions: ["lambda:GetRuntimeManagementConfig", "lambda:ListFunctions"] },
  {
    collector: "eks",
    slice: "VU-05",
    actions: ["eks:DescribeAddonVersions", "eks:DescribeClusterVersions", "eks:DescribeInsight", "eks:ListInsights"],
  },
  {
    collector: "ec2",
    slice: "VU-05 and DETECTION-GAPS-04",
    actions: [
      "ec2:DescribeImages",
      "ec2:DescribeInternetGateways",
      "ec2:DescribeNetworkAcls",
      "ec2:DescribeRouteTables",
      "ec2:DescribeVpcBlockPublicAccessOptions",
      "ec2:GetInstanceMetadataDefaults",
      "ec2:GetSnapshotBlockPublicAccessState",
    ],
  },
  { collector: "regions", slice: "coverage", actions: ["account:GetRegionOptStatus", "account:ListRegions"] },
  { collector: "guardduty", slice: "coverage", actions: ["guardduty:DescribePublishingDestination"] },
  {
    collector: "beanstalk",
    slice: "VU-05",
    actions: ["elasticbeanstalk:DescribeEnvironments", "elasticbeanstalk:DescribePlatformVersion"],
  },
  {
    collector: "rds",
    slice: "VU-06",
    actions: [
      "rds:DescribeDBEngineVersions",
      "rds:DescribeDBMajorEngineVersions",
      "rds:DescribePendingMaintenanceActions",
    ],
  },
  {
    collector: "dataservices",
    slice: "VU-06",
    actions: [
      "elasticache:DescribeCacheClusters",
      "elasticache:DescribeReplicationGroups",
      "elasticache:DescribeServerlessCaches",
      "elasticache:DescribeServiceUpdates",
      "elasticache:DescribeUpdateActions",
      "es:DescribeDomains",
      "es:ListDomainNames",
      "kafka:ListClustersV2",
      "kafka:ListKafkaVersions",
      "memorydb:DescribeClusters",
      "memorydb:DescribeServiceUpdates",
      "mq:DescribeBroker",
      "mq:DescribeBrokerEngineTypes",
      "mq:ListBrokers",
    ],
  },
  // The install footprint: the stacks that exist and each one's resources, and the tag search for what carries the
  // install's tag.
  {
    collector: "footprint",
    slice: "WR-32",
    actions: ["cloudformation:ListStackResources", "cloudformation:ListStacks", "tag:GetResources"],
  },
  // the identity-center collector and the secrets collectors, read by the evidence run with the scanner's credentials
  // in every account and region: Identity Center administration and Roles Anywhere listings, the Secrets Manager
  // listing and each secret's resource policy (never a value), and SSM parameter metadata (never a value: GetParameter*
  // stays denied by Wardensec-Deny-DataPlane).
  {
    collector: "identity-center",
    slice: "WR-33",
    actions: [
      "rolesanywhere:ListProfiles",
      "rolesanywhere:ListTrustAnchors",
      "sso:DescribePermissionSet",
      "sso:GetInlinePolicyForPermissionSet",
      "sso:ListAccountAssignments",
      "sso:ListAccountsForProvisionedPermissionSet",
      "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
      "sso:ListInstances",
      "sso:ListManagedPoliciesInPermissionSet",
      "sso:ListPermissionSets",
    ],
  },
  {
    collector: "secrets",
    slice: "WR-33",
    actions: ["secretsmanager:GetResourcePolicy", "secretsmanager:ListSecrets", "ssm:DescribeParameters"],
  },
  // the resource-policy collector's five other services, read by the evidence run with the scanner's credentials in
  // every account and region: each service's listing (ecr:DescribeRepositories and lambda:ListFunctions are in the
  // vulnerability rows above) and each resource's policy text.
  {
    collector: "resource-policies",
    slice: "WR-50",
    actions: [
      "backup:GetBackupVaultAccessPolicy",
      "backup:ListBackupVaults",
      "ecr:GetRepositoryPolicy",
      "lambda:GetPolicy",
      "sns:GetTopicAttributes",
      "sns:ListTopics",
      "sqs:GetQueueAttributes",
      "sqs:ListQueues",
    ],
  },
  // the cicd-identity collector (CodeBuild) and the ai-surface collector (Lambda function URLs; lambda:ListFunctions is
  // in the vulnerability row above).
  {
    collector: "cicd-identity",
    slice: "WR-51",
    actions: ["codebuild:BatchGetProjects", "codebuild:ListProjects", "codebuild:ListSourceCredentials"],
  },
  { collector: "ai-surface", slice: "WR-51", actions: ["lambda:ListFunctionUrlConfigs"] },
  // the cognito collector (V-020), the cloudhsm collector (V-038) and the account-contacts collector (V-100).
  {
    collector: "cognito",
    slice: "WR-70",
    actions: [
      "cognito-idp:DescribeUserPool",
      "cognito-idp:DescribeUserPoolClient",
      "cognito-idp:ListUserPoolClients",
      "cognito-idp:ListUserPools",
    ],
  },
  { collector: "cloudhsm", slice: "WR-70", actions: ["cloudhsm:DescribeClusters"] },
  // the elb collector (load balancers, listeners, target groups, target health) and the apigateway collector (REST and
  // HTTP API stages, methods, routes, integrations). Both are metadata reads; API Gateway has the one read action, GET.
  {
    collector: "elb",
    slice: "EX-01",
    actions: [
      "elasticloadbalancing:DescribeListenerCertificates",
      "elasticloadbalancing:DescribeListeners",
      "elasticloadbalancing:DescribeLoadBalancerPolicies",
      "elasticloadbalancing:DescribeLoadBalancers",
      "elasticloadbalancing:DescribeSSLPolicies",
      "elasticloadbalancing:DescribeTags",
      "elasticloadbalancing:DescribeTargetGroupAttributes",
      "elasticloadbalancing:DescribeTargetGroups",
      "elasticloadbalancing:DescribeTargetHealth",
    ],
  },
  { collector: "apigateway", slice: "EX-01", actions: ["apigateway:GET"] },
  { collector: "account-contacts", slice: "WR-70", actions: ["account:GetAlternateContact"] },
  // the agents-logging read for AgentsView, which says whether model invocations are logged and where. It answers
  // destinations (bucket, log group, role), never a payload.
  { collector: "agents-logging", slice: "WR-76", actions: ["bedrock:GetModelInvocationLoggingConfiguration"] },
  {
    collector: "config",
    slice: "IN-82",
    actions: [
      "config:DescribeConfigurationRecorderStatus",
      "config:DescribeConfigurationRecorders",
      "config:DescribeDeliveryChannels",
    ],
  },
];

// These installed reads come from the managed policies, self-check grants and organization delegation.
export const POSTURE_READS: readonly ScannerRead[] = [
  {
    collector: "cloudfront",
    slice: "Distribution viewer and origin TLS settings",
    actions: [
      "cloudfront:GetDistribution",
      "cloudfront:GetOriginAccessControl",
      "cloudfront:GetVpcOrigin",
      "cloudfront:ListConnectionGroups",
      "cloudfront:ListDistributionTenants",
      "cloudfront:ListDistributions",
    ],
  },
  {
    collector: "selfcheck",
    slice: "Metric forwarding and observability links",
    actions: [
      "cloudwatch:DescribeAlarms",
      "cloudwatch:GetMetricStream",
      "cloudwatch:ListMetricStreams",
      "events:ListRules",
      "events:ListTargetsByRule",
      "logs:DescribeMetricFilters",
      "oam:GetLink",
      "oam:ListLinks",
      "sns:ListSubscriptionsByTopic",
    ],
  },
  {
    collector: "iam",
    slice: "Active administrative access keys",
    actions: [
      "iam:GenerateCredentialReport",
      "iam:GetAccessKeyLastUsed",
      "iam:GetAccountAuthorizationDetails",
      "iam:GetAccountPasswordPolicy",
      "iam:GetAccountSummary",
      "iam:GetCredentialReport",
      "iam:GetOpenIDConnectProvider",
      "iam:GetSAMLProvider",
      "iam:ListAccessKeys",
      "iam:ListInstanceProfiles",
      "iam:ListOpenIDConnectProviders",
      "iam:ListPolicyVersions",
      "iam:ListSAMLProviders",
      "iam:ListVirtualMFADevices",
    ],
  },
  {
    collector: "orgs",
    slice: "Organization policy and ancestry",
    actions: [
      "organizations:DescribeOrganization",
      "organizations:DescribePolicy",
      "organizations:ListAWSServiceAccessForOrganization",
      "organizations:ListAccounts",
      "organizations:ListDelegatedAdministrators",
      "organizations:ListParents",
      "organizations:ListPolicies",
      "organizations:ListRoots",
      "organizations:ListTargetsForPolicy",
    ],
  },
];

export function scannerCapabilityActions(): string[] {
  return [...new Set([...scannerReadActions(), ...POSTURE_READS.flatMap((row) => row.actions)])].sort();
}

// The reads granted by the templates’ ScannerReads statement.
export function scannerReadActions(): string[] {
  return [...new Set(SCANNER_READS.flatMap((r) => r.actions))].sort();
}
