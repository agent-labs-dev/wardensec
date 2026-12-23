import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { templateFacts } from "../src/footprint/expected.js";
import { fillResidue, type ResiduePlaceholder } from "../src/install/plan.js";
import { REGION_PRICE_RULE } from "../src/model/capabilities.js";
import { sha256Hex } from "../src/model/primitives.js";
import { type CfnObject, type CfnValue, evaluateConditions, type NormaliseMap, parseTemplate } from "./cfn.js";
import { shippedTemplate } from "./release/shipped.js";

// What one act of an install does, derived from the template that does it (installer-v3 U2). willNot is generated from
// the plan's complement and can never be authored (V9): field 5 is the one a non-expert reads first, and prose drifts.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

export class PlanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PlanError";
  }
}

// The install path's templates, the same set tools/capabilities.ts builds the manifest from.
export const PLAN_TEMPLATES = [
  { name: "address", file: "infra/cloudformation/wardensec-address.yaml" },
  { name: "cluster", file: "infra/cloudformation/wardensec-cluster.yaml" },
  { name: "edge", file: "infra/cloudformation/wardensec-edge.yaml" },
  { name: "hub", file: "infra/cloudformation/wardensec-hub.yaml" },
  { name: "hub-global", file: "infra/cloudformation/wardensec-hub-global.yaml" },
  { name: "member", file: "infra/cloudformation/wardensec-member.yaml" },
  // Defend's stacks: A17 submits the first.
  { name: "defend", file: "infra/cloudformation/wardensec-defend.yaml" },
  { name: "member-defend", file: "infra/cloudformation/wardensec-member-defend.yaml" },
  { name: "defend-cluster", file: "infra/cloudformation/wardensec-defend-cluster.yaml" },
  // Warden on ECS: A05e submits it with Workload=off, A11e with Workload=on.
  { name: "ecs", file: "infra/cloudformation/wardensec-ecs.yaml" },
] as const;
export type PlanTemplateName = (typeof PLAN_TEMPLATES)[number]["name"];

export const PRICE_BASIS = REGION_PRICE_RULE;

// ---- resource type -> the IAM actions creating and rolling back one needs ------------------------------------------
//
// Reached for twice: the act card's "actions" field, and wardensec-iac-deploy's derived least-privilege document
// (U16).

export const RESOURCE_ACTIONS: Readonly<Record<string, readonly string[]>> = {
  "AWS::AccessAnalyzer::Analyzer": [
    "access-analyzer:CreateAnalyzer",
    "access-analyzer:DeleteAnalyzer",
    "access-analyzer:GetAnalyzer",
    "access-analyzer:TagResource",
  ],
  "AWS::CertificateManager::Certificate": [
    "acm:AddTagsToCertificate",
    "acm:DeleteCertificate",
    "acm:DescribeCertificate",
    "acm:RequestCertificate",
  ],
  "AWS::CloudWatch::Dashboard": ["cloudwatch:DeleteDashboards", "cloudwatch:GetDashboard", "cloudwatch:PutDashboard"],
  "AWS::CloudWatch::Alarm": [
    "cloudwatch:DeleteAlarms",
    "cloudwatch:DescribeAlarms",
    "cloudwatch:PutMetricAlarm",
    "cloudwatch:TagResource",
  ],
  "AWS::Cognito::ManagedLoginBranding": [
    "cognito-idp:CreateManagedLoginBranding",
    "cognito-idp:DeleteManagedLoginBranding",
    "cognito-idp:DescribeManagedLoginBranding",
    "cognito-idp:UpdateManagedLoginBranding",
  ],
  "AWS::Cognito::UserPool": [
    "cognito-idp:CreateUserPool",
    "cognito-idp:DeleteUserPool",
    "cognito-idp:DescribeUserPool",
    "cognito-idp:SetUserPoolMfaConfig",
    "cognito-idp:TagResource",
    "cognito-idp:UpdateUserPool",
  ],
  "AWS::Cognito::UserPoolClient": [
    "cognito-idp:CreateUserPoolClient",
    "cognito-idp:DeleteUserPoolClient",
    "cognito-idp:DescribeUserPoolClient",
    "cognito-idp:UpdateUserPoolClient",
  ],
  // The door account. CloudFormation creates it with AdminCreateUser and reads it back with AdminGetUser.
  "AWS::Cognito::UserPoolUser": [
    "cognito-idp:AdminCreateUser",
    "cognito-idp:AdminDeleteUser",
    "cognito-idp:AdminGetUser",
  ],
  "AWS::Cognito::UserPoolDomain": [
    "cognito-idp:CreateUserPoolDomain",
    "cognito-idp:DeleteUserPoolDomain",
    "cognito-idp:DescribeUserPoolDomain",
    "cognito-idp:UpdateUserPoolDomain",
  ],
  "AWS::EC2::LaunchTemplate": [
    "ec2:CreateLaunchTemplate",
    "ec2:CreateLaunchTemplateVersion",
    "ec2:CreateTags",
    "ec2:DeleteLaunchTemplate",
    "ec2:DescribeLaunchTemplateVersions",
    "ec2:DescribeLaunchTemplates",
    "ec2:ModifyLaunchTemplate",
  ],
  "AWS::EC2::EIP": ["ec2:AllocateAddress", "ec2:CreateTags", "ec2:DescribeAddresses", "ec2:ReleaseAddress"],
  "AWS::EC2::InternetGateway": [
    "ec2:CreateInternetGateway",
    "ec2:CreateTags",
    "ec2:DeleteInternetGateway",
    "ec2:DescribeInternetGateways",
  ],
  "AWS::EC2::NatGateway": ["ec2:CreateNatGateway", "ec2:CreateTags", "ec2:DeleteNatGateway", "ec2:DescribeNatGateways"],
  "AWS::EC2::Route": ["ec2:CreateRoute", "ec2:DeleteRoute", "ec2:DescribeRouteTables"],
  "AWS::EC2::RouteTable": ["ec2:CreateRouteTable", "ec2:CreateTags", "ec2:DeleteRouteTable", "ec2:DescribeRouteTables"],
  "AWS::EC2::SecurityGroup": [
    "ec2:CreateSecurityGroup",
    "ec2:CreateTags",
    "ec2:DeleteSecurityGroup",
    "ec2:DescribeSecurityGroups",
  ],
  "AWS::EC2::SecurityGroupIngress": [
    "ec2:AuthorizeSecurityGroupIngress",
    "ec2:DescribeSecurityGroupRules",
    "ec2:RevokeSecurityGroupIngress",
  ],
  "AWS::EC2::SecurityGroupEgress": [
    "ec2:AuthorizeSecurityGroupEgress",
    "ec2:DescribeSecurityGroupRules",
    "ec2:RevokeSecurityGroupEgress",
  ],
  "AWS::EC2::Subnet": ["ec2:CreateSubnet", "ec2:CreateTags", "ec2:DeleteSubnet", "ec2:DescribeSubnets"],
  "AWS::EC2::SubnetRouteTableAssociation": [
    "ec2:AssociateRouteTable",
    "ec2:DescribeRouteTables",
    "ec2:DisassociateRouteTable",
  ],
  "AWS::EC2::VPCEndpoint": [
    "ec2:CreateTags",
    "ec2:CreateVpcEndpoint",
    "ec2:DeleteVpcEndpoints",
    "ec2:DescribeVpcEndpoints",
    "ec2:ModifyVpcEndpoint",
  ],
  "AWS::EC2::VPC": [
    "ec2:CreateTags",
    "ec2:CreateVpc",
    "ec2:DeleteVpc",
    "ec2:DescribeVpcAttribute",
    "ec2:DescribeVpcs",
    "ec2:ModifyVpcAttribute",
  ],
  "AWS::EC2::VPCGatewayAttachment": [
    "ec2:AttachInternetGateway",
    "ec2:DescribeInternetGateways",
    "ec2:DetachInternetGateway",
  ],
  "AWS::EC2::VPCPeeringConnection": [
    "ec2:AcceptVpcPeeringConnection",
    "ec2:CreateTags",
    "ec2:CreateVpcPeeringConnection",
    "ec2:DeleteVpcPeeringConnection",
    "ec2:DescribeVpcPeeringConnections",
  ],
  "AWS::ECS::Cluster": ["ecs:CreateCluster", "ecs:DeleteCluster", "ecs:DescribeClusters", "ecs:TagResource"],
  "AWS::ECS::Service": [
    "ecs:CreateService",
    "ecs:DeleteService",
    "ecs:DescribeServices",
    "ecs:TagResource",
    "ecs:UpdateService",
    "iam:PassRole",
  ],
  "AWS::ECS::TaskDefinition": [
    "ecs:DeregisterTaskDefinition",
    "ecs:DescribeTaskDefinition",
    "ecs:RegisterTaskDefinition",
    "ecs:TagResource",
    "iam:PassRole",
  ],
  "AWS::EKS::Addon": ["eks:CreateAddon", "eks:DeleteAddon", "eks:DescribeAddon", "eks:TagResource", "eks:UpdateAddon"],
  "AWS::EKS::Nodegroup": [
    "eks:CreateNodegroup",
    "eks:DeleteNodegroup",
    "eks:DescribeNodegroup",
    "eks:TagResource",
    "eks:UpdateNodegroupConfig",
    "eks:UpdateNodegroupVersion",
    "iam:PassRole",
  ],
  "AWS::EKS::AccessEntry": [
    "eks:CreateAccessEntry",
    "eks:DeleteAccessEntry",
    "eks:DescribeAccessEntry",
    "eks:TagResource",
    "eks:UpdateAccessEntry",
  ],
  "AWS::EKS::PodIdentityAssociation": [
    "eks:CreatePodIdentityAssociation",
    "eks:DeletePodIdentityAssociation",
    "eks:DescribePodIdentityAssociation",
    "eks:TagResource",
    "eks:UpdatePodIdentityAssociation",
  ],
  "AWS::ElasticLoadBalancingV2::Listener": [
    "elasticloadbalancing:CreateListener",
    "elasticloadbalancing:DeleteListener",
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:ModifyListener",
  ],
  "AWS::ElasticLoadBalancingV2::ListenerRule": [
    "elasticloadbalancing:CreateRule",
    "elasticloadbalancing:DeleteRule",
    "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:ModifyRule",
  ],
  "AWS::ElasticLoadBalancingV2::LoadBalancer": [
    "elasticloadbalancing:AddTags",
    "elasticloadbalancing:CreateLoadBalancer",
    "elasticloadbalancing:DeleteLoadBalancer",
    "elasticloadbalancing:DescribeLoadBalancerAttributes",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:ModifyLoadBalancerAttributes",
    "elasticloadbalancing:SetSecurityGroups",
  ],
  "AWS::ElasticLoadBalancingV2::TargetGroup": [
    "elasticloadbalancing:AddTags",
    "elasticloadbalancing:CreateTargetGroup",
    "elasticloadbalancing:DeleteTargetGroup",
    "elasticloadbalancing:DescribeTargetGroups",
    "elasticloadbalancing:ModifyTargetGroupAttributes",
    "elasticloadbalancing:RegisterTargets",
  ],
  "AWS::Events::EventBus": [
    "events:CreateEventBus",
    "events:DeleteEventBus",
    "events:DescribeEventBus",
    "events:ListTagsForResource",
    "events:PutPermission",
    "events:RemovePermission",
    "events:TagResource",
    "events:UntagResource",
    "events:UpdateEventBus",
  ],
  "AWS::Events::Rule": [
    "events:DeleteRule",
    "events:DescribeRule",
    "events:PutRule",
    "events:PutTargets",
    "events:RemoveTargets",
    "events:TagResource",
  ],
  "AWS::IAM::ManagedPolicy": [
    "iam:CreatePolicy",
    "iam:CreatePolicyVersion",
    "iam:DeletePolicy",
    "iam:DeletePolicyVersion",
    "iam:GetPolicy",
    "iam:GetPolicyVersion",
    "iam:ListPolicyVersions",
    "iam:TagPolicy",
  ],
  "AWS::IAM::Role": [
    "iam:AttachRolePolicy",
    "iam:CreateRole",
    "iam:DeleteRole",
    "iam:DeleteRolePolicy",
    "iam:DetachRolePolicy",
    "iam:GetRole",
    "iam:ListAttachedRolePolicies",
    "iam:ListRolePolicies",
    "iam:PassRole",
    "iam:PutRolePolicy",
    "iam:TagRole",
    "iam:UpdateAssumeRolePolicy",
    "iam:UpdateRole",
  ],
  "AWS::IAM::OIDCProvider": [
    "iam:CreateOpenIDConnectProvider",
    "iam:DeleteOpenIDConnectProvider",
    "iam:GetOpenIDConnectProvider",
    "iam:TagOpenIDConnectProvider",
    "iam:UpdateOpenIDConnectProviderThumbprint",
  ],
  "AWS::IAM::RolePolicy": ["iam:DeleteRolePolicy", "iam:GetRolePolicy", "iam:PutRolePolicy"],
  "AWS::KMS::Alias": ["kms:CreateAlias", "kms:DeleteAlias", "kms:ListAliases", "kms:UpdateAlias"],
  "AWS::KMS::Key": [
    "kms:CreateKey",
    "kms:DescribeKey",
    "kms:EnableKeyRotation",
    "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus",
    "kms:PutKeyPolicy",
    "kms:ScheduleKeyDeletion",
    "kms:TagResource",
  ],
  // The notary's function also carries reserved concurrency and a runtime update mode.
  "AWS::Lambda::Alias": ["lambda:CreateAlias", "lambda:DeleteAlias", "lambda:GetAlias", "lambda:UpdateAlias"],
  // the code signing config the verifier and the signer carry.
  "AWS::Lambda::CodeSigningConfig": [
    "lambda:CreateCodeSigningConfig",
    "lambda:DeleteCodeSigningConfig",
    "lambda:GetCodeSigningConfig",
    "lambda:TagResource",
    "lambda:UpdateCodeSigningConfig",
  ],
  "AWS::Lambda::Function": [
    "iam:PassRole",
    "lambda:CreateFunction",
    "lambda:DeleteFunction",
    "lambda:DeleteFunctionCodeSigningConfig",
    "lambda:DeleteFunctionConcurrency",
    "lambda:GetFunction",
    "lambda:GetFunctionConfiguration",
    "lambda:PutFunctionCodeSigningConfig",
    "lambda:PutFunctionConcurrency",
    "lambda:PutRuntimeManagementConfig",
    "lambda:TagResource",
    "lambda:UpdateFunctionCode",
    "lambda:UpdateFunctionConfiguration",
  ],
  // the orders function's asynchronous delivery: no retry, a 60 s age.
  "AWS::Lambda::EventInvokeConfig": [
    "lambda:DeleteFunctionEventInvokeConfig",
    "lambda:GetFunctionEventInvokeConfig",
    "lambda:PutFunctionEventInvokeConfig",
    "lambda:UpdateFunctionEventInvokeConfig",
  ],
  "AWS::Lambda::Permission": ["lambda:AddPermission", "lambda:GetPolicy", "lambda:RemovePermission"],
  "AWS::Lambda::Version": ["lambda:DeleteFunction", "lambda:GetFunctionConfiguration", "lambda:PublishVersion"],
  "AWS::Logs::LogGroup": [
    "logs:AssociateKmsKey",
    "logs:CreateLogGroup",
    "logs:DeleteLogGroup",
    "logs:DescribeLogGroups",
    "logs:PutRetentionPolicy",
    "logs:TagResource",
  ],
  "AWS::Logs::MetricFilter": ["logs:DeleteMetricFilter", "logs:DescribeMetricFilters", "logs:PutMetricFilter"],
  "AWS::Logs::QueryDefinition": [
    "logs:DeleteQueryDefinition",
    "logs:DescribeQueryDefinitions",
    "logs:PutQueryDefinition",
  ],
  // The address stack's placeholder when there is no zone to create.
  "AWS::CloudFormation::WaitConditionHandle": [],
  "AWS::Route53::HostedZone": [
    "route53:ChangeTagsForResource",
    "route53:CreateHostedZone",
    "route53:DeleteHostedZone",
    "route53:GetHostedZone",
    "route53:ListHostedZonesByName",
  ],
  "AWS::Route53::RecordSet": [
    "route53:ChangeResourceRecordSets",
    "route53:GetChange",
    "route53:ListResourceRecordSets",
  ],
  "AWS::Route53Resolver::ResolverQueryLoggingConfig": [
    "route53resolver:CreateResolverQueryLogConfig",
    "route53resolver:DeleteResolverQueryLogConfig",
    "route53resolver:GetResolverQueryLogConfig",
    "route53resolver:TagResource",
  ],
  "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation": [
    "route53resolver:AssociateResolverQueryLogConfig",
    "route53resolver:DisassociateResolverQueryLogConfig",
    "route53resolver:GetResolverQueryLogConfigAssociation",
  ],
  "AWS::S3::Bucket": [
    "s3:CreateBucket",
    "s3:DeleteBucket",
    "s3:GetBucketLocation",
    "s3:PutBucketLogging",
    "s3:PutBucketObjectLockConfiguration",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketTagging",
    "s3:PutBucketVersioning",
    "s3:PutEncryptionConfiguration",
    "s3:PutLifecycleConfiguration",
  ],
  "AWS::S3::BucketPolicy": ["s3:DeleteBucketPolicy", "s3:GetBucketPolicy", "s3:PutBucketPolicy"],
  // the install's own code-signing profile.
  "AWS::Signer::SigningProfile": [
    "signer:CancelSigningProfile",
    "signer:GetSigningProfile",
    "signer:PutSigningProfile",
    "signer:TagResource",
  ],
  "AWS::Scheduler::Schedule": [
    "iam:PassRole",
    "scheduler:CreateSchedule",
    "scheduler:DeleteSchedule",
    "scheduler:GetSchedule",
    "scheduler:UpdateSchedule",
  ],
  "AWS::Scheduler::ScheduleGroup": [
    "scheduler:CreateScheduleGroup",
    "scheduler:DeleteScheduleGroup",
    "scheduler:GetScheduleGroup",
    "scheduler:TagResource",
  ],
  "AWS::ServiceDiscovery::PrivateDnsNamespace": [
    "ec2:DescribeVpcs",
    "route53:CreateHostedZone",
    "route53:DeleteHostedZone",
    "servicediscovery:CreatePrivateDnsNamespace",
    "servicediscovery:DeleteNamespace",
    "servicediscovery:GetNamespace",
    "servicediscovery:GetOperation",
    "servicediscovery:TagResource",
  ],
  "AWS::ServiceDiscovery::Service": [
    "servicediscovery:CreateService",
    "servicediscovery:DeleteService",
    "servicediscovery:GetService",
    "servicediscovery:TagResource",
  ],
  "AWS::SNS::Subscription": ["sns:GetSubscriptionAttributes", "sns:Subscribe", "sns:Unsubscribe"],
  "AWS::SNS::Topic": [
    "sns:CreateTopic",
    "sns:DeleteTopic",
    "sns:GetTopicAttributes",
    "sns:SetTopicAttributes",
    "sns:TagResource",
  ],
  "AWS::SNS::TopicPolicy": ["sns:GetTopicAttributes", "sns:SetTopicAttributes"],
  // the member-defend stack's opt-in block sets.
  "AWS::WAFv2::IPSet": [
    "wafv2:CreateIPSet",
    "wafv2:DeleteIPSet",
    "wafv2:GetIPSet",
    "wafv2:ListTagsForResource",
    "wafv2:TagResource",
    "wafv2:UntagResource",
    "wafv2:UpdateIPSet",
  ],
  "AWS::SQS::Queue": [
    "sqs:CreateQueue",
    "sqs:DeleteQueue",
    "sqs:GetQueueAttributes",
    "sqs:SetQueueAttributes",
    "sqs:TagQueue",
  ],
  "AWS::SQS::QueuePolicy": ["sqs:GetQueueAttributes", "sqs:SetQueueAttributes"],
  "AWS::SecretsManager::ResourcePolicy": [
    "secretsmanager:DeleteResourcePolicy",
    "secretsmanager:GetResourcePolicy",
    "secretsmanager:PutResourcePolicy",
  ],
  "AWS::SecretsManager::Secret": [
    "secretsmanager:CreateSecret",
    "secretsmanager:DeleteSecret",
    "secretsmanager:DescribeSecret",
    "secretsmanager:TagResource",
    "secretsmanager:UpdateSecret",
  ],
  "AWS::WAFv2::LoggingConfiguration": [
    "wafv2:DeleteLoggingConfiguration",
    "wafv2:GetLoggingConfiguration",
    "wafv2:PutLoggingConfiguration",
  ],
  "AWS::WAFv2::WebACL": [
    "wafv2:CreateWebACL",
    "wafv2:DeleteWebACL",
    "wafv2:GetWebACL",
    "wafv2:TagResource",
    "wafv2:UpdateWebACL",
  ],
  "AWS::WAFv2::WebACLAssociation": ["wafv2:AssociateWebACL", "wafv2:DisassociateWebACL", "wafv2:GetWebACLForResource"],
  // A custom resource is a Lambda this same stack created: CloudFormation invokes it and waits for the callback.
  "Custom::WardensecAddressCheck": ["lambda:InvokeFunction"],
  "Custom::WardensecBootstrapOperator": ["lambda:InvokeFunction"],
  "Custom::WardensecEdgeChecks": ["lambda:InvokeFunction"],
};

// ---- AWS-managed policies a template attaches -----------------------------------------------------------------
//
// allowedActionsOf() reads the documents a template carries. It cannot read a policy AWS owns, and "will not delete
// anything" is derived from what it reads — so a role whose only delete-capable grant is an attached managed policy
// would make the card claim something false.
export const MANAGED_POLICY_DELETES: Readonly<Record<string, boolean>> = {
  AmazonEC2ContainerRegistryPullOnly: false,
  AmazonEKSWorkerNodePolicy: false,
  // ec2:DeleteNetworkInterface and ec2:DetachNetworkInterface, so a node can release the ENIs its pods used.
  AmazonEKS_CNI_Policy: true,
  // ec2:DeleteNetworkInterface, so a VPC-attached Lambda can release its own ENI.
  AWSLambdaVPCAccessExecutionRole: true,
  SecurityAudit: false,
  ViewOnlyAccess: false,
};

const AWS_MANAGED_POLICY = /iam::aws:policy\/(?:[A-Za-z0-9+=,.@_-]+\/)*([A-Za-z0-9+=,.@_-]+)/g;

// Whether any AWS-managed policy this template attaches can take something away.
export function managedPolicyMayDelete(templateText: string, name: string): boolean {
  let deletes = false;
  for (const match of templateText.matchAll(AWS_MANAGED_POLICY)) {
    const policy = match[1] as string;
    const known = MANAGED_POLICY_DELETES[policy];
    if (known === undefined) {
      throw new PlanError(
        `${name}: this template attaches the AWS-managed policy ${policy} and MANAGED_POLICY_DELETES does not say whether it can delete anything, so the act card cannot honestly say what this stack will not do. Add it to tools/plan.ts`,
      );
    }
    deletes = deletes || known;
  }
  return deletes;
}

// ---- the generated negative list ------------------------------------------------------------------------------------
//
// Field 5 of the act card. Each sentence is emitted when its flag is FALSE — the complement of what the plan contains —
// so the list can only ever under-claim, never over-claim.

export interface PlanShape {
  reachesOtherAccounts: boolean;
  modifiesExisting: boolean;
  touchesCluster: boolean;
  touchesOrganization: boolean;
  mayDelete: boolean;
  facesInternet: boolean;
  readsYourData: boolean;
  retainsOnDelete: boolean;
  hasIrreversible: boolean;
  costsMoney: boolean;
}

export const WILL_NOT_BANK: Readonly<Record<keyof PlanShape, string>> = {
  reachesOtherAccounts: "touch anything in any other AWS account",
  modifiesExisting: "change anything you already have in this account",
  touchesCluster: "change anything about your Kubernetes cluster",
  touchesOrganization: "change anything about your AWS organization",
  mayDelete: "delete anything",
  facesInternet: "put anything of yours on the internet",
  readsYourData: "read the contents of your buckets, your logs or your secrets",
  retainsOnDelete: "leave anything behind when you delete this stack",
  hasIrreversible: "make a choice you cannot undo",
  costsMoney: "create anything that costs money",
};

// The order the sentences read in, which is the order of the bank's declaration.
export const WILL_NOT_ORDER = Object.keys(WILL_NOT_BANK) as (keyof PlanShape)[];

// A resource type only a stack that reaches beyond its own account can declare.
const CROSS_ACCOUNT_TYPES = new Set([
  "AWS::CloudFormation::StackSet",
  "AWS::Organizations::Policy",
  "AWS::RAM::ResourceShare",
]);
const ORGANIZATION_PREFIX = "AWS::Organizations::";
const CLUSTER_PREFIX = "AWS::EKS::";
// Verbs that take something away, matched anywhere in the action name rather than only at its start: the edge helper's
// cognito-idp:AdminDeleteUser is exactly the case a start-anchored match misses, and a template whose own IAM documents
// allow one of these may not claim it deletes nothing.
const DELETE_VERB = /:[A-Za-z0-9]*(?:Delet|Remove|Revoke|Terminate|Disassociate|Deregister|Detach)/;
// Reading what is inside a thing, as opposed to reading that the thing exists.
const DATA_PLANE_ACTIONS = new Set([
  "s3:GetObject",
  "s3:GetObjectVersion",
  "dynamodb:GetItem",
  "dynamodb:Query",
  "dynamodb:Scan",
  "logs:GetLogEvents",
  "logs:FilterLogEvents",
  "secretsmanager:GetSecretValue",
  "kms:Decrypt",
  "ssm:GetParameter",
  "ssm:GetParameters",
]);

// ---- the authored half, as each template carries it -------------------------------------------------------------

export interface AuthoredModifies {
  // A logical id this template declares. CI refuses one that is not there, so "what this changes" cannot describe a
  // resource the template does not carry.
  resource: string;
  what: string;
}
export interface AuthoredRemoves {
  // A logical id this template declares AND gates on a Condition.
  resource: string;
  what: string;
}
export interface AuthoredCost {
  line: string;
  unit: string;
  charge: "fixed" | "usage" | "none";
  // The plan key whose derived count this line's count must equal ("AWS::EC2::VPCEndpoint/Interface").
  countOf?: string;
  // Ones behind a Condition the default install leaves off.
  except?: readonly string[];
  count?: number;
  note?: string;
  // The template Condition this line is billed under, when one stack carries two acts' resources (wardensec-ecs: its
  // tasks only with Workload=on). A card prints the line only when its act's fixed values turn the Condition on.
  condition?: string;
}
export interface AuthoredFailure {
  when: string;
  leaves: string[];
  recovery: string;
}
export interface AuthoredPlan {
  notes: Readonly<Record<string, string>>;
  modifies?: readonly AuthoredModifies[];
  removes?: readonly AuthoredRemoves[];
  cost?: readonly AuthoredCost[];
  irreversible?: readonly string[];
  failure?: readonly AuthoredFailure[];
}

// ---- what a plan is ------------------------------------------------------------------------------------------------

export interface PlanLine {
  // The AWS resource type, as the template declares it: the key into RESOURCE_ACTIONS.
  type: string;
  // What kind of that type, where the kind is what changes the bill or the blast radius ("Interface", "Gateway").
  kind?: string;
  count: number;
  note: string;
}
export interface CostLine {
  line: string;
  unit: string;
  charge: "fixed" | "usage" | "none";
  count: number;
  derived: boolean;
  note?: string;
  condition?: string;
}
// A protection a resource carries that refuses its own delete.
export interface DeleteBlocker {
  resource: string;
  type: string;
  why: string;
  // Whether the protection is on from the moment the stack is created.
  atCreate: boolean;
  onceFinished: boolean;
  // Whether the template keeps this resource when the stack is deleted. A kept resource is never part of a rollback, so
  // its protection cannot strand a first install; an unkept one is exactly what does.
  retained: boolean;
  // The placeholder the clearing command needs, and the read that prints it.
  fills: string;
  find: readonly string[];
  command: readonly string[];
  note?: string;
}

function findPhysicalId(logicalId: string): string[] {
  return [
    "aws cloudformation describe-stack-resources --region ${REGION} --stack-name ${STACK_NAME} \\",
    `  --logical-resource-id ${logicalId} --query 'StackResources[0].PhysicalResourceId' --output text`,
  ];
}

// A protection that is on before the stack has finished being built, on a resource CloudFormation would have to delete
// to roll back.
export function strandingBlockers(plan: TemplatePlan): DeleteBlocker[] {
  return plan.blockers.filter((b) => b.atCreate && !b.retained);
}
export interface TemplatePlan {
  template: string;
  file: string;
  // sha256 of the template as shipped, read with newlines normalised to LF so the digest is the same on every platform.
  templateSha256: string;
  creates: PlanLine[];
  modifies: PlanLine[];
  retains: PlanLine[];
  actions: string[];
  cost: CostLine[];
  irreversible: string[];
  failure: AuthoredFailure[];
  blockers: DeleteBlocker[];
  willNot: string[];
  shape: PlanShape;
}

// ---- reading a template ---------------------------------------------------------------------------------------------

type Dict = Record<string, CfnValue>;
const dict = (v: CfnValue | undefined): Dict =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Dict) : {};
const list = (v: CfnValue | undefined): CfnValue[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
const text = (v: CfnValue | undefined): string | undefined => (typeof v === "string" ? v : undefined);
const sorted = (xs: readonly string[]): string[] => [...new Set(xs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

export function planKey(type: string, kind?: string): string {
  return kind === undefined ? type : `${type}/${kind}`;
}

// The kind of a resource, where the kind is what an operator would be told apart: an interface endpoint bills by the
// hour and a gateway endpoint is free, so they are two lines on a card and two lines on a bill.
function kindOf(type: string, properties: Dict): string | undefined {
  if (type === "AWS::EC2::VPCEndpoint") return text(properties.VpcEndpointType) ?? "Gateway";
  return undefined;
}

// One resource as the template declares it, with its logical id kept.
export interface PlanResource {
  logicalId: string;
  type: string;
  kind?: string;
  // Why CloudFormation keeps this resource.
  retains?: "DeletionPolicy" | "UpdateReplacePolicy";
}

const KEPT_ON_DELETE = new Set(["Retain", "RetainExceptOnCreate"]);

export function planResources(template: CfnObject, name = "this template"): PlanResource[] {
  const out: PlanResource[] = [];
  for (const [logicalId, raw] of Object.entries(dict(template.Resources))) {
    const resource = dict(raw);
    const type = text(resource.Type);
    if (type === undefined) throw new PlanError(`${name}: resource ${logicalId} has no Type`);
    const kind = kindOf(type, dict(resource.Properties));
    const retains = KEPT_ON_DELETE.has(text(resource.DeletionPolicy) ?? "")
      ? "DeletionPolicy"
      : text(resource.UpdateReplacePolicy) === "Retain"
        ? "UpdateReplacePolicy"
        : undefined;
    out.push({
      logicalId,
      type,
      ...(kind === undefined ? {} : { kind }),
      ...(retains === undefined ? {} : { retains }),
    });
  }
  return out;
}

// Counts a cost line may bind to that are not one resource each.
export function subCounts(template: CfnObject): Map<string, number> {
  const out = new Map<string, number>();
  for (const raw of Object.values(dict(template.Resources))) {
    const resource = dict(raw);
    if (text(resource.Type) !== "AWS::WAFv2::WebACL") continue;
    const key = "AWS::WAFv2::WebACL/Rules";
    out.set(key, (out.get(key) ?? 0) + list(dict(resource.Properties).Rules).length);
  }
  return out;
}

// Every condition this template defines, evaluated for one set of parameter values.
export function conditionStates(
  template: CfnObject,
  overrides: Readonly<Record<string, string>> = {},
  region = "<REGION>",
): Record<string, boolean> {
  const refs: Record<string, string | readonly string[]> = {};
  for (const [name, raw] of Object.entries(dict(template.Parameters))) {
    const fallback = text(dict(raw).Default);
    const value = overrides[name] ?? fallback ?? `<${name}>`;
    // A CommaDelimitedList and a List<...> are lists to every intrinsic that reads them, and the hub asks whether any
    // endpoint was named for reuse with an Fn::Join over one.
    const type = text(dict(raw).Type) ?? "String";
    refs[name] = type === "CommaDelimitedList" || type.startsWith("List<") ? value.split(",") : value;
  }
  // An override naming something the template does not declare as a parameter. It cannot be typed, so it is taken as
  // written; a declared parameter already read its override above and must keep the list form it was given there.
  for (const [name, value] of Object.entries(overrides)) if (refs[name] === undefined) refs[name] = value;
  const mappingDefaults: Record<string, string> = {};
  for (const name of Object.keys(dict(template.Mappings))) mappingDefaults[name] = `<${name}>`;
  const map: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Region": region, "AWS::AccountId": "<ACCOUNT>", "AWS::Partition": "aws" },
    refs,
    getAtts: {},
    mappingDefaults,
  };
  return evaluateConditions(template, map);
}

// A policy document as a template may write it: an object, or a JSON string, bare or inside Fn::Sub (the Defend spoke's
// generated policies are written that way, tools/gen-defend-spoke.ts).
function policyDocument(value: CfnValue): CfnValue {
  const sub = dict(value)["Fn::Sub"];
  const raw = typeof value === "string" ? value : Array.isArray(sub) ? sub[0] : sub;
  if (typeof raw !== "string") return value;
  try {
    return JSON.parse(raw) as CfnValue;
  } catch {
    throw new PlanError("a policy document written as text is not JSON, so what it allows cannot be read");
  }
}

function allowedActionsOf(template: CfnObject): string[] {
  const actions: string[] = [];
  const walk = (documents: readonly CfnValue[]): void => {
    for (const raw0 of documents) {
      const document = policyDocument(raw0);
      for (const raw of list(dict(document).Statement)) {
        const statement = dict(raw);
        if (statement.Effect !== "Allow") continue;
        for (const action of list(statement.Action)) {
          const name = text(action);
          if (name !== undefined) actions.push(name);
        }
      }
    }
  };
  for (const raw of Object.values(dict(template.Resources))) {
    const resource = dict(raw);
    const properties = dict(resource.Properties);
    walk([properties.PolicyDocument as CfnValue]);
    const walkPolicies = (item: CfnValue | undefined, depth: number): void => {
      const obj = dict(item);
      const branch = obj["Fn::If"];
      if (Array.isArray(branch) && branch.length === 3 && Object.keys(obj).length === 1 && depth <= 4) {
        walkPolicies(branch[1] as CfnValue, depth + 1);
        walkPolicies(branch[2] as CfnValue, depth + 1);
        return;
      }
      walk([obj.PolicyDocument as CfnValue]);
    };
    for (const policy of list(properties.Policies)) walkPolicies(policy as CfnValue, 0);
  }
  return sorted(actions.filter((a) => a !== ""));
}

// ---- delete blockers --------------------------------------------------------------------------------------------

// A property that may be a literal or an Fn::If, read for the two states that matter: as the stack is first created,
// and once setup is finished.
function twoStates(value: CfnValue | undefined, template: CfnObject): { atCreate: string; onceFinished: string } {
  const evaluate = (conditions: Record<string, boolean>): string => {
    let node = value;
    for (let depth = 0; depth < 8; depth++) {
      const branch = dict(node)["Fn::If"];
      if (!Array.isArray(branch) || branch.length !== 3) return text(node) ?? "";
      const name = String(branch[0]);
      const held = conditions[name];
      if (held === undefined) throw new PlanError(`condition ${name} is not defined by this template`);
      node = branch[held ? 1 : 2] as CfnValue;
    }
    throw new PlanError("an Fn::If nests deeper than a plan reads");
  };
  return {
    atCreate: evaluate(conditionStates(template)),
    onceFinished: evaluate(conditionStates(template, { SetupOpen: "no", EdgeDeletionProtection: "on" })),
  };
}

const ON = (v: string): boolean => v !== "" && v !== "false" && v !== "INACTIVE";

function albAttribute(properties: Dict, key: string): CfnValue | undefined {
  for (const raw of list(properties.LoadBalancerAttributes)) {
    const attribute = dict(raw);
    if (text(attribute.Key) === key) return attribute.Value;
  }
  return undefined;
}

// Every protection in this template that would refuse the resource's own delete, each with the command that clears it.
export function deleteBlockers(template: CfnObject): DeleteBlocker[] {
  const out: DeleteBlocker[] = [];
  for (const [logicalId, raw] of Object.entries(dict(template.Resources))) {
    const resource = dict(raw);
    const type = text(resource.Type) ?? "";
    const properties = dict(resource.Properties);
    const retained = KEPT_ON_DELETE.has(text(resource.DeletionPolicy) ?? "");
    if (type === "AWS::ElasticLoadBalancingV2::LoadBalancer") {
      const state = twoStates(albAttribute(properties, "deletion_protection.enabled"), template);
      if (!ON(state.atCreate) && !ON(state.onceFinished)) continue;
      out.push({
        resource: logicalId,
        type,
        why: "CloudFormation enables deletion protection after creation and must turn it off before deletion.",
        atCreate: ON(state.atCreate),
        onceFinished: ON(state.onceFinished),
        retained,
        fills: "ALB_ARN",
        find: findPhysicalId(logicalId),
        command: ["warden uninstall"],
        note: "The removal checks the recorded load balancer and firewall, changes only deletion protection through the stack, and reads it back.",
      });
    }
    if (type === "AWS::Cognito::UserPool") {
      const state = twoStates(properties.DeletionProtection, template);
      const administratorPool = logicalId === "UserPool" && dict(template.Outputs).EdgeUserPoolArn !== undefined;
      if (administratorPool) state.onceFinished = "ACTIVE";
      if (!ON(state.atCreate) && !ON(state.onceFinished)) continue;
      out.push({
        resource: logicalId,
        type,
        why:
          administratorPool && !ON(state.atCreate)
            ? "the administrator protects the sign-in pool after the base settles. A failed first create can delete it."
            : retained
              ? "the user pool refuses its own delete while deletion protection is ACTIVE; the stack keeps it, so a rollback finishes and leaves it"
              : "the user pool refuses its own delete while deletion protection is ACTIVE, and the stack's rollback fails with it",
        atCreate: ON(state.atCreate),
        onceFinished: ON(state.onceFinished),
        retained,
        fills: "USER_POOL_ID",
        find: findPhysicalId(logicalId),
        command: [
          "aws cognito-idp describe-user-pool --region ${REGION} --user-pool-id ${USER_POOL_ID} \\",
          '  --query UserPool | jq \'{UserPoolId: .Id, DeletionProtection: "INACTIVE", Policies, LambdaConfig,',
          "    AutoVerifiedAttributes, AdminCreateUserConfig, UserAttributeUpdateSettings, AccountRecoverySetting,",
          "    UserPoolTags} | with_entries(select(.value != null))' > pool.json",
          "aws cognito-idp update-user-pool --region ${REGION} --cli-input-json file://pool.json",
        ],
        note: "two commands, not one: Cognito's UpdateUserPool replaces the whole pool, so it refuses a request carrying only the one field you want to change and resets every setting you leave out. The first command reads what the pool holds now and changes the one field; the second sends it back whole.",
      });
    }
    if (type === "AWS::S3::Bucket" && dict(properties).ObjectLockEnabled === true) {
      const mode = text(dict(dict(dict(properties.ObjectLockConfiguration).Rule).DefaultRetention).Mode) ?? "";
      // Anything that is not literally GOVERNANCE is read as COMPLIANCE, including a mode behind an intrinsic this tool
      // cannot resolve.
      const compliance = mode !== "GOVERNANCE";
      out.push({
        resource: logicalId,
        type,
        why: "a bucket with Object Lock refuses to delete an object that is still under its retain-until date, and a bucket with objects in it refuses its own delete",
        atCreate: true,
        onceFinished: true,
        retained,
        fills: "BUCKET",
        find: findPhysicalId(logicalId),
        command: compliance
          ? ["# nothing clears a COMPLIANCE retain-until date. Keep the bucket until the last object's date passes."]
          : [
              "aws s3api list-object-versions --bucket ${BUCKET} --query 'Versions[].[Key,VersionId]' --output text \\",
              "  | while read -r key version; do",
              '      aws s3api delete-object --bucket ${BUCKET} --key "$key" --version-id "$version" \\',
              "        --bypass-governance-retention",
              "    done",
            ],
        note: compliance
          ? "This template's retention is COMPLIANCE mode, which nobody can shorten: not the deploy role, not account root, not AWS Support. Warden will not run any of this."
          : "GOVERNANCE mode, so a principal holding s3:BypassGovernanceRetention can clear it. Warden will not run this.",
      });
    }
  }
  return out.sort((a, b) => (a.resource < b.resource ? -1 : 1));
}

// ---- building one plan ------------------------------------------------------------------------------------------

function readAuthored(template: CfnObject, name: string): AuthoredPlan {
  const block = dict(dict(dict(template.Metadata).Wardensec).Plan);
  if (Object.keys(block).length === 0) {
    throw new PlanError(`${name}: the template carries no Metadata.Wardensec.Plan block`);
  }
  if (block.willNot !== undefined || block.willnot !== undefined) {
    throw new PlanError(
      `${name}: Metadata.Wardensec.Plan carries a willNot key. That field is generated from what the plan does not contain and may never be authored`,
    );
  }
  const notes: Record<string, string> = {};
  for (const [key, value] of Object.entries(dict(block.notes))) {
    const note = text(value);
    if (note === undefined || note.trim() === "") throw new PlanError(`${name}: the note for ${key} is not a sentence`);
    notes[key] = note;
  }
  const authored: AuthoredPlan = { notes };
  const modifies = list(block.modifies).map((raw) => {
    const entry = dict(raw);
    const resource = text(entry.resource);
    const what = text(entry.what);
    if (resource === undefined || what === undefined) {
      throw new PlanError(`${name}: a modifies entry needs a resource and a what`);
    }
    return { resource, what };
  });
  if (modifies.length > 0) authored.modifies = modifies;
  const removes = list(block.removes).map((raw) => {
    const entry = dict(raw);
    const resource = text(entry.resource);
    const what = text(entry.what);
    if (resource === undefined || what === undefined) {
      throw new PlanError(`${name}: a removes entry needs a resource and a what`);
    }
    return { resource, what };
  });
  if (removes.length > 0) authored.removes = removes;
  const cost = list(block.cost).map((raw) => {
    const entry = dict(raw);
    const line = text(entry.line);
    const unit = text(entry.unit);
    if (line === undefined || unit === undefined) throw new PlanError(`${name}: a cost line needs a line and a unit`);
    if ("unitUsd" in entry || "monthlyUsd" in entry) throw new PlanError(`${name}: template carries a price`);
    const charge = entry.charge;
    if (charge !== "fixed" && charge !== "usage" && charge !== "none")
      throw new PlanError(`${name}: cost line "${line}" needs its charge type`);
    const count = entry.count;
    if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) {
      throw new PlanError(`${name}: cost line "${line}" needs a nonnegative quantity`);
    }
    const out: AuthoredCost = { line, unit, charge, count };
    const countOf = text(entry.countOf);
    if (countOf !== undefined) out.countOf = countOf;
    const except = list(entry.except).map((x) => text(x) ?? "");
    if (except.length > 0) out.except = except;
    const note = text(entry.note);
    if (note !== undefined) out.note = note;
    const condition = text(entry.condition);
    if (condition !== undefined) out.condition = condition;
    return out;
  });
  if (cost.length > 0) authored.cost = cost;
  const irreversible = list(block.irreversible).map((raw) => {
    const sentence = text(raw);
    if (sentence === undefined) throw new PlanError(`${name}: an irreversible entry is not a sentence`);
    return sentence;
  });
  if (irreversible.length > 0) authored.irreversible = irreversible;
  const failure = list(block.failure).map((raw) => {
    const entry = dict(raw);
    const when = text(entry.when);
    const recovery = text(entry.recovery);
    if (when === undefined || recovery === undefined) {
      throw new PlanError(`${name}: a failure entry needs a when and a recovery`);
    }
    return { when, leaves: list(entry.leaves).map((l) => text(l) ?? ""), recovery };
  });
  if (failure.length > 0) authored.failure = failure;
  return authored;
}

function group(
  entries: readonly { type: string; kind?: string }[],
  notes: Readonly<Record<string, string>>,
  name: string,
  where: string,
): PlanLine[] {
  const counts = new Map<string, { type: string; kind?: string; count: number }>();
  for (const entry of entries) {
    const key = planKey(entry.type, entry.kind);
    const found = counts.get(key);
    if (found === undefined) counts.set(key, { ...entry, count: 1 });
    else found.count += 1;
  }
  const out: PlanLine[] = [];
  for (const [key, entry] of [...counts.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const note = notes[key] ?? notes[entry.type];
    if (note === undefined) {
      throw new PlanError(
        `${name}: ${key} is ${where} by this template and Metadata.Wardensec.Plan has no note for it. Add one beside the resource, or the act card states a count with no words`,
      );
    }
    const line: PlanLine = { type: entry.type, count: entry.count, note };
    if (entry.kind !== undefined) line.kind = entry.kind;
    out.push(line);
  }
  return out;
}

export function planFromTemplate(name: string, file: string, template: CfnObject, templateText: string): TemplatePlan {
  const authored = readAuthored(template, name);
  const resources = dict(template.Resources);
  const modifiesBy = new Map((authored.modifies ?? []).map((m) => [m.resource, m.what]));
  for (const id of modifiesBy.keys()) {
    if (resources[id] === undefined) {
      throw new PlanError(
        `${name}: Metadata.Wardensec.Plan says it modifies ${id}, which this template does not declare. What this changes may only name resources the template carries`,
      );
    }
  }
  // The same binding for what an act takes away, and one more besides.
  for (const entry of authored.removes ?? []) {
    const declared = resources[entry.resource];
    if (declared === undefined) {
      throw new PlanError(
        `${name}: Metadata.Wardensec.Plan says it removes ${entry.resource}, which this template does not declare. What an act takes away may only name resources the template carries`,
      );
    }
    if (text(dict(declared).Condition) === undefined) {
      throw new PlanError(
        `${name}: Metadata.Wardensec.Plan says it removes ${entry.resource}, which carries no Condition. Only a resource behind a condition can be removed by a parameter value, so nothing would ever take this sentence away again`,
      );
    }
  }

  const created: { type: string; kind?: string }[] = [];
  const modified: { type: string; kind?: string }[] = [];
  const retained: { type: string; kind?: string }[] = [];
  const types = new Set<string>();
  for (const declared of planResources(template, name)) {
    types.add(declared.type);
    const entry = { type: declared.type, ...(declared.kind === undefined ? {} : { kind: declared.kind }) };
    if (modifiesBy.has(declared.logicalId)) modified.push(entry);
    else created.push(entry);
    // What a delete of the whole stack keeps.
    if (declared.retains === "DeletionPolicy") retained.push(entry);
  }
  for (const type of [...types].sort()) {
    if (RESOURCE_ACTIONS[type] === undefined) {
      throw new PlanError(
        `${name}: ${type} has no entry in RESOURCE_ACTIONS, so the act card cannot say what creating one needs. Add the actions to tools/plan.ts`,
      );
    }
  }

  const creates = group(created, authored.notes, name, "created");
  const modifies = group(modified, authored.notes, name, "modified");
  const retains = group(retained, authored.notes, name, "retained");
  const derivedCounts = new Map<string, number>(subCounts(template));
  for (const line of [...creates, ...modifies]) derivedCounts.set(planKey(line.type, line.kind), line.count);

  const retiresTasks = Object.values(resources).some((raw) => {
    const resource = dict(raw);
    return (
      resource.Type === "AWS::ECS::TaskDefinition" &&
      (resource.DeletionPolicy !== "Retain" || resource.UpdateReplacePolicy !== "Retain")
    );
  });
  const actions = sorted(
    [...types]
      .flatMap((t) => RESOURCE_ACTIONS[t] ?? [])
      .filter((a) => a !== "ecs:DeregisterTaskDefinition" || retiresTasks),
  );
  const blockers = deleteBlockers(template);
  for (const blocker of blockers) {
    if (blocker.command.length === 0) {
      throw new PlanError(
        `${name}: ${blocker.resource} blocks its own delete and the plan names no command that clears it`,
      );
    }
  }

  const cost: CostLine[] = [];
  for (const line of authored.cost ?? []) {
    let count = line.count;
    let derived = false;
    if (line.countOf !== undefined) {
      const found = derivedCounts.get(line.countOf);
      if (found === undefined) {
        throw new PlanError(
          `${name}: cost line "${line.line}" counts ${line.countOf}, which this template does not declare`,
        );
      }
      const declared = planResources(template, name);
      // Left out only when its Condition is off in the default install, in any region and in the one the prices are
      // read in: a Condition that turns on with the region (the global region's endpoints) is not left out.
      const byDefault =
        (line.except ?? []).length === 0 ? [] : [conditionStates(template), conditionStates(template, {}, "us-east-1")];
      for (const id of line.except ?? []) {
        const r = declared.find((d) => d.logicalId === id);
        const condition = text(dict(resources[id]).Condition);
        if (r === undefined || planKey(r.type, r.kind) !== line.countOf || condition === undefined)
          throw new PlanError(
            `${name}: cost line "${line.line}" leaves out ${id}, which is not a ${line.countOf} behind a Condition`,
          );
        if (byDefault.some((states) => states[condition] !== false))
          throw new PlanError(
            `${name}: cost line "${line.line}" leaves out ${id}, whose Condition ${condition} is on in the default install`,
          );
      }
      const made = found - new Set(line.except ?? []).size;
      if (line.count !== undefined && line.count !== made) {
        throw new PlanError(
          `${name}: cost line "${line.line}" says ${line.count} x ${line.countOf} and the template declares ${made}`,
        );
      }
      count = made;
      derived = true;
    } else if (line.except !== undefined) {
      throw new PlanError(`${name}: cost line "${line.line}" leaves resources out of no countOf`);
    }
    if (count === undefined) {
      throw new PlanError(`${name}: cost line "${line.line}" has neither a countOf nor a count`);
    }
    const entry: CostLine = {
      line: line.line,
      unit: line.unit,
      charge: line.charge,
      count,
      derived,
    };
    if (line.note !== undefined) entry.note = line.note;
    if (line.condition !== undefined) {
      if (!Object.hasOwn(dict(template.Conditions), line.condition)) {
        throw new PlanError(
          `${name}: cost line "${line.line}" is billed under ${line.condition}, which this template does not declare`,
        );
      }
      // A counted line is the resources it counts: each of them must sit behind the same Condition.
      for (const r of line.countOf === undefined ? [] : planResources(template, name)) {
        if (planKey(r.type, r.kind) === line.countOf && text(dict(resources[r.logicalId]).Condition) !== line.condition)
          throw new PlanError(
            `${name}: cost line "${line.line}" is billed under ${line.condition} and counts ${r.logicalId}, which is not behind it`,
          );
      }
      entry.condition = line.condition;
    }
    cost.push(entry);
  }
  if (name === "cluster" && resources.NodeGroup !== undefined) {
    const group = dict(resources.NodeGroup);
    const facts = templateFacts(group, {}, template);
    if (!facts.nodes) throw new PlanError("cluster: the default dedicated node count is unavailable");
    cost.push({
      line: "the dedicated nodes and disks",
      unit: "node with disks",
      charge: "fixed",
      count: facts.nodes,
      derived: true,
    });
  }

  const irreversible = [...(authored.irreversible ?? [])];
  const failure = (authored.failure ?? []).map((f) => ({ ...f, leaves: [...f.leaves] }));
  const allowed = allowedActionsOf(template);
  const shape: PlanShape = {
    reachesOtherAccounts: [...types].some((t) => CROSS_ACCOUNT_TYPES.has(t)),
    modifiesExisting: modifies.length > 0,
    touchesCluster: [...types].some((t) => t.startsWith(CLUSTER_PREFIX)),
    touchesOrganization: [...types].some((t) => t.startsWith(ORGANIZATION_PREFIX)),
    mayDelete: allowed.some((a) => DELETE_VERB.test(a)) || managedPolicyMayDelete(templateText, name),
    facesInternet: /internet-facing/.test(templateText),
    readsYourData: allowed.some((a) => DATA_PLANE_ACTIONS.has(a)),
    retainsOnDelete: retains.length > 0,
    hasIrreversible: irreversible.length > 0,
    costsMoney: cost.some((c) => c.charge === "fixed" && c.count > 0),
  };
  const willNot = WILL_NOT_ORDER.filter((key) => !shape[key]).map((key) => WILL_NOT_BANK[key]);

  return {
    template: name,
    file,
    templateSha256: sha256Hex(templateText.replace(/\r\n/g, "\n")),
    creates,
    modifies,
    retains,
    actions,
    cost,
    irreversible,
    failure,
    blockers,
    willNot,
    shape,
  };
}

export function planFor(name: PlanTemplateName, root = ROOT): TemplatePlan {
  const spec = PLAN_TEMPLATES.find((t) => t.name === name);
  if (spec === undefined) throw new PlanError(`${name} is not a template a plan is built for`);
  // The template as the release ships it (no comments), so the hash a plan pins is the released file's.
  const templateText = shippedTemplate(readFileSync(resolve(root, spec.file))).toString("utf8");
  return planFromTemplate(spec.name, spec.file, parseTemplate(templateText), templateText);
}

// Every template PLAN_TEMPLATES names, or a refusal that names the ones missing.
export function planSet(root = ROOT): TemplatePlan[] {
  const missing = PLAN_TEMPLATES.filter((t) => !existsSync(resolve(root, t.file)));
  if (missing.length > 0) {
    throw new PlanError(
      `${missing.map((t) => t.file).join(", ")} ${missing.length === 1 ? "is" : "are"} not in this tree, and every template in PLAN_TEMPLATES is planned in words: this is not a Warden clone, or PLAN_TEMPLATES names a template that no longer ships.`,
    );
  }
  return PLAN_TEMPLATES.map((t) => planFor(t.name, root));
}

// ---- cli -------------------------------------------------------------------------------------------------------

// The residue path. Somebody whose first install failed has no Warden surface to read, so this is the whole recipe:
// what refuses the delete, the read that prints the id the command needs, and the command.
export function residueInWords(plan: TemplatePlan, values: Partial<Record<ResiduePlaceholder, string>>): string[] {
  if (plan.blockers.length === 0) return [];
  const out: string[] = [
    `if ${plan.template} has to be deleted, ${plan.blockers.length} thing${plan.blockers.length === 1 ? "" : "s"} refuse${plan.blockers.length === 1 ? "s" : ""} to go quietly`,
  ];
  for (const b of plan.blockers) {
    const when = b.atCreate ? "from the moment it is created" : "once setup is finished";
    const rollback = b.retained
      ? ", and it is kept rather than deleted with the stack, so this is on you either way"
      : b.atCreate
        ? ", and a rollback fails with it"
        : "; first-create rollback can delete it";
    out.push(`  ${b.resource} (${b.type}) refuses its own delete ${when}${rollback}`);
    out.push(`    ${b.why}`);
    out.push(`    first, read ${b.fills}:`);
    for (const c of fillResidue(b.find, values)) out.push(`      ${c}`);
    out.push("    then clear it:");
    for (const c of fillResidue(b.command, values)) out.push(`      ${c}`);
    if (b.note !== undefined) out.push(`    ${b.note}`);
  }
  if (plan.blockers.some((b) => b.command.includes("warden uninstall")))
    out.push("  Run the removal command in your administrator session. It verifies the recorded resources first.");
  else out.push("  Warden will not run any of these. It holds no verb that could.");
  return out;
}

export function planInWords(plan: TemplatePlan): string {
  const out: string[] = [`${plan.template} — ${plan.file}`, `  ${plan.templateSha256}`];
  const lines = (label: string, xs: readonly PlanLine[]): void => {
    if (xs.length === 0) return;
    out.push(`  ${label}`);
    for (const l of xs) out.push(`    ${String(l.count).padStart(3)} × ${planKey(l.type, l.kind)} — ${l.note}`);
  };
  lines("creates", plan.creates);
  lines("changes what you already have", plan.modifies);
  lines("keeps if you delete the stack", plan.retains);
  if (plan.cost.length > 0) {
    out.push(`  costs, per month (${PRICE_BASIS})`);
    for (const c of plan.cost) {
      out.push(`    ${c.line} — ${c.count} × ${c.unit} (${c.charge})`);
      if (c.note !== undefined) out.push(`               ${c.note}`);
    }
  }
  if (plan.irreversible.length > 0) {
    out.push("  cannot be undone");
    for (const i of plan.irreversible) out.push(`    ${i}`);
  }
  for (const f of plan.failure) {
    out.push(`  if it fails: ${f.when}`);
    for (const l of f.leaves) out.push(`    leaves ${l}`);
    out.push(`    ${f.recovery}`);
  }
  out.push(...residueInWords(plan, {}).map((l) => `  ${l}`));
  out.push("  it will not");
  for (const w of plan.willNot) out.push(`    ${w}`);
  out.push(`  ${plan.actions.length} actions`);
  return out.join("\n");
}

const USAGE =
  "usage: plan [--json] [--template <name>] [--residue [--region <region>] [--stack <stack name>]] [--root <dir>]";

export function main(argv: readonly string[], stdout: (s: string) => void): number {
  let json = false;
  let residue = false;
  let only: string | undefined;
  let root = ROOT;
  const values: Partial<Record<ResiduePlaceholder, string>> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    const take = (): string => {
      const value = argv[++i];
      if (value === undefined) throw new PlanError(`${a} needs a value. ${USAGE}`);
      return value;
    };
    if (a === "--json") json = true;
    else if (a === "--residue") residue = true;
    else if (a === "--template") only = take();
    else if (a === "--region") values.REGION = take();
    else if (a === "--stack") values.STACK_NAME = take();
    else if (a === "--root") root = resolve(take());
    else throw new PlanError(`unknown argument ${a}. ${USAGE}`);
  }
  const plans = planSet(root).filter((p) => only === undefined || p.template === only);
  if (plans.length === 0) throw new PlanError(`no template named ${only ?? ""}. ${USAGE}`);
  if (residue) {
    const lines = plans.flatMap((p) => residueInWords(p, values));
    stdout(lines.length === 0 ? "nothing in these templates refuses its own delete.\n" : `${lines.join("\n")}\n`);
    return 0;
  }
  stdout(
    json
      ? `${JSON.stringify(
          plans.map((plan) => ({ ...plan, priceBasis: PRICE_BASIS })),
          null,
          2,
        )}\n`
      : `${plans.map(planInWords).join("\n\n")}\n`,
  );
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
  } catch (e: unknown) {
    process.stderr.write(`plan: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  }
}
