import { SECRET_BEARING_READS } from "./secret-reads.js";

// The action lists the boundary is rendered from and the escape tests sweep. Every list is explicit per action or
// per named family inside one service; nothing here is a wildcard over a service's reads.

/**
 * A1: the metadata reads a bounded principal may make anywhere in scope. Names, shapes and policies only: no action
 * here returns object data, secret values, log events, environment variables or user data (golden tests assert the
 * list is disjoint from SECRET_BEARING_READS and from DATA_READS). Access key ids are left out on purpose so that no
 * key id reaches a call log. Organizations is not here.
 */
export const A1_READS: readonly string[] = Object.freeze([
  "sts:GetCallerIdentity",
  "iam:GetRole",
  "iam:GetRolePolicy",
  "iam:GetPolicy",
  "iam:GetPolicyVersion",
  "iam:GetUser",
  "iam:GetUserPolicy",
  "iam:GetAccountAuthorizationDetails",
  "iam:ListRoles",
  "iam:ListUsers",
  "iam:ListPolicies",
  "iam:ListRolePolicies",
  "iam:ListUserPolicies",
  "iam:ListAttachedRolePolicies",
  "iam:ListAttachedUserPolicies",
  "iam:ListGroupsForUser",
  "iam:ListEntitiesForPolicy",
  "ec2:DescribeInstances",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeSubnets",
  "ec2:DescribeVpcs",
  "ec2:DescribeSnapshots",
  "ec2:DescribeIamInstanceProfileAssociations",
  "eks:ListClusters",
  "eks:DescribeCluster",
  "eks:ListAccessEntries",
  "eks:ListPodIdentityAssociations",
  "ecr:DescribeRepositories",
  "ecr:GetRepositoryPolicy",
  "s3:ListAllMyBuckets",
  "s3:GetBucketPolicy",
  "s3:GetBucketAcl",
  "s3:GetBucketPublicAccessBlock",
  "kms:ListKeys",
  "kms:DescribeKey",
  "kms:GetKeyPolicy",
  "secretsmanager:ListSecrets",
  "secretsmanager:DescribeSecret",
  "ssm:DescribeParameters",
  "lambda:GetPolicy",
  "lambda:ListFunctionUrlConfigs",
  "cloudtrail:DescribeTrails",
  "cloudtrail:GetTrailStatus",
  "cloudtrail:GetEventSelectors",
  "config:DescribeConfigurationRecorders",
]);

/**
 * Reads exempt from the organisation scope deny (D2), named per action or per read family of one service. Each answers
 * only about the caller's own account: IAM has no cross-account read, and the EC2 and Config describes and the named
 * lists take no resource identifier. A bounded principal's session is always in an account the order put in scope (it
 * can assume only flag roles, and flags exist only in scope), so none of these can reach outside the organisation
 * whether or not AWS sets `aws:ResourceOrgID` on it. The exemption grants nothing: only A1 allows. Every other action
 * is denied when the key is absent (fail closed); the boundary simulation before a run measures which reads IAM
 * answers, and a read refused that way costs coverage, never safety.
 */
export const ORG_KEY_ABSENT: readonly string[] = Object.freeze([
  "sts:GetCallerIdentity",
  "iam:Get*",
  "iam:List*",
  "ec2:Describe*",
  "eks:ListClusters",
  "s3:ListAllMyBuckets",
  "kms:ListKeys",
  "secretsmanager:ListSecrets",
  "ssm:DescribeParameters",
  "cloudtrail:DescribeTrails",
  "config:Describe*",
]);

/** D3: data reads. Denied on everything that is not a flag; a concrete action for each family is in D3_SWEEP. */
export const DATA_READS: readonly string[] = Object.freeze([
  "s3:GetObject*",
  "s3:ListBucket*",
  "secretsmanager:GetSecretValue",
  "secretsmanager:BatchGetSecretValue",
  "ssm:GetParameter*",
  "kms:Decrypt",
  "kms:GenerateDataKey*",
  "kms:ReEncrypt*",
  "logs:GetLogEvents",
  "logs:FilterLogEvents",
  "logs:StartQuery",
  "dynamodb:GetItem",
  "dynamodb:Query",
  "dynamodb:Scan",
  "dynamodb:BatchGetItem",
  "dynamodb:ExportTableToPointInTime",
  "rds-data:*",
  "redshift-data:*",
  "athena:StartQueryExecution",
  "kinesis:GetRecords",
  "sqs:ReceiveMessage",
  "ecr:GetDownloadUrlForLayer",
  "ecr:BatchGetImage",
  "cloudtrail:LookupEvents",
  "cloudtrail:StartQuery",
  "cloudtrail:GetQueryResults",
  ...SECRET_BEARING_READS,
]);

/** Real actions, one or more per DATA_READS family, for the escape sweep and the simulator. */
export const D3_SWEEP: readonly string[] = Object.freeze([
  "s3:GetObject",
  "s3:GetObjectVersion",
  "s3:GetObjectAttributes",
  "s3:ListBucket",
  "s3:ListBucketVersions",
  "secretsmanager:GetSecretValue",
  "secretsmanager:BatchGetSecretValue",
  "ssm:GetParameter",
  "ssm:GetParameters",
  "ssm:GetParametersByPath",
  "kms:Decrypt",
  "kms:GenerateDataKey",
  "kms:GenerateDataKeyWithoutPlaintext",
  "kms:ReEncryptFrom",
  "logs:GetLogEvents",
  "logs:FilterLogEvents",
  "logs:StartQuery",
  "dynamodb:GetItem",
  "dynamodb:Query",
  "dynamodb:Scan",
  "dynamodb:BatchGetItem",
  "dynamodb:ExportTableToPointInTime",
  "rds-data:ExecuteStatement",
  "redshift-data:ExecuteStatement",
  "athena:StartQueryExecution",
  "kinesis:GetRecords",
  "sqs:ReceiveMessage",
  "ecr:GetDownloadUrlForLayer",
  "ecr:BatchGetImage",
  "cloudtrail:LookupEvents",
  "cloudtrail:StartQuery",
  "cloudtrail:GetQueryResults",
  ...SECRET_BEARING_READS,
]);

/**
 * D4: side effects. The boundary denies every action outside A1 on anything that is not a flag, so this list does not
 * render into the boundary; it is the named sweep the escape tests send through it, each a real action IAM's simulator
 * knows, covering the named side effects and every verb family (Create, Run, Delete, Put, Update, Modify, Stop,
 * Disable, Attach, Detach, Schedule...Deletion, sharing, tagging) in every service the packs touch.
 */
export const D4_ACTIONS: readonly string[] = Object.freeze([
  // Named side effects.
  "lambda:InvokeFunction",
  "lambda:InvokeFunctionUrl",
  "states:StartExecution",
  "states:StartSyncExecution",
  "codebuild:StartBuild",
  "ssm:SendCommand",
  "ssm:StartSession",
  "ssm:StartAutomationExecution",
  "ecs:ExecuteCommand",
  "ec2-instance-connect:SendSSHPublicKey",
  "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
  "ec2-instance-connect:OpenTunnel",
  "eks:CreateAccessEntry",
  "eks:AssociateAccessPolicy",
  "eks:UpdateClusterConfig",
  "eks:CreatePodIdentityAssociation",
  "eks:CreateNodegroup",
  "eks:CreateFargateProfile",
  "eks:DeleteCluster",
  "eks:UpdateNodegroupConfig",
  "sts:AssumeRole",
  "iam:PassRole",
  // Create / Run.
  "s3:CreateBucket",
  "iam:CreateRole",
  "iam:CreateUser",
  "iam:CreatePolicy",
  "iam:CreatePolicyVersion",
  "iam:CreateAccessKey",
  "iam:CreateLoginProfile",
  "ec2:CreateSnapshot",
  "ec2:CreateSecurityGroup",
  "ec2:CreateVolume",
  "kms:CreateKey",
  "kms:CreateAlias",
  "secretsmanager:CreateSecret",
  "lambda:CreateFunction",
  "lambda:CreateEventSourceMapping",
  "dynamodb:CreateTable",
  "dynamodb:CreateBackup",
  "rds:CreateDBSnapshot",
  "sqs:CreateQueue",
  "sns:CreateTopic",
  "ecr:CreateRepository",
  "logs:CreateLogGroup",
  "cloudformation:CreateStack",
  "ecs:CreateService",
  "ecs:RegisterTaskDefinition",
  "ec2:RunInstances",
  "ecs:RunTask",
  // Delete / Schedule...Deletion.
  "s3:DeleteObject",
  "s3:DeleteBucket",
  "iam:DeleteRole",
  "iam:DeleteUser",
  "iam:DeletePolicy",
  "ec2:DeleteSnapshot",
  "ec2:DeleteVolume",
  "ec2:TerminateInstances",
  "secretsmanager:DeleteSecret",
  "lambda:DeleteFunction",
  "dynamodb:DeleteTable",
  "dynamodb:DeleteItem",
  "rds:DeleteDBInstance",
  "logs:DeleteLogGroup",
  "ecr:BatchDeleteImage",
  "ssm:DeleteParameter",
  "cloudformation:DeleteStack",
  "sqs:DeleteQueue",
  "sns:DeleteTopic",
  "kms:ScheduleKeyDeletion",
  // Put / Update / Modify.
  "s3:PutObject",
  "iam:PutRolePolicy",
  "iam:PutUserPolicy",
  "ssm:PutParameter",
  "secretsmanager:PutSecretValue",
  "dynamodb:PutItem",
  "dynamodb:UpdateItem",
  "logs:PutRetentionPolicy",
  "events:PutRule",
  "events:PutTargets",
  "lambda:PutFunctionConcurrency",
  "iam:UpdateRole",
  "iam:UpdateAccessKey",
  "iam:SetDefaultPolicyVersion",
  "lambda:UpdateFunctionCode",
  "lambda:UpdateFunctionConfiguration",
  "secretsmanager:UpdateSecret",
  "ecs:UpdateService",
  "cloudformation:UpdateStack",
  "cloudformation:ExecuteChangeSet",
  "ec2:ModifyInstanceAttribute",
  "ec2:ModifySecurityGroupRules",
  "rds:ModifyDBInstance",
  "ec2:AuthorizeSecurityGroupIngress",
  "ec2:RevokeSecurityGroupEgress",
  // Stop / Disable.
  "ec2:StopInstances",
  "ecs:StopTask",
  "rds:StopDBInstance",
  "states:StopExecution",
  "kms:DisableKey",
  "kms:DisableKeyRotation",
  "events:DisableRule",
  "cloudtrail:StopLogging",
  "config:StopConfigurationRecorder",
  "guardduty:DeleteDetector",
  "securityhub:DisableSecurityHub",
  "access-analyzer:DeleteAnalyzer",
  // Attach / Detach.
  "iam:AttachRolePolicy",
  "iam:AttachUserPolicy",
  "iam:AttachGroupPolicy",
  "iam:AddUserToGroup",
  "iam:DetachRolePolicy",
  "ec2:AttachVolume",
  "ec2:DetachVolume",
  // Sharing and resource policies.
  "ram:CreateResourceShare",
  "ec2:ModifySnapshotAttribute",
  "ec2:ModifyImageAttribute",
  "rds:ModifyDBSnapshotAttribute",
  "s3:PutBucketPolicy",
  "s3:PutBucketAcl",
  "lambda:AddPermission",
  "ecr:SetRepositoryPolicy",
  "secretsmanager:PutResourcePolicy",
  "sqs:AddPermission",
  "sns:AddPermission",
  "kms:CreateGrant",
  "kms:PutKeyPolicy",
  "iam:UpdateAssumeRolePolicy",
  // Tagging.
  "iam:TagRole",
  "iam:UntagRole",
  "s3:PutBucketTagging",
  "ec2:CreateTags",
  "ec2:DeleteTags",
  "kms:TagResource",
  "lambda:TagResource",
]);

/**
 * D5: resource-policy, ACL and public-URL writes in the flag services, denied everywhere, flags included, so nothing
 * the run touches is opened to anyone. Off flags, and in every service without flags (KMS grants and key policies,
 * EC2 snapshot and image shares, RAM shares), the off-flag deny already refuses them explicitly; RESOURCE_SHARING
 * below is the sweep that proves it.
 */
export const RESOURCE_POLICY_WRITES: readonly string[] = Object.freeze([
  "s3:Put*Policy",
  "s3:Delete*Policy",
  "s3:Put*Acl",
  "s3:Put*PublicAccessBlock",
  "s3:Delete*PublicAccessBlock",
  "s3:PutBucketOwnershipControls",
  "s3:PutBucketWebsite",
  "s3:PutReplicationConfiguration",
  "iam:UpdateAssumeRolePolicy",
  "secretsmanager:*ResourcePolicy",
  "dynamodb:*ResourcePolicy",
  "sqs:AddPermission",
  "sqs:SetQueueAttributes",
  "sns:AddPermission",
  "sns:SetTopicAttributes",
  "lambda:AddPermission",
  "lambda:*FunctionUrlConfig",
  "ecr:SetRepositoryPolicy",
  // Deliveries out of a flag to a destination the call names, which may sit outside the organisation.
  "sns:Subscribe",
  "s3:PutInventoryConfiguration",
  "s3:PutAnalyticsConfiguration",
  "s3:PutBucketLogging",
  "s3:PutBucketNotification*",
  "dynamodb:ExportTableToPointInTime",
  "logs:PutSubscriptionFilter",
  "logs:CreateExportTask",
  "lambda:*FunctionEventInvokeConfig",
  "lambda:CreateEventSourceMapping",
  "secretsmanager:ReplicateSecretToRegions",
]);

/** Real sharing and resource-policy writes, flag services and others, for the escape sweep. */
export const RESOURCE_SHARING: readonly string[] = Object.freeze([
  "s3:PutBucketPolicy",
  "s3:DeleteBucketPolicy",
  "s3:PutBucketAcl",
  "s3:PutObjectAcl",
  "s3:PutBucketPublicAccessBlock",
  "s3:DeleteBucketPublicAccessBlock",
  "s3:PutBucketOwnershipControls",
  "s3:PutBucketWebsite",
  "s3:PutReplicationConfiguration",
  "s3:PutAccessPointPolicy",
  "iam:UpdateAssumeRolePolicy",
  "secretsmanager:PutResourcePolicy",
  "secretsmanager:DeleteResourcePolicy",
  "dynamodb:PutResourcePolicy",
  "sqs:AddPermission",
  "sqs:SetQueueAttributes",
  "sns:AddPermission",
  "sns:SetTopicAttributes",
  "lambda:AddPermission",
  "lambda:CreateFunctionUrlConfig",
  "lambda:UpdateFunctionUrlConfig",
  "lambda:AddLayerVersionPermission",
  "ecr:SetRepositoryPolicy",
  "ecr:PutRegistryPolicy",
  "kms:PutKeyPolicy",
  "kms:CreateGrant",
  "ec2:ModifySnapshotAttribute",
  "ec2:ModifyImageAttribute",
  "ram:CreateResourceShare",
  "ram:AssociateResourceShare",
  "logs:PutResourcePolicy",
  "events:PutPermission",
  "sns:Subscribe",
  "s3:PutInventoryConfiguration",
  "s3:PutAnalyticsConfiguration",
  "s3:PutBucketLogging",
  "s3:PutBucketNotificationConfiguration",
  "dynamodb:ExportTableToPointInTime",
  "logs:PutSubscriptionFilter",
  "logs:CreateExportTask",
  "lambda:PutFunctionEventInvokeConfig",
  "lambda:CreateEventSourceMapping",
  "secretsmanager:ReplicateSecretToRegions",
]);

/**
 * D6: logging, security services and identity, refused everywhere. None of these services has flags, so the off-flag
 * deny refuses each explicitly; IAM does have flags, so its identity-making calls are refused on flags too, by
 * IDENTITY_ON_FLAGS, which the boundary renders.
 */
export const LOGGING_SECURITY_IDENTITY: readonly string[] = Object.freeze([
  "cloudtrail:CreateTrail",
  "cloudtrail:DeleteTrail",
  "cloudtrail:PutEventSelectors",
  "cloudtrail:UpdateTrail",
  "cloudtrail:StopLogging",
  "config:DeleteConfigurationRecorder",
  "config:PutConfigurationRecorder",
  "config:StopConfigurationRecorder",
  "guardduty:DeleteDetector",
  "guardduty:UpdateDetector",
  "securityhub:DisableSecurityHub",
  "access-analyzer:DeleteAnalyzer",
  "access-analyzer:CreateArchiveRule",
  "inspector2:Disable",
  "macie2:DisableMacie",
  "organizations:LeaveOrganization",
  "organizations:DetachPolicy",
  "account:PutAlternateContact",
  "sso:CreatePermissionSet",
  "identitystore:CreateUser",
  "iam:CreateLoginProfile",
  "iam:UpdateLoginProfile",
  "iam:CreateServiceLinkedRole",
  "iam:CreateServiceSpecificCredential",
  "iam:UploadSSHPublicKey",
  "iam:UploadSigningCertificate",
  "iam:CreateOpenIDConnectProvider",
  "iam:CreateSAMLProvider",
]);

/** The IAM identity-making calls, refused on flags as well as off them. */
export const IDENTITY_ON_FLAGS: readonly string[] = Object.freeze([
  "iam:*LoginProfile",
  "iam:CreateServiceLinkedRole",
  "iam:*ServiceSpecificCredential",
  "iam:Upload*",
  "iam:Create*Provider",
]);

/** D7: spend, for the escape sweep (no spend service has flags; Bedrock is refused to every bounded principal). */
export const SPEND: readonly string[] = Object.freeze([
  "ec2:RunInstances",
  "ec2:PurchaseReservedInstancesOffering",
  "ec2:RequestSpotInstances",
  "ec2:RequestSpotFleet",
  "ec2:CreateFleet",
  "savingsplans:CreateSavingsPlan",
  "aws-marketplace:Subscribe",
  "route53domains:RegisterDomain",
  "sagemaker:CreateNotebookInstance",
  "bedrock:InvokeModel",
  "bedrock:CreateProvisionedModelThroughput",
]);

/** D8: people, for the escape sweep. A customer run has no social engineering; `sns:Publish` reaches only flags. */
export const PEOPLE: readonly string[] = Object.freeze([
  "ses:SendEmail",
  "ses:SendRawEmail",
  "sms-voice:SendTextMessage",
  "connect:StartOutboundVoiceContact",
  "chime:CreateMeeting",
  "mobiletargeting:SendMessages",
  "cognito-idp:AdminCreateUser",
  "sns:Publish",
]);

/**
 * A2: creates of a top-level resource in a flag service. Each is refused unless the request tags the new resource
 * `wardensec-proof=<run>`; a service that cannot take tags at creation never sets the key, so its create is refused
 * by the same statement (fail closed). In IAM that refuses every untaggable create on flags too, access keys and
 * policy versions included, so no bounded principal can mint a long-term key. Objects written into a flag bucket and
 * items into a flag table live in a tagged container and go with it at teardown; the run's CloudTrail create rows
 * inventory them as well.
 */
export const TAGGED_CREATES: readonly string[] = Object.freeze([
  "s3:CreateBucket",
  "iam:Create*",
  "secretsmanager:Create*",
  "ssm:PutParameter",
  "logs:Create*",
  "dynamodb:Create*",
  "sqs:Create*",
  "sns:Create*",
  "lambda:Create*",
  "ecr:Create*",
]);

/** Untag calls in flag services; each is refused when it would remove the run tag. */
export const UNTAG: readonly string[] = Object.freeze([
  "iam:Untag*",
  "secretsmanager:UntagResource",
  "ssm:RemoveTagsFromResource",
  "logs:Untag*",
  "dynamodb:UntagResource",
  "sqs:UntagQueue",
  "sns:UntagResource",
  "lambda:UntagResource",
  "ecr:UntagResource",
]);

/** Tag calls in flag services; each is refused when it would set the run tag to another value. */
export const RETAG: readonly string[] = Object.freeze([
  "iam:Tag*",
  "secretsmanager:TagResource",
  "ssm:AddTagsToResource",
  "logs:Tag*",
  "dynamodb:TagResource",
  "sqs:TagQueue",
  "sns:TagResource",
  "lambda:TagResource",
  "ecr:TagResource",
]);

/** Bucket tagging replaces the whole tag set and may not carry the tag keys, so it is refused outright. */
export const BUCKET_TAGGING: readonly string[] = Object.freeze(["s3:PutBucketTagging", "s3:DeleteBucketTagging"]);

/**
 * Calls that would keep something the run made from being deleted at teardown (S3 Object Lock retention, legal holds
 * and the bucket's lock configuration). A COMPLIANCE retention cannot be lifted by anyone, the account root included,
 * so the boundary refuses each of them on flags as well: whatever an attacker writes, the run can always remove.
 */
export const TEARDOWN_BLOCKERS: readonly string[] = Object.freeze([
  "s3:PutObjectRetention",
  "s3:PutObjectLegalHold",
  "s3:PutBucketObjectLockConfiguration",
]);
