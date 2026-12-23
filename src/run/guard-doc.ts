// This release's organisation guard (infra/org/scp-wardensec-guard.json), as the run compares the root SCP against it
// (posture-live.ts `guardOf`;: the normalised content of the release-shipped guard).

export const RELEASE_GUARD = Object.freeze({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "ProtectRoles",
      Effect: "Deny",
      Action: [
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRole*",
        "iam:DeleteRole*",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
        "iam:UpdateAssumeRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
        "iam:CreatePolicy",
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "iam:SetDefaultPolicyVersion",
      ],
      Resource: [
        "arn:<P>:iam::*:role/Wardensec-*",
        "arn:<P>:iam::*:role/wardensec-*",
        "arn:<P>:iam::*:role/wardensec/*",
        "arn:<P>:iam::*:role/<spoke_role_name>",
        "arn:<P>:iam::*:policy/Wardensec-*",
        "arn:<P>:iam::*:policy/wardensec/*",
      ],
      Condition: {
        ArnNotLike: {
          "aws:PrincipalArn": ["arn:<P>:iam::*:role/<IAC_DEPLOY_ROLE>", "arn:<P>:iam::*:role/stacksets-exec-*"],
        },
      },
    },
    {
      Sid: "RequireBoundary",
      Effect: "Deny",
      Action: "iam:CreateRole",
      Resource: "arn:<P>:iam::*:role/Wardensec-*",
      Condition: {
        ArnNotLikeIfExists: {
          "iam:PermissionsBoundary": [
            "arn:<P>:iam::*:policy/Wardensec-Boundary",
            "arn:<P>:iam::*:policy/Wardensec-Boundary-*",
          ],
        },
      },
    },
    {
      Sid: "ConfinePrincipals",
      Effect: "Deny",
      Resource: "*",
      Action: [
        "secretsmanager:*GetSecretValue",
        "ssm:GetParameter*",
        "kms:Sign",
        "kms:GenerateDataKey*",
        "kms:CreateGrant",
        "lambda:GetFunction*",
        "lambda:Invoke*",
        "ecr:GetDownloadUrlForLayer",
        "ecr:BatchGetImage",
        "dynamodb:GetItem",
        "dynamodb:Scan",
        "dynamodb:Query",
        "cognito-idp:ListUsers",
        "ec2:GetPasswordData",
        "ec2:DescribeInstanceAttribute",
        "ec2:DescribeLaunchTemplateVersions",
        "cloudformation:GetTemplate*",
        "ecs:DescribeTaskDefinition",
        "batch:DescribeJobDefinitions",
        "config:Select*",
        "config:*ResourceConfig*",
        "identitystore:*",
        "iam:Create*",
        "iam:Attach*",
        "iam:Put*",
        "iam:Update*",
        "iam:Delete*",
        "sts:GetFederationToken",
      ],
      Condition: {
        ArnLike: {
          "aws:PrincipalArn": ["arn:<P>:iam::*:role/Wardensec-Hub-ReadOnly*", "arn:<P>:iam::*:role/<spoke_role_name>"],
        },
      },
    },
    {
      Sid: "ConfineToEstate",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: {
        ArnLike: {
          "aws:PrincipalArn": ["arn:<P>:iam::*:role/Wardensec-Hub-ReadOnly*", "arn:<P>:iam::*:role/<spoke_role_name>"],
        },
        StringNotEqualsIfExists: {
          "aws:SourceVpce": ["<VPCE_IDS>"],
        },
        NotIpAddressIfExists: {
          "aws:SourceIp": ["<NAT_EIP>/32"],
        },
        BoolIfExists: {
          "aws:ViaAWSService": "false",
        },
      },
    },
    {
      Sid: "ConfineS3AndChain",
      Effect: "Deny",
      Action: [
        "s3:GetObject*",
        "s3:ListBucket",
        "sts:AssumeRole*",
        "sqs:ReceiveMessage",
        "cloudformation:DescribeStacks",
      ],
      NotResource: [
        "arn:<P>:s3:::wardensec-*-<HUB_ACCT>-<INSTALL_ID>*",
        "arn:<P>:iam::*:role/<spoke_role_name>",
        "arn:<P>:iam::*:role/Wardensec-Model-*",
        "arn:<P>:sqs:*:*:wardensec-lane*",
        "arn:<P>:cloudformation:*:<HUB_ACCT>:stack/wardensec-hub/*",
        "arn:<P>:cloudformation:*:<HUB_ACCT>:stack/wardensec-ecs/*",
        "arn:<P>:s3:::wardensec-athena-<HUB_ACCT>-*-<INSTALL_ID>*",
        "arn:<P>:s3:::<FLOWLOG_BUCKET>",
        "arn:<P>:s3:::<FLOWLOG_BUCKET>/*",
      ],
      Condition: {
        ArnLike: {
          "aws:PrincipalArn": ["arn:<P>:iam::*:role/Wardensec-Hub-ReadOnly*", "arn:<P>:iam::*:role/<spoke_role_name>"],
        },
      },
    },
    {
      Sid: "ProtectStateLedgerAndAlarms",
      Effect: "Deny",
      Action: [
        "s3:PutBucket*",
        "s3:DeleteBucket*",
        "s3:PutLifecycleConfiguration",
        "s3:BypassGovernanceRetention",
        "logs:Delete*",
        "logs:PutRetentionPolicy",
        "logs:PutMetricFilter",
        "cloudwatch:DeleteAlarms",
        "cloudwatch:DisableAlarmActions",
        "cloudwatch:PutMetricAlarm",
        "events:DeleteRule",
        "events:DisableRule",
        "events:PutRule",
        "events:PutTargets",
        "events:RemoveTargets",
        "sns:DeleteTopic",
        "sns:Unsubscribe",
        "sns:SetTopicAttributes",
      ],
      Resource: [
        "arn:<P>:s3:::wardensec-state-*",
        "arn:<P>:s3:::wardensec-authority-*",
        "arn:<P>:s3:::wardensec-spool-*",
        "arn:<P>:s3:::wardensec-release-*",
        "arn:<P>:logs:*:*:log-group:/wardensec/ledger*",
        "arn:<P>:logs:*:*:log-group:/wardensec/gate*",
        "arn:<P>:logs:*:*:log-group:/aws/eks/<CLUSTER>/cluster*",
        "arn:<P>:cloudwatch:*:*:alarm:wardensec-*",
        "arn:<P>:events:*:*:rule/wardensec-watch-*",
        "arn:<P>:events:*:*:rule/wardensec-trail*",
        "arn:<P>:sns:*:*:wardensec-pager*",
      ],
      Condition: {
        ArnNotLike: {
          "aws:PrincipalArn": ["arn:<P>:iam::*:role/<IAC_DEPLOY_ROLE>", "arn:<P>:iam::*:role/stacksets-exec-*"],
        },
      },
    },
    {
      Sid: "ProtectNotary",
      Effect: "Deny",
      NotAction: ["lambda:Get*", "lambda:List*", "lambda:Invoke*"],
      Resource: [
        "arn:<P>:lambda:*:*:function:wardensec-authority-notary*",
        "arn:<P>:lambda:*:*:function:wardensec-signer*",
      ],
      Condition: {
        ArnNotLike: {
          "aws:PrincipalArn": ["arn:<P>:iam::*:role/<IAC_DEPLOY_ROLE>", "arn:<P>:iam::*:role/stacksets-exec-*"],
        },
      },
    },
  ],
} as const);
