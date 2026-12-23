// Install gate functions by name, separate from src/gate/handler.ts.

export const GATE_FUNCTIONS = Object.freeze({
  "wardensec-gate": "head",
  "wardensec-gate-kube": "kube",
  "wardensec-gate-retire": "retire",
  "wardensec-gate-retire-kube": "retire_kube",
} as const);
export type GateFunction = (typeof GATE_FUNCTIONS)[keyof typeof GATE_FUNCTIONS];

// Wired awslite actions per function; checked by tools/lambda-grants.test.ts.
export const GATE_FUNCTION_ACTIONS = Object.freeze({
  "wardensec-gate": Object.freeze([
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:ListBucket",
    "s3:ListBucketVersions",
    "s3:PutObject",
    "iam:ListRoleTags",
    // deploy window on role/Wardensec-Deploy (src/install/deploy-window.ts)
    "iam:TagRole",
    "iam:UntagRole",
    "iam:AttachRolePolicy",
    "iam:DetachRolePolicy",
    "iam:ListAttachedRolePolicies",
    "iam:ListRolePolicies",
    // read-only fuse verification (writes go via wardensec-applier-fuse)
    "iam:GetPolicy",
    "iam:GetPolicyVersion",
    "cloudformation:DescribeStacks",
    "cloudformation:DescribeStackEvents",
    "cloudformation:DescribeChangeSet",
    "cloudformation:GetTemplate",
    "lambda:InvokeFunction",
    "account:ListRegions",
    "cognito-idp:AdminCreateUser",
    "cognito-idp:AdminGetUser",
    "cognito-idp:AdminDeleteUser",
    "cognito-idp:ListUsers",
    "secretsmanager:GetSecretValue",
    "secretsmanager:PutSecretValue",
  ]),
  "wardensec-gate-kube": Object.freeze(["s3:GetObject"]),
  // retire functions (src/gate/retire/wiring.ts)
  "wardensec-gate-retire": Object.freeze([
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:ListBucket",
    "s3:ListBucketVersions",
    "s3:PutObject",
    "s3:GetBucketObjectLockConfiguration",
    "s3:DeleteObjectVersion",
    "iam:ListRoleTags",
    // deploy window on role/Wardensec-Deploy
    "iam:TagRole",
    "iam:UntagRole",
    "iam:AttachRolePolicy",
    "iam:DetachRolePolicy",
    "iam:ListAttachedRolePolicies",
    "iam:ListRolePolicies",
    // read-only fuse verification (writes go via wardensec-applier-fuse)
    "iam:GetPolicy",
    "iam:GetPolicyVersion",
    "cloudformation:DescribeStacks",
    "cloudformation:DescribeStackEvents",
    "cloudformation:DeleteStack",
    "cloudformation:UpdateTerminationProtection",
    "lambda:InvokeFunction",
  ]),
  "wardensec-gate-retire-kube": Object.freeze([
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:ListBucket",
    "s3:ListBucketVersions",
  ]),
} as const satisfies Record<keyof typeof GATE_FUNCTIONS, readonly string[]>);
