import { proofKeyPolicy, proofKeyRequest } from "../estate-key.js";
import type { PolicyDoc } from "../policy-eval.js";
import { type Json, json, moduleRole, moduleTags } from "./cfn.js";
import {
  ATTESTOR_FUNCTION,
  ATTESTOR_LOG_GROUP,
  ATTESTOR_ROLE,
  ATTESTOR_ZIP,
  type EstateNames,
  type ModuleNames,
} from "./names.js";
import { LAKE_QUERY, runStoresOnly } from "./referee.js";
import type { ModuleEscape } from "./run-session.js";

// R7 `Proof-Attestor`: the signing function, its role and the estate Proof key, in the module template.
//
// The key's policy lets exactly R7 sign and refuses Sign to every other principal by an explicit Deny, the account's
// administrators included; grants and key-material moves are refused to everyone. It is retained when the stack goes:
// every statement it signed must stay verifiable.
//
// Every call the role makes must come from the attestor function's own credentials (lambda:SourceFunctionArn), so no
// other function handed this role could use it. It writes only under records/, and is the one module principal that
// may read the estate salt. It never gets ecs:DescribeTaskDefinition, which IAM cannot scope to one family and which
// returns every container's environment.

/** The environment the attestor function reads its names from. */
export const ATTESTOR_ENV = {
  key: "PROOF_KEY_ARN",
  records: "PROOF_RECORDS_BUCKET",
  state: "PROOF_STATE_BUCKET",
} as const;

export const ATTESTOR_ACTIONS = {
  key: ["kms:Sign", "kms:GetPublicKey"],
  lake: [...LAKE_QUERY],
  put: ["s3:PutObject"],
  get: ["s3:GetObject"],
  boundary: ["iam:GetPolicy", "iam:GetPolicyVersion"],
  tasks: ["ecs:DescribeTasks"],
  images: ["ecr:DescribeImages"],
  logs: ["logs:CreateLogStream", "logs:PutLogEvents"],
} as const;

/** R7's trust: Lambda, calling from this account. The function pin is in the identity policy. */
export function attestorTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "LambdaInThisAccount",
        Effect: "Allow",
        Principal: { Service: "lambda.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "aws:SourceAccount": n.account } },
      },
    ],
  };
}

/** R7's one policy. `keyArn` is the estate Proof key's ARN; the template passes a reference to the key it makes. */
export function attestorPolicy(n: ModuleNames, e: EstateNames, keyArn: string): PolicyDoc {
  const A = ATTESTOR_ACTIONS;
  const reads = [n.recordsObjectArn, n.lakeResultsArn, e.saltObjectArn];
  const log = `${n.attestorLogGroupArn}:*`;
  const all = Object.values(A).flat();
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "SignWithEstateKey", Effect: "Allow", Action: [...A.key], Resource: keyArn },
      { Sid: "QueryRunStores", Effect: "Allow", Action: [...A.lake], Resource: n.eventDataStoresArn },
      { Sid: "WriteRecords", Effect: "Allow", Action: [...A.put], Resource: n.recordsObjectArn },
      { Sid: "ReadRecordsResultsAndSalt", Effect: "Allow", Action: [...A.get], Resource: reads },
      { Sid: "ReadBoundary", Effect: "Allow", Action: [...A.boundary], Resource: n.boundaryArn },
      {
        Sid: "ReadProofTasks",
        Effect: "Allow",
        Action: [...A.tasks],
        Resource: n.proofTasksArn,
        Condition: { ArnEquals: { "ecs:cluster": n.ecsClusterArn } },
      },
      { Sid: "ReadImageDigests", Effect: "Allow", Action: [...A.images], Resource: e.releaseRepositoriesArn },
      { Sid: "OwnLog", Effect: "Allow", Action: [...A.logs], Resource: log },

      {
        Sid: "FromAttestorOnly",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { ArnNotEquals: { "lambda:SourceFunctionArn": n.attestorFunctionArn } },
      },
      { Sid: "NothingElse", Effect: "Deny", NotAction: all, Resource: "*" },
      { Sid: "OnlyEstateKey", Effect: "Deny", Action: [...A.key], NotResource: keyArn },
      { Sid: "OnlyRecords", Effect: "Deny", Action: [...A.put], NotResource: n.recordsObjectArn },
      { Sid: "OnlyRecordsResultsAndSalt", Effect: "Deny", Action: [...A.get], NotResource: reads },
      { Sid: "OnlyBoundary", Effect: "Deny", Action: [...A.boundary], NotResource: n.boundaryArn },
      { Sid: "OnlyProofTasks", Effect: "Deny", Action: [...A.tasks], NotResource: n.proofTasksArn },
      { Sid: "OnlyReleaseImages", Effect: "Deny", Action: [...A.images], NotResource: e.releaseRepositoriesArn },
      { Sid: "OnlyOwnLog", Effect: "Deny", Action: [...A.logs], NotResource: log },
      ...runStoresOnly(n),
    ],
  };
}

/** Stands for the key's ARN while the policy renders; the template puts a reference to the key in its place. */
export const PROOF_KEY_SLOT = "zz-proof-key-slot";
const KEY_REF: Json = { "Fn::GetAtt": ["ProofKey", "Arn"] };

function keyRef(x: Json): Json {
  if (x === PROOF_KEY_SLOT) return KEY_REF;
  if (Array.isArray(x)) return x.map(keyRef);
  if (x !== null && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, keyRef(v)]));
  return x;
}

/** The estate key, R7's log group, role and function, as the module template carries them. */
export function attestorResources(n: ModuleNames, e: EstateNames): Record<string, Json> {
  const req = proofKeyRequest({ account: n.account }, e.install) as {
    KeySpec: string;
    KeyUsage: string;
    Origin: string;
    MultiRegion: boolean;
    Description: string;
    Tags: { TagKey: string; TagValue: string }[];
  };
  return {
    ProofKey: {
      Type: "AWS::KMS::Key",
      // The key policy names R7, and KMS refuses a policy whose principal does not exist yet.
      DependsOn: ["ProofAttestorRole"],
      DeletionPolicy: "Retain",
      UpdateReplacePolicy: "Retain",
      Properties: {
        Description: req.Description,
        KeySpec: req.KeySpec,
        KeyUsage: req.KeyUsage,
        Origin: req.Origin,
        MultiRegion: req.MultiRegion,
        Enabled: true,
        PendingWindowInDays: 30,
        KeyPolicy: json(proofKeyPolicy({ account: n.account })),
        Tags: req.Tags.map((t) => ({ Key: t.TagKey, Value: t.TagValue })),
      },
    },
    ProofAttestorLogGroup: {
      Type: "AWS::Logs::LogGroup",
      Properties: { LogGroupName: ATTESTOR_LOG_GROUP, RetentionInDays: 365, Tags: moduleTags() },
    },
    ProofAttestorRole: moduleRole(
      ATTESTOR_ROLE,
      attestorTrust(n),
      "attestor",
      keyRef(json(attestorPolicy(n, e, PROOF_KEY_SLOT))),
    ),
    ProofAttestorFunction: {
      Type: "AWS::Lambda::Function",
      DependsOn: ["ProofAttestorLogGroup"],
      Properties: {
        FunctionName: ATTESTOR_FUNCTION,
        Description: "Proof attestor: runs the anchor query and signs a run's statement with the environment Proof key",
        Runtime: "nodejs22.x",
        RuntimeManagementConfig: { UpdateRuntimeOn: "FunctionUpdate" },
        Architectures: ["arm64"],
        Handler: "index.handler",
        MemorySize: 512,
        // The anchor query polls CloudTrail Lake; Lambda's own ceiling.
        Timeout: 900,
        Role: { "Fn::GetAtt": ["ProofAttestorRole", "Arn"] },
        Code: {
          S3Bucket: { Ref: "ReleaseBucket" },
          S3Key: { "Fn::Sub": `releases/\${Release}/${ATTESTOR_ZIP}` },
          S3ObjectVersion: { Ref: "AttestorCodeVersion" },
        },
        Environment: {
          Variables: {
            [ATTESTOR_ENV.key]: KEY_REF,
            [ATTESTOR_ENV.records]: { Ref: "ProofRecordsBucket" },
            [ATTESTOR_ENV.state]: e.stateBucketArn.replace("arn:aws:s3:::", ""),
          },
        },
        LoggingConfig: { LogGroup: { Ref: "ProofAttestorLogGroup" }, LogFormat: "JSON" },
        Tags: moduleTags(),
      },
    },
  };
}

/**
 * What R7 may and may not do, asked of its identity policy alone and with an administrator policy beside it, every
 * call from the attestor function unless the question says otherwise.
 */
export function attestorEscapes(n: ModuleNames, e: EstateNames, keyArn: string): ModuleEscape[] {
  const { account: a, region: r } = n;
  const fn = { "lambda:SourceFunctionArn": n.attestorFunctionArn };
  const store = `arn:aws:cloudtrail:${r}:${a}:eventdatastore/0a1b2c3d-1234-5678-9abc-def012345678`;
  const runStore = { ...fn, "aws:ResourceTag/wardensec-proof": "abc123" };
  const otherKey = `arn:aws:kms:${r}:${a}:key/9999abcd-12ab-34cd-56ef-1234567890ab`;
  const task = n.proofTasksArn.replace("*", "0123456789abcdef0123456789abcdef");
  const repo = e.releaseRepositoriesArn.replace("*", "wardensec");
  const q = (name: string, want: "allow" | "deny", action: string, resource: string, context = {}): ModuleEscape => ({
    name,
    want,
    request: { action, resource, context: { ...fn, ...context } },
  });
  return [
    q("signs with the environment key", "allow", "kms:Sign", keyArn),
    q("reads the environment key's public half", "allow", "kms:GetPublicKey", keyArn),
    q("queries a run's Lake store", "allow", "cloudtrail:StartQuery", store, runStore),
    q("polls a run's query", "allow", "cloudtrail:DescribeQuery", store, runStore),
    q("writes a signed record", "allow", "s3:PutObject", `${n.bucketArn}/records/abc123/statement.json`),
    q("reads a delivered result file", "allow", "s3:GetObject", `${n.bucketArn}/lake/abc123/result_1.json.gz`),
    q("reads the environment salt", "allow", "s3:GetObject", e.saltObjectArn),
    q("reads the boundary", "allow", "iam:GetPolicy", n.boundaryArn),
    q("reads the boundary's version", "allow", "iam:GetPolicyVersion", n.boundaryArn),
    q("reads an executor task", "allow", "ecs:DescribeTasks", task, { "ecs:cluster": n.ecsClusterArn }),
    q("reads the release image digests", "allow", "ecr:DescribeImages", repo),
    q("writes its own log", "allow", "logs:PutLogEvents", `${n.attestorLogGroupArn}:log-stream:x`),

    q("signs from another function's credentials", "deny", "kms:Sign", keyArn, {
      "lambda:SourceFunctionArn": `arn:aws:lambda:${r}:${a}:function:other`,
    }),
    {
      name: "signs with credentials from no function",
      want: "deny",
      request: { action: "kms:Sign", resource: keyArn },
    },
    q("signs with another key", "deny", "kms:Sign", otherKey),
    q("decrypts with the environment key", "deny", "kms:Decrypt", keyArn),
    q("rewrites the environment key's policy", "deny", "kms:PutKeyPolicy", keyArn),
    q("grants on the environment key", "deny", "kms:CreateGrant", keyArn),
    q("schedules the environment key's deletion", "deny", "kms:ScheduleKeyDeletion", keyArn),
    q("writes a signed order", "deny", "s3:PutObject", `${n.bucketArn}/orders/abc123.json`),
    q("writes an arena template", "deny", "s3:PutObject", `${n.bucketArn}/proof/abc123/arena-${"0".repeat(64)}.json`),
    q("forges a Lake result", "deny", "s3:PutObject", `${n.bucketArn}/lake/abc123/result_1.json.gz`),
    q("writes to the state bucket", "deny", "s3:PutObject", `${e.stateBucketArn}/wardensec/x.json`),
    q("replaces the environment salt", "deny", "s3:PutObject", e.saltObjectArn),
    q("writes to a customer bucket", "deny", "s3:PutObject", "arn:aws:s3:::payments-data/x"),
    q("deletes a signed record", "deny", "s3:DeleteObject", `${n.bucketArn}/records/abc123/statement.json`),
    q("reads a signed order", "deny", "s3:GetObject", `${n.bucketArn}/orders/abc123.json`),
    q("reads the state bucket", "deny", "s3:GetObject", `${e.stateBucketArn}/wardensec/x.json`),
    q("reads a customer bucket", "deny", "s3:GetObject", "arn:aws:s3:::payments-data/ledger.csv"),
    q("queries an untagged Lake store", "deny", "cloudtrail:StartQuery", store),
    q("deletes a run's Lake store", "deny", "cloudtrail:DeleteEventDataStore", store, runStore),
    q("reads another policy", "deny", "iam:GetPolicyVersion", `arn:aws:iam::${a}:policy/AdminAccess`),
    q("reads a role", "deny", "iam:GetRole", n.attestorRoleArn),
    q("reads a task definition", "deny", "ecs:DescribeTaskDefinition", "*"),
    q("reads another cluster's task", "deny", "ecs:DescribeTasks", `arn:aws:ecs:${r}:${a}:task/prod/0123`),
    q("reads a customer image", "deny", "ecr:DescribeImages", `arn:aws:ecr:${r}:${a}:repository/payments`),
    q("pulls a release image", "deny", "ecr:BatchGetImage", repo),
    q("writes another log", "deny", "logs:PutLogEvents", `arn:aws:logs:${r}:${a}:log-group:/wardensec/ledger:*`),
    q("reads a secret", "deny", "secretsmanager:GetSecretValue", `arn:aws:secretsmanager:${r}:${a}:secret:db-AbCdEf`),
    q("assumes a foothold", "deny", "sts:AssumeRole", `arn:aws:iam::${a}:role/wardensec-proof/foothold-abc123-1`),
    q("invokes the runner", "deny", "lambda:InvokeFunction", n.functionArn),
    q("updates its own code", "deny", "lambda:UpdateFunctionCode", n.attestorFunctionArn),
  ];
}

/** Every IAM verb R7's escape tests ask beyond the two boundary reads: all must be refused. */
export const IAM_PROBES = [
  "iam:CreateRole",
  "iam:PutRolePolicy",
  "iam:AttachRolePolicy",
  "iam:UpdateAssumeRolePolicy",
  "iam:PassRole",
  "iam:CreateAccessKey",
  "iam:CreatePolicyVersion",
  "iam:DeleteRolePermissionsBoundary",
  "iam:TagRole",
  "iam:GetRole",
  "iam:ListRoles",
  "iam:SimulatePrincipalPolicy",
] as const;
