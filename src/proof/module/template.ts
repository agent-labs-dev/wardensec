import { createHash } from "node:crypto";
import { PROOF_FILES } from "../../release/files.js";
import { PROOF_PATH, ProofRenderError, RUN_TAG } from "../names.js";
import type { PolicyDoc } from "../policy-eval.js";
import { runnerPolicy } from "../runner/session.js";
import { attestorResources } from "./attestor.js";
import { executorPiece } from "./executor.js";
import {
  ATTESTOR_ZIP,
  type EstateInput,
  estateNames,
  MODULE_TAG_VALUE,
  type ModuleNames,
  moduleNames,
  RUN_SESSION_REACH_POLICY,
  RUN_SESSION_ROLE,
  RUNNER_FUNCTION,
  RUNNER_LOG_GROUP,
  RUNNER_ROLE,
  STATE_TABLE,
  STATE_TABLE_ENV,
} from "./names.js";
import { podExecPiece } from "./pod-exec.js";
import { refereeResources } from "./referee.js";
import { runSessionPolicy, runSessionTrust } from "./run-session.js";
import { runSessionReachPolicy } from "./run-session-reach.js";
import { stopParameters, stopResources } from "./stop.js";

// The install-level Proof module: one CloudFormation stack launched once beside the hub, before any run, from the
// signed release. It is the same bytes in every install; the hub's account and Region enter only through
// CloudFormation's own pseudo parameters. It holds the runner (R1) and its function, the run-state table, the proof
// records bucket (owner-enforced, private, encrypted, versioned, TLS only), the run session (R1b), the executor (R2,
// R9), Proof-Stop (R6), the referee (R8) and the attestor with the estate Proof key (R7). Every principal sits under
// /wardensec-proof/ and carries the run tag key with MODULE_TAG_VALUE. The table and the bucket are retained when the
// stack is deleted: they hold the record of every run.

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

/**
 * The policies are rendered with these in place of the hub's account and Region, then every string holding one becomes
 * an Fn::Sub on CloudFormation's pseudo parameters. Neither can occur in a rendered document by itself: no account
 * id is all zeros, and no Region is named `zz-slot-9`.
 */
export const ACCOUNT_SLOT = "000000000000";
export const REGION_SLOT = "zz-slot-9";
// biome-ignore lint/suspicious/noTemplateCurlyInString: CloudFormation's Fn::Sub syntax, not a JavaScript template
export const ACCOUNT_SUB = "${AWS::AccountId}";
// biome-ignore lint/suspicious/noTemplateCurlyInString: CloudFormation's Fn::Sub syntax, not a JavaScript template
export const REGION_SUB = "${AWS::Region}";

/**
 * The install's names the module reads but does not make enter as parameters, rendered from these slots the same way.
 * Each is a value no real install, trail or cluster is given here, and each still passes estateNames' own checks.
 */
export const ESTATE_SLOTS: EstateInput = {
  install: "instslot",
  trailLogGroup: "zz-trail-slot",
  clusterAuditLogGroup: "/aws/eks/zz-audit-slot/cluster",
};
/** Each install name and the parameter that carries it. */
const ESTATE_PARAMETERS: readonly (readonly [keyof EstateInput, string])[] = [
  ["install", "InstallId"],
  ["trailLogGroup", "TrailLogGroupName"],
  ["clusterAuditLogGroup", "ClusterAuditLogGroup"],
];
const SLOTS: readonly (readonly [string, string])[] = [
  [ACCOUNT_SLOT, ACCOUNT_SUB],
  [REGION_SLOT, REGION_SUB],
  ...ESTATE_PARAMETERS.map(([k, p]) => [ESTATE_SLOTS[k], `\${${p}}`] as const),
];

const tags = (): Json => [{ Key: RUN_TAG, Value: MODULE_TAG_VALUE }];

function slotted(x: Json): Json {
  if (typeof x === "string") {
    if (!SLOTS.some(([slot]) => x.includes(slot))) return x;
    if (x.includes("${")) throw new ProofRenderError(`"${x}" already holds a substitution`);
    return { "Fn::Sub": SLOTS.reduce((s, [slot, sub]) => s.replaceAll(slot, sub), x) };
  }
  if (Array.isArray(x)) return x.map(slotted);
  if (x !== null && typeof x === "object")
    return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, slotted(v)]));
  return x;
}

/**
 * The template with Fn::Sub resolved for one account and Region, and the install's names when given: what
 * CloudFormation would hand IAM. A parameter not given stays as its `${Name}`.
 */
export function resolveModule(t: Json, account: string, region: string, estate?: EstateInput): Json {
  if (Array.isArray(t)) return t.map((x) => resolveModule(x, account, region, estate));
  if (t !== null && typeof t === "object") {
    const sub = (t as { "Fn::Sub"?: unknown })["Fn::Sub"];
    if (typeof sub === "string" && Object.keys(t).length === 1) {
      let out = sub.replaceAll(ACCOUNT_SUB, account).replaceAll(REGION_SUB, region);
      if (estate !== undefined) for (const [k, p] of ESTATE_PARAMETERS) out = out.replaceAll(`\${${p}}`, estate[k]);
      return out;
    }
    return Object.fromEntries(Object.entries(t).map(([k, v]) => [k, resolveModule(v, account, region, estate)]));
  }
  return t;
}

const json = (d: PolicyDoc): Json => structuredClone(d) as unknown as Json;

/** The R1 trust: Lambda, calling from this account. */
export function runnerTrust(n: ModuleNames): PolicyDoc {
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

/** R1's one policy as the template carries it. */
export const moduleRunnerPolicy = (n: ModuleNames): PolicyDoc =>
  runnerPolicy({
    hub: n.account,
    orders: n.ordersArn,
    own: {
      stateTable: n.stateTableArn,
      logGroup: n.logGroupArn,
      stopFunction: n.stopFunctionArn,
      attestorFunction: n.attestorFunctionArn,
    },
  }) as unknown as PolicyDoc;

/**
 * The records bucket's policy: no call that is not over TLS; and CloudTrail Lake, for a query on one of this hub's event
 * data stores, may deliver the saved results under lake/ (the anchor query R7 runs), and write nowhere else.
 */
export function recordsBucketPolicy(n: ModuleNames): PolicyDoc {
  const lake = { Service: "cloudtrail.amazonaws.com" };
  const fromHubStores = {
    StringEquals: { "aws:SourceAccount": n.account },
    ArnLike: { "aws:SourceArn": n.eventDataStoresArn },
  };
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "TlsOnly",
        Effect: "Deny",
        Principal: "*",
        Action: "s3:*",
        Resource: [n.bucketArn, `${n.bucketArn}/*`],
        Condition: { Bool: { "aws:SecureTransport": "false" } },
      },
      {
        Sid: "LakeDeliversResults",
        Effect: "Allow",
        Principal: lake,
        Action: ["s3:PutObject", "s3:AbortMultipartUpload"],
        Resource: n.lakeResultsArn,
        Condition: fromHubStores,
      },
      {
        Sid: "LakeChecksBucket",
        Effect: "Allow",
        Principal: lake,
        Action: "s3:GetBucketAcl",
        Resource: n.bucketArn,
        Condition: fromHubStores,
      },
    ],
  };
}

/** The module template as an object. */
export function renderModule(): Record<string, Json> {
  const n = moduleNames(ACCOUNT_SLOT, REGION_SLOT);
  const e = estateNames(n, ESTATE_SLOTS);
  const role = (name: string, trust: PolicyDoc, rest: Record<string, Json>): Json => ({
    Type: "AWS::IAM::Role",
    Properties: {
      RoleName: name,
      Path: PROOF_PATH,
      MaxSessionDuration: 3600,
      AssumeRolePolicyDocument: json(trust),
      ...rest,
      Tags: tags(),
    },
  });
  const pieces = [executorPiece(n), podExecPiece(n)];
  const resources: Record<string, Json> = {
    ProofRecordsBucket: {
      Type: "AWS::S3::Bucket",
      DeletionPolicy: "Retain",
      UpdateReplacePolicy: "Retain",
      Properties: {
        BucketName: n.bucket,
        OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
        PublicAccessBlockConfiguration: {
          BlockPublicAcls: true,
          BlockPublicPolicy: true,
          IgnorePublicAcls: true,
          RestrictPublicBuckets: true,
        },
        BucketEncryption: {
          ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }],
        },
        VersioningConfiguration: { Status: "Enabled" },
        Tags: tags(),
      },
    },
    ProofRecordsBucketPolicy: {
      Type: "AWS::S3::BucketPolicy",
      Properties: { Bucket: { Ref: "ProofRecordsBucket" }, PolicyDocument: json(recordsBucketPolicy(n)) },
    },
    ProofStateTable: {
      Type: "AWS::DynamoDB::Table",
      DeletionPolicy: "Retain",
      UpdateReplacePolicy: "Retain",
      Properties: {
        TableName: STATE_TABLE,
        BillingMode: "PAY_PER_REQUEST",
        AttributeDefinitions: [{ AttributeName: "run", AttributeType: "S" }],
        KeySchema: [{ AttributeName: "run", KeyType: "HASH" }],
        SSESpecification: { SSEEnabled: true },
        PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
        DeletionProtectionEnabled: true,
        Tags: tags(),
      },
    },
    ProofRunnerLogGroup: {
      Type: "AWS::Logs::LogGroup",
      Properties: { LogGroupName: RUNNER_LOG_GROUP, RetentionInDays: 365, Tags: tags() },
    },
    ProofRunnerRole: role(RUNNER_ROLE, runnerTrust(n), {
      Policies: [{ PolicyName: "runner", PolicyDocument: json(moduleRunnerPolicy(n)) }],
    }),
    ProofRunnerFunction: {
      Type: "AWS::Lambda::Function",
      DependsOn: ["ProofRunnerLogGroup"],
      Properties: {
        FunctionName: RUNNER_FUNCTION,
        Description: "Proof runner: one scan of a signed run; every write it asks for goes through the run session",
        Runtime: "nodejs22.x",
        RuntimeManagementConfig: { UpdateRuntimeOn: "FunctionUpdate" },
        Architectures: ["arm64"],
        Handler: "index.handler",
        MemorySize: 512,
        Timeout: 60,
        Role: { "Fn::GetAtt": ["ProofRunnerRole", "Arn"] },
        Code: {
          S3Bucket: { Ref: "ReleaseBucket" },
          S3Key: { "Fn::Sub": `releases/\${Release}/${PROOF_FILES.runner}` },
          S3ObjectVersion: { Ref: "RunnerCodeVersion" },
        },
        Environment: { Variables: { [STATE_TABLE_ENV]: { Ref: "ProofStateTable" } } },
        LoggingConfig: { LogGroup: { Ref: "ProofRunnerLogGroup" }, LogFormat: "JSON" },
        Tags: tags(),
      },
    },
    ProofRunSessionPolicy: {
      Type: "AWS::IAM::ManagedPolicy",
      Properties: {
        ManagedPolicyName: RUN_SESSION_ROLE,
        Path: PROOF_PATH,
        Description: "Proof run session (R1b): the most any run session can do before its order's session policy",
        PolicyDocument: json(runSessionPolicy(n)),
      },
    },
    ProofRunSessionReachPolicy: {
      Type: "AWS::IAM::ManagedPolicy",
      Properties: {
        ManagedPolicyName: RUN_SESSION_REACH_POLICY,
        Path: PROOF_PATH,
        Description: "Proof run session (R1b), its reach: the window's stop, role passes, member StackSet, pod group",
        PolicyDocument: json(runSessionReachPolicy(n)),
      },
    },
    ProofRunSessionRole: role(RUN_SESSION_ROLE, runSessionTrust(n), {
      ManagedPolicyArns: [{ Ref: "ProofRunSessionPolicy" }, { Ref: "ProofRunSessionReachPolicy" }],
    }),
    ...(stopResources(n) as Record<string, Json>),
    ...refereeResources(n, e),
    ...attestorResources(n, e),
    ...Object.assign({}, ...pieces.map((p) => p.resources)),
  };
  const template: Record<string, Json> = {
    AWSTemplateFormatVersion: "2010-09-09",
    Description:
      "Warden Proof module: runner, run state, proof records, run session, executors, stop, referee and attestor",
    Parameters: {
      ReleaseBucket: {
        Type: "String",
        AllowedPattern: "^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$",
        ConstraintDescription: "an S3 bucket name",
        Description: "The bucket the release was published to.",
      },
      Release: {
        Type: "String",
        AllowedPattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$",
        ConstraintDescription: "a release name",
        Description: "The release, the prefix releases/<Release>/ in ReleaseBucket.",
      },
      RunnerCodeVersion: {
        Type: "String",
        AllowedPattern: "^[A-Za-z0-9._+/=-]{1,80}$",
        ConstraintDescription: "an S3 object version id",
        Description: `The S3 object version of releases/<Release>/${PROOF_FILES.runner}.`,
      },
      ...Object.assign({}, ...pieces.map((p) => p.parameters)),
      ...(stopParameters() as Record<string, Json>),
      AttestorCodeVersion: {
        Type: "String",
        AllowedPattern: "^[A-Za-z0-9._+/=-]{1,80}$",
        ConstraintDescription: "an S3 object version id",
        Description: `The S3 object version of releases/<Release>/${ATTESTOR_ZIP}.`,
      },
      InstallId: {
        Type: "String",
        AllowedPattern: "^[a-z2-7]{8}$",
        ConstraintDescription: "the install id, eight lower-case letters and digits 2-7",
        Description: "The install's id, as the hub stack holds it: names the state, authority and image stores.",
      },
      TrailLogGroupName: {
        Type: "String",
        AllowedPattern: "^[.\\-_/#A-Za-z0-9]{1,512}$",
        ConstraintDescription: "a CloudWatch Logs log group name",
        Description: "The log group the trail writes to, as the hub stack holds it: the referee reads it.",
      },
      ClusterAuditLogGroup: {
        Type: "String",
        AllowedPattern: "^/aws/eks/[0-9A-Za-z][A-Za-z0-9_-]{0,99}/cluster$",
        ConstraintDescription: "/aws/eks/<cluster>/cluster",
        Description: "The cluster's audit log group, as the hub stack holds it: the referee reads it.",
      },
    },
    Resources: resources,
  };
  return slotted(template) as Record<string, Json>;
}

export interface ModuleTemplate {
  readonly body: string;
  readonly sha256: string;
}

/** The module template's exact bytes and their sha256. */
export function moduleTemplate(): ModuleTemplate {
  const body = `${JSON.stringify(renderModule(), null, 1)}\n`;
  return { body, sha256: createHash("sha256").update(body).digest("hex") };
}
