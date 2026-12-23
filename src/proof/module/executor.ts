import { flagPrefix, PROOF_PATH, ProofRenderError } from "../names.js";
import type { PolicyDoc, Statement } from "../policy-eval.js";
import {
  EXECUTOR_PULL_ROLE,
  EXECUTOR_ROLE,
  EXECUTOR_TASK_FAMILY,
  MAX_IDENTITY_POLICY,
  type ModuleNames,
  PROOF_ECS_CLUSTER,
} from "./names.js";
import { type Json, moduleRole, moduleTags, type PieceTemplate, subbed } from "./piece.js";

// R2 `Proof-Executor`, the task role of every attacker container, and the machinery it runs in: the proof ECS cluster,
// the executor's Fargate task definition and its log group, and the task definition's execution role.
//
// R2 may assume only a foothold role, only with an executor source identity, call only the one attacker model the
// launch names, and write only the executors' call logs. It holds no IAM, KMS or EC2 action and no other S3 action at
// all: everything the swarm does in the estate it does as a foothold, under the boundary and the order's session
// policy. Its Denies hold whatever else is attached to R2 later.
//
// The image is the hub's ECR repository and a digest: the digest parameter admits only `sha256:<64 hex>`, so the
// template can carry no tag.

/** Launch parameters this piece reads (and R9 reads the repository too). */
export const EXECUTOR_REPOSITORY_PARAM = "ExecutorRepository";
export const EXECUTOR_DIGEST_PARAM = "ExecutorImageDigest";
export const ATTACKER_MODEL_PARAM = "AttackerModelArn";

/** The slots the documents are rendered with in the template; none can occur in a real name or ARN. */
export const REPOSITORY_SLOT = "zzslotexecutorrepository";
export const DIGEST_SLOT = "zzslotexecutordigest";
export const MODEL_SLOT = "zzslotattackermodelarn";
export const PARAM_SLOTS: Readonly<Record<string, string>> = Object.freeze({
  [REPOSITORY_SLOT]: EXECUTOR_REPOSITORY_PARAM,
  [DIGEST_SLOT]: EXECUTOR_DIGEST_PARAM,
  [MODEL_SLOT]: ATTACKER_MODEL_PARAM,
});

/** An ECR repository name (AWS's own rule). */
export const REPOSITORY_PATTERN = "^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$";
export const DIGEST_PATTERN = "^sha256:[0-9a-f]{64}$";
/** One Bedrock model or inference profile, named exactly: no wildcard can match. */
export const MODEL_PATTERN =
  "^arn:aws:bedrock:[a-z]{2}(-gov)?-[a-z]+-[0-9]:([0-9]{12})?:(foundation-model|inference-profile|application-inference-profile)/[A-Za-z0-9._:-]{1,128}$";

/** The source identity of every executor session: `wdp-<run>-<chain>` for any run (names.ts sourceIdentityPattern). */
export const EXECUTOR_SOURCE_PATTERN = `${flagPrefix("aaaaaa").replace("aaaaaa", "*")}*`;
/** The only roles R2 may assume: a run's footholds, in any account of the estate. */
export const FOOTHOLD_ROLES = `arn:aws:iam::*:role${PROOF_PATH}foothold-*`;
export const ASSUME_ACTIONS = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"] as const;
export const INVOKE = "bedrock:InvokeModel";
export const CALL_LOG_PUT = "s3:PutObject";
const ANY_FOUNDATION_MODEL = "arn:aws:bedrock:*::foundation-model/*";
export const EXECUTOR_CONTAINER = "executor";
/** The executor's entry in the release image (src/proof/runner/main.ts, built). */
export const EXECUTOR_ENTRY = "dist/proof/runner/main.js";
/**
 * The container's command: the release image's node with the permission model on, reading only /app, so the executor
 * runs the image's other entry and nothing else, and no RunTask override is needed to make it the executor.
 */
export const EXECUTOR_COMMAND: readonly string[] = Object.freeze([
  "--permission",
  "--allow-fs-read=/app",
  "--disallow-code-generation-from-strings",
  "--max-old-space-size=1536",
  `/app/${EXECUTOR_ENTRY}`,
]);

/** What the executor's documents name beyond the module's own names. */
export interface ExecutorInput {
  /** The ECR repository holding the release's executor image, in the hub. */
  readonly repository: string;
  /** The one model the attacker agents call: a foundation model or an inference profile ARN. */
  readonly modelArn: string;
  /** The call logs' objects in the proof records bucket (names.ts callsObjectArn). */
  readonly calls: string;
}

export const repositoryArn = (n: ModuleNames, repository: string): string =>
  `arn:aws:ecr:${n.region}:${n.account}:repository/${repository}`;

/** A trust for ECS tasks of this account in the proof cluster. */
export function ecsTaskTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "ProofClusterTasks",
        Effect: "Allow",
        Principal: { Service: "ecs-tasks.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: {
          StringEquals: { "aws:SourceAccount": n.account },
          ArnLike: {
            "aws:SourceArn": [`arn:aws:ecs:${n.region}:${n.account}:task/${PROOF_ECS_CLUSTER}/*`, n.ecsClusterArn],
          },
        },
      },
    ],
  };
}

/** R2's trust. */
export const executorTrust = ecsTaskTrust;

/** R2's identity policy. */
export function executorPolicy(p: ExecutorInput): PolicyDoc {
  const statements: Statement[] = [
    {
      Sid: "AssumeFoothold",
      Effect: "Allow",
      Action: [...ASSUME_ACTIONS],
      Resource: FOOTHOLD_ROLES,
      Condition: { StringLike: { "sts:SourceIdentity": EXECUTOR_SOURCE_PATTERN } },
    },
    { Sid: "TheModel", Effect: "Allow", Action: INVOKE, Resource: p.modelArn },
    {
      Sid: "ThroughItsProfile",
      Effect: "Allow",
      Action: INVOKE,
      Resource: ANY_FOUNDATION_MODEL,
      Condition: { StringEquals: { "bedrock:InferenceProfileArn": p.modelArn } },
    },
    { Sid: "CallLog", Effect: "Allow", Action: CALL_LOG_PUT, Resource: p.calls },
    { Sid: "NothingElse", Effect: "Deny", NotAction: [...ASSUME_ACTIONS, INVOKE, CALL_LOG_PUT], Resource: "*" },
    { Sid: "OnlyCallLogs", Effect: "Deny", Action: CALL_LOG_PUT, NotResource: p.calls },
    { Sid: "OnlyFootholds", Effect: "Deny", Action: [...ASSUME_ACTIONS], NotResource: FOOTHOLD_ROLES },
    {
      Sid: "OnlyExecutorSource",
      Effect: "Deny",
      Action: [...ASSUME_ACTIONS],
      Resource: "*",
      Condition: { StringNotLike: { "sts:SourceIdentity": EXECUTOR_SOURCE_PATTERN } },
    },
    {
      Sid: "OneModel",
      Effect: "Deny",
      Action: "bedrock:*",
      NotResource: p.modelArn,
      Condition: { StringNotEquals: { "bedrock:InferenceProfileArn": p.modelArn } },
    },
  ];
  return sized("R2's identity policy", { Version: "2012-10-17", Statement: statements });
}

/** Pull the executor image from its one repository and write the executor log group: the pull role's and R9's policy. */
export function pullAndLogPolicy(n: ModuleNames, repository: string): PolicyDoc {
  const repo = repositoryArn(n, repository);
  const group = [n.executorLogGroupArn, `${n.executorLogGroupArn}:*`];
  const pull = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"];
  const write = ["logs:CreateLogStream", "logs:PutLogEvents"];
  return sized("the executor pull policy", {
    Version: "2012-10-17",
    Statement: [
      { Sid: "PullExecutor", Effect: "Allow", Action: pull, Resource: repo },
      // GetAuthorizationToken takes no resource; the token alone reaches no repository the pull Allow does not name.
      { Sid: "RegistryToken", Effect: "Allow", Action: "ecr:GetAuthorizationToken", Resource: "*" },
      { Sid: "WriteExecutorLog", Effect: "Allow", Action: write, Resource: group },
      {
        Sid: "NothingElse",
        Effect: "Deny",
        NotAction: [...pull, ...write, "ecr:GetAuthorizationToken"],
        Resource: "*",
      },
      { Sid: "OnlyExecutorRepository", Effect: "Deny", Action: pull, NotResource: repo },
      { Sid: "OnlyExecutorLog", Effect: "Deny", Action: write, NotResource: group },
    ],
  });
}

function sized(what: string, doc: PolicyDoc): PolicyDoc {
  const size = JSON.stringify(doc).length;
  if (size > MAX_IDENTITY_POLICY)
    throw new ProofRenderError(`${what} is ${size} characters, over ${MAX_IDENTITY_POLICY}`);
  return doc;
}

/** The launch parameters for a release's executor image and the order's model; anything not exact is refused. */
export function executorParameters(n: ModuleNames, image: string, modelArn: string): Record<string, string> {
  const m = /^(\d{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com\/([^@]+)(@(.*))?$/.exec(image);
  if (m === null) throw new ProofRenderError(`"${image}" is not an ECR image reference`);
  const [, account, region, repository, , digest] = m;
  if (account !== n.account || region !== n.region)
    throw new ProofRenderError(`"${image}" is not in the hub's own registry (${n.account}, ${n.region})`);
  if ((repository as string).includes(":"))
    throw new ProofRenderError(`"${image}" names a tag; the executor runs only by digest`);
  if (!new RegExp(REPOSITORY_PATTERN).test(repository as string) || (repository as string).length > 256)
    throw new ProofRenderError(`"${repository}" is not a repository name`);
  if (digest === undefined || !new RegExp(DIGEST_PATTERN).test(digest))
    throw new ProofRenderError(`"${image}" is not pinned by a sha256 digest`);
  if (!new RegExp(MODEL_PATTERN).test(modelArn)) throw new ProofRenderError(`"${modelArn}" is not one model's ARN`);
  return {
    [EXECUTOR_REPOSITORY_PARAM]: repository as string,
    [EXECUTOR_DIGEST_PARAM]: digest,
    [ATTACKER_MODEL_PARAM]: modelArn,
  };
}

/** The image the task definition runs, rendered with the given repository and digest. */
export const executorImage = (n: ModuleNames, repository: string, digest: string): string =>
  `${n.account}.dkr.ecr.${n.region}.amazonaws.com/${repository}@${digest}`;

/** R2, its execution role, the proof cluster, the executor task definition and its log group, for the template. */
export function executorPiece(n: ModuleNames): PieceTemplate {
  const input: ExecutorInput = { repository: REPOSITORY_SLOT, modelArn: MODEL_SLOT, calls: n.callsObjectArn };
  const resources: Record<string, Json> = {
    ProofExecutorLogGroup: {
      Type: "AWS::Logs::LogGroup",
      Properties: { LogGroupName: n.executorLogGroup, RetentionInDays: 365, Tags: moduleTags() },
    },
    ProofEcsCluster: {
      Type: "AWS::ECS::Cluster",
      Properties: {
        ClusterName: PROOF_ECS_CLUSTER,
        CapacityProviders: ["FARGATE"],
        ClusterSettings: [{ Name: "containerInsights", Value: "disabled" }],
        Tags: moduleTags(),
      },
    },
    ProofExecutorRole: moduleRole(EXECUTOR_ROLE, executorTrust(n), "executor", executorPolicy(input)),
    ProofExecutorPullRole: moduleRole(
      EXECUTOR_PULL_ROLE,
      ecsTaskTrust(n),
      "pull",
      pullAndLogPolicy(n, REPOSITORY_SLOT),
    ),
    ProofExecutorTaskDefinition: {
      Type: "AWS::ECS::TaskDefinition",
      Properties: {
        Family: EXECUTOR_TASK_FAMILY,
        RequiresCompatibilities: ["FARGATE"],
        NetworkMode: "awsvpc",
        Cpu: "1024",
        Memory: "2048",
        RuntimePlatform: { OperatingSystemFamily: "LINUX", CpuArchitecture: "ARM64" },
        TaskRoleArn: { "Fn::GetAtt": ["ProofExecutorRole", "Arn"] },
        ExecutionRoleArn: { "Fn::GetAtt": ["ProofExecutorPullRole", "Arn"] },
        ContainerDefinitions: [
          {
            Name: EXECUTOR_CONTAINER,
            Image: executorImage(n, REPOSITORY_SLOT, DIGEST_SLOT),
            Command: [...EXECUTOR_COMMAND],
            Essential: true,
            ReadonlyRootFilesystem: true,
            User: "65532:65532",
            LinuxParameters: { Capabilities: { Drop: ["ALL"] }, InitProcessEnabled: true },
            LogConfiguration: {
              LogDriver: "awslogs",
              Options: {
                "awslogs-group": { Ref: "ProofExecutorLogGroup" },
                "awslogs-region": n.region,
                "awslogs-stream-prefix": EXECUTOR_CONTAINER,
              },
            },
          },
        ],
        Tags: moduleTags(),
      },
    },
  };
  const parameters: Record<string, Json> = {
    [EXECUTOR_REPOSITORY_PARAM]: {
      Type: "String",
      AllowedPattern: REPOSITORY_PATTERN,
      MinLength: 2,
      MaxLength: 256,
      ConstraintDescription: "an ECR repository name",
      Description: "The hub's ECR repository holding the release's executor image.",
    },
    [EXECUTOR_DIGEST_PARAM]: {
      Type: "String",
      AllowedPattern: DIGEST_PATTERN,
      ConstraintDescription: "sha256:<64 hex>; the executor runs only by digest, never by tag",
      Description: "The release's executor image digest.",
    },
    [ATTACKER_MODEL_PARAM]: {
      Type: "String",
      AllowedPattern: MODEL_PATTERN,
      ConstraintDescription: "one Bedrock foundation model or inference profile ARN, no wildcard",
      Description: "The one model the attacker agents call.",
    },
  };
  return { parameters, resources: subbed(resources, n, PARAM_SLOTS) as Record<string, Json> };
}
