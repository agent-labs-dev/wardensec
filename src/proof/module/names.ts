import { PROOF_FILES } from "../../release/files.js";
import { ATTESTOR_ROLE } from "../anchor-names.js";
import { OPERATOR_GROUP, POD_EXEC_ROLE } from "../cluster/names.js";
import { ESTATE_SALT_KEY } from "../estate-salt.js";
import { BOUNDARY_NAME, boundaryArn, checkAccount, checkRegion, checkRun, PROOF_PATH, RUN_TAG } from "../names.js";
import { RUN_SESSION_ROLE, RUNNER_ROLE } from "../runner/session.js";

// The stable names of the install-level Proof module stack (template.ts): what the runner client, the console and the
// release read to find the module's table, bucket, function and roles. Every principal sits under the proof path and
// carries the run tag key with MODULE_TAG_VALUE, a value no run id can take (a run id has no hyphen), so the lister's
// sweep for a run's tag never meets the module.

export {
  ATTESTOR_ROLE,
  BOUNDARY_NAME,
  ESTATE_SALT_KEY,
  OPERATOR_GROUP,
  POD_EXEC_ROLE,
  PROOF_PATH,
  RUN_SESSION_ROLE,
  RUN_TAG,
  RUNNER_ROLE,
};

/** AWS's cap on a managed policy's characters, whitespace excluded: R1b's identity policy is one. */
export const MAX_IDENTITY_POLICY = 6144;
export const MODULE_STACK = "wardensec-proof-module";
/** R1b's second managed policy (run-session-reach.ts): the first is named for the role, RUN_SESSION_ROLE. */
export const RUN_SESSION_REACH_POLICY = "Proof-RunSessionReach";
export const MODULE_TAG_VALUE = "proof-module";
export const RUNNER_FUNCTION = "wardensec-proof-runner";
export const STATE_TABLE = "wardensec-proof-runs";
/** The variable that names the run-state table to the runner and to Proof-Stop (runner/lambda.ts, stop-fn.ts). */
export const STATE_TABLE_ENV = "PROOF_STATE_TABLE";
/** Under /wardensec/, which no bounded principal reaches (names.ts WARDEN_AND_RUN_ARNS). */
export const RUNNER_LOG_GROUP = "/wardensec/proof/runner";
/** R2, the executor containers' task role, and R9, the proof Fargate profile's pod execution role. */
export const EXECUTOR_ROLE = "Proof-Executor";
/** The executor task definition's execution role: pulls the executor image and writes its log, nothing else. */
export const EXECUTOR_PULL_ROLE = "Proof-ExecutorPull";
/** R6 and its function, the window one-shot's Scheduler role, and the install-level sentinel rule (stop.ts). */
export const STOP_ROLE = "Proof-Stop";
export const STOP_SCHEDULE_ROLE = "Proof-StopSchedule";
export const STOP_FUNCTION = "wardensec-proof-stop";
export const STOP_LOG_GROUP = "/wardensec/proof/stop";
export const SENTINEL_RULE = "wardensec-proof-sentinel";
/** What every executor task of a run is started by (ecs:RunTask startedBy), so the stop finds the run's tasks. */
export const executorStartedBy = (run: string): string => `wdr-${checkRun(run)}`;
export const EXECUTOR_TASK_FAMILY = "wardensec-proof-executor";
/** The executors' log group (ECS tasks and the proof Fargate pods), under /wardensec/ like the runner's. */
export const EXECUTOR_LOG_GROUP = "/wardensec/proof/executor";
export const PROOF_ECS_CLUSTER = "wardensec-proof";
/** R8, the referee's read path, assumed by R1b alone. */
export const REFEREE_ROLE = "Proof-Referee";
/** R7's function: the one that signs with the estate Proof key and runs the anchor query. */
export const ATTESTOR_FUNCTION = "wardensec-proof-attestor";
/** The attestor function's zip at releases/<Release>/ in the release bucket (the release carries it with PROOF_FILES). */
export const ATTESTOR_ZIP = PROOF_FILES.attestor;
/** Under /wardensec/, like the runner's. */
export const ATTESTOR_LOG_GROUP = "/wardensec/proof/attestor";
/** Where in the records bucket R7 writes signed records, and where CloudTrail Lake delivers the anchor query's results. */
export const RECORDS_PREFIX = "records/";
export const LAKE_RESULTS_PREFIX = "lake/";
/** The service each passable role may be handed to: R2 and its pull role to ECS tasks, R9 to EKS for the profile. */
export const EXECUTOR_PASSED_TO = ["ecs-tasks.amazonaws.com"] as const;
export const POD_EXEC_PASSED_TO = ["eks.amazonaws.com", "eks-fargate-pods.amazonaws.com"] as const;

/** The proof records bucket: the arena templates, the signed orders and the signed records, one per hub and Region. */
export const recordsBucket = (account: string, region: string): string =>
  `wardensec-proof-${checkAccount(account)}-${checkRegion(region)}`;

/** Any run's flag prefix, `wdp-*-`. */
const ANY_FLAG = "wdp-*-";

const role = (account: string, name: string): string =>
  `arn:aws:iam::${checkAccount(account)}:role${PROOF_PATH}${name}`;

export interface ModuleNames {
  readonly account: string;
  readonly region: string;
  readonly bucket: string;
  readonly bucketArn: string;
  /** The prefix R1 reads signed orders from. */
  readonly ordersArn: string;
  /** Where the run session uploads an arena template, and the URL pattern CloudFormation may launch from. */
  readonly arenaObjectArn: string;
  readonly arenaTemplateUrl: string;
  readonly stateTable: string;
  readonly stateTableArn: string;
  readonly functionName: string;
  readonly functionArn: string;
  readonly logGroup: string;
  readonly logGroupArn: string;
  readonly runnerRoleArn: string;
  readonly runSessionRoleArn: string;
  readonly executorRoleArn: string;
  readonly podExecRoleArn: string;
  readonly executorPullRoleArn: string;
  readonly executorLogGroup: string;
  readonly executorLogGroupArn: string;
  readonly boundaryArn: string;
  readonly executorTaskDefArn: string;
  readonly ecsClusterArn: string;
  readonly stopRoleArn: string;
  readonly stopScheduleRoleArn: string;
  readonly stopFunctionArn: string;
  readonly stopLogGroupArn: string;
  readonly sentinelRuleArn: string;
  readonly refereeRoleArn: string;
  readonly attestorRoleArn: string;
  readonly attestorFunctionArn: string;
  readonly attestorLogGroupArn: string;
  /** The objects R7 may write: signed records under records/. */
  readonly recordsObjectArn: string;
  /** The saved results of the anchor query, as CloudTrail Lake delivers them and R7 reads them back. */
  readonly lakeResultsArn: string;
  readonly lakeResultsUri: string;
  /** Every Lake event data store in the hub; the run's own are told apart by the run tag (referee.ts, attestor.ts). */
  readonly eventDataStoresArn: string;
  /** The proof cluster's tasks, which name the task definition revision and the image digest each ran. */
  readonly proofTasksArn: string;
  /**
   * Each run's two stop schedules in the default group (runner/io/arm.ts stopSchedules): the window's one-shot
   * `wardensec-proof-<run>-window` and the dead man's check `wardensec-proof-<run>-deadman`.
   */
  readonly stopSchedulesArns: readonly string[];
  /** Each run's member StackSet, `wdp-<run>-arena`, and its deployment targets (member.ts memberPack). */
  readonly arenaStackSetArns: readonly string[];
  /** Each run's proof OIDC provider, `wdp-<run>-issuer.s3.<region>.amazonaws.com`, which teardown deletes. */
  readonly proofOidcArn: string;
  /** Where the executors write their call logs and token counts: proof/<run>/calls/ (executor-main.ts executorKeys). */
  readonly callsObjectArn: string;
}

/** Every name the module stack makes in one hub account and Region. */
export function moduleNames(account: string, region: string): ModuleNames {
  const a = checkAccount(account);
  const r = checkRegion(region);
  const bucket = recordsBucket(a, r);
  return {
    account: a,
    region: r,
    bucket,
    bucketArn: `arn:aws:s3:::${bucket}`,
    ordersArn: `arn:aws:s3:::${bucket}/orders/*`,
    arenaObjectArn: `arn:aws:s3:::${bucket}/proof/*/arena-*.json`,
    arenaTemplateUrl: `https://${bucket}.s3.${r}.amazonaws.com/proof/*/arena-*.json`,
    stateTable: STATE_TABLE,
    stateTableArn: `arn:aws:dynamodb:${r}:${a}:table/${STATE_TABLE}`,
    functionName: RUNNER_FUNCTION,
    functionArn: `arn:aws:lambda:${r}:${a}:function:${RUNNER_FUNCTION}`,
    logGroup: RUNNER_LOG_GROUP,
    logGroupArn: `arn:aws:logs:${r}:${a}:log-group:${RUNNER_LOG_GROUP}`,
    runnerRoleArn: role(a, RUNNER_ROLE),
    runSessionRoleArn: role(a, RUN_SESSION_ROLE),
    executorRoleArn: role(a, EXECUTOR_ROLE),
    podExecRoleArn: role(a, POD_EXEC_ROLE),
    executorPullRoleArn: role(a, EXECUTOR_PULL_ROLE),
    executorLogGroup: EXECUTOR_LOG_GROUP,
    executorLogGroupArn: `arn:aws:logs:${r}:${a}:log-group:${EXECUTOR_LOG_GROUP}`,
    boundaryArn: boundaryArn(a),
    executorTaskDefArn: `arn:aws:ecs:${r}:${a}:task-definition/${EXECUTOR_TASK_FAMILY}:*`,
    ecsClusterArn: `arn:aws:ecs:${r}:${a}:cluster/${PROOF_ECS_CLUSTER}`,
    stopRoleArn: role(a, STOP_ROLE),
    stopScheduleRoleArn: role(a, STOP_SCHEDULE_ROLE),
    stopFunctionArn: `arn:aws:lambda:${r}:${a}:function:${STOP_FUNCTION}`,
    stopLogGroupArn: `arn:aws:logs:${r}:${a}:log-group:${STOP_LOG_GROUP}`,
    sentinelRuleArn: `arn:aws:events:${r}:${a}:rule/${SENTINEL_RULE}`,
    refereeRoleArn: role(a, REFEREE_ROLE),
    attestorRoleArn: role(a, ATTESTOR_ROLE),
    attestorFunctionArn: `arn:aws:lambda:${r}:${a}:function:${ATTESTOR_FUNCTION}`,
    attestorLogGroupArn: `arn:aws:logs:${r}:${a}:log-group:${ATTESTOR_LOG_GROUP}`,
    recordsObjectArn: `arn:aws:s3:::${bucket}/${RECORDS_PREFIX}*`,
    lakeResultsArn: `arn:aws:s3:::${bucket}/${LAKE_RESULTS_PREFIX}*`,
    lakeResultsUri: `s3://${bucket}/${LAKE_RESULTS_PREFIX}`,
    eventDataStoresArn: `arn:aws:cloudtrail:${r}:${a}:eventdatastore/*`,
    proofTasksArn: `arn:aws:ecs:${r}:${a}:task/${PROOF_ECS_CLUSTER}/*`,
    stopSchedulesArns: [
      `arn:aws:scheduler:${r}:${a}:schedule/default/${RUN_TAG}-*-window`,
      `arn:aws:scheduler:${r}:${a}:schedule/default/${RUN_TAG}-*-deadman`,
    ],
    arenaStackSetArns: [
      `arn:aws:cloudformation:${r}:${a}:stackset/${ANY_FLAG}arena:*`,
      `arn:aws:cloudformation:${r}:${a}:stackset-target/${ANY_FLAG}arena:*`,
    ],
    proofOidcArn: `arn:aws:iam::${a}:oidc-provider/${ANY_FLAG}issuer.s3.*`,
    callsObjectArn: `arn:aws:s3:::${bucket}/proof/*/calls/*`,
  };
}

// The install's own record, which the module does not make but R7 and R8 read: the state bucket (and the estate salt in
// it), the authority bucket of any generation, the trail's log group and the cluster's audit log group, and the
// release's image repositories. The module takes the install id and the two log groups as parameters; the template
// renders them from these slots, like the account and Region (template.ts).

const INSTALL = /^[a-z2-7]{8}$/;
const LOG_GROUP = /^[.\-_/#A-Za-z0-9]{1,512}$/;
const AUDIT_LOG_GROUP = /^\/aws\/eks\/[0-9A-Za-z][A-Za-z0-9_-]{0,99}\/cluster$/;

export interface EstateInput {
  readonly install: string;
  readonly trailLogGroup: string;
  readonly clusterAuditLogGroup: string;
}

export interface EstateNames extends EstateInput {
  readonly stateBucketArn: string;
  /** The estate salt object: R7 reads it, nothing else in the module does. */
  readonly saltObjectArn: string;
  /** Every generation of the authority bucket, `-g01` onwards. */
  readonly authorityBucketArn: string;
  readonly trailLogGroupArn: string;
  readonly clusterAuditLogGroupArn: string;
  /** The release's image repositories, which hold the executor image R7 reads the digest of. */
  readonly releaseRepositoriesArn: string;
}

export class EstateNameError extends Error {
  override readonly name = "EstateNameError";
}

export function estateNames(n: ModuleNames, e: EstateInput): EstateNames {
  if (!INSTALL.test(e.install)) throw new EstateNameError(`"${e.install}" is not an install id`);
  if (!LOG_GROUP.test(e.trailLogGroup)) throw new EstateNameError(`"${e.trailLogGroup}" is not a log group name`);
  if (!AUDIT_LOG_GROUP.test(e.clusterAuditLogGroup))
    throw new EstateNameError(`"${e.clusterAuditLogGroup}" is not an EKS cluster audit log group`);
  const { account: a, region: r } = n;
  const state = `arn:aws:s3:::wardensec-state-${a}-${e.install}`;
  return {
    install: e.install,
    trailLogGroup: e.trailLogGroup,
    clusterAuditLogGroup: e.clusterAuditLogGroup,
    stateBucketArn: state,
    saltObjectArn: `${state}/${ESTATE_SALT_KEY}`,
    authorityBucketArn: `arn:aws:s3:::wardensec-authority-${a}-${e.install}-g??`,
    trailLogGroupArn: `arn:aws:logs:${r}:${a}:log-group:${e.trailLogGroup}`,
    clusterAuditLogGroupArn: `arn:aws:logs:${r}:${a}:log-group:${e.clusterAuditLogGroup}`,
    releaseRepositoriesArn: `arn:aws:ecr:${r}:${a}:repository/wardensec/${e.install}/*`,
  };
}
