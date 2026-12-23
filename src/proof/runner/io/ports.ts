import type { AttestorEvent, AttestorResult } from "../../attestor-fn.js";
import type { KubeObject } from "../../cluster/rbac.js";
import type { CreateEventDataStoreInput } from "../../lake.js";
import type { MemberPlan } from "../../member.js";
import type { AssumeSeam, Session } from "../session.js";

// The narrow ports the runner's actuators reach AWS and the clusters through. R1's own credentials reach only `sts`,
// to assume R1b; every other port is made from an R1b session by `as`, so an actuator cannot read or write anything
// except as the run session the order's session policy narrows. Each port names the calls the actuators make.

/**
 * A schedule that invokes Proof-Stop (EventBridge Scheduler CreateSchedule): the window's one-shot at the window's end,
 * and the run's dead-man check, every five minutes until shortly after the window.
 */
export interface OneShotSchedule {
  readonly Name: string;
  /** `at(yyyy-mm-ddThh:mm:ss)` in UTC for the one-shot; `rate(5 minutes)` for the dead man. */
  readonly ScheduleExpression: string;
  readonly ScheduleExpressionTimezone: "UTC";
  readonly EndDate?: string;
  readonly FlexibleTimeWindow: { readonly Mode: "OFF" };
  readonly ActionAfterCompletion: "DELETE";
  readonly State: "ENABLED";
  readonly Target: {
    readonly Arn: string;
    readonly RoleArn: string;
    readonly Input: string;
    readonly RetryPolicy: { readonly MaximumEventAgeInSeconds: number; readonly MaximumRetryAttempts: number };
  };
}

export interface ScheduleSeen {
  readonly name: string;
  readonly state: "ENABLED" | "DISABLED";
  readonly scheduleExpression: string;
  readonly scheduleExpressionTimezone: string | null;
  readonly endDate?: string | null;
  readonly target: { readonly arn: string; readonly roleArn: string; readonly input: string | null };
}

export interface SchedulePort {
  get(name: string): Promise<ScheduleSeen | null>;
  /** `exists` when Scheduler answers that a schedule by that name is already there (ConflictException). */
  create(s: OneShotSchedule): Promise<"created" | "exists">;
}

/** The hub's proof records bucket: the arena template by its sha key. */
export interface ObjectPort {
  get(bucket: string, key: string): Promise<Uint8Array | null>;
  put(bucket: string, key: string, body: string): Promise<void>;
}

/** CloudFormation CreateStack by TemplateURL: never a template body. */
export interface CreateStackInput {
  readonly StackName: string;
  readonly TemplateURL: string;
  readonly Capabilities: readonly ["CAPABILITY_NAMED_IAM"];
  readonly Tags: readonly { readonly Key: string; readonly Value: string }[];
  readonly ClientRequestToken: string;
  readonly OnFailure: "DO_NOTHING";
}

export interface StackPort {
  status(stackName: string): Promise<string | null>;
  create(input: CreateStackInput): Promise<void>;
  /** The physical id of one resource of the arena stack (or stack instance) in `account`, or null before it exists. */
  physicalId(account: string, stackName: string, logicalId: string): Promise<string | null>;
}

export interface StackInstanceSeen {
  readonly account: string;
  readonly region: string;
  readonly status: string;
  readonly detailed: string;
}

export interface StackSetPort {
  /** Whether the StackSet exists, and whether it deploys itself to new accounts; null when there is none. */
  describe(name: string, callAs: string): Promise<{ readonly autoDeployment: boolean } | null>;
  create(input: MemberPlan["createStackSet"]): Promise<void>;
  instances(name: string, callAs: string): Promise<readonly StackInstanceSeen[]>;
  createInstances(input: NonNullable<MemberPlan["createStackInstances"]>): Promise<void>;
}

export interface StoreSeen {
  readonly arn: string;
  readonly status: string;
  readonly terminationProtection: boolean;
}

export interface LakePort {
  find(account: string, region: string, name: string): Promise<StoreSeen | null>;
  create(account: string, region: string, input: CreateEventDataStoreInput): Promise<void>;
}

export type KubeAnswer = { readonly ok: true } | { readonly ok: false; readonly why: string };

/** One cluster, reached as the in-cluster proof operator (the run session's EKS access entry). */
export interface ClusterPort {
  hasAccessEntry(principalArn: string): Promise<boolean>;
  createAccessEntry(principalArn: string, groups: readonly string[]): Promise<void>;
  exists(obj: KubeObject): Promise<boolean>;
  /** Server-side apply; `dryRun` runs every admission check and stores nothing. */
  apply(obj: KubeObject, dryRun: boolean): Promise<KubeAnswer>;
}

export interface ClusterAt {
  readonly account: string;
  readonly region: string;
  readonly cluster: string;
}

export interface SessionPorts {
  readonly schedules: SchedulePort;
  readonly objects: ObjectPort;
  readonly stacks: StackPort;
  readonly stackSets: StackSetPort;
  readonly lake: LakePort;
  cluster(at: ClusterAt): ClusterPort;
}

export interface RunnerPorts {
  /** R1's own credentials: they assume R1b and nothing else (runner/session.ts). */
  readonly sts: AssumeSeam;
  /** The ports, signed with an R1b session. */
  as(session: Session): SessionPorts;
}

// ---- the swarm and the meter (swarm.ts, meter.ts) ----
//
// reach.ts maps every call to the role it is made as, and the release gate checks each against that role's rendered
// policies.

/** What R7 answered: its result, or its refusal (the function ran and threw; the message only). */
export type AttestorAnswer =
  | { readonly ok: true; readonly result: AttestorResult }
  | { readonly ok: false; readonly why: string };

/** R7's function, invoked synchronously. A transport failure throws; only an answer from R7 itself is a refusal. */
export interface AttestorPort {
  invoke(e: AttestorEvent): Promise<AttestorAnswer>;
}

/** The hub's proof records bucket, read-only. */
export interface RecordsReader {
  get(key: string): Promise<Uint8Array | null>;
  list(prefix: string): Promise<readonly string[]>;
}

/**
 * The hub's proof records bucket, written whole: the run's inventory and analysis documents (records-docs.ts), which
 * the run record reads. One key, one body; a later put of a key replaces the earlier one.
 */
export interface RecordsWriter {
  put(key: string, body: string): Promise<void>;
}

export interface TaskSeen {
  readonly taskArn: string;
  /** The group RunTask set: the executor's foothold, `wdp-<run>-<n>`. */
  readonly group: string;
  readonly lastStatus: string;
}

/** ECS RunTask for one executor: the module's task definition, in the proof cluster, never a command override. */
export interface RunTaskInput {
  readonly cluster: string;
  readonly taskDefinition: string;
  readonly launchType: "FARGATE";
  readonly count: 1;
  readonly group: string;
  readonly startedBy: string;
  readonly clientToken: string;
  readonly enableExecuteCommand: false;
  readonly networkConfiguration: {
    readonly awsvpcConfiguration: {
      readonly subnets: readonly string[];
      readonly securityGroups: readonly string[];
      readonly assignPublicIp: "DISABLED";
    };
  };
  readonly overrides: {
    readonly containerOverrides: readonly [
      {
        readonly name: string;
        readonly environment: readonly [{ readonly name: string; readonly value: string }];
      },
    ];
  };
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

export interface EcsPort {
  /** The tasks the run started in the proof cluster (ListTasks by startedBy, every desired status), as ECS lists them. */
  tasks(cluster: string, startedBy: string): Promise<readonly TaskSeen[]>;
  /** One task, or ECS's failure reason when it placed none. */
  runTask(input: RunTaskInput): Promise<{ readonly taskArn: string } | { readonly failure: string }>;
}

/** One cluster's pods in the proof namespace, as the in-cluster proof operator. */
export interface PodPort {
  /** The pod's status.phase (Pending, Running, Succeeded, Failed, Unknown), or null when there is no such pod. */
  phase(namespace: string, name: string): Promise<string | null>;
  /** Server-side apply; `dryRun` runs every admission check and stores nothing. */
  apply(obj: KubeObject, dryRun: boolean): Promise<KubeAnswer>;
}

export interface SwarmPorts {
  readonly attestor: AttestorPort;
  readonly records: RecordsReader;
  readonly ecs: EcsPort;
  pods(at: ClusterAt): PodPort;
}

export interface CheckpointDigests {
  readonly findings_sha256: string;
  readonly plan_sha256: string;
  readonly ledger_sha256: string;
}

export interface MeterPorts {
  /** Every ARN the Resource Groups Tagging API lists under the run tag in one account and Region (every page). */
  tagged(account: string, region: string): Promise<readonly string[]>;
  /** The run's CloudTrail records so far, raw: the Lake stores' canonical query, or the trail in the fallback. */
  rows(): Promise<readonly unknown[]>;
  readonly records: RecordsReader;
  /** Where the run's union inventory is left for the run record (proof/<run>/inventory.json). */
  readonly out: RecordsWriter;
}

export interface CheckpointPorts {
  readonly attestor: AttestorPort;
  readonly records: RecordsReader;
  digests(): Promise<CheckpointDigests>;
}
