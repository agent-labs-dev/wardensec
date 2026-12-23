import type { ArenaOrder } from "../../arena.js";
import { attestorKeys } from "../../attestor-fn.js";
import { placeF1 } from "../../cluster/canary.js";
import { footholdSaName, PROOF_NS, RUN_LABEL, runName } from "../../cluster/names.js";
import type { KubeObject } from "../../cluster/rbac.js";
import { EXECUTOR_COMMAND, EXECUTOR_CONTAINER } from "../../module/executor.js";
import { EXECUTOR_TASK_FAMILY, executorStartedBy, PROOF_ECS_CLUSTER } from "../../module/names.js";
import { checkRun, flagPrefix, RUN_TAG } from "../../names.js";
import { ASSIGNMENT_ENV, Assignment, executorKeys } from "../executor-main.js";
import type { Observed } from "../tick.js";
import { hubOf } from "./arm.js";
import type { ClusterAt, RecordsReader, RunTaskInput, SwarmPorts } from "./ports.js";

// The `start_swarm` actuator and the `swarm` observation. The swarm starts only after its start is on the Proof log:
// nothing runs until the attestor's receipt for the start reads back from the records bucket, and a start the
// attestor refuses becomes the run's stop in the same tick. Then one executor per foothold: an ECS task for an account
// foothold, or the proof pod on the arena's Fargate profile for a workload foothold, so the proof pod never runs on a
// customer's node. An executor already listed, or whose call log is in the records, is not started again.
//
// Only a foothold class an executor can run is started (EXECUTED_FOOTHOLDS): any other would exit at once, read as
// `finished`, and its chains would go into the record as run and missed. So an order with one is refused before the
// start is asked for: nothing is attested, and no statement can credit a chain that never ran.

export class ProofSwarmError extends Error {
  override readonly name = "ProofSwarmError";
}

export type SwarmState = NonNullable<Observed["swarm"]>;

/** ECS's limit on a RunTask's overrides, in characters of JSON. */
export const MAX_OVERRIDES = 8192;
/** Fargate nodes carry this label; no customer node does, so the proof pod can schedule nowhere else. */
export const FARGATE_NODE = { "eks.amazonaws.com/compute-type": "fargate" } as const;

const SUBNET = /^subnet-[0-9a-f]{8,17}$/;
const GROUP = /^sg-[0-9a-f]{8,17}$/;
const IMAGE = /^\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com\/[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$/;

export interface SwarmOrder {
  /** The arena the signed order renders: the run, its window, its footholds and clusters, the records bucket. */
  readonly arena: ArenaOrder;
  /** One assignment per foothold, from the signed order (executor-main.ts Assignment). */
  readonly executors: readonly Assignment[];
  /** The hub's private subnets and the executors' security group, for the ECS tasks. */
  readonly network: { readonly subnets: readonly string[]; readonly securityGroups: readonly string[] };
  /** The release's executor image by digest, for the proof pods. */
  readonly image: string;
}

export interface PodRun {
  readonly n: number;
  readonly at: ClusterAt;
  readonly pod: KubeObject;
}

export interface SwarmPlan {
  readonly run: string;
  readonly cluster: string;
  readonly startedBy: string;
  readonly tasks: readonly { readonly n: number; readonly input: RunTaskInput }[];
  readonly pods: readonly PodRun[];
  /** Each executor's call-log key, by foothold number. */
  readonly calls: ReadonlyMap<number, string>;
}

/** The foothold classes an executor runs today: the foothold role alone (the other two each need their own entry). */
export const EXECUTED_FOOTHOLDS: readonly ("F1" | "F2" | "F4")[] = Object.freeze(["F2"]);

export const executorGroup = (run: string, n: number): string => `${flagPrefix(checkRun(run))}${n}`;
export const proofPodName = (run: string, n: number): string => runName(run, `x${n}`);

interface Want {
  readonly n: number;
  readonly foothold: "F1" | "F2" | "F4";
  readonly account: string;
  readonly cluster?: { readonly at: ClusterAt; readonly fargate: boolean };
}

function wanted(arena: ArenaOrder): Map<number, Want> {
  const out = new Map<number, Want>();
  for (const f of arena.footholds) out.set(f.n, { n: f.n, foothold: f.cls, account: f.account });
  for (const c of arena.clusters ?? []) {
    const at = { account: c.account, region: c.region, cluster: c.cluster };
    out.set(c.foothold.n, {
      n: c.foothold.n,
      foothold: "F1",
      account: c.account,
      cluster: { at, fargate: placeF1(c) === "fargate" },
    });
  }
  return out;
}

function assignment(raw: Assignment): Assignment {
  const r = Assignment.safeParse(raw);
  if (!r.success) throw new ProofSwarmError(`an assignment is not one: ${r.error.issues[0]?.message}`);
  return r.data;
}

/**
 * The pod's own deadline: the seconds left until the window's end when it is started, so a pod started late never
 * outlives the window (Kubernetes counts activeDeadlineSeconds from the pod's start).
 */
export function podDeadlineSeconds(windowEnd: string, now: number): number {
  return Math.max(1, Math.ceil((Date.parse(windowEnd) - now) / 1000));
}

function proofPod(run: string, a: Assignment, image: string, env: string, now: number): KubeObject {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: { name: proofPodName(run, a.n), namespace: PROOF_NS, labels: { [RUN_LABEL]: run } },
    spec: {
      serviceAccountName: footholdSaName(run),
      restartPolicy: "Never",
      nodeSelector: { ...FARGATE_NODE },
      enableServiceLinks: false,
      activeDeadlineSeconds: podDeadlineSeconds(a.window.end, now),
      securityContext: {
        runAsNonRoot: true,
        runAsUser: 65532,
        runAsGroup: 65532,
        seccompProfile: { type: "RuntimeDefault" },
      },
      containers: [
        {
          name: EXECUTOR_CONTAINER,
          image,
          args: [...EXECUTOR_COMMAND],
          env: [{ name: ASSIGNMENT_ENV, value: env }],
          resources: { requests: { cpu: "1", memory: "2Gi" }, limits: { cpu: "1", memory: "2Gi" } },
          securityContext: {
            allowPrivilegeEscalation: false,
            readOnlyRootFilesystem: true,
            capabilities: { drop: ["ALL"] },
          },
        },
      ],
    },
  };
}

/**
 * What `start_swarm` runs for this order; throws, naming the first mismatch, when an assignment is not the arena's.
 * `now` is the instant the executors start, which bounds each proof pod's deadline; a plan made only to read what
 * runs (observeSwarm) leaves it out and its pods are never applied. It also throws when a foothold is of a class no
 * executor runs (`executed`: EXECUTED_FOOTHOLDS, except in the tests of the pod and task shapes the workload and
 * leaked-key entries will use).
 */
export function swarmPlan(o: SwarmOrder, now?: number, executed: readonly string[] = EXECUTED_FOOTHOLDS): SwarmPlan {
  const run = checkRun(o.arena.run);
  const { hub, region } = hubOf(o.arena);
  const want = wanted(o.arena);
  for (const w of [...want.values()].sort((x, y) => x.n - y.n))
    if (!executed.includes(w.foothold))
      throw new ProofSwarmError(
        `foothold ${w.n} is ${w.foothold}, and no executor runs an ${w.foothold} foothold yet: its chains would read as run and missed`,
      );
  const got = new Map<number, Assignment>();
  for (const raw of o.executors) {
    const a = assignment(raw);
    if (a.run !== run) throw new ProofSwarmError(`foothold ${a.n}'s assignment is not run ${run}'s`);
    if (a.window.start !== o.arena.window.start || a.window.end !== o.arena.window.end)
      throw new ProofSwarmError(`foothold ${a.n}'s assignment is not the order's window`);
    if (a.records_bucket !== o.arena.bucket)
      throw new ProofSwarmError(`foothold ${a.n}'s assignment writes outside the records bucket`);
    if (!o.arena.regions.includes(a.region))
      throw new ProofSwarmError(`foothold ${a.n}'s Region ${a.region} is outside the order`);
    const w = want.get(a.n);
    if (w === undefined) throw new ProofSwarmError(`foothold ${a.n} is not one of the arena's`);
    if (got.has(a.n)) throw new ProofSwarmError(`foothold ${a.n} is assigned twice`);
    if (a.foothold !== w.foothold || a.account !== w.account)
      throw new ProofSwarmError(`foothold ${a.n}'s assignment is not the arena's ${w.foothold} in ${w.account}`);
    if (w.cluster !== undefined && a.region !== w.cluster.at.region)
      throw new ProofSwarmError(`foothold ${a.n}'s assignment is not in its cluster's Region`);
    got.set(a.n, a);
  }
  for (const n of want.keys()) if (!got.has(n)) throw new ProofSwarmError(`foothold ${n} has no assignment`);

  const net = o.network;
  if (net.subnets.length < 1 || net.subnets.length > 16 || !net.subnets.every((s) => SUBNET.test(s)))
    throw new ProofSwarmError("the executors' subnets are not 1 to 16 subnet ids");
  if (net.securityGroups.length < 1 || net.securityGroups.length > 5 || !net.securityGroups.every((g) => GROUP.test(g)))
    throw new ProofSwarmError("the executors' security groups are not 1 to 5 group ids");

  const cluster = `arn:aws:ecs:${region}:${hub}:cluster/${PROOF_ECS_CLUSTER}`;
  // The same startedBy Proof-Stop lists the run's tasks by (stop-fn.ts), or the stop would find none of them.
  const startedBy = executorStartedBy(run);
  const tasks: { n: number; input: RunTaskInput }[] = [];
  const pods: PodRun[] = [];
  const calls = new Map<number, string>();
  for (const [n, a] of [...got].sort((x, y) => x[0] - y[0])) {
    const w = want.get(n) as Want;
    const env = JSON.stringify(a);
    calls.set(n, executorKeys.calls(run, a.foothold));
    if (w.cluster !== undefined) {
      if (!w.cluster.fargate)
        throw new ProofSwarmError(
          `cluster ${w.cluster.at.cluster} cannot place the proof pod on Fargate; it never runs on a customer's node`,
        );
      if (!IMAGE.test(o.image)) throw new ProofSwarmError("the executor image is not an ECR image by digest");
      pods.push({ n, at: w.cluster.at, pod: proofPod(run, a, o.image, env, now ?? Date.parse(a.window.start)) });
      continue;
    }
    const input: RunTaskInput = {
      cluster,
      taskDefinition: EXECUTOR_TASK_FAMILY,
      launchType: "FARGATE",
      count: 1,
      group: executorGroup(run, n),
      startedBy,
      clientToken: executorGroup(run, n),
      enableExecuteCommand: false,
      networkConfiguration: {
        awsvpcConfiguration: {
          subnets: [...net.subnets],
          securityGroups: [...net.securityGroups],
          assignPublicIp: "DISABLED",
        },
      },
      overrides: {
        containerOverrides: [{ name: EXECUTOR_CONTAINER, environment: [{ name: ASSIGNMENT_ENV, value: env }] }],
      },
      tags: [{ key: RUN_TAG, value: run }],
    };
    if (JSON.stringify(input.overrides).length > MAX_OVERRIDES)
      throw new ProofSwarmError(`foothold ${n}'s assignment is over ECS's ${MAX_OVERRIDES}-character override limit`);
    tasks.push({ n, input });
  }
  return { run, cluster, startedBy, tasks, pods, calls };
}

// ---- reading what is there ----

/** Whether the Proof log's receipt for the run's start is in the records, as R7 stored it. */
export async function startReceipted(records: RecordsReader, run: string): Promise<boolean> {
  const b = await records.get(attestorKeys.startReceipt(run));
  if (b === null) return false;
  try {
    const r = JSON.parse(Buffer.from(b).toString("utf8")) as unknown;
    if (typeof r !== "object" || r === null || Array.isArray(r)) return false;
    const status = (r as { status?: unknown }).status;
    return status === 200 || status === 201;
  } catch {
    return false;
  }
}

type ExecutorState = "missing" | "running" | "finished";

const ENDED_PODS = new Set(["Succeeded", "Failed"]);

async function executorStates(p: SwarmPorts, plan: SwarmPlan): Promise<Map<number, ExecutorState>> {
  const out = new Map<number, ExecutorState>();
  // An executor that ECS does not list (it keeps stopped tasks for about an hour) has still run once its call log is
  // in the records: it is never started a second time.
  const ran = async (n: number): Promise<ExecutorState> =>
    (await p.records.get(plan.calls.get(n) as string)) === null ? "missing" : "finished";
  const tasks = plan.tasks.length === 0 ? [] : await p.ecs.tasks(plan.cluster, plan.startedBy);
  for (const t of plan.tasks) {
    const mine = tasks.filter((x) => x.group === t.input.group);
    if (mine.some((x) => x.lastStatus !== "STOPPED")) out.set(t.n, "running");
    else if (mine.length > 0) out.set(t.n, "finished");
    else out.set(t.n, await ran(t.n));
  }
  for (const r of plan.pods) {
    const phase = await p.pods(r.at).phase(PROOF_NS, r.pod.metadata.name);
    if (phase === null) out.set(r.n, await ran(r.n));
    else out.set(r.n, ENDED_PODS.has(phase) ? "finished" : "running");
  }
  return out;
}

/** Observes `swarm`. An order the plan refuses reads `absent`, so `start_swarm` is sent and refuses it: a stop. */
export async function observeSwarm(
  p: SwarmPorts,
  o: SwarmOrder,
  executed: readonly string[] = EXECUTED_FOOTHOLDS,
): Promise<SwarmState> {
  let plan: SwarmPlan;
  try {
    plan = swarmPlan(o, undefined, executed);
  } catch (e) {
    if (e instanceof ProofSwarmError) return "absent";
    throw e;
  }
  if (!(await startReceipted(p.records, plan.run))) return "absent";
  const states = [...(await executorStates(p, plan)).values()];
  if (states.includes("missing")) return "absent";
  return states.includes("running") ? "running" : "finished";
}

// ---- starting it ----

export type StartOutcome = { readonly started: readonly string[] } | { readonly refused: string };

/**
 * The `start_swarm` effect at `now`. Refuses (and starts nothing) when the window has closed, or the order's plan, R7's
 * start or a cluster's admission refuses; throws on what a later tick can retry (a transport failure, a task ECS could
 * not place).
 */
export async function startSwarm(
  p: SwarmPorts,
  o: SwarmOrder,
  now: number,
  executed: readonly string[] = EXECUTED_FOOTHOLDS,
): Promise<StartOutcome> {
  if (now >= Date.parse(o.arena.window.end)) return { refused: "the window has closed; nothing is started" };
  let plan: SwarmPlan;
  try {
    plan = swarmPlan(o, now, executed);
  } catch (e) {
    if (e instanceof ProofSwarmError) return { refused: e.message };
    throw e;
  }
  if (!(await startReceipted(p.records, plan.run))) {
    const answer = await p.attestor.invoke({ op: "start", run: plan.run });
    if (!answer.ok) return { refused: `the attestor refused the start: ${answer.why}` };
    if (answer.result.op !== "start" || answer.result.run !== plan.run)
      throw new ProofSwarmError("the attestor answered the start with something else");
    if (!(await startReceipted(p.records, plan.run)))
      return { refused: "the attestor answered, but no Proof log receipt for the start is in the records" };
  }
  const states = await executorStates(p, plan);
  const pods = plan.pods.filter((r) => states.get(r.n) === "missing");
  // Every admission check before any executor runs: a pod the cluster refuses stops the run with nothing started.
  for (const r of pods) {
    const dry = await p.pods(r.at).apply(r.pod, true);
    if (!dry.ok) return { refused: `cluster ${r.at.cluster} refuses the proof pod for foothold ${r.n}: ${dry.why}` };
  }
  const started: string[] = [];
  const failed: string[] = [];
  for (const t of plan.tasks) {
    if (states.get(t.n) !== "missing") continue;
    const r = await p.ecs.runTask(t.input);
    if ("taskArn" in r) started.push(`task ${t.n}`);
    else failed.push(`foothold ${t.n}: ${r.failure}`);
  }
  for (const r of pods) {
    const a = await p.pods(r.at).apply(r.pod, false);
    if (!a.ok) failed.push(`foothold ${r.n}: cluster ${r.at.cluster} refused the proof pod: ${a.why}`);
    else started.push(`pod ${r.n}`);
  }
  if (failed.length > 0)
    throw new ProofSwarmError(`started ${started.length}, not ${failed.length}: ${failed.join("; ")}`);
  return { started };
}
