import { parseUnknown } from "../../json/parse.js";
import { CHART_NAMESPACE } from "../../model/config.js";
import type { ClusterAccess } from "./prerequisites.js";

// What the install owes the operator before it says "waiting for the first scan": the lane is Ready, the scanner's
// latest Job completed, and no scanner, preview or lane pod has exited non-zero. A pod that dies at boot (exit
// 65, NAMESPACE_MISMATCH) leaves no run, so a row that only waits on the run metric waits for ever.

export const SCANNER_APP = "wardensec";
export const PREVIEW_APP = "wardensec-preview";
export const LANE_APP = "wardensec-lane";
const CONTAINER = "container";

/** The long-running workloads, whose images say which release's chart the cluster runs. */
export const RELEASE_APPS: ReadonlySet<string> = new Set(["wardensec-console", "wardensec-egress", LANE_APP]);

export type WorkloadName = "scanner" | "preview" | "lane";
const APPS: Readonly<Record<string, WorkloadName>> = {
  [SCANNER_APP]: "scanner",
  [PREVIEW_APP]: "preview",
  [LANE_APP]: "lane",
};

type Raw = Record<string, unknown>;
const obj = (v: unknown): Raw => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Raw) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const str = (v: unknown): string => (typeof v === "string" ? v : "");

/** The raw objects, from KubeClient.workloadObjects, and the one log read the judgement may ask for. */
export interface WorkloadsSource {
  objects(namespace: string): Promise<{
    deployments: readonly Raw[];
    jobs: readonly Raw[];
    pods: readonly Raw[];
  }>;
  logTail(namespace: string, pod: string, container: string, previous: boolean): Promise<string | null>;
}

/** The pod's fatal log line, as the CLI wrote it (cli/dispatch.ts): the event, its code, and the exit code. */
export interface FatalLine {
  readonly msg: string;
  readonly code: string | null;
  readonly exit_code: number | null;
}

export interface PodFault {
  readonly workload: WorkloadName;
  readonly pod: string;
  /** The container's last non-zero exit code; null for a pod that never started (the reason says why). */
  readonly exitCode: number | null;
  readonly reason: string;
  /** The pod's own words for why it has not started (waiting message or scheduling condition); null when it has none. */
  readonly message: string | null;
  /** The container restarted at least once (only then does `logs --previous` work). */
  readonly restarted: boolean;
  /** False when a log was asked for and could not be read; the fault stands. */
  readonly logRead: boolean;
  readonly fatal: FatalLine | null;
}

export type ScanJob = "completed" | "running" | "failed" | "none";

/** The newest scanner pod that exited non-zero: the step its run.summary names as failed, and that step's code. */
export interface RunFailure {
  readonly pod: string;
  readonly step: string;
  readonly code: string | null;
}

export type WorkloadsRead =
  | { readonly read: false; readonly why: string }
  | {
      readonly read: true;
      /** The lane Deployment: Ready (one replica available), not Ready, or not in the namespace. */
      readonly lane: "ready" | "not_ready" | "absent";
      /** The scanner CronJob's newest Job. */
      readonly scan: ScanJob;
      /** Why the lane Deployment cannot become Ready (progress deadline exceeded); null while it is merely young. */
      readonly laneStalled: string | null;
      readonly faults: readonly PodFault[];
      /** Present only when a scanner pod failed: reads, on demand, the newest one created at or after `since`. */
      readonly lastFailure?: (since: Date) => Promise<RunFailure | null>;
      /** Live console, egress and lane containers' imageIDs ("" until started); terminating or ended pods are left out. */
      readonly images?: readonly {
        readonly app: string;
        readonly imageId: string;
        readonly imageRef?: string;
        readonly ready?: boolean;
      }[];
      /**
       * The hub GenesisCommitment hash the console's rendered snapshot (WARDEN_INSTALL_PARAMS) would seal: null when the
       * console carries none or it does not read; absent when there is no console Deployment.
       */
      readonly consoleSeal?: string | null;
    };

/** Reads the install's namespace. Throws KubeClientError when the API server cannot be asked. */
export type WorkloadsReader = (cluster: ClusterAccess) => Promise<WorkloadsRead>;

/** A pod that cannot get a container started for this long is stuck, not slow. */
export const UNSCHEDULED_MS = 10 * 60_000;
const STUCK_WAITING = new Set([
  "CrashLoopBackOff",
  "ImagePullBackOff",
  "ErrImagePull",
  "CreateContainerConfigError",
  "CreateContainerError",
  "InvalidImageName",
]);
const printableMsg = (v: unknown): string | null => {
  const t = str(v).replace(/\s+/g, " ").trim();
  return t !== "" && /^[ -~]*$/.test(t) ? t.slice(0, 200) : null;
};
const condition = (o: Raw, type: string): Raw =>
  arr(obj(o.status).conditions)
    .map(obj)
    .find((c) => c.type === type) ?? {};

const created = (o: Raw): string => str(obj(o.metadata).creationTimestamp);
const newestFirst = (a: Raw, b: Raw): number => created(b).localeCompare(created(a));

/** The last JSON line of a log that is a fatal record; null when there is none. */
export function fatalLineOf(log: string | null): FatalLine | null {
  if (log === null) return null;
  const lines = log
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.startsWith("{"));
  for (const line of lines.reverse()) {
    let rec: Raw;
    try {
      rec = obj(JSON.parse(line));
    } catch {
      continue;
    }
    if (rec.level !== "fatal") continue;
    const printable = (v: unknown, max: number): string | null =>
      typeof v === "string" && v.length <= max && /^[ -~]*$/.test(v) ? v : null;
    return {
      msg: printable(rec.msg, 80) ?? "(unprintable)",
      code: printable(rec.code, 64),
      exit_code: typeof rec.exit_code === "number" ? rec.exit_code : null,
    };
  }
  return null;
}

const jsonLines = (log: string): Raw[] =>
  log
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.startsWith("{"))
    .flatMap((l) => {
      try {
        return [obj(JSON.parse(l))];
      } catch {
        return [];
      }
    });

/** The failed step of a log's run.summary line, and the code its run.step.failed line logged; null when none. */
export function runFailureOf(log: string | null): { step: string; code: string | null } | null {
  if (log === null) return null;
  const recs = jsonLines(log);
  const step = recs
    .map((r) => obj(r.summary).failed_step)
    .find((v) => typeof v === "string" && /^[a-z_-]{1,40}$/.test(v));
  if (typeof step !== "string") return null;
  const code = recs
    .filter((r) => r.msg === "run.step.failed" && r.step === step)
    .map((r) => r.code)
    .find((c) => typeof c === "string" && /^[A-Z][A-Z0-9_]{1,63}$/.test(c));
  return { step, code: typeof code === "string" ? code : null };
}

interface Termination {
  readonly exitCode: number;
  readonly reason: string;
}

function lastTermination(status: Raw): Termination | null {
  // The previous container's death counts only while the container is not Ready: a pod that crashed once and then
  // came up is running.
  for (const state of status.ready === true ? [obj(status.state)] : [obj(status.state), obj(status.lastState)]) {
    const t = obj(state.terminated);
    if (Object.keys(t).length > 0 && num(t.exitCode) !== 0) {
      return { exitCode: num(t.exitCode), reason: str(t.reason) || "Error" };
    }
  }
  return null;
}

function containerStatus(pod: Raw): Raw {
  const all = arr(obj(pod.status).containerStatuses).map(obj);
  return all.find((c) => c.name === CONTAINER) ?? all[0] ?? {};
}

/** Judges the namespace's objects; asks for a log only for a pod that has a fault. */
export async function judgeWorkloads(
  source: WorkloadsSource,
  namespace = CHART_NAMESPACE,
  now: Date = new Date(),
): Promise<WorkloadsRead> {
  const { deployments, jobs, pods } = await source.objects(namespace);

  const lane = deployments.find((d) => obj(d.metadata).name === LANE_APP);
  const laneState: "ready" | "not_ready" | "absent" =
    lane === undefined
      ? "absent"
      : num(obj(lane.status).readyReplicas) >= 1 && num(obj(lane.status).availableReplicas) >= 1
        ? "ready"
        : "not_ready";

  const progress = lane === undefined ? {} : condition(lane, "Progressing");
  const laneStalled =
    progress.status === "False" && str(progress.reason) === "ProgressDeadlineExceeded"
      ? `ProgressDeadlineExceeded${printableMsg(progress.message) === null ? "" : `: ${printableMsg(progress.message)}`}`
      : null;

  const scanJobs = jobs
    .filter((j) =>
      arr(obj(j.metadata).ownerReferences).some((o) => obj(o).kind === "CronJob" && obj(o).name === SCANNER_APP),
    )
    .sort(newestFirst);
  const newest = scanJobs[0];
  const scan: ScanJob =
    newest === undefined
      ? "none"
      : num(obj(newest.status).succeeded) > 0
        ? "completed"
        : condition(newest, "Failed").status === "True"
          ? "failed"
          : num(obj(newest.status).active) > 0
            ? "running"
            : num(obj(newest.status).failed) > 0
              ? "failed"
              : "none";

  // The pods that speak for each workload: the lane's pods as they are now; for each CronJob, its newest pod only (an
  // old failed run that a later run replaced is history, not a dead scanner).
  const byWorkload = new Map<WorkloadName, Raw[]>();
  for (const p of pods) {
    const w = APPS[str(obj(obj(p.metadata).labels).app)];
    if (w !== undefined) byWorkload.set(w, [...(byWorkload.get(w) ?? []), p]);
  }
  const speaking: { workload: WorkloadName; pod: Raw }[] = [];
  for (const [workload, list] of byWorkload) {
    const sorted = list.sort(newestFirst);
    for (const pod of workload === "lane" ? sorted : sorted.slice(0, 1)) speaking.push({ workload, pod });
  }

  const faults: PodFault[] = [];
  const logs = new Map<string, string | null>();
  for (const { workload, pod } of speaking) {
    const name = str(obj(pod.metadata).name);
    const status = containerStatus(pod);
    const dead = lastTermination(status);
    const waitingState = obj(obj(status.state).waiting);
    const waiting = str(waitingState.reason);
    const unscheduled = condition(pod, "PodScheduled");
    const lateUnscheduled =
      unscheduled.status === "False" &&
      now.getTime() - Date.parse(str(unscheduled.lastTransitionTime)) >= UNSCHEDULED_MS;
    const stuck = STUCK_WAITING.has(waiting);
    if (dead === null && !stuck && !lateUnscheduled) continue;
    const restarted = num(status.restartCount) > 0;
    let log: string | null = null;
    let logRead = true;
    if (dead !== null) {
      try {
        log = await source.logTail(namespace, name, CONTAINER, restarted && waiting !== "");
      } catch {
        log = null;
      }
      logRead = log !== null;
      logs.set(name, log);
    }
    faults.push({
      workload,
      pod: name,
      exitCode: dead?.exitCode ?? null,
      reason: dead?.reason ?? (stuck ? waiting : str(unscheduled.reason) || "Unschedulable"),
      message: printableMsg(stuck ? waitingState.message : unscheduled.message),
      restarted,
      logRead: dead === null ? true : logRead,
      fatal: fatalLineOf(log),
    });
  }
  // Failed scanner pods, newest first, even behind a later completed tick. Read only when R13 has no finished run.
  const failed = (byWorkload.get("scanner") ?? []).filter((p) => lastTermination(containerStatus(p)) !== null);
  const lastFailure = async (since: Date): Promise<RunFailure | null> => {
    const p = failed.find((f) => Date.parse(created(f)) >= since.getTime());
    if (p === undefined) return null;
    const pod = str(obj(p.metadata).name);
    const log = logs.has(pod)
      ? (logs.get(pod) ?? null)
      : await source.logTail(namespace, pod, CONTAINER, false).catch(() => null);
    const f = runFailureOf(log);
    return f === null ? null : { pod, ...f };
  };
  const images = pods.flatMap((p) => {
    const app = str(obj(obj(p.metadata).labels).app);
    const phase = str(obj(p.status).phase);
    const gone = obj(p.metadata).deletionTimestamp !== undefined || phase === "Failed" || phase === "Succeeded";
    if (!RELEASE_APPS.has(app) || gone) return [];
    const ref = arr(obj(p.spec).containers).find((c) => obj(c).name === CONTAINER);
    const status = arr(obj(p.status).containerStatuses).find((c) => obj(c).name === CONTAINER);
    return [
      {
        app,
        imageId: str(obj(status).imageID),
        imageRef: str(obj(ref).image),
        ready: phase === "Running" && obj(status).ready === true,
      },
    ];
  });
  const console = deployments.find((d) => obj(d.metadata).name === CONSOLE_APP);
  return {
    read: true,
    lane: laneState,
    scan,
    laneStalled,
    faults,
    images,
    ...(failed.length === 0 ? {} : { lastFailure }),
    ...(console === undefined ? {} : { consoleSeal: consoleSealOf(console) }),
  };
}

const CONSOLE_APP = "wardensec-console";

/** The sealed hub GenesisCommitment's hash in a console Deployment's rendered snapshot, or null. */
export function consoleSealOf(deployment: Raw): string | null {
  const containers = arr(obj(obj(obj(deployment.spec).template).spec).containers);
  const env = containers.flatMap((c) => arr(obj(c).env)).find((e) => obj(e).name === "WARDEN_INSTALL_PARAMS");
  let params: unknown = null;
  try {
    params = parseUnknown(str(obj(env).value));
  } catch {
    return null;
  }
  const seal = arr(params).find((p) => obj(p).stack === "hub" && obj(p).name === "GenesisCommitment");
  const hash = str(obj(seal).value_sha256);
  return /^[0-9a-f]{64}$/.test(hash) ? hash : null;
}

/** The API client as a workloads source. */
export function kubeWorkloads(client: {
  workloadObjects(
    namespace: string,
  ): Promise<{ deployments: readonly Raw[]; jobs: readonly Raw[]; pods: readonly Raw[] }>;
  logTail(namespace: string, pod: string, container: string, previous: boolean): Promise<string | null>;
}): WorkloadsSource {
  return {
    objects: (ns) => client.workloadObjects(ns),
    logTail: (ns, pod, c, prev) => client.logTail(ns, pod, c, prev),
  };
}
