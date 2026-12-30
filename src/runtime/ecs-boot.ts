// The process start on ECS Fargate, before the ordinary entry points (scanner, lane, preview, console, egress) run unchanged.
//
// A pod on EKS gets its config, log config, egress allowlist and scanner secret mounted by Kubernetes. A Fargate task
// gets none of that: its root is read-only and /tmp is its one private disk. So, only when WARDEN_RUNTIME is "ecs",
// the start:
//   1. takes the injected secrets out of the environment at once, whatever happens next;
//   2. requires ECS task-role credentials and reads the task metadata endpoint (cluster, task, account, region);
//   3. reads each config object the install service set (WARDEN_ECS_BOOT: key, S3 version and sha256) from the
//      install's release bucket with ExpectedBucketOwner and that exact version, and refuses any other version or
//      content;
//      the console also resolves its InstallParams reference by exact version and digest, before genesis reads it;
//   4. writes them, and the secret as one 0400 file per entry, under /tmp/wardensec-boot, which must not exist yet;
//   5. points WARDEN_CONFIG, WARDEN_LOG_CONFIG and WARDEN_SECRETS_DIR at them, and for the scanner arms the one-hour
//      limit the Job deadline gives on EKS and hands dispatch its run lease (lane/s3-lease.ts). At that limit, or when
//      ECS stops the task, the run is cancelled, and once it has ended the lease is given up, so the next scan starts
//      on its tick. The lease of a run that does not end is left to lapse. A run that lost its lease is cancelled too.
// Anywhere else it returns null before reading or writing anything, so an EKS start is the path it always was.

import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { detectIdentityMode } from "../aws/identity-mode.js";
import { readEcsCredentials } from "../awslite/ecs-credentials.js";
import { AwsError, TransportError } from "../awslite/http.js";
import { type S3Client, s3Client } from "../awslite/s3.js";
import type { SessionCredentials } from "../awslite/svc/sts.js";
import { ECS_START_WORDS } from "../cli/words.js";
import { isEgressHostName } from "../egress/config.js";
import { INSTALL_ID_SHAPE } from "../install/hub-names.js";
import { holderIdentity } from "../lane/lease.js";
import {
  type LeaseObjectStore,
  RUN_DEADLINE_MS,
  type RunLeaseTake,
  s3LeaseApi,
  takeRunLease,
} from "../lane/s3-lease.js";
import type { LoadedConfig } from "../model/config.js";
import type { EcsTask } from "../model/ecs-task.js";
import { ExitCode } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { FLUSH_MS, flushAndExit } from "../obs/process.js";
import { ownStderr } from "../obs/stdio-guard.js";
import {
  ECS_BOOT_ENV,
  ECS_BOOT_ROOT,
  ECS_EMBERS_SECRET_ENV,
  ECS_INSTALL_ID_ENV,
  ECS_PUSH_STAGED_ENV,
  ECS_SCANNER_SECRET_ENV,
  ECS_WEBHOOK_PREFIX,
  type EcsBootObject,
} from "./ecs-paths.js";

import { readEcsSnapshot } from "./ecs-snapshot.js";
import { ecsDirectHosts } from "./ecs-workload-render.js";

export { ECS_BOOT_ENV, ECS_SCANNER_SECRET_ENV };

export type EcsWorkload = "scanner" | "lane" | "preview" | "console" | "egress";
type ObjectName = EcsBootObject;

/** The entry each task runs ([] is the scanner's bare entry), and what each may and must be given. */
const WORKLOADS: Readonly<Record<string, EcsWorkload>> = {
  run: "scanner",
  lane: "lane",
  preview: "preview",
  console: "console",
  egress: "egress",
};
export const ECS_BOOT_GIVEN: Readonly<
  Record<EcsWorkload, { readonly must: readonly ObjectName[]; readonly may: readonly ObjectName[]; secret: boolean }>
> = {
  scanner: { must: ["config"], may: ["log_config"], secret: true },
  preview: { must: ["config"], may: [], secret: true },
  lane: { must: ["config"], may: [], secret: true },
  console: { must: ["config"], may: [], secret: false },
  egress: { must: ["egress"], may: [], secret: false },
};
/** Where each object is written under the root, and the variable that names it to the entry point. */
export const ECS_BOOT_FILES: Readonly<Record<ObjectName, { readonly file: string; readonly env: string | null }>> = {
  config: { file: "config/config.yaml", env: "WARDEN_CONFIG" },
  log_config: { file: "log-config/config.yaml", env: "WARDEN_LOG_CONFIG" },
  // The egress command reads it at ECS_EGRESS_CONFIG_PATH.
  egress: { file: "egress/egress.json", env: null },
};
const MAX_OBJECT_BYTES = 256 * 1024;
const SHA256 = /^[0-9a-f]{64}$/;
const VERSION_ID = /^[!-~]{1,1024}$/;
const SECRET_KEY = /^[a-z0-9_]{1,64}$/;
const METADATA_URI = /^http:\/\/169\.254\.170\.2\/v4\/[A-Za-z0-9-]{1,128}$/;
const TASK_ARN = /^arn:aws:ecs:([a-z]{2}(?:-[a-z]+)+-\d):(\d{12}):task\/([A-Za-z0-9_-]{1,255})\/([0-9a-f]{32})$/;
const METADATA_TIMEOUT_MS = 5_000;
const MAX_SECRET_BYTES = 64 * 1024;
// How long a cancelled run has to end, and its lease to be given up after that. ECS kills a task 30 seconds after
// SIGTERM, and the run command needs up to 20 of them to stop cleanly. After a lost lease the run must be gone before
// another can start: these 5 seconds and the exit's own fit in RUN_LEASE_MARGIN_MS, and a loss seen late gets less.
const STOPS = {
  term: { drainMs: 25_000, releaseMs: 2_000, say: null },
  limit: { drainMs: 25_000, releaseMs: 5_000, say: ECS_START_WORDS.deadline },
  lost: { drainMs: 5_000, releaseMs: 0, say: ECS_START_WORDS.leaseLost },
} as const;

export interface EcsObjectRead {
  readonly bucket: string;
  readonly key: string;
  readonly versionId: string;
  readonly maxBytes: number;
}

/** What a completed ECS start hands dispatch. */
export interface EcsStarted {
  readonly workload: EcsWorkload;
  readonly webhookAllowed?: (host: string) => Promise<boolean>;
  readonly task: EcsTask;
  /** The scanner's one-run-at-a-time lease, taken once the config names the state bucket; null for other tasks. */
  readonly runLease: ((config: LoadedConfig) => Promise<RunLeaseTake>) | null;
  /** Aborted when the scan must stop. Its run has ended once dispatch gives the lease up. */
  readonly signal: AbortSignal;
  /** Says that the run returned with work still under way: its lease is then left to lapse. */
  readonly undrained: () => void;
  /** Drops the start's timers and its SIGTERM listener. For the end of the command, however it ended. */
  readonly close: () => void;
}

export type EcsStart =
  | { readonly ok: true; readonly started: EcsStarted | null }
  | { readonly ok: false; code: number };

export interface EcsBootPorts {
  readonly root: string;
  /** GET of the task metadata endpoint, as parsed JSON. */
  readonly metadata: (url: string) => Promise<unknown>;
  /** The install's S3, as this task's role, for the task's account and region. */
  readonly s3: (
    task: EcsTask,
  ) => Pick<S3Client, "getObject"> & Partial<Pick<S3Client, "listObjects">> & LeaseObjectStore;
  readonly clock: () => number;
  readonly suffix: () => string;
  /** Milliseconds on a clock that is never set back or forward. */
  readonly monotonic: () => number;
  /** Calls `expire` once `ms` have passed, without keeping the process alive, unless the returned function is called. */
  readonly deadline: (ms: number, expire: () => void) => () => void;
  /** Calls `beat` every `ms`, without keeping the process alive, until the function it returns is called. */
  readonly every: (ms: number, beat: () => void) => () => void;
  /** Calls `stop` on each SIGTERM until the returned function is called. The process then ends only when it exits itself. */
  readonly onTerm: (stop: () => void) => () => void;
  /** Ends the process: within `withinMs`, when given, instead of the exit's usual time to write the log out. */
  readonly exit: (code: number, withinMs?: number) => void;
  readonly stderr: (text: string) => void;
}

type Why = keyof typeof ECS_START_WORDS.why;
class Refused extends Error {
  constructor(readonly why: Why) {
    super(why);
  }
}
function refuse(why: Why): never {
  throw new Refused(why);
}

function workloadOf(argv: readonly string[]): EcsWorkload {
  const entry = argv[0] ?? "run";
  return (Object.hasOwn(WORKLOADS, entry) ? WORKLOADS[entry] : undefined) ?? refuse("workload");
}

async function taskOf(env: NodeJS.ProcessEnv, ports: EcsBootPorts): Promise<EcsTask> {
  const uri = env.ECS_CONTAINER_METADATA_URI_V4;
  if (uri === undefined || !METADATA_URI.test(uri)) return refuse("metadata");
  let m: unknown;
  try {
    m = await ports.metadata(`${uri}/task`);
  } catch {
    return refuse("metadata");
  }
  const o = (typeof m === "object" && m !== null ? m : {}) as Record<string, unknown>;
  const arn = typeof o.TaskARN === "string" ? TASK_ARN.exec(o.TaskARN) : null;
  if (arn === null || o.LaunchType !== "FARGATE") return refuse("metadata");
  const [taskArn, region, account, cluster, taskId] = arn as unknown as [string, string, string, string, string];
  const clusterArn = `arn:aws:ecs:${region}:${account}:cluster/${cluster}`;
  if (o.Cluster !== clusterArn) return refuse("metadata");
  return { clusterArn, taskArn, taskId, account, region };
}

type Pin = { readonly key: string; readonly version: string; readonly sha256: string };

function pinsFor(raw: string | undefined, workload: EcsWorkload): Map<ObjectName, Pin> {
  let doc: unknown;
  try {
    doc = JSON.parse(raw ?? "");
  } catch {
    return refuse("pins");
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) return refuse("pins");
  const { must, may } = ECS_BOOT_GIVEN[workload];
  const pins = new Map<ObjectName, Pin>();
  for (const [name, v] of Object.entries(doc)) {
    if (![...must, ...may].includes(name as ObjectName)) return refuse("pins");
    const p = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
    if (
      Object.keys(p).length !== 3 ||
      typeof p.sha256 !== "string" ||
      !SHA256.test(p.sha256) ||
      p.key !== `gate/runtime/${p.sha256}` ||
      typeof p.version !== "string" ||
      p.version === "null" ||
      !VERSION_ID.test(p.version)
    )
      return refuse("pins");
    pins.set(name as ObjectName, { key: p.key, version: p.version, sha256: p.sha256 });
  }
  if (must.some((n) => !pins.has(n))) return refuse("pins");
  return pins;
}

function secretOf(raw: string | undefined, expected: boolean): Map<string, string> | null {
  if (!expected) return raw === undefined ? null : refuse("secret");
  let doc: unknown;
  try {
    if (raw === undefined || raw.length > MAX_SECRET_BYTES) throw new Error("no secret");
    doc = JSON.parse(raw);
  } catch {
    return refuse("secret");
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) return refuse("secret");
  const out = new Map<string, string>();
  for (const [k, v] of Object.entries(doc)) {
    if (!SECRET_KEY.test(k) || typeof v !== "string") return refuse("secret");
    out.set(k, v);
  }
  return out.size === 0 ? refuse("secret") : out;
}

function writeAll(
  root: string,
  objects: Map<ObjectName, Uint8Array>,
  secret: Map<string, string> | null,
  embers: string | undefined,
  push: Map<string, string> | null,
): void {
  try {
    // Exclusive creates throughout: a directory or file already there (or a link planted in its place) refuses.
    mkdirSync(root, { mode: 0o700 });
    for (const [name, bytes] of objects) {
      const path = join(root, ECS_BOOT_FILES[name].file);
      mkdirSync(join(path, ".."), { mode: 0o700 });
      writeFileSync(path, bytes, { mode: 0o400, flag: "wx" });
    }
    if (embers !== undefined) {
      const dir = join(root, "embers");
      mkdirSync(dir, { mode: 0o700 });
      writeFileSync(join(dir, "embers.json"), embers, { mode: 0o400, flag: "wx" });
    }
    for (const [dir, files] of [
      ["secrets", secret],
      ["push", push],
    ] as const) {
      if (!files) continue;
      mkdirSync(join(root, dir), { mode: 0o700 });
      for (const [k, v] of files) writeFileSync(join(root, dir, k), v, { mode: 0o400, flag: "wx" });
    }
  } catch {
    refuse("write");
  }
}

type HeldLease = Extract<RunLeaseTake, { status: "held" }>;

/**
 * How a scan that may not go on ends: its run is cancelled first and given a bounded time to end, then the lease is
 * given up, then the process exits. The lease is never given up under a run that has not ended, nor once it was lost.
 */
function scanEnd(ports: EcsBootPorts) {
  const run = new AbortController();
  const timers = new Set<() => void>();
  // The bounds on a run that was stopped and has not ended yet.
  const draining = new Set<() => void>();
  let offTerm: () => void = () => undefined;
  let lease: HeldLease | null = null;
  let stopping: keyof typeof STOPS | null = null;
  // The lease is being asked for: S3 may already hold it for this task.
  let taking = false;
  // When a lost lease lapses, on the monotonic clock.
  let lapsesAt = Number.POSITIVE_INFINITY;
  // The run has ended and its lease is being given up.
  let ended = false;
  let leftover = false;
  let closed = false;
  const track = (cancel: () => void) => {
    // A reply that comes after the scan's end starts nothing.
    if (closed) cancel();
    else timers.add(cancel);
    return cancel;
  };
  const arm = (ms: number, fire: () => void): (() => void) =>
    closed ? () => undefined : track(ports.deadline(ms, fire));
  const close = () => {
    closed = true;
    offTerm();
    for (const cancel of timers) cancel();
    timers.clear();
  };
  const exit = () => {
    if (closed) return;
    close();
    const left = Math.max(0, lapsesAt - ports.monotonic());
    if (left < FLUSH_MS) ports.exit(ExitCode.FAILED, left);
    else ports.exit(ExitCode.FAILED);
  };
  /** Exit with the lease still held, for a run that did not end: the next one waits until it lapses. */
  const abandon = () => {
    const why = taking ? "it was still being taken" : ended ? "no answer in time" : "the run did not end in time";
    if (!closed && stopping !== "lost") ports.stderr(ECS_START_WORDS.leaseUnreleased(why));
    exit();
  };
  const stop = (why: keyof typeof STOPS): void => {
    // A later cause adds nothing to a stop under way, but a lost lease shortens it.
    if (closed || stopping === why || stopping === "lost" || (stopping !== null && why !== "lost")) return;
    stopping = why;
    const { releaseMs, say } = STOPS[why];
    const drainMs = Math.min(STOPS[why].drainMs, lapsesAt - ports.monotonic() - FLUSH_MS);
    run.abort();
    if (say !== null) ports.stderr(say);
    // Before a lease is asked for there is nothing to give up. One being taken is given back once S3 has answered.
    if ((lease === null && !taking) || drainMs <= 0) exit();
    else if (ended) arm(releaseMs, abandon);
    else draining.add(arm(drainMs, abandon));
  };
  /** No run is under way: give the lease up. For a stopped scan this replaces the bound on the run with its own. */
  const giveUp = async (held: HeldLease): Promise<void> => {
    ended = true;
    for (const cancel of draining) cancel();
    if (stopping !== null) arm(STOPS[stopping].releaseMs, abandon);
    await held.release();
  };
  const finish = async (): Promise<void> => {
    if (closed || ended || lease === null) return;
    if (stopping === "lost") return exit();
    if (leftover) {
      if (stopping !== null) return abandon();
      // A step cut off at its own limit may still be writing. The run keeps its answer, and the lease lapses.
      ports.stderr(ECS_START_WORDS.leaseUnreleased("a step did not end in time"));
      return close();
    }
    await giveUp(lease);
    // After SIGTERM the run's own answer is the process's.
    if (stopping === "limit") exit();
    else close();
  };
  return {
    signal: run.signal,
    undrained: () => {
      leftover = true;
    },
    close,
    /** Another timer that ends with the scan: a lease is not renewed for a process that is exiting. */
    track,
    listen: () => {
      offTerm = ports.onTerm(() => stop("term"));
      if (closed) offTerm();
    },
    limit: () => void arm(RUN_DEADLINE_MS, () => stop("limit")),
    lost: (lapsesInMs: number) => {
      lapsesAt = ports.monotonic() + lapsesInMs;
      stop("lost");
    },
    /** Ask for the lease. As dispatch holds it, giving it up says that the run has ended. */
    take: async (ask: () => Promise<RunLeaseTake>): Promise<RunLeaseTake> => {
      if (run.signal.aborted) return { status: "unread" };
      taking = true;
      const take = await ask().finally(() => {
        taking = false;
      });
      if (!run.signal.aborted) {
        if (take.status !== "held") return take;
        lease = take;
        return { ...take, release: finish };
      }
      // Stopped while the lease was being taken: no run starts, and the process exits once the lease is given back.
      if (take.status === "held") await giveUp(take);
      exit();
      return { status: "unread" };
    },
  };
}

const releaseWhy = (e: unknown): string =>
  e instanceof AwsError || e instanceof TransportError ? e.message : "no answer";

/**
 * The ECS start. Not ECS (WARDEN_RUNTIME other than "ecs"): `{ ok: true, started: null }`, having read and written
 * nothing. A refusal prints one line and gives the exit code; nothing it wrote is used.
 */
export async function startOnEcs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  overrides: Partial<EcsBootPorts> = {},
): Promise<EcsStart> {
  if (env.WARDEN_RUNTIME !== "ecs") return { ok: true, started: null };
  const ports: EcsBootPorts = { ...productionPorts(env), ...overrides };
  // Out of the environment before anything else, so no later step or child process can read it from there.
  const rawSecret = env[ECS_SCANNER_SECRET_ENV];
  const rawEmbers = env[ECS_EMBERS_SECRET_ENV];
  const rawPush = env[ECS_PUSH_STAGED_ENV];
  delete env[ECS_SCANNER_SECRET_ENV];
  delete env[ECS_PUSH_STAGED_ENV];
  delete env.WARDEN_PUSH_STAGED_DIR;
  delete env[ECS_EMBERS_SECRET_ENV];
  delete env.WARDEN_EMBERS_DIR;
  const end = scanEnd(ports);
  const { signal, undrained, close } = end;
  try {
    const workload = workloadOf(argv);
    // Before the first wait: Node is the container's first process, and a SIGTERM nobody listens for is dropped.
    if (workload === "scanner") end.listen();
    if (rawEmbers !== undefined && workload !== "scanner") refuse("secret");
    const embers = rawEmbers !== undefined && Buffer.byteLength(rawEmbers) <= MAX_SECRET_BYTES ? rawEmbers : undefined;
    if (detectIdentityMode(env) !== "ecs-task-role") refuse("identity");
    const pins = pinsFor(env[ECS_BOOT_ENV], workload);
    const secret = secretOf(rawSecret, ECS_BOOT_GIVEN[workload].secret);
    const push = secretOf(rawPush, workload === "scanner");
    if (push && (push.size !== 2 || !push.has("notify_address") || !push.has("webhook_signing_key"))) refuse("secret");
    const installId = env[ECS_INSTALL_ID_ENV];
    if (installId === undefined || !INSTALL_ID_SHAPE.test(installId)) refuse("pins");
    const task = await taskOf(env, ports);
    if (env.AWS_REGION === undefined && env.AWS_DEFAULT_REGION === undefined) env.AWS_REGION = task.region;
    const s3 = ports.s3(task);
    const bucket = `wardensec-release-${task.account}-${installId}`;
    const objects = new Map<ObjectName, Uint8Array>();
    for (const [name, pin] of pins) {
      let got: Awaited<ReturnType<typeof s3.getObject>>;
      try {
        got = await s3.getObject(bucket, pin.key, { versionId: pin.version, maxBytes: MAX_OBJECT_BYTES });
      } catch {
        return refuse("object");
      }
      if (got.versionId !== pin.version || sha256Hex(got.body) !== pin.sha256) refuse("object");
      objects.set(name, new Uint8Array(got.body));
    }
    if (workload === "console") {
      try {
        env.WARDEN_INSTALL_PARAMS = await readEcsSnapshot(s3, bucket, env.WARDEN_INSTALL_PARAMS ?? "");
        const founder = env.WARDEN_FOUNDER_EMAIL;
        if (founder?.startsWith("{")) env.WARDEN_FOUNDER_EMAIL = await readEcsSnapshot(s3, bucket, founder, true);
      } catch {
        return refuse("object");
      }
    }
    writeAll(ports.root, objects, secret, embers, push);
    if (embers !== undefined) env.WARDEN_EMBERS_DIR = join(ports.root, "embers");
    if (push) env.WARDEN_PUSH_STAGED_DIR = join(ports.root, "push");
    for (const [name, { file, env: variable }] of Object.entries(ECS_BOOT_FILES)) {
      if (variable === null) continue;
      if (objects.has(name as ObjectName)) env[variable] = join(ports.root, file);
      else delete env[variable];
    }
    if (secret === null) delete env.WARDEN_SECRETS_DIR;
    else env.WARDEN_SECRETS_DIR = join(ports.root, "secrets");
    if (workload === "egress" && s3.listObjects) {
      const webhookAllowed = ecsWebhookReader(
        { getObject: s3.getObject.bind(s3), listObjects: s3.listObjects.bind(s3) },
        bucket,
        task.region,
      );
      return { ok: true, started: { workload, task, runLease: null, signal, undrained, close, webhookAllowed } };
    }
    if (workload !== "scanner")
      return { ok: true, started: { workload, task, runLease: null, signal, undrained, close } };
    end.limit();
    const runLease = (config: LoadedConfig): Promise<RunLeaseTake> =>
      end.take(async () =>
        takeRunLease(
          s3LeaseApi({
            s3,
            bucket: config.config.state.bucket,
            instanceId: config.config.instance_id,
            name: "scanner",
          }),
          holderIdentity(task.taskId, ports.suffix()),
          ports.clock,
          undefined,
          {
            every: (ms, beat) => end.track(ports.every(ms, beat)),
            after: (ms, expire) => end.track(ports.deadline(ms, expire)),
            monotonic: ports.monotonic,
            onLost: end.lost,
            onUnreleased: (error) => ports.stderr(ECS_START_WORDS.leaseUnreleased(releaseWhy(error))),
          },
        ),
      );
    return { ok: true, started: { workload, task, runLease, signal, undrained, close } };
  } catch (e) {
    close();
    if (!(e instanceof Refused)) throw e;
    ports.stderr(ECS_START_WORDS.refused(ECS_START_WORDS.why[e.why]));
    return { ok: false, code: ExitCode.CONFIG_INVALID };
  }
}

/**
 * The task as its metadata endpoint names it, for a caller outside the start (`warden preflight`): the task, or the
 * plain-words reason it could not be read. It reads and checks exactly what the start does.
 */
export async function readEcsTask(
  env: NodeJS.ProcessEnv,
  metadata: (url: string) => Promise<unknown>,
): Promise<{ readonly task: EcsTask } | { readonly reason: string }> {
  try {
    const ports = { metadata } as EcsBootPorts;
    return { task: await taskOf(env, ports) };
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    return { reason: ECS_START_WORDS.why[e.why] };
  }
}

/** The task metadata endpoint, read with the start's own timeout and no redirect. */
export const fetchTaskMetadata = (url: string): Promise<unknown> => getJson(url);

// ---- production ports ----

async function getJson(url: string): Promise<unknown> {
  const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(METADATA_TIMEOUT_MS) });
  if (!res.ok) throw new Error("metadata endpoint refused");
  return res.json();
}

/** S3 as the task role: credentials from the task's own endpoint, renewed five minutes before they expire. */
function taskS3(
  env: NodeJS.ProcessEnv,
  task: EcsTask,
): Pick<S3Client, "getObject"> & Partial<Pick<S3Client, "listObjects">> & LeaseObjectStore {
  let creds: SessionCredentials | null = null;
  const fresh = async (): Promise<void> => {
    if (creds === null || creds.expiration.getTime() - Date.now() < 300_000)
      creds = await readEcsCredentials(env, (url) =>
        fetch(url, { redirect: "error", signal: AbortSignal.timeout(METADATA_TIMEOUT_MS) }),
      );
  };
  const client = s3Client({
    region: task.region,
    expectedBucketOwner: task.account,
    credentials: () => {
      if (creds === null) throw new Error("no task credentials yet");
      return creds;
    },
  });
  return {
    getObject: async (...a) => {
      await fresh();
      return client.getObject(...a);
    },
    listObjects: async (...a) => {
      await fresh();
      return client.listObjects(...a);
    },
    putObjectIfAbsent: async (...a) => {
      await fresh();
      return client.putObjectIfAbsent(...a);
    },
    putObjectIfMatch: async (...a) => {
      await fresh();
      return client.putObjectIfMatch(...a);
    },
  };
}

/** Only the gate can write this prefix. Each decision reads its newest immutable host list.
 * Concurrent requests share a read, but a completed grant never survives into a later connection. */
export function ecsWebhookReader(s3: Pick<S3Client, "getObject" | "listObjects">, bucket: string, region: string) {
  const direct = new Set(ecsDirectHosts(region));
  const read = async (): Promise<string[]> => {
    // Keys use the inverse sequence. Later pages are superseded decisions, including revoked grants.
    const { entries } = await s3.listObjects(bucket, { prefix: ECS_WEBHOOK_PREFIX, maxKeys: 1 });
    if (entries.length !== 1) return [];
    const key = entries[0]?.key;
    if (!key?.startsWith(ECS_WEBHOOK_PREFIX) || !/^\d{10}\.json$/.test(key.slice(ECS_WEBHOOK_PREFIX.length))) return [];
    const got = await s3.getObject(bucket, key, { maxBytes: 16 * 1024 });
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(got.body));
    // Webhook-only decisions are strings. The combined form carries region names, never query URLs.
    let webhooks: string;
    let athena: string[] = [];
    if (typeof value === "string") webhooks = value;
    else {
      if (
        !value ||
        typeof value !== "object" ||
        Object.keys(value).length !== 3 ||
        !("v" in value) ||
        value.v !== 1 ||
        !("webhooks" in value) ||
        typeof value.webhooks !== "string" ||
        !("athena" in value) ||
        typeof value.athena !== "string"
      )
        return [];
      webhooks = value.webhooks;
      const regions = value.athena.split(",");
      if (
        regions.length > 64 ||
        !regions.includes(region) ||
        !regions.every((r, i) => /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/.test(r) && (i === 0 || r > (regions[i - 1] ?? "")))
      )
        return [];
      athena = regions.map((r) => `athena.${r}.amazonaws.com`);
    }
    const hosts = webhooks ? webhooks.split(",") : [];
    return hosts.length <= 32 && hosts.every((h, i) => isEgressHostName(h) && (i === 0 || h > (hosts[i - 1] ?? "")))
      ? [...hosts, ...athena]
      : [];
  };
  let pending: Promise<string[]> | undefined;
  return async (host: string) => {
    if (!isEgressHostName(host) || direct.has(host)) return false;
    pending ??= read()
      .catch(() => [])
      .finally(() => {
        pending = undefined;
      });
    return (await pending).includes(host);
  };
}

function productionPorts(env: NodeJS.ProcessEnv): EcsBootPorts {
  return {
    root: ECS_BOOT_ROOT,
    metadata: getJson,
    s3: (task) => taskS3(env, task),
    clock: () => Date.now(),
    monotonic: () => performance.now(),
    suffix: () => randomBytes(4).toString("hex"),
    deadline: (ms, expire) => {
      const timer = setTimeout(expire, ms);
      timer.unref();
      return () => clearTimeout(timer);
    },
    every: (ms, beat) => {
      const timer = setInterval(beat, ms);
      timer.unref();
      return () => clearInterval(timer);
    },
    onTerm: (stop) => {
      process.on("SIGTERM", stop);
      return () => process.off("SIGTERM", stop);
    },
    exit: (code, withinMs) => flushAndExit(code, withinMs),
    stderr: ownStderr,
  };
}
