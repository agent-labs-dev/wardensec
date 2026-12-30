import { createHash, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { ZodError } from "zod";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker, type HubSession } from "../aws/identity.js";
import { AbortedError, type Clock, RateLimits, systemClock } from "../aws/ratelimit.js";
import type { CommandHandler } from "../cli/types.js";
import { loadConfig, NEEDS_RUN, readTextIfExists } from "../config/load.js";
import { type ConfigPaths, resolvePaths } from "../config/paths.js";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { keyedHash } from "../fieldpolicy/hmac.js";
import type { ChangeRecord } from "../model/change.js";
import type { LoadedConfig } from "../model/config.js";
import { decodeHmacKey } from "../model/config.js";
import type { ControlResult } from "../model/control.js";
import type { EcsWriter } from "../model/ecs-task.js";
import { ConfigInvalidError, UsageError, WardenError, wardenCode } from "../model/errors.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { ExitCode, type RunOutcome, tickOutcome } from "../model/exit.js";
import type { Finding } from "../model/finding.js";
import type { CandidateGroup } from "../model/group.js";
import type { PushStatus, RunLedgerRecord } from "../model/ledger.js";
import type { BaselineStatus, RunState, SnapshotManifest } from "../model/manifest.js";
import { type InstanceId, type IsoDateTime, Region, type RunId, type Token } from "../model/primitives.js";
import type { CollectorReceipt } from "../model/receipt.js";
import type { RunFailure, RunStartTrigger } from "../model/run-request.js";
// Crockford base32 ULID: 48 bits of time, 80 of randomness (RunId).
import { ulid } from "../model/ulid.js";
import type { ProxyEnv } from "../net/http.js";
import { type CapturePoints, observe, RunCapture } from "../obs/capture.js";
import { errorInfo } from "../obs/errors.js";
import { closedMember, isoTime, logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { setUntrustedKey, untrusted } from "../obs/untrusted.js";
import type { SelfSignal } from "../rules/types.js";
import { OptionalWrites } from "../state/optional-details.js";
import { RunWrites } from "../state/run-writes.js";
import { type LocalClocks, systemClocks } from "../time/trusted.js";
import { VERSION } from "../version.js";
import { type CourierSigner, stagedCourierSigner } from "../witness/courier/webhook.js";

export { ulid };

import { scanLimits } from "../collectors/budget.js";
import {
  breachNote,
  DEFAULT_GRACE_MS,
  Deadline,
  DeadlineExceeded,
  overrunNote,
  type StepBudget,
  type StepName,
  stepBudgets,
  underDeadline,
} from "./budgets.js";
import { compositionOf, hasComposition } from "./composition.js";
import { awsliteDefendTrail } from "./defend-trail.js";
import {
  coverageSummary,
  memoryNow,
  type RunSummary,
  runOutcome,
  type StepOps,
  type StepRecord,
  summarise,
  worstState,
} from "./exit.js";
import { awsliteFootprint } from "./footprint-step.js";
import type { GateRun, GateSkip, GateVerdict } from "./gate.js";
import { type HeapMarks, type HeapSampler, HeapWatch, maxRssMb } from "./heap.js";
import { awsliteLaneChecks } from "./lane-checks.js";
import { readFlowLogs } from "./posture-live.js";
import { liveCloudFrontReads } from "./pq-scheduled.js";
import { webhookTransport } from "./push.js";
import { liveS3PathClients } from "./s3-path-check.js";
import { scanRequestHandler } from "./scan-http.js";
import { scanReadTrust } from "./scan-read.js";
import { defaultSchedule } from "./schedule.js";
import { liveObserveReads } from "./scheduled-reads.js";
import { type CoverageIssue, planScope, type ResidentHint, residentHintFromToken, type ScopePlan } from "./scope.js";
import { scopeOf } from "./scope-policy.js";
import { type AwsTimeProbe, type RunTime, readRunTime, runClockSignals, stsTimeProbe } from "./self.js";
import { buildStages } from "./stages.js";
import {
  type CadenceSignal,
  type CadenceStore,
  carriedOverrun,
  dueList,
  type ItemAnswer,
  markAtOrBefore,
  type RunItem,
  runCadence,
  type TickCall,
  type TickOutcome,
  type TickTrigger,
  type TriggerCall,
} from "./tick.js";
import { productionTick } from "./tick-build.js";
import { RULE_ERROR_NAMES, type TickWorkResult } from "./tick-work.js";
import { logUnread } from "./unread-lines.js";
import { sdkAdvisories, sdkVendorPacks } from "./vuln-chain.js";

// The runner follows the order in steps/registry.ts, applies each step's deadline and combines states by severity.
// The exit table maps the final state to an exit code.

export const CANARY_NONCES = 4;

// The home region: where the cluster, the VPC endpoints and the STS session live.
export function resolveHomeRegion(env: ProxyEnv): Region {
  const raw = env.AWS_REGION ?? env.AWS_DEFAULT_REGION ?? env.WARDEN_HOME_REGION;
  const parsed = Region.safeParse(raw);
  if (!parsed.success) {
    throw new ConfigInvalidError("CONFIG_INVALID", "env", [
      { path: "AWS_REGION", message: raw === undefined ? "home region unset (AWS_REGION)" : "not an AWS region" },
    ]);
  }
  return parsed.data;
}

export interface RunContext {
  ecsWriter?: EcsWriter;
  run_id: RunId;
  instance_id: InstanceId;
  started: IsoDateTime;
  version: string;
  config: LoadedConfig;
  home_region: Region;
  salt: Uint8Array;
  canary_nonces: readonly string[];
  // What became of this run's writes: one record per run, read before persist seals (state/run-writes.ts).
  state_writes: RunWrites;
  env: ProxyEnv;
  // The run's clock: AWS time from boot on (src/run/self.ts readRunTime), the node's only when no AWS answer had one.
  clock: Clock;
  // where `clock` came from and the trusted clock every AWS answer of this run feeds. Optional so a stage driven
  // outside the runner still types; the runner always sets it.
  time?: RunTime;
  paths: ConfigPaths;
  // What the tick gate answered this run for (gate.ts), set once the gate says run.
  trigger?: RunStartTrigger;
  // the channel a signed Send test named (gate.ts GateRun.send_test); the push step answers it.
  send_test?: string;
  // the grid point a scheduled run answers for (gate.ts GateRun.due_at); telemetry's `scheduled_for`.
  scheduled_for?: string;
  // The random start delay the composed gate waited (stages.ts withStartDelay), in seconds; the manifest records it.
  start_delay_s?: number;
  // The cadence's signals raised before this run began (TICK_SKIPPED, a SWEEP_OVERRUN the last sweep left): the
  // self-check step files them with the run's own self signals, so they reach the digest and the ledger.
  cadence_signals?: readonly CadenceSignal[];
  // What the ticks before this run found about the lane (LANE_STALLED), filed with the run's own self signals.
  tick_signals?: readonly SelfSignal[];
  // A log item a tick's trigger reached (run/tick.ts TriggerCall). The gate reads the gap from it; when the gate answers
  // `tick` the run's events cells read the lane's objects (collect.ts laneEventsCell) and its other collectors wait.
  lane?: TriggerCall;
}

/** The run reads the lane's objects for its events, never LookupEvents: a log run the gate answered for a tick. */
export function laneSourced(run: Pick<RunContext, "trigger" | "lane">): boolean {
  return run.trigger === "tick" && run.lane !== undefined;
}

// What stages hand each other.
export interface RunArtifacts {
  deliveryRecorded?: Promise<void>;
  plan?: ScopePlan;
  hub?: HubSession;
  receipts: CollectorReceipt[];
  controls: ControlResult[];
  issues: CoverageIssue[];
  evidence: EvidenceRecord[];
  events: EventRecord[];
  changes: ChangeRecord[];
  findings: Finding[];
  groups: CandidateGroup[];
  baseline: { run_id: RunId | null; status: BaselineStatus; repost_next: boolean } | null;
  manifest?: SnapshotManifest;
  ledger?: RunLedgerRecord;
  // True once putManifest has begun until the ledger write settles, preventing a racing failure marker.
  committing?: boolean;
  // Resolves once the manifest-through-ledger commit section finishes settling.
  commitSettled?: Promise<void>;
  // True once both the manifest and the ledger record for this run have landed durably.
  committed?: boolean;
  // Run state accepted by both manifest and ledger once committed.
  committed_state?: RunState;
  push_status?: PushStatus;
  self_drift: boolean;
  // The runner's own causes, one note per step that overran a "partial" or "degraded" wall, in step order:
  // STEP_<NAME>_BREACHED when the stage never returned, STEP_<NAME>_OVERRAN when it returned inside the grace.
  degraded_by: Token[];
  extra: Map<string, unknown>;
}

export function emptyArtifacts(): RunArtifacts {
  return {
    receipts: [],
    controls: [],
    issues: [],
    evidence: [],
    events: [],
    changes: [],
    findings: [],
    groups: [],
    baseline: null,
    self_drift: false,
    degraded_by: [],
    extra: new Map(),
  };
}

export interface StepContext {
  run: RunContext;
  budget: StepBudget;
  deadline: Deadline;
  signal: AbortSignal;
  log: ObsLog;
  clients: ClientFactory;
  broker: CredentialBroker;
  limits: RateLimits;
  // The run state entering this step, breaches included: what the manifest and ledger must persist.
  state: RunState;
  // The step's heap checkpoints (run/heap.ts): a stage that does its work in phases names them, so the step record says
  // where its peak was. Optional: a stage driven outside the runner has nothing to report to.
  heap?: HeapMarks;
  // The run's telemetry capture points (.1). Optional for the same reason; a stage calls it only through `observe`, so
  // a broken capture never changes what the stage does.
  capture?: CapturePoints;
}

// A stage reports its own contribution to the run state (default COMPLETE) and an enum-like note for the ledger; caps
// and partial coverage are receipts it appended, not exceptions.
export interface StageOutcome {
  state?: RunState;
  note?: Token;
  // What the stage spent of its operation budgets; the runner copies it onto the step record.
  ops?: StepOps[];
}

export type Stage = (ctx: StepContext, artifacts: RunArtifacts) => Promise<StageOutcome>;

export type StageName = Exclude<StepName, "boot" | "scope" | "exit">;

export type RunStages = Readonly<Record<StageName, Stage>>;

// The baseline load (ledger heads, manifest, digest cross-check) is state's; the runner calls it inside step 2.
export type BaselineStage = (ctx: StepContext, artifacts: RunArtifacts) => Promise<StageOutcome>;

// The tick gate (src/run/gate.ts), evaluated after the credential broker has a hub session and before self-check #1.
export interface GateContext {
  signal?: AbortSignal;
  run: RunContext;
  log: ObsLog;
  clients: ClientFactory;
  broker: CredentialBroker;
}

export type RunGate = (ctx: GateContext) => Promise<GateVerdict>;

// The default: run. Every existing caller — every test, every fixture, `warden run` out of cluster — behaves
// exactly as it did, and only the composed pipeline (stages.ts buildStages) installs the gate that reads the bucket.
export const ALWAYS_DUE: RunGate = () =>
  Promise.resolve({ run: true, trigger: "scheduled", sentence: "no gate is installed" });

export interface RunOptions {
  ecsWriter?: EcsWriter;
  config: LoadedConfig;
  log: ObsLog;
  // Every stage and the baseline load; the deployed run builds them in steps/registry.ts.
  stages: RunStages;
  baseline: BaselineStage;
  gate?: RunGate;
  env?: ProxyEnv;
  clock?: Clock;
  paths?: Partial<ConfigPaths>;
  clients?: ClientFactory;
  broker?: CredentialBroker;
  limits?: RateLimits;
  resident?: ResidentHint;
  // Job-level cancellation (SIGTERM); propagates into every step deadline.
  signal?: AbortSignal;
  // Command-wide hard shutdown cutoff; bounds commit settlement waits and disposes stage timers immediately on expiry.
  hardSignal?: AbortSignal;
  // Told of every stage as it starts: the run goes on without one that outlives its grace, which may still be writing.
  onWork?: (work: Promise<unknown>) => void;
  graceMs?: number;
  random?: (n: number) => Uint8Array;
  // How each step's heap is read (run/heap.ts). Defaults to the heap as it stands; a test that bounds what a step holds
  // passes one that collects first.
  heapSampler?: HeapSampler;
  // The one hook every step record passes through (.1 capture points): called once per step the run reaches, in run
  // order, with the record exactly as it lands in RunResult.steps.
  onStep?: (record: Readonly<StepRecord>) => void;
  // The telemetry capture (.1): every step record, every receipt, the token buckets and the memory sampler. Defaults to
  // a fresh RunCapture; its sampler starts in boot and stops when the run returns or throws.
  capture?: CapturePoints;
  // the boot read of AWS time (src/run/self.ts). Absent: STS GetCallerIdentity in the home region when the run makes
  // its own clients, none when a test passes `clients`. null: no read, the run keeps `clock` as given.
  awsTime?: AwsTimeProbe | null;
  // The wall and monotonic clocks the trusted clock reads. Absent: the system's.
  localClocks?: LocalClocks;
  // The cadence's signals so far (makeRunCommand); filed with the run's own self signals by the self-check step.
  cadence_signals?: readonly CadenceSignal[];
  // What the ticks so far found about the lane; filed likewise.
  tick_signals?: readonly SelfSignal[];
  // The tick's trigger this log item carries to its gate (RunContext.lane).
  lane?: TriggerCall;
}

export interface RunResult {
  run_id: RunId;
  state: RunState;
  summary: RunSummary;
  artifacts: RunArtifacts;
  steps: StepRecord[];
  // Set when the tick gate answered "not due". No step ran, nothing was written anywhere, and the process exits 0.
  skipped?: GateSkip;
  // The gate's answer when it said run: the trigger and the schedule's interval it read from the fold.
  gate?: GateRun;
}

function residentHint(paths: ConfigPaths, env: ProxyEnv, override: ResidentHint | undefined): ResidentHint {
  if (override !== undefined) return override;
  const hint: ResidentHint = {};
  const arn = env.WARDEN_CLUSTER_ARN;
  if (arn !== undefined && arn !== "") hint.cluster_arn = arn;
  const token = readTextIfExists(join(dirname(paths.namespaceFile), "token"));
  if (token !== undefined) Object.assign(hint, residentHintFromToken(token.trim()));
  return hint;
}

// The step record's memory fields: the heap the step returned with and its high-water mark, both through the run's
// sampler, and the resident set (now and its process-wide peak).
function stepMemory(
  heap: HeapWatch,
): Pick<StepRecord, "heap_mb" | "rss_mb" | "peak_heap_mb" | "peak_at" | "max_rss_mb"> {
  const closed = heap.close();
  return { ...closed, rss_mb: memoryNow().rss_mb };
}

// The fingerprint key, installed for every Untrusted log field this process writes from here on, so a hash in one run's
// lines matches the same name in another's and the console can resolve it.
function installUntrustedKey(config: LoadedConfig): void {
  const b64 = config.secrets?.fingerprint_hmac_key;
  if (b64 === undefined) return;
  try {
    setUntrustedKey(decodeHmacKey(b64));
  } catch {
    // A short key is the loader's to refuse; the log keeps its per-process key.
  }
}

// The run.summary line: the summary as closed fields.
/** One of the product's own code words as it reads; any other text as its hash. */
const ownCode = (code: string) => logId("warden_code", code) ?? untrusted(code);

function summaryFields(s: RunSummary) {
  return {
    run_id: logId("run_id", s.run_id),
    state: s.state,
    exit_code: s.exit_code,
    started: isoTime(Date.parse(s.started)),
    finished: isoTime(Date.parse(s.finished)),
    duration_ms: s.duration_ms,
    failed_step: s.failed_step,
    steps: s.steps.map((r) => ({
      step: r.step,
      name: r.name,
      duration_ms: r.duration_ms,
      wall_ms: r.wall_ms,
      outcome: r.outcome,
      state: r.state,
      error_code: r.error_code === undefined ? null : ownCode(r.error_code),
      note: r.note === undefined ? null : ownCode(r.note),
      heap_mb: r.heap_mb ?? null,
      rss_mb: r.rss_mb ?? null,
      peak_heap_mb: r.peak_heap_mb ?? null,
      max_rss_mb: r.max_rss_mb ?? null,
    })),
    // Issue codes are upper case, and a log key is snake case, so the counts travel as a list.
    coverage:
      s.coverage === null
        ? null
        : {
            ...s.coverage,
            issues: Object.entries(s.coverage.issues).map(([code, n]) => ({ code: code as CoverageIssue["code"], n })),
          },
    self_drift: s.self_drift,
  };
}

function errorCode(e: unknown): Token {
  if (e instanceof WardenError) return e.code;
  if (e instanceof DeadlineExceeded) return e.code;
  const name = e instanceof Error ? e.name : "Error";
  return name.replace(/[^A-Za-z0-9_.:/*+=-]/g, "_").slice(0, 128) || "Error";
}

// Breach effects from the table, applied when a step overran, whether its stage handed back a value in the grace or
// not.
function applyBreach(
  budget: StepBudget,
  current: RunState,
  a: RunArtifacts,
  returned: boolean,
): { state: RunState; stop: boolean } {
  if (budget.on_breach === "degraded" || budget.on_breach === "fail" || budget.on_breach === "note")
    a.degraded_by.push(returned ? overrunNote(budget.name) : breachNote(budget.name));
  else if (budget.on_breach === "partial" && !returned) a.degraded_by.push(breachNote(budget.name));
  if (budget.on_breach === "note") return { state: returned ? current : worstState(current, "DEGRADED"), stop: false };
  return stateOnBreach(budget, current);
}

function stateOnBreach(budget: StepBudget, current: RunState): { state: RunState; stop: boolean } {
  switch (budget.on_breach) {
    case "fail":
    case "exit":
      return { state: "FAILED", stop: true };
    case "failed_post":
      return { state: worstState(current, "FAILED_POST"), stop: true };
    case "partial":
      return { state: worstState(current, "PARTIAL"), stop: false };
    case "degraded":
    case "note":
      return { state: worstState(current, "DEGRADED"), stop: false };
    case "continue":
    case "none":
      return { state: current, stop: false };
  }
}

export async function runLifecycle(options: RunOptions): Promise<RunResult> {
  const capture = options.capture ?? new RunCapture();
  const writes = new OptionalWrites();
  const run = () => writes.run(() => runWithCapture(options, capture, writes));
  try {
    const b64 = options.config.secrets?.fingerprint_hmac_key;
    if (b64 === undefined) return await run();
    const key = decodeHmacKey(b64);
    return await withFindingHasher((v) => keyedHash(key, v), run);
  } finally {
    // Exit: the sampler stops however the run ends, a thrown usage or config error included.
    observe(capture, (c) => c.end());
  }
}

async function runWithCapture(options: RunOptions, capture: CapturePoints, writes: OptionalWrites): Promise<RunResult> {
  const env = options.env ?? process.env;
  const random = options.random ?? ((n: number) => randomBytes(n));
  // the run's clock is AWS time.
  const requestHandler = options.clients === undefined ? scanRequestHandler(env) : undefined;
  const probe = bootProbe(options, env, requestHandler);
  const time = await readRunTime(probe, options.clock ?? systemClock, options.localClocks ?? systemClocks);
  const clock = time.clock;
  if (probe !== null && time.source === "local") options.log.warn("run.clock.local", {});
  const bootStart = clock.now();
  const started = new Date(bootStart).toISOString();
  // Boot: the capture learns the run's start, reads the limits once and starts the memory sampler.
  observe(capture, (c) => c.begin(bootStart));
  const config = options.config;
  const stages = options.stages;
  const baselineStage = options.baseline;
  const budgets = stepBudgets(scanLimits(config), config.config.scan.profile);
  const artifacts = emptyArtifacts();
  const steps: StepRecord[] = [];
  // Every record goes through here and nowhere else, so RunResult.steps, the capture and the hook can never disagree.
  const recordStep = (record: StepRecord, error?: unknown): void => {
    steps.push(record);
    observe(capture, (c) => c.step(Object.freeze({ ...record }), error));
    if (options.onStep === undefined) return;
    try {
      options.onStep(Object.freeze({ ...record }));
    } catch {
      // Observation never takes a run down.
    }
  };
  let state: RunState = "COMPLETE";
  let failedStep: StepName | null = null;

  // Step 0: boot.
  const run_id = ulid(bootStart, random(10));
  installUntrustedKey(config);
  const log = options.log.child({ module: "run.lifecycle", run_id: logId("run_id", run_id) });
  const home_region = resolveHomeRegion(env);
  const paths = resolvePaths(options.paths, env as NodeJS.ProcessEnv);
  const run: RunContext = {
    run_id,
    instance_id: config.config.instance_id,
    started,
    version: VERSION,
    config,
    home_region,
    salt: random(32),
    canary_nonces: Array.from({ length: CANARY_NONCES }, () => Buffer.from(random(16)).toString("hex")),
    state_writes: new RunWrites(),
    env,
    clock,
    time,
    paths,
    ...(options.ecsWriter && { ecsWriter: options.ecsWriter }),
    ...(options.cadence_signals === undefined ? {} : { cadence_signals: options.cadence_signals }),
    ...(options.tick_signals === undefined ? {} : { tick_signals: options.tick_signals }),
    ...(options.lane === undefined ? {} : { lane: options.lane }),
  };
  const limits =
    options.limits ??
    // the loaded policy's budgets until the gate's fold and the run's own fold retune them (read at use).
    new RateLimits(
      {
        api_calls_per_account: scanLimits(config).api_calls_per_account,
        region_concurrency: scanLimits(config).region_concurrency,
      },
      clock,
    );
  const clients =
    options.clients ??
    new ClientFactory({
      runId: run_id,
      env,
      requestHandler: requestHandler ?? scanRequestHandler(env),
      limits,
      log,
      timeSink: time.trusted,
    });
  const secrets = config.secrets;
  const accountList = Array.isArray(config.config.accounts) ? config.config.accounts : [];
  const broker =
    options.broker ??
    new CredentialBroker({
      runId: run_id,
      partition: config.config.partition,
      stsRegion: home_region,
      spokeRoleName: config.config.spoke_role_name,
      externalId: secrets?.external_id,
      externalIdFor: (account) => {
        const ref = accountList.find((a) => a.id === account)?.external_id_ref;
        return ref === undefined ? undefined : readTextIfExists(join(paths.secretsDir, ref))?.replace(/[\r\n]+$/u, "");
      },
      clients,
      log,
      clock,
      env,
    });
  try {
    const bootBudget = budgets[0];
    if (bootBudget !== undefined) {
      const duration = clock.now() - bootStart;
      recordStep({
        step: bootBudget.step,
        name: "boot",
        started,
        duration_ms: duration,
        wall_ms: bootBudget.wall_ms,
        outcome: "ok",
        state,
        ...memoryNow(),
        max_rss_mb: maxRssMb(),
      });
    }

    // Step 0b: the tick gate.
    const verdict = await (options.gate ?? ALWAYS_DUE)({
      run,
      log,
      clients,
      broker,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    if (!verdict.run) {
      log.info("run.tick.skipped", {
        gate: verdict.reason,
        cause: verdict.cause === undefined ? null : untrusted(verdict.cause),
      });
      const at = new Date(clock.now()).toISOString();
      return {
        run_id,
        state,
        summary: summarise({
          run_id,
          instance_id: run.instance_id,
          state,
          started,
          finished: at,
          failed_step: null,
          steps,
          coverage: null,
          self_drift: false,
        }),
        artifacts,
        steps,
        skipped: verdict,
      };
    }
    const recordFailure = async (step: StepName, reason: RunFailure["reason"]): Promise<void> => {
      if (verdict.recordFailure === undefined) return;
      try {
        await verdict.recordFailure({
          v: 1,
          run_id,
          instance_id: run.instance_id,
          finished: new Date(clock.now()).toISOString(),
          step,
          reason,
        });
      } catch (e) {
        log.warn("gate.marker.unwritten", { marker: "failure", step, error: errorInfo(e) });
      }
    };
    const firstScanTriggeredAt =
      verdict.firstScanTriggeredAt === undefined ? null : isoTime(verdict.firstScanTriggeredAt);
    log.info("run.tick.due", {
      trigger: verdict.trigger,
      ...(firstScanTriggeredAt === null ? {} : { firstScanTriggeredAt }),
    });
    // A tick's trigger the gate did not answer for (a scheduled or requested run took the item) leaves the run as it was.
    if (verdict.trigger !== "tick") delete run.lane;
    run.trigger = verdict.trigger;
    if (verdict.send_test !== undefined) run.send_test = verdict.send_test;
    if (verdict.due_at !== undefined) run.scheduled_for = verdict.due_at;
    // the gate's fold has read the signed budgets; the run's limits take them before anything is planned.
    if (verdict.policy !== undefined) {
      limits.retune(scanLimits({ ...config, policy: verdict.policy }));
    }

    const scopeStage: Stage = async (ctx, a) => {
      const hub = await scanReadTrust("hub_session", () => broker.hub(ctx.signal));
      a.hub = hub;
      const plan = await planScope({
        run_id,
        // Installed sensor sources bind after the authority fold in the baseline step.
        config: config.installedScanner
          ? { ...config.config, flowlogs: { ...config.config.flowlogs, regions: [], buckets: [] } }
          : config.config,
        // the signed watch scope of the gate's fold, read at use; everything when no composed gate folded.
        ...(verdict.policy === undefined ? {} : { scope: scopeOf(verdict.policy) }),
        flowlogs: (verdict.policy ?? config.policy).sensors.flowlogs,
        region_concurrency: limits.regionConcurrency,
        hub,
        broker,
        clients,
        resident: residentHint(paths, env, options.resident),
        log: ctx.log,
        signal: ctx.signal,
        lane_sourced: laneSourced(run),
        own_network: env.WARDEN_RUNTIME === "ecs",
      });
      a.plan = plan;
      const baseline = await baselineStage(ctx, a);
      observe(capture, (c) => c.plan(plan.cells, plan.receipts));
      // CLOCK_SKEW from the run's own reading, when the authority fold raised none (src/run/self.ts).
      if (hasComposition(a)) {
        const c = compositionOf(a);
        c.signals.push(...runClockSignals(time, hub.account, c.signals));
      }
      const anyFailed = plan.accounts.some((p) => p.status === "FAILED");
      const scopeState: RunState = anyFailed ? "PARTIAL" : "COMPLETE";
      return { state: worstState(scopeState, baseline.state ?? "COMPLETE"), note: baseline.note };
    };

    const skipped = (budget: StepBudget): Token | null => {
      if (budget.name === "collect_aws" && !config.config.aws.enabled) return "AwsDisabled";
      if (
        budget.name === "collect_k8s" &&
        !config.config.kubernetes.enabled &&
        !artifacts.plan?.cells.some((cell) => cell.remote_eks_arn !== undefined)
      )
        return "KubernetesDisabled";
      return null;
    };

    for (const budget of budgets) {
      if (budget.name === "boot") continue;
      if (budget.name === "exit") break;
      if (options.signal?.aborted) {
        const stepStarted = new Date(clock.now()).toISOString();
        if (artifacts.committed === true) {
          recordStep({
            step: budget.step,
            name: budget.name,
            started: stepStarted,
            duration_ms: 0,
            wall_ms: budget.wall_ms,
            outcome: "skipped",
            state,
            note: "RUN_INTERRUPTED",
          });
          break;
        }
        state = worstState(state, "FAILED");
        failedStep ??= budget.name;
        recordStep({
          step: budget.step,
          name: budget.name,
          started: stepStarted,
          duration_ms: 0,
          wall_ms: budget.wall_ms,
          outcome: "failed",
          state,
          error_code: "RUN_INTERRUPTED",
          note: "RUN_INTERRUPTED",
        });
        await recordFailure(budget.name, "error");
        break;
      }
      const stepStarted = new Date(clock.now()).toISOString();
      const record: StepRecord = {
        step: budget.step,
        name: budget.name,
        started: stepStarted,
        duration_ms: 0,
        wall_ms: budget.wall_ms,
        outcome: "ok",
        state,
      };
      const skipNote = skipped(budget);
      if (skipNote !== null) {
        record.outcome = "skipped";
        record.note = skipNote;
        recordStep(record);
        continue;
      }
      const stage: Stage = budget.name === "scope" ? scopeStage : stages[budget.name];
      const deadline = new Deadline(budget.name, budget.wall_ms, clock, options.signal);
      const heap = new HeapWatch(options.heapSampler);
      const ctx: StepContext = {
        run,
        budget,
        deadline,
        signal: deadline.signal,
        log: log.child({ step: budget.name }),
        clients,
        broker,
        limits,
        state,
        heap,
        capture,
      };
      const t0 = clock.now();
      let caught: unknown;
      let stopAfterBreach = false;
      try {
        const { value, breached } = await underDeadline(
          deadline,
          () => {
            const work = stage(ctx, artifacts);
            options.onWork?.(work);
            return work;
          },
          options.graceMs,
          budget.name === "persist_post"
            ? () =>
                options.signal?.aborted && artifacts.committing === true && artifacts.committed !== true
                  ? artifacts.commitSettled
                  : null
            : undefined,
          options.hardSignal,
        );
        state = worstState(state, value.state ?? "COMPLETE");
        if (value.note !== undefined) record.note = value.note;
        if (value.ops !== undefined && value.ops.length > 0) record.ops = value.ops.map((o) => ({ ...o }));
        if (breached) {
          if (artifacts.committed === true) {
            if (state !== "FAILED" && state !== "FAILED_POST") {
              state = worstState(state, artifacts.committed_state ?? state);
            }
            record.note ??= options.signal?.aborted ? "RUN_INTERRUPTED" : overrunNote(budget.name);
          } else {
            record.outcome = "breached";
            const effect = applyBreach(budget, state, artifacts, true);
            state = effect.state;
            stopAfterBreach = effect.stop;
          }
        }
      } catch (e) {
        caught = e;
        record.duration_ms = clock.now() - t0;
        Object.assign(record, stepMemory(heap));
        if (e instanceof DeadlineExceeded) {
          // Check commit acceptance BEFORE applying any persist_post breach or writing a failure marker: once both
          // manifest and ledger have landed, optional post-commit work timing out (during shutdown or after stage wall
          // expiry) must preserve the committed run state and never record a contradictory failure marker.
          if (artifacts.committed === true) {
            state = artifacts.committed_state ?? state;
            record.outcome = "ok";
            record.note ??= options.signal?.aborted ? "RUN_INTERRUPTED" : overrunNote(budget.name);
            record.state = state;
            recordStep(record);
            if (options.signal?.aborted) continue;
            break;
          }
          record.outcome = "breached";
          record.error_code = e.code;
          const effect = applyBreach(budget, state, artifacts, false);
          state = effect.state;
          ctx.log.warn("run.step.breached", { wall_ms: budget.wall_ms, on_breach: budget.on_breach });
          if (options.signal?.aborted) {
            state = budget.name === "persist_post" ? worstState(state, "FAILED_POST") : "FAILED";
            failedStep = budget.name;
            record.state = state;
            recordStep(record, e);
            if (artifacts.committing !== true) await recordFailure(budget.name, "time_limit");
            break;
          }
          if (effect.stop) {
            failedStep = budget.name;
            record.state = state;
            recordStep(record, e);
            if (artifacts.committing !== true) await recordFailure(budget.name, "time_limit");
            break;
          }
        } else if (budget.name === "render" && e instanceof WardenError && e.exitCode === ExitCode.DEGRADED) {
          // row 8: a never-post refusal degrades the run to a failure-layout digest; render, persist and post still run.
          record.outcome = "failed";
          record.error_code = errorCode(e);
          state = worstState(state, "DEGRADED");
          ctx.log.warn("run.step.degraded", { code: wardenCode(e), error: errorInfo(e) });
        } else {
          if (artifacts.committed === true) {
            state = artifacts.committed_state ?? state;
            record.outcome = "ok";
            record.note ??= options.signal?.aborted ? "RUN_INTERRUPTED" : "POST_COMMIT_ERROR";
            record.state = state;
            recordStep(record);
            if (options.signal?.aborted) continue;
            break;
          }
          record.outcome = "failed";
          record.error_code = errorCode(e);
          state = budget.name === "persist_post" ? worstState(state, "FAILED_POST") : "FAILED";
          failedStep = budget.name;
          record.state = state;
          recordStep(record, e);
          ctx.log.error("run.step.failed", { code: wardenCode(e), error: errorInfo(e) });
          if (artifacts.committing !== true) {
            await recordFailure(
              budget.name,
              budget.name === "rules" && e instanceof ZodError ? "invalid_rules_input" : "error",
            );
          }
          if (e instanceof WardenError && (e.exitCode === 64 || e.exitCode === 65)) throw e;
          break;
        }
      }
      record.duration_ms = clock.now() - t0;
      Object.assign(record, stepMemory(heap));
      if (options.signal?.aborted) {
        // Once persist_post has committed both manifest and ledger, preserve the committed state and record the
        // interruption on post-commit work rather than conflicting with durable state.
        if (artifacts.committed === true) {
          if (state !== "FAILED" && state !== "FAILED_POST") {
            state = worstState(state, artifacts.committed_state ?? state);
          }
          record.state = state;
          if (budget.name === "persist_post") {
            recordStep(record, caught);
            continue;
          }
          record.note ??= "RUN_INTERRUPTED";
          recordStep(record, caught);
          break;
        }
        record.outcome = record.outcome === "ok" ? "failed" : record.outcome;
        record.error_code ??= "RUN_INTERRUPTED";
        state = budget.name === "persist_post" ? worstState(state, "FAILED_POST") : "FAILED";
        failedStep = budget.name;
        record.note ??= "RUN_INTERRUPTED";
        record.state = state;
        recordStep(record, caught);
        if (artifacts.committing !== true) await recordFailure(budget.name, "error");
        break;
      }
      record.state = state;
      recordStep(record, caught);
      if (stopAfterBreach) {
        failedStep = budget.name;
        if (artifacts.committed !== true && artifacts.committing !== true) {
          await recordFailure(budget.name, "time_limit");
        }
        break;
      }
    }

    // The receipts exactly as the manifest holds them (steps/common.ts coverageOf): the capture folds these, so the
    // record and the manifest agree after every regrade the normalise and diff steps made.
    observe(capture, (c) => c.settle([...(artifacts.plan?.receipts ?? []), ...artifacts.receipts]));
    const finished = new Date(clock.now()).toISOString();
    const summary = summarise({
      run_id,
      instance_id: run.instance_id,
      state,
      started,
      finished,
      failed_step: failedStep,
      steps,
      coverage: coverageSummary(artifacts.plan, artifacts.receipts, artifacts.controls, artifacts.issues),
      self_drift: artifacts.self_drift,
    });
    const exitBudget = budgets.find((b) => b.name === "exit");
    recordStep({
      step: exitBudget?.step ?? budgets.length - 1,
      name: "exit",
      started: finished,
      duration_ms: 0,
      wall_ms: exitBudget?.wall_ms ?? null,
      outcome: "ok",
      state,
      note: `exit:${summary.exit_code}`,
    });
    logUnread(log, [...(artifacts.plan?.receipts ?? []), ...artifacts.receipts]);
    log.info("run.summary", {
      summary: summaryFields(summary),
      ...(firstScanTriggeredAt === null ? {} : { firstScanTriggeredAt }),
    });
    return { run_id, state, summary, artifacts, steps, gate: verdict };
  } finally {
    try {
      await artifacts.deliveryRecorded;
    } finally {
      await writes.drain(options.hardSignal);
      if (options.clients === undefined) clients.destroy();
    }
  }
}

// `warden run`: the default command and the one CronJob's entry (amendment).
function bootProbe(
  options: RunOptions,
  env: ProxyEnv,
  requestHandler: ReturnType<typeof scanRequestHandler> | undefined,
): AwsTimeProbe | null {
  if (options.awsTime !== undefined) return options.awsTime;
  if (requestHandler === undefined) return null;
  let region: Region;
  try {
    region = resolveHomeRegion(env);
  } catch {
    return null;
  }
  return stsTimeProbe(region, requestHandler);
}

/** How long an active run item may wind down after SIGTERM/SIGINT inside the pod's 30 s grace period. */
export const RUN_SHUTDOWN_GRACE_MS = 20_000;

export interface RunCommandDeps {
  clock?: Clock;
  lifecycle?: (options: RunOptions) => Promise<RunResult>;
  stages?: () => Pick<RunOptions, "stages" | "baseline"> & Partial<RunOptions>;
  // The log profile's config (WARDEN_LOG_CONFIG), loaded with the run's needs.
  loadLog?: (ctx: Parameters<CommandHandler>[0]) => LoadedConfig;
  // The tick's work (run/tick-work.ts). Absent: the deployed one (run/tick-build.ts) when the install watches AWS.
  tick?: (call: TickCall) => Promise<TickWorkResult>;
  // Where the cadence keeps its last answered mark and overrun streak (state `cadence/state.json`). Absent: the state
  // bucket's when the install watches AWS; null: none, and `no_tick` and the cross-pod streak go unmeasured.
  cadenceStore?: CadenceStore | null;
  // Optional external cancellation signal combined with the context's and the command's SIGTERM/SIGINT listeners.
  signal?: AbortSignal;
  // Bounded cleanup window after termination begins before an unresponsive run item is cut off.
  shutdownGraceMs?: number;
}

function loadLogConfig(ctx: Parameters<CommandHandler>[0]): LoadedConfig {
  const env = ctx.env ?? process.env;
  return loadConfig({
    paths: { ...resolvePaths(ctx.paths, env), configFile: env.WARDEN_LOG_CONFIG ?? "" },
    env,
    needs: NEEDS_RUN,
    // On ECS no namespace file exists: the log profile's namespace is asserted on the task's cluster, as the main config's.
    ...(ctx.ecsTask === undefined ? {} : { ecsTask: ctx.ecsTask }),
  });
}

// Two triggers no run has answered yet are one: the newer mark, both windows (the run reads the lane over both).
function mergeTriggers(a: TickTrigger | null, b: TickTrigger | null): TickTrigger | null {
  if (a === null || b === null) return a ?? b;
  return {
    mark: Math.max(a.mark, b.mark),
    window: { from: Math.min(a.window.from, b.window.from), to: Math.max(a.window.to, b.window.to) },
    fresh: Math.max(a.fresh, b.fresh),
    ...(a.customOnly && b.customOnly ? { customOnly: true } : {}),
  };
}

function itemAnswer(result: RunResult): ItemAnswer {
  if (result.skipped?.reason === "unreadable") {
    return { outcome: "unread", cause: result.skipped.cause ?? "UnknownError" };
  }
  if (result.skipped !== undefined) return { outcome: "not_due" };
  const interval = result.gate?.interval_seconds;
  const triggered = result.gate?.trigger === "tick" ? { triggered: true } : {};
  return interval === undefined
    ? { outcome: "ran", ...triggered }
    : { outcome: "ran", period_ms: interval * 1000, ...triggered };
}

function outcomeOf(result: RunResult): RunOutcome {
  return runOutcome({ state: result.state, self_drift: result.artifacts.self_drift });
}

/** Whether a tick asks for a log run: a finding no board holds, or a trail start (that closes a held window). */
export function tickAsks(w: Pick<TickWorkResult, "trigger" | "starts">): boolean {
  return (w.trigger?.fresh ?? 0) > 0 || (w.starts ?? 0) > 0;
}

// The tick's closed counts for the log line: what it read, what it described, what the rules did.
export function tickFields(w: TickWorkResult) {
  return {
    reasons: w.reasons,
    lane_objects: w.lane?.objects ?? 0,
    lane_events: w.lane?.events ?? 0,
    lane_complete: w.lane?.complete ?? false,
    refresh_targets: w.refresh?.targets ?? 0,
    refresh_found: w.refresh?.run.outcomes.found ?? 0,
    refresh_not_reached: w.refresh?.run.outcomes.not_reached ?? 0,
    refresh_unrouted: w.refresh?.run.outcomes.unrouted ?? 0,
    rules_evaluated: w.rules?.evaluated ?? 0,
    rules_findings: w.rules?.findings ?? 0,
    records_made: w.records?.made ?? 0,
    records_gone: w.records?.gone ?? 0,
    records_unrecorded: w.records?.unrecorded ?? 0,
    records_written: w.records?.written ?? false,
    state_findings: w.rules?.state?.findings ?? 0,
    signals: w.signals.length,
    vulns: w.vulns?.status ?? ("none" as const),
    vulns_new: w.vulns?.new_matches ?? 0,
    fresh: w.trigger?.fresh ?? 0,
    trail_starts: w.starts ?? 0,
    boards_read: w.trigger?.open_read ?? false,
    rules_input: (w.rules?.inputs ?? []).map((r) => ({ rule: logId("rule_id", r.rule), events: r.events })),
    rules_failed: (w.rules?.failures ?? []).map((r) => ({
      rule: logId("rule_id", r.rule),
      error: closedMember(RULE_ERROR_NAMES, r.error),
    })),
    findings_rejected: (w.rules?.rejections ?? []).map((r) => ({
      rule: logId("rule_id", r.rule),
      finding: logId("finding_id", r.finding),
      invariants: r.invariants,
      fields: r.fields.map((f) => logId("field_path", f)),
    })),
  };
}

// the push step's staged notify values, read from Secret wardensec-push-staged where the scanner CronJob mounts it
// (src/config/paths.ts pushStagedDir).
export const PUSH_STAGED_NOTIFY_MAX = 64;
export async function stagedNotifyAddresses(ctx: StepContext): Promise<readonly string[]> {
  let text: string;
  try {
    text = await readFile(join(ctx.run.paths.pushStagedDir, "notify_address"), "utf8");
  } catch (e) {
    if ((e as { code?: unknown }).code === "ENOENT") return [];
    throw e;
  }
  return [
    ...new Set(
      text
        .split("\n")
        .map((l) => l.replace(/\r$/u, ""))
        .filter((l) => l !== "" && l.length <= 512),
    ),
  ].slice(0, PUSH_STAGED_NOTIFY_MAX);
}

// the courier key, derived in the pod from the staged webhook_signing_key the same Secret carries.
export async function stagedCourierKey(ctx: StepContext, expected: string | null): Promise<CourierSigner | null> {
  let text: string;
  try {
    text = await readFile(join(ctx.run.paths.pushStagedDir, "webhook_signing_key"), "utf8");
  } catch (e) {
    if ((e as { code?: unknown }).code === "ENOENT") return null;
    throw e;
  }
  const value = text.replace(/\r?\n$/u, "");
  if (value === "") return null;
  if (expected === null || createHash("sha256").update(value, "utf8").digest("hex") !== expected) {
    throw new Error("the staged signing key is not the one the approvers staged last");
  }
  return stagedCourierSigner(value);
}

/** The deployed run's stage seams: the ones makeRunCommand builds its stages with when no caller stands in. */
export function deployedStageSeams(env: ProxyEnv = process.env) {
  return {
    laneChecks: awsliteLaneChecks,
    defendTrail: awsliteDefendTrail,
    footprint: awsliteFootprint,
    readFlowLogs,
    s3Path: liveS3PathClients,
    observeReads: liveObserveReads,
    cloudFrontReads: liveCloudFrontReads,
    advisories: sdkAdvisories,
    vendorPacks: sdkVendorPacks,
    slackWebhooks: stagedNotifyAddresses,
    slackTransport: webhookTransport(env),
    courierSigner: stagedCourierKey,
  } as const;
}

function isAbortError(error: unknown): boolean {
  if (error instanceof AbortedError) return true;
  return typeof error === "object" && error !== null && (error as { name?: unknown }).name === "AbortError";
}

async function awaitUntilHardStop<T>(
  work: Promise<T>,
  hardSignal: AbortSignal,
): Promise<{ settled: true; value: T } | { settled: false }> {
  const settled = work.then((value) => ({ settled: true as const, value }));
  // Prevent an unhandled rejection if the command shutdown deadline expires before work rejects.
  settled.catch(() => undefined);
  if (hardSignal.aborted) return { settled: false };
  let onAbort: (() => void) | undefined;
  const cutoff = new Promise<{ settled: false }>((resolve) => {
    onAbort = () => resolve({ settled: false });
    hardSignal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([settled, cutoff]);
  } finally {
    if (onAbort !== undefined) hardSignal.removeEventListener("abort", onAbort);
  }
}

export function makeRunCommand(deps: RunCommandDeps = {}): CommandHandler {
  return async (ctx) => {
    const config = ctx.config;
    if (config === undefined) throw new UsageError("run needs a loaded configuration");
    const env = ctx.env ?? process.env;
    const clock = deps.clock ?? systemClock;
    const lifecycle = deps.lifecycle ?? runLifecycle;
    // The deployed run makes the lane's sweep checks with its own sessions; a caller that stands in its stages makes none.
    const stages = deps.stages ?? (() => buildStages(deployedStageSeams(env)));
    const loadLog = deps.loadLog ?? loadLogConfig;
    const shutdownGraceMs = Math.max(0, deps.shutdownGraceMs ?? RUN_SHUTDOWN_GRACE_MS);
    // Off unless the install says on: the switch is LOG_PROFILE's inverse, rendered onto the CronJob.
    const logOn = env.WARDEN_LOG_SUSPENDED === "false" && (env.WARDEN_LOG_CONFIG ?? "") !== "";
    // Only the ECS start's verified task context establishes that there is no resident Kubernetes cluster.
    // Do not probe its service-account token: the ECS image deliberately grants no read at that path.
    const resident =
      ctx.ecsTask === undefined ? {} : { resident: {}, ...(ctx.ecsWriter && { ecsWriter: ctx.ecsWriter }) };
    const results: Partial<Record<RunItem, RunResult>> = {};
    let thrown: unknown = null;
    // One cancellation controller and one command-wide shutdown deadline measured from termination.
    const stop = new AbortController();
    const hardStop = new AbortController();
    const commandDone = new AbortController();
    let hardArmed = false;
    const armHardDeadline = () => {
      if (hardArmed) return;
      hardArmed = true;
      void clock.sleep(shutdownGraceMs, commandDone.signal).then(
        () => {
          if (!commandDone.signal.aborted && !hardStop.signal.aborted) hardStop.abort(new AbortedError());
        },
        () => undefined,
      );
    };
    const onStop = () => {
      if (!stop.signal.aborted) stop.abort(new AbortedError());
      armHardDeadline();
    };
    process.on("SIGTERM", onStop);
    process.on("SIGINT", onStop);
    const cancels = [deps.signal, ctx.signal].filter((s) => s !== undefined);
    for (const cancel of cancels) {
      if (cancel.aborted) onStop();
      else cancel.addEventListener("abort", onStop, { once: true });
    }
    // The deployed tick and cadence store, for an install that watches AWS and that no caller stood in for.
    const awsOn = config.config.aws?.enabled === true;
    let deployed: ReturnType<typeof productionTick> | null = null;
    const tickWrites = new OptionalWrites();
    // Everything the command started that has not ended, whether or not it is still waited for.
    const underWay = new Set<Promise<unknown>>();
    const started = <T>(work: Promise<T>): Promise<T> => {
      underWay.add(work);
      const ended = () => underWay.delete(work);
      work.then(ended, ended);
      return work;
    };
    // What the ticks find about the lane (LANE_STALLED) before the sweep begins, filed with the sweep's self signals.
    const tickSignals: SelfSignal[] = [];
    // The newest trigger a tick raised that no log item has taken yet.
    let pendingTrigger: TickTrigger | null = null;
    let observedTick: { mark: number; work: TickWorkResult } | null = null;
    let cadenceSignals: CadenceSignal[] = [];
    try {
      deployed =
        deps.tick === undefined && deps.cadenceStore === undefined && awsOn
          ? productionTick({
              config,
              customWakeOn: logOn,
              env,
              log: ctx.log,
              clock,
              home_region: resolveHomeRegion(env),
              paths: resolvePaths(ctx.paths, env as NodeJS.ProcessEnv),
              run_id: ulid(clock.now(), randomBytes(10)),
              signal: stop.signal,
            })
          : null;
      const tickDeployed = deployed;
      const tickWork = deps.tick ?? (tickDeployed === null ? null : (call: TickCall) => tickDeployed.run(call));
      const store = deps.cadenceStore === undefined ? (tickDeployed?.cadence ?? null) : deps.cadenceStore;
      const cadence = await awaitUntilHardStop(
        runCadence({
          clock,
          store,
          signal: stop.signal,
          hardSignal: hardStop.signal,
          items: dueList({
            mark: markAtOrBefore(clock.now()),
            log_profile: logOn,
          }),
          // The release's interval until the sweep's gate answers with the one it read from the fold (itemAnswer).
          sweep_period_ms: defaultSchedule().interval_seconds * 1000,
          // The tick's work: the lane's window, the targeted refresh and the hourly rule families (run/tick-work.ts).
          tick: async (call) => {
            const began = clock.now();
            observedTick = null;
            let outcome: TickOutcome = "ok";
            let work: TickWorkResult | null = null;
            let failure: ReturnType<typeof errorInfo> | null = null;
            if (tickWork !== null) {
              try {
                work = await tickWrites.run(() => started(tickWork(call)));
                // Work that outlived its wall is the failed tick it was cut off as: its signals and trigger still count,
                // and its result is never recorded as that tick's quick look.
                if (call.signal.aborted) outcome = "failed";
                else {
                  observedTick = { mark: call.mark, work };
                  outcome = work.outcome;
                }
                tickSignals.push(...work.signals);
              } catch (e) {
                outcome = "failed";
                failure = errorInfo(e);
              }
            } else if (awsOn) {
              outcome = "partial";
            }
            const said = {
              mark: isoTime(call.mark),
              late_s: Math.max(0, Math.round((began - call.mark) / 1000)),
              in_process: call.in_process,
              outcome,
              ...(work === null ? {} : tickFields(work)),
            };
            if (outcome === "failed")
              ctx.log.warn("cadence.tick", { ...said, ...(failure === null ? {} : { error: failure }) });
            else ctx.log.info("cadence.tick", { ...said });
            const fresh = work?.trigger?.fresh ?? 0;
            if (work !== null && tickAsks(work))
              pendingTrigger = mergeTriggers(pendingTrigger, {
                mark: call.mark,
                window: call.window,
                fresh,
                ...(work.trigger?.customOnly && !work.starts ? { customOnly: true } : {}),
              });
            return outcome;
          },
          ...(tickDeployed === null
            ? {}
            : {
                recordTick: (tick) =>
                  started(
                    tickDeployed.record(tick, observedTick?.mark === tick.mark ? observedTick.work : null, stop.signal),
                  ),
              }),
          take_trigger: () => {
            const t = pendingTrigger;
            pendingTrigger = null;
            return t;
          },
          give_back_trigger: (t) => {
            pendingTrigger = mergeTriggers(t, pendingTrigger);
          },
          run: async (item, signal, raised, prior, trigger) => {
            if (signal.aborted) return { outcome: "failed", cause: "Aborted" };
            try {
              if (item === "full") {
                const carried = carriedOverrun(prior, markAtOrBefore(clock.now()));
                const cadence_signals = carried === null ? [...raised] : [...raised, carried];
                const stageOpts = stages();
                const stageGrace = "graceMs" in stageOpts ? stageOpts.graceMs : undefined;
                const graceMs = Math.min(stageGrace ?? DEFAULT_GRACE_MS, shutdownGraceMs);
                const bounded = await awaitUntilHardStop(
                  lifecycle({
                    config,
                    log: ctx.log,
                    ...stageOpts,
                    ...resident,
                    signal,
                    hardSignal: hardStop.signal,
                    onWork: started,
                    graceMs,
                    cadence_signals,
                    tick_signals: [...tickSignals],
                  }),
                  hardStop.signal,
                );
                if (!bounded.settled) return { outcome: "failed", cause: "ShutdownTimeout" };
                results.full = bounded.value;
                return itemAnswer(bounded.value);
              }
              const logConfig = loadLog(ctx);
              const stageOpts = stages();
              const stageGrace = "graceMs" in stageOpts ? stageOpts.graceMs : undefined;
              const graceMs = Math.min(stageGrace ?? DEFAULT_GRACE_MS, shutdownGraceMs);
              const bounded = await awaitUntilHardStop(
                lifecycle({
                  config: logConfig,
                  log: ctx.log,
                  ...stageOpts,
                  ...resident,
                  signal,
                  hardSignal: hardStop.signal,
                  onWork: started,
                  graceMs,
                  ...(trigger === undefined ? {} : { lane: trigger }),
                }),
                hardStop.signal,
              );
              if (!bounded.settled) return { outcome: "failed", cause: "ShutdownTimeout" };
              // The planned log item's result is the pod's; a triggered one after it is told by its own log lines.
              if (results.log === undefined || trigger === undefined) results.log = bounded.value;
              return itemAnswer(bounded.value);
            } catch (e) {
              if (!(signal.aborted && isAbortError(e))) thrown ??= e;
              throw e;
            }
          },
        }),
        hardStop.signal,
      );
      if (cadence.settled) cadenceSignals = cadence.value.signals;
    } finally {
      await tickWrites.drain(hardStop.signal);
      // Before the lease is given up, a stopped run waits for the work it cut off, until the shutdown deadline.
      while (ctx.undrained !== undefined && stop.signal.aborted && underWay.size > 0 && !hardStop.signal.aborted)
        await awaitUntilHardStop(Promise.allSettled(underWay), hardStop.signal);
      commandDone.abort();
      process.removeListener("SIGTERM", onStop);
      process.removeListener("SIGINT", onStop);
      for (const cancel of cancels) cancel.removeEventListener("abort", onStop);
      deployed?.close();
      if (hardStop.signal.aborted || underWay.size > 0) ctx.undrained?.();
    }
    for (const s of cadenceSignals) {
      ctx.log.warn("cadence.signal", {
        code: s.code,
        severity: s.severity,
        at: isoTime(Date.parse(s.code === "TICK_SKIPPED" ? s.mark : s.due_at)),
        seconds: s.code === "TICK_SKIPPED" ? s.late_seconds : s.over_seconds,
        reason: s.code === "TICK_SKIPPED" ? s.reason : "overrun",
        streak: s.code === "SWEEP_OVERRUN" ? s.streak : 0,
      });
    }
    if (thrown !== null) throw thrown;
    const full = results.full;
    const log = results.log;
    if (full === undefined) {
      if (stop.signal.aborted) {
        return { kind: "run", outcome: { state: "FAILED", self_drift: false } };
      }
      throw new UsageError("the due list ran no scheduled check");
    }
    const outcome = tickOutcome(outcomeOf(full), log === undefined ? undefined : outcomeOf(log));
    const allDueCommitted = full.artifacts.committed === true && (!logOn || log?.artifacts.committed === true);
    if (stop.signal.aborted && outcome.state === "COMPLETE" && !allDueCommitted) {
      return { kind: "run", outcome: { ...outcome, state: "FAILED" } };
    }
    return { kind: "run", outcome };
  };
}

export const runCommand: CommandHandler = makeRunCommand();
