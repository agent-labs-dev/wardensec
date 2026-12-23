import { albKeySourceFor } from "../console/alb.js";
import { albPinsOf } from "../policy/enrolments.js";
import { StateStore } from "../state/index.js";
import { evaluateGate, type GateDeps, writeStartMarker } from "./gate.js";
import { gateFold, gateSources } from "./gate-fold.js";
import type { BaselineStage, RunGate, RunStages } from "./lifecycle.js";
import { scanReadTrust } from "./scan-read.js";
import { withStartDelay } from "./start-delay.js";
import type { StageDeps } from "./steps/common.js";
import { stagesFrom } from "./steps/registry.js";

// The composed pipeline: the tick gate and the stages the steps registry builds.

export { consoleEdgeReadsAfter, deadmanReadsAfter } from "./steps/collect_aws.js";
export { coverageOf, type StageDeps, ZERO_DIGEST } from "./steps/common.js";
export { rulesSeenFor } from "./steps/persist_post.js";
export {
  type BaselineCheck,
  type BaselineCheckInput,
  checkBaseline,
  completedRun,
  JOB_POD_TTL_MS,
  type PodDigest,
  type PodVerdict,
  refusedRunRequests,
  SCANNER_CONTAINER,
  STOPPED_MARKER_READS,
  type StoppedRun,
  SUCCESSFUL_JOBS_HISTORY_LIMIT,
  scannerDigest,
  signalsFromBaselineSkips,
  stoppedRuns,
  verifyDigest,
} from "./steps/scope.js";
export { EGRESS_PROBE_TIMEOUT_MS, egressProbeHost } from "./steps/selfcheck.js";

export interface ComposedStages {
  stages: RunStages;
  baseline: BaselineStage;
  gate: RunGate;
}

// The tick gate's own wiring (src/run/gate.ts): one S3 client on the hub session, no lock verification (that belongs to
// the baseline step and costs two calls every tick), and the start marker written the moment the gate commits so the
// console can tell a tick from a run before the run has computed anything; then a scheduled full run's random start
// delay (run/start-delay.ts).
export function runGate(deps: StageDeps = {}): RunGate {
  const gate: RunGate = async (ctx) => {
    const config = ctx.run.config;
    const hub = await scanReadTrust("hub_session", () => ctx.broker.hub());
    const s3 =
      deps.gateState?.(ctx, hub) ?? ctx.clients.client("s3", { account: hub.account, region: ctx.run.home_region });
    const store = new StateStore({
      s3,
      bucket: config.config.state.bucket,
      instance_id: config.config.instance_id,
      profile: config.config.scan.profile,
      log: ctx.log,
    });
    const { schedule, policy, keeperKeys, beforeFirstSignature } = await gateFold(
      ctx,
      deps,
      store,
      gateSources(ctx, deps, hub, s3),
    );
    const startedAt = Date.parse(ctx.run.started);
    const gateDeps: GateDeps = {
      config,
      schedule,
      beforeFirstSignature,
      store,
      run_id: ctx.run.run_id,
      now: new Date(ctx.run.clock.now()),
      clock: ctx.run.clock,
      ...(Number.isFinite(startedAt) ? { started_at_ms: startedAt } : {}),
      ...(ctx.signal === undefined ? {} : { signal: ctx.signal }),
      log: ctx.log.child({ module: "run.gate" }),
      hostname: ctx.run.env.HOSTNAME,
      keeper_keys: keeperKeys,
      alb_keys: deps.albKeys !== undefined ? deps.albKeys(ctx) : albKeySourceFor(albPinsOf(config.config.console)),
      ...(ctx.run.lane === undefined
        ? {}
        : {
            trigger: ctx.run.lane,
          }),
    };
    const verdict = await evaluateGate(gateDeps);
    if (!verdict.run) return verdict;
    const witnessed = await writeStartMarker(gateDeps, verdict);
    return {
      ...verdict,
      ...(witnessed && verdict.initial ? { firstScanTriggeredAt: gateDeps.now.getTime() } : {}),
      ...(policy === null ? {} : { policy }),
      ...(config.config.scan.profile === "full" ? { recordFailure: store.putRunFailure.bind(store) } : {}),
    };
  };
  return withStartDelay(gate, deps.startDelaySeconds);
}

export function buildStages(deps: StageDeps = {}): ComposedStages {
  return { gate: runGate(deps), ...stagesFrom(deps) };
}
