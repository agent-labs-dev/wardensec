import { z } from "zod";
import { DEFAULT_RETRY } from "../../collectors/aws/ratelimit.js";
import { scanLimits } from "../../collectors/budget.js";
import { listAll } from "../../collectors/k8s/client.js";
import { type AccountId, PodName } from "../../model/index.js";
import { RunProfile } from "../../model/profile.js";
import { type ProbeResult, probeTcp } from "../../net/http.js";
import { type ClusterReads, sweepDied } from "../../obs/died.js";
import { errorInfo } from "../../obs/errors.js";
import { untrusted } from "../../obs/untrusted.js";
import { sinkPinMismatch } from "../analyse.js";
import { MirroredApiBudget, transportFor } from "../collect.js";
import { assertCollecting, type Composition, degrade } from "../composition.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../gate.js";
import type { RunArtifacts, Stage, StepContext } from "../lifecycle.js";
import { checkS3Path } from "../s3-path-check.js";
import { scanRead, scanReadTrust } from "../scan-read.js";
import { STATIC_REGIONS } from "../scope.js";
import { runStateStore } from "../state-store.js";
import { cadenceSelfSignal } from "../tick.js";
import { ensureComposition, errorToken, type StageDeps } from "./common.js";

// Defend's half of the self-check needs the scope step's authority fold, so it runs after collection:
// src/run/defend-checks.ts. Three seconds: a dropped SYN never answers, and the step's budget is not the probe's.
export const EGRESS_PROBE_TIMEOUT_MS = 3_000;

// A regional STS host that is not the home region's: its endpoint is not in the VPC, so the only way to it is out.
export function egressProbeHost(home: string): string {
  const region = STATIC_REGIONS.find((r) => r !== home) ?? "us-east-2";
  return `sts.${region}.amazonaws.com`;
}

// The stopped-run sweep (.4): every run of every profile looks for runs that stopped and Jobs that died before writing
// anything, and records each death once with its cause from the Job.
async function sweepStoppedRuns(ctx: StepContext, c: Composition, deps: StageDeps): Promise<void> {
  const config = ctx.run.config.config;
  try {
    const hub = await scanReadTrust("hub_session", () => ctx.broker.hub());
    const s3 =
      deps.state?.(ctx, hub).s3 ?? ctx.clients.client("s3", { account: hub.account, region: ctx.run.home_region });
    const base = runStateStore(ctx, s3);
    const ns = config.namespace;
    const list = async (path: string): Promise<unknown[] | null> => {
      const transport = await transportFor(ctx, c, deps);
      const items: unknown[] = [];
      const res = await scanRead("scope_discovery", () =>
        listAll(transport, path, {
          signal: ctx.signal,
          onPage: (p) => {
            items.push(...p.items);
            return true;
          },
        }),
      );
      return res.kind !== "ok" || res.value.error !== undefined || !res.value.exhausted ? null : items;
    };
    const cluster: ClusterReads = {
      jobs: () => list(`/apis/batch/v1/namespaces/${ns}/jobs`),
      pods: () => list(`/api/v1/namespaces/${ns}/pods`),
    };
    const hostname = PodName.safeParse(ctx.run.env.HOSTNAME);
    const died = await sweepDied({
      stores: RunProfile.options.map((p) => [p, base.withProfile(p)] as const),
      cluster,
      own: ctx.run.run_id,
      ownPod: hostname.success ? hostname.data : null,
      now: ctx.run.clock.now(),
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: ctx.log,
      signal: ctx.signal,
    });
    assertCollecting(c);
    c.died = died;
    for (const d of died.started) {
      c.signals.push({
        code: "RUN_STOPPED",
        account: hub.account,
        subject: d.run_id,
        facts: { stopped_before: "start", cause: d.cause },
      });
    }
  } catch (e) {
    assertCollecting(c);
    ctx.log.warn("died.sweep.unavailable", { error: errorInfo(e) });
  }
}

// The cadence's signals from before this run began (TICK_SKIPPED, a SWEEP_OVERRUN the last sweep left) are filed with
// the run's own, so a tick that missed its mark reaches the digest and the ledger and not the log alone.
async function raiseCadence(ctx: StepContext, c: Composition): Promise<void> {
  // What the ticks found about the lane are self signals already (LANE_STALLED).
  c.signals.push(...(ctx.run.tick_signals ?? []));
  const raised = ctx.run.cadence_signals ?? [];
  if (raised.length === 0) return;
  try {
    const hub = await scanReadTrust("hub_session", () => ctx.broker.hub());
    assertCollecting(c);
    for (const s of raised) c.signals.push(cadenceSelfSignal(s, { account: hub.account, region: ctx.run.home_region }));
  } catch {
    assertCollecting(c);
    // No hub session: the run fails at the steps that need one, and says so there.
  }
}

// The chart names the scan CronJob wardensec. Its node selector distinguishes the scanner's nodes from other workloads.
const ScanCronJob = z.looseObject({
  metadata: z.looseObject({ name: z.string().optional() }).optional(),
  spec: z
    .looseObject({
      jobTemplate: z
        .looseObject({
          spec: z
            .looseObject({
              template: z
                .looseObject({
                  spec: z.looseObject({ nodeSelector: z.record(z.string(), z.string()).optional() }).optional(),
                })
                .optional(),
            })
            .optional(),
        })
        .optional(),
    })
    .optional(),
});
const NODE_GROUP = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

async function scanNodeGroup(ctx: StepContext, c: Composition, deps: StageDeps): Promise<string | null> {
  const ns = ctx.run.config.config.namespace;
  try {
    const transport = await transportFor(ctx, c, deps);
    const items: unknown[] = [];
    const res = await scanRead("scope_discovery", () =>
      listAll(transport, `/apis/batch/v1/namespaces/${ns}/cronjobs`, {
        signal: ctx.signal,
        onPage: (p) => {
          items.push(...p.items);
          return true;
        },
      }),
    );
    if (res.kind !== "ok" || res.value.error !== undefined || !res.value.exhausted) return null;
    for (const item of items) {
      const job = ScanCronJob.safeParse(item);
      if (!job.success || job.data.metadata?.name !== "wardensec") continue;
      const group = job.data.spec?.jobTemplate?.spec?.template?.spec?.nodeSelector?.["node-group"];
      return group !== undefined && NODE_GROUP.test(group) ? group : null;
    }
    return null;
  } catch {
    return null;
  }
}

// The S3 gateway path (src/run/s3-path-check.ts), checked again on every full sweep in the hub's home region: its
// signals join the run's, its receipt the run's receipts, and a gap leaves the run PARTIAL, never clean. A run with no
// seam for it, or one that reads no AWS, makes no read.
async function checkS3PathStep(ctx: StepContext, a: RunArtifacts, c: Composition, deps: StageDeps): Promise<boolean> {
  const config = ctx.run.config.config;
  if (deps.s3Path === undefined || !config.aws.enabled || config.scan.profile !== "full") return true;
  let account: AccountId;
  try {
    account = (await scanReadTrust("hub_session", () => ctx.broker.hub())).account;
  } catch {
    // No hub session: the run fails at the steps that need one, and says so there.
    return true;
  }
  const region = ctx.run.home_region;
  const clients = deps.s3Path(ctx, { account, region });
  if (clients === null) return true;
  const result = await checkS3Path({
    ctx: {
      run_id: ctx.run.run_id,
      account,
      region,
      clock: ctx.run.clock,
      limiters: c.limiters,
      retry: DEFAULT_RETRY,
      budget: {
        api_calls: new MirroredApiBudget(ctx.limits.budget(account)),
        bytes_per_collector: scanLimits(ctx.run.config).bytes_per_collector,
        deadline_ms: ctx.run.clock.now() + ctx.deadline.remaining(),
      },
      log: ctx.log,
    },
    clients,
    partition: config.partition,
    nodeGroup: () => scanNodeGroup(ctx, c, deps),
  });
  assertCollecting(c);
  c.signals.push(...result.signals);
  a.receipts.push(result.receipt);
  if (result.gaps.length === 0) return true;
  // The sentences are the receipt's to carry; the line names the code and that the check is not complete.
  ctx.log.warn("selfcheck.finished", {
    code: result.path === "reused" ? "VPCE_POLICY_UNPINNED" : "VPCE_PATH_FOREIGN_INTERFACE",
    status: "partial",
  });
  degrade(c, "PARTIAL", "COLLECT_PARTIAL");
  return false;
}

export function stage(deps: StageDeps): Stage {
  return async (ctx, a) => {
    const c = ensureComposition(ctx, a, deps);
    let mismatch = false;
    try {
      const preflight = await c.sink.preflight();
      assertCollecting(c);
      c.preflight = preflight;
      // The sink's codes, written as their hashes.
      ctx.log.info("sink.preflight", {
        tiers: Object.entries(preflight.tiers).map(([slug, t]) => ({
          slug: untrusted(slug),
          ok: t.ok,
          codes: t.codes.map((code) => untrusted(code)),
          detail: t.detail === undefined ? null : untrusted(t.detail),
        })),
        codes: preflight.codes.map((code) => untrusted(code)),
      });
      mismatch = sinkPinMismatch(preflight.slack_pinned);
      if (mismatch) ctx.log.warn("sink.identity.mismatch", {});
    } catch (e) {
      assertCollecting(c);
      c.preflightError = errorToken(e);
      ctx.log.warn("sink.preflight.unavailable", { error: errorInfo(e) });
    }
    const host = egressProbeHost(ctx.run.home_region);
    let result: ProbeResult;
    try {
      result = await (deps.egressProbe ?? probeTcp)(host, 443, EGRESS_PROBE_TIMEOUT_MS);
    } catch {
      result = "error";
    }
    // This step may outlive its wall: past the close, what it still reads is no part of the run.
    assertCollecting(c);
    const dropped = result === "timeout" || result === "unreachable";
    c.egressProbe = { host, result, dropped };
    // The probed host is written as its hash; the manifest records it in clear.
    if (dropped) ctx.log.info("selfcheck.egress.closed", { host: untrusted(host), result });
    else ctx.log.warn("selfcheck.egress.open", { host: untrusted(host), result });
    ctx.log.warn("selfcheck.fingerprints.absent", {});
    await sweepStoppedRuns(ctx, c, deps);
    assertCollecting(c);
    await raiseCadence(ctx, c);
    const pathComplete = await checkS3PathStep(ctx, a, c, deps);
    assertCollecting(c);
    if (mismatch) {
      degrade(c, "DEGRADED", "SINK_PIN_MISMATCH");
      return { state: "DEGRADED", note: "SINK_PIN_MISMATCH" };
    }
    const note = dropped ? "EGRESS_DROPPED" : "EGRESS_ANSWERED";
    return pathComplete ? { note } : { state: "PARTIAL", note };
  };
}
