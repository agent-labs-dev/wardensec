// The dedicated preview worker processes one queued request at a time.

import { setTimeout as sleep } from "node:timers/promises";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker } from "../aws/identity.js";
import type { LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { createRequestHandler } from "../net/http.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { previewGuards } from "../preview/guards.js";
import { type PreviewJobDeps, runPreviewJob } from "../preview/job.js";
import { stateSource } from "../preview/source.js";
import { deployGenerationOf, hubStackIn } from "../run/agents/ports.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { resolveAccounts, resolveOrg } from "../run/scope.js";
import { startHealthBeat } from "../runtime/health-beat.js";
import { awsErrorName } from "../state/errors.js";
import { currentReadCalls } from "../state/read-calls.js";
import { StateStore, ulidTimeMs } from "../state/s3.js";
import { laneEventContext } from "./lane.js";
import type { CommandHandler } from "./types.js";

const DAY_MS = 86_400_000;
const POLL_INTERVAL_MS = 60_000;

type PreviewPoll = PreviewJobDeps & { readonly close?: () => void };

export interface PreviewCommandDeps {
  /** Builds the job's dependencies; the production builder reads AWS. */
  readonly build?: (
    config: LoadedConfig,
    env: NodeJS.ProcessEnv,
    log: ObsLog,
    signal?: AbortSignal,
  ) => Promise<PreviewPoll>;
  /** Poll interval in watch mode (default 60_000 ms). */
  readonly pollIntervalMs?: number;
  /** Starts the sign of life the container health check reads, and returns its stop. Default: health-beat.ts. */
  readonly healthBeat?: () => () => void;
  /** Bounded interval for an already-started idempotent write to settle on shutdown. */
  readonly writeSettleMs?: number;
}

function awaitStop<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return work;
  if (signal.aborted) {
    work.catch(() => undefined);
    return Promise.reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

async function productionDeps(
  config: LoadedConfig,
  env: NodeJS.ProcessEnv,
  log: ObsLog,
  signal?: AbortSignal,
): Promise<PreviewPoll> {
  signal?.throwIfAborted();
  const home = resolveHomeRegion(env);
  const clients = new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log });
  try {
    const broker = new CredentialBroker({
      runId: ulid(Date.now()),
      partition: config.config.partition,
      stsRegion: home,
      spokeRoleName: config.config.spoke_role_name,
      clients,
      log,
      env,
    });
    const hub = await awaitStop(broker.hub(signal), signal);
    signal?.throwIfAborted();
    const [org, deployRoleGeneration] = await awaitStop(
      Promise.all([
        // ECS uses the last full scan because the task cannot enumerate the organization.
        config.hosting === "ecs" ? null : resolveOrg(clients, hub, config.config.org.mode, signal),
        hubStackIn({ broker, clients, hub_account: hub.account, home_region: home })
          .then(deployGenerationOf)
          .catch(() => null),
      ]),
      signal,
    );
    signal?.throwIfAborted();
    let set = org === null ? [] : resolveAccounts(config.config, org, hub.account).accounts;
    const s3 = clients.client("s3", { account: hub.account, region: home });
    const state = new StateStore({
      s3,
      bucket: config.config.state.bucket,
      instance_id: config.config.instance_id,
      log,
    });
    if (org === null && config.config.org.mode !== "none") {
      const head = await awaitStop(state.getLedgerHead(signal), signal);
      if (head?.instance_id === state.instance_id && head.profile === "full" && head.state !== "FAILED") {
        // Older ECS preview roles can read the head before they have permission to read manifests.
        const scan = await awaitStop(
          state.getManifest(head.run_id, signal).catch((error: unknown) => {
            if (awsErrorName(error) === "AccessDenied") return null;
            throw error;
          }),
          signal,
        );
        const role = scan?.coverage.organization?.role;
        if (
          scan &&
          scan.instance_id === head.instance_id &&
          scan.run_id === head.run_id &&
          scan.profile === "full" &&
          scan.chain_hash === head.chain_hash &&
          scan.state !== "FAILED" &&
          (role === "management" || role === "member")
        ) {
          set = scan.coverage.accounts.map((id) => ({ id, in_org: true }));
        }
      }
    }
    const ectx = laneEventContext(
      config,
      hub.account,
      set.filter((a) => a.in_org).map((a) => a.id as string),
      deployRoleGeneration,
      set.map((a) => a.id as string),
    );
    const clock = (): Date => new Date();
    return {
      close: () => clients.destroy(),
      store: state,
      readCalls: () => currentReadCalls(state, config.config, clock().getTime(), signal),
      source: stateSource({
        state,
        events: ectx,
        ulidTimeMs,
        sinceMs: Date.now() - 31 * DAY_MS,
        ...(signal === undefined ? {} : { signal }),
      }),
      guards: previewGuards(state, () => Date.now(), signal),
      instanceId: config.config.instance_id,
      clock,
      keyed: ectx.keyed,
      log,
      ...(signal === undefined ? {} : { signal }),
    };
  } catch (error) {
    clients.destroy?.();
    throw error;
  }
}

export function makePreviewCommand(deps: PreviewCommandDeps = {}): CommandHandler {
  return async (ctx) => {
    const config = ctx.config;
    if (config === undefined) throw new UsageError("preview needs a loaded configuration");
    const env = ctx.env ?? process.env;
    const pollIntervalMs = deps.pollIntervalMs ?? POLL_INTERVAL_MS;
    const stop = new AbortController();
    const onStop = () => {
      if (!stop.signal.aborted) stop.abort();
    };
    process.on("SIGTERM", onStop);
    process.on("SIGINT", onStop);
    const stopBeat = deps.healthBeat?.() ?? startHealthBeat({ log: ctx.log });
    const run = async () => {
      if (stop.signal.aborted) return { kind: "stopped" as const };
      let built: PreviewPoll;
      const building = (deps.build ?? productionDeps)(config, env, ctx.log, stop.signal);
      try {
        built = await awaitStop(building, stop.signal);
      } catch (error) {
        if (stop.signal.aborted) {
          // Shutdown can win the race just as the builder hands over its clients.
          void building.then(
            (poll) => poll.close?.(),
            () => undefined,
          );
          return { kind: "stopped" as const };
        }
        throw error;
      }
      try {
        if (stop.signal.aborted) return { kind: "stopped" as const };
        return await runPreviewJob({
          ...built,
          signal:
            built.signal === undefined || built.signal === stop.signal
              ? stop.signal
              : AbortSignal.any([built.signal, stop.signal]),
          ...(deps.writeSettleMs === undefined ? {} : { write_settle_ms: deps.writeSettleMs }),
        });
      } finally {
        built.close?.();
      }
    };
    try {
      if (ctx.command.name !== "preview" || !ctx.command.watch) {
        return { kind: "exit", code: (await run()).kind === "failed" ? ExitCode.PARTIAL : ExitCode.OK };
      }
      let retryMs = 1000;
      while (!stop.signal.aborted) {
        let delay = pollIntervalMs;
        try {
          await run();
          retryMs = 1000;
        } catch (error) {
          if (stop.signal.aborted) break;
          ctx.log.warn("preview.failed", { error: errorInfo(error) });
          delay = Math.min(retryMs, pollIntervalMs);
          retryMs = delay * 2;
        }
        if (stop.signal.aborted) break;
        await sleep(delay, undefined, { signal: stop.signal }).catch((error: unknown) => {
          if (!stop.signal.aborted) throw error;
        });
      }
      return { kind: "exit", code: ExitCode.OK };
    } finally {
      stopBeat();
      process.removeListener("SIGTERM", onStop);
      process.removeListener("SIGINT", onStop);
    }
  };
}

export const previewCommand: CommandHandler = makePreviewCommand();
