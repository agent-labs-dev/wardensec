import { ClientFactory } from "../aws/clients.js";
import type { LoadedConfig } from "../model/config.js";
import { createRequestHandler } from "../net/http.js";
import type { ObsLog } from "../obs/log.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { StateStore } from "../state/s3.js";

// The analyst-side bundle: one read-only StateStore on s3://<state.bucket>/wardensec/<install id>/ under the caller's
// own credentials and AWS_REGION.

export interface BundleDeps {
  store?: (config: LoadedConfig, env: NodeJS.ProcessEnv, log: ObsLog) => StateStore;
}

export interface StoreHandle {
  store: StateStore;
  close(): void;
}

export function openStore(config: LoadedConfig, env: NodeJS.ProcessEnv, log: ObsLog, deps: BundleDeps): StoreHandle {
  if (deps.store !== undefined) return { store: deps.store(config, env, log), close: () => undefined };
  const region = resolveHomeRegion(env);
  const runId = ulid(Date.now());
  const clients = new ClientFactory({ runId, env, requestHandler: createRequestHandler(env), log });
  const store = new StateStore({
    s3: clients.client("s3", { region }),
    bucket: config.config.state.bucket,
    instance_id: config.config.instance_id,
    log,
  });
  return { store, close: () => clients.destroy() };
}

export function bundleUri(store: StateStore): string {
  return `s3://${store.bucket}/${store.prefix}/`;
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value).sort()) out[k] = sortKeys((value as Record<string, unknown>)[k]);
    return out;
  }
  return value;
}

// Human-readable JSON with sorted keys: the same order canonical JSON has, indented for a terminal.
export function pretty(value: unknown): string {
  return `${JSON.stringify(sortKeys(value), null, 2)}\n`;
}

export const SEP = " · ";

export function short(hash: string, n = 12): string {
  return hash.length > n ? `${hash.slice(0, n)}…` : hash;
}
