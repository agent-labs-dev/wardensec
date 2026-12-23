// `warden egress`: the egress proxy, the entry point of Deployment wardensec-egress. It reads its allowlist once
// from the mounted ConfigMap (src/egress/config.ts) and serves CONNECT on 3128 until SIGTERM. A document that does not
// parse stops it before anything listens: a proxy with no valid allowlist does not exist, and it never falls back to
// one. On ECS only, boot supplies a reader for the gate's current webhook hosts. The dedicated
// ALB key tunnel always uses its one fixed host.

import { lookup } from "node:dns/promises";
import { readFileSync } from "node:fs";
import type { Server } from "node:net";
import { albKeyTunnelConfig, ECS_ALB_KEY_TUNNEL_REGION_ENV } from "../egress/alb-key-route.js";
import {
  EGRESS_CONFIG_MAX_BYTES,
  EGRESS_CONFIG_PATH,
  EGRESS_LISTEN_PORT,
  parseEgressConfig,
} from "../egress/config.js";
import { createEgressProxy, type EgressProxyOptions, type Resolve } from "../egress/proxy.js";
import { ConfigInvalidError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { ECS_EGRESS_CONFIG_PATH } from "../runtime/ecs-paths.js";
import { EGRESS_CONFIG_SHA16_ENV, proxyAllowlistDrift } from "../selfcheck/proxy.js";
import type { CommandHandler } from "./types.js";
import { EGRESS_WORDS } from "./words.js";

/** How long open tunnels may finish after SIGTERM before they are closed (inside the pod's grace period). */
export const EGRESS_DRAIN_MS = 20_000;

export interface EgressCommandDeps {
  readonly read?: (path: string) => string;
  readonly listen?: (server: Server, port: number) => Promise<void>;
  readonly stopped?: () => Promise<void>;
  readonly proxy?: Partial<Pick<EgressProxyOptions, "resolve" | "dial" | "limits">>;
}

const readBounded = (path: string): string => {
  const b = readFileSync(path);
  if (b.length > EGRESS_CONFIG_MAX_BYTES) return "\u0000".repeat(EGRESS_CONFIG_MAX_BYTES + 1);
  return b.toString("utf8");
};

const listenOn = (server: Server, port: number): Promise<void> =>
  new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ port, host: "0.0.0.0" }, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

const untilSignal = (): Promise<void> =>
  new Promise((resolve) => {
    process.once("SIGTERM", () => resolve());
    process.once("SIGINT", () => resolve());
  });

// The tunnel has an IPv4-only route. The shared proxy still applies its public-address filter.
const resolveIpv4: Resolve = async (host) =>
  (await lookup(host, { all: true, family: 4 })).map(({ address }) => address);

export function egressCommandWith(deps: EgressCommandDeps = {}): CommandHandler {
  return async ({ log, env, webhookAllowed }) => {
    const tunnelRegion = env?.[ECS_ALB_KEY_TUNNEL_REGION_ENV];
    // On ECS the start wrote the allowlist to the task's private disk (runtime/ecs-boot.ts); a pod has it mounted.
    const path = env?.WARDEN_RUNTIME === "ecs" ? ECS_EGRESS_CONFIG_PATH : EGRESS_CONFIG_PATH;
    let text: string;
    if (tunnelRegion === undefined) {
      try {
        text = (deps.read ?? readBounded)(path);
      } catch {
        throw new ConfigInvalidError("CONFIG_MISSING", path, [{ path: "", message: EGRESS_WORDS.notMounted }]);
      }
    } else {
      if (tunnelRegion !== env?.AWS_REGION) {
        throw new ConfigInvalidError("CONFIG_INVALID", "env", [
          { path: ECS_ALB_KEY_TUNNEL_REGION_ENV, message: "the proxy must use its own region" },
        ]);
      }
      text = albKeyTunnelConfig(tunnelRegion);
    }
    const parsed = parseEgressConfig(text);
    if (!parsed.ok) {
      throw new ConfigInvalidError("CONFIG_INVALID", EGRESS_CONFIG_PATH, [
        { path: "", message: EGRESS_WORDS.refused(parsed.reason) },
      ]);
    }
    // The list must be the one the render addressed (src/selfcheck/proxy.ts): a drifted list never serves.
    const drift = tunnelRegion === undefined ? proxyAllowlistDrift(text, env?.[EGRESS_CONFIG_SHA16_ENV]) : null;
    if (drift !== null) {
      throw new ConfigInvalidError("CONFIG_INVALID", EGRESS_CONFIG_PATH, [
        { path: "", message: EGRESS_WORDS.drifted(drift.code, drift.reason) },
      ]);
    }
    const proxy = createEgressProxy({
      config: parsed.config,
      ...(tunnelRegion === undefined && env?.WARDEN_RUNTIME === "ecs" && webhookAllowed ? { webhookAllowed } : {}),
      log,
      ...(tunnelRegion === undefined ? {} : { resolve: resolveIpv4, upstreamPolicy: "public-ipv4-failover" }),
      ...deps.proxy,
    });
    await (deps.listen ?? listenOn)(proxy.server, EGRESS_LISTEN_PORT);
    log.info("egress.listening", { hosts: parsed.config.hosts.size });
    await (deps.stopped ?? untilSignal)();
    await proxy.close(EGRESS_DRAIN_MS);
    return { kind: "exit", code: ExitCode.OK };
  };
}

export const egressCommand: CommandHandler = egressCommandWith();
