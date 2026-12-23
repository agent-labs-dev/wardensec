import { request } from "node:https";
import type { EdgeProbe, ProbeResult } from "./checks/types.js";

// The edge from outside (R1): one HTTPS GET to the console or signing address, as a stranger's browser would send it.

export const PROBE_TIMEOUT_MS = 4000;

const HOST_HEADER = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const PATH = /^\/[A-Za-z0-9/._~-]{0,255}$/;
const ERROR_CODE = /^[A-Z][A-Z0-9_]{1,39}$/;

export class ProbeError extends Error {
  readonly code: string;

  constructor(code: string) {
    super(`probe failed: ${code}`);
    this.name = "ProbeError";
    this.code = code;
  }
}

export interface HttpsGetOptions {
  hostname: string;
  path: string;
  host: string;
  timeoutMs: number;
}

export type HttpsGet = (opts: HttpsGetOptions) => Promise<ProbeResult>;

function codeOf(e: unknown): string {
  const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : undefined;
  return typeof code === "string" && ERROR_CODE.test(code) ? code : "ERROR";
}

export const nodeHttpsGet: HttpsGet = (opts) =>
  new Promise<ProbeResult>((resolve, reject) => {
    const req = request(
      {
        hostname: opts.hostname,
        port: 443,
        path: opts.path,
        method: "GET",
        servername: opts.hostname,
        headers: { host: opts.host, accept: "text/html", "user-agent": "wardensec-install-probe" },
        agent: false,
        timeout: opts.timeoutMs,
      },
      (res) => {
        const location = res.headers.location;
        resolve({ status: res.statusCode ?? 0, location: typeof location === "string" ? location : null });
        res.destroy();
      },
    );
    req.on("timeout", () => req.destroy(new ProbeError("ETIMEDOUT")));
    req.on("error", (e) => reject(e instanceof ProbeError ? e : new ProbeError(codeOf(e))));
    req.end();
  });

export const CONTROL_URL_HOST = "aws.amazon.com";

export function edgeProbe(opts: { hosts: readonly string[]; get?: HttpsGet; timeoutMs?: number }): EdgeProbe {
  const hosts = new Set(opts.hosts);
  const get = opts.get ?? nodeHttpsGet;
  const timeoutMs = opts.timeoutMs ?? PROBE_TIMEOUT_MS;
  return {
    reachable: () =>
      get({ hostname: CONTROL_URL_HOST, path: "/", host: CONTROL_URL_HOST, timeoutMs }).then(
        () => true,
        () => false,
      ),
    get(url: string, probeOpts?: { host?: string }): Promise<ProbeResult> {
      let target: URL;
      try {
        target = new URL(url);
      } catch {
        return Promise.reject(new ProbeError("EINVALIDURL"));
      }
      const path = `${target.pathname}`;
      if (
        target.protocol !== "https:" ||
        target.username !== "" ||
        target.password !== "" ||
        target.port !== "" ||
        target.hash !== "" ||
        url.includes("?") ||
        !hosts.has(target.hostname) ||
        !PATH.test(path)
      ) {
        return Promise.reject(new ProbeError("EPROBENOTALLOWED"));
      }
      const host = probeOpts?.host ?? target.hostname;
      if (!HOST_HEADER.test(host)) return Promise.reject(new ProbeError("EPROBENOTALLOWED"));
      return get({ hostname: target.hostname, path, host, timeoutMs });
    },
  };
}
