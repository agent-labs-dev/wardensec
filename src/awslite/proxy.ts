import type { ClientRequest } from "node:http";
import { Agent, type RequestOptions } from "node:https";
import { isIP, connect as tcpConnect } from "node:net";
import { type TLSSocket, connect as tlsConnect } from "node:tls";

// The proxy environment as the product reads it, for every outbound path: the scanner's SDK handler (src/net/http.ts)
// and the awslite transport (http.ts here) share this resolver, and that transport tunnels with the agent below. Node
// builtins only: the Lambda zips (the notary, the gate) hold this file and reach no third-party code.

export type ProxyEnv = Readonly<Record<string, string | undefined>>;

export function getEnv(env: ProxyEnv, key: string): string {
  return env[key.toLowerCase()] ?? env[key.toUpperCase()] ?? "";
}

function stripBrackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

export function noProxyList(env: ProxyEnv): string[] {
  return getEnv(env, "no_proxy")
    .toLowerCase()
    .split(/[,\s]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function shouldProxy(hostname: string, port: number, env: ProxyEnv): boolean {
  const host = stripBrackets(hostname.toLowerCase());
  const entries = noProxyList(env);
  if (entries.length === 0) return true;
  if (entries.includes("*")) return false;
  return entries.every((entry) => {
    // A trailing :port applies to a bracketed or colon-free host; a bare IPv6 literal keeps its colons.
    const m = /^(\[.+\]|[^:]+):(\d+)$/.exec(entry);
    const entryHost = stripBrackets(m?.[1] ?? entry);
    const entryPort = m?.[2] === undefined ? 0 : Number(m[2]);
    if (entryPort !== 0 && entryPort !== port) return true;
    if (!/^[.*]/.test(entryHost)) return host !== entryHost;
    const suffix = entryHost.startsWith("*") ? entryHost.slice(1) : entryHost;
    return !host.endsWith(suffix);
  });
}

export function defaultPort(protocol: string): number {
  return protocol.replace(/:$/, "") === "http" ? 80 : 443;
}

// The proxy URL a request to `url` must use, or null for a direct connection.
export function proxyForUrl(url: string | URL, env: ProxyEnv): string | null {
  const u = typeof url === "string" ? new URL(url) : url;
  const proto = u.protocol.replace(/:$/, "");
  if (proto !== "http" && proto !== "https") return null;
  const port = u.port === "" ? defaultPort(proto) : Number(u.port);
  if (!shouldProxy(u.hostname, port, env)) return null;
  const proxy = getEnv(env, `${proto}_proxy`) || getEnv(env, "all_proxy");
  return proxy === "" ? null : proxy;
}

// An https target's proxy: proxyForUrl's answer, else http_proxy (undici's order; the scanner keeps proxyForUrl).
export function awsProxyFor(url: string | URL, env: ProxyEnv): string | null {
  const viaScheme = proxyForUrl(url, env);
  if (viaScheme !== null) return viaScheme;
  const u = typeof url === "string" ? new URL(url) : url;
  if (u.protocol !== "https:" || !shouldProxy(u.hostname, u.port === "" ? 443 : Number(u.port), env)) return null;
  const fallback = getEnv(env, "http_proxy");
  return fallback === "" ? null : fallback;
}

/**
 * A proxy address as the environment writes it: `host:port` alone means http, as curl reads it. Throws without the
 * value, which may hold a password.
 */
export function parseProxyUrl(value: string): URL {
  const text = value.trim();
  const url = URL.parse(text.includes("://") ? text : `http://${text}`);
  if (url === null) throw new TypeError("the proxy address is not a URL");
  return url;
}

export function checkProxyScheme(proxy: URL): void {
  if (proxy.protocol !== "http:" && proxy.protocol !== "https:") {
    throw new TypeError("the egress proxy is reached over http or https");
  }
}

// Decodes what is percent-encoded and keeps any other "%" as written.
function decodeUserinfo(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

/** The Proxy-Authorization value for the credentials in a proxy URL, or null when it has none. */
export function proxyAuthorization(proxy: URL): string | null {
  if (proxy.username === "" && proxy.password === "") return null;
  const pair = `${decodeUserinfo(proxy.username)}:${decodeUserinfo(proxy.password)}`;
  return `Basic ${Buffer.from(pair).toString("base64")}`;
}

const MAX_CONNECT_REPLY_BYTES = 16 * 1024;
const REFUSAL_CODE = /^EGRESS_[A-Z_]{1,40}$/;

// The CONNECT to the proxy did not become a tunnel: the proxy answered with a status other than 200 (`status`, and
// `refusal` the closed code its X-Wardensec-Egress header named), or could not be reached, answered nothing in time or
// answered something that is not HTTP (`status` undefined, `cause` an errno-style code or a closed word).
export class TunnelRefused extends Error {
  override readonly name = "TunnelRefused";
  constructor(
    readonly target: string,
    readonly status: number | undefined,
    readonly refusal: string | undefined,
    readonly causeCode: string | undefined,
  ) {
    super(`CONNECT ${target} did not become a tunnel`);
  }
}

type Duplex = NonNullable<ReturnType<Agent["createConnection"]>>;
/** `wanted`: the request is not settled. */
export type TunnelOptions = RequestOptions & { readonly wanted?: () => boolean };
const SAFE_CAUSE = /^[A-Z][A-Z0-9_]{1,31}$/;

// A TLS agent whose sockets are CONNECT tunnels through an HTTP proxy. TLS is the request's own, end to end with the
// target: the proxy sees only the host and port. The request gets its socket once the target's TLS handshake ends,
// within `connectTimeoutMs`.
export class ConnectTunnelAgent extends Agent {
  private readonly proxy: URL;
  readonly opening = new Set<() => void>();
  constructor(
    proxyUrl: string,
    private readonly connectTimeoutMs: number,
    opts: { readonly keepAlive: boolean; readonly maxSockets: number; readonly timeout?: number },
  ) {
    super(opts);
    this.proxy = parseProxyUrl(proxyUrl);
    checkProxyScheme(this.proxy);
    const authorization = proxyAuthorization(this.proxy);
    this.proxyAuth = authorization === null ? "" : `Proxy-Authorization: ${authorization}\r\n`;
  }
  private readonly proxyAuth: string;

  // Node calls this with the request's options and a callback (the asynchronous form of createConnection).
  override createConnection(options: TunnelOptions, cb?: (err: Error | null, stream: Duplex) => void): undefined {
    const host = String(options.host ?? options.hostname ?? "");
    const port = Number(options.port ?? 443);
    const target = `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
    const done = (e: Error | null, s?: Duplex): void => cb?.(e as Error, s as Duplex);
    const viaTls = this.proxy.protocol === "https:";
    const proxyHost = this.proxy.hostname.replace(/^\[|\]$/g, "");
    const proxyPort = this.proxy.port === "" ? (viaTls ? 443 : 80) : Number(this.proxy.port);
    const socket = viaTls
      ? tlsConnect({
          host: proxyHost,
          port: proxyPort,
          servername: isIP(proxyHost) === 0 ? proxyHost : undefined,
          minVersion: "TLSv1.2",
        })
      : tcpConnect({ host: proxyHost, port: proxyPort });
    let buffered: Buffer = Buffer.alloc(0);
    let settled = false;
    let handshake: TLSSocket | undefined;
    const cleanup = (): void => {
      settled = true;
      clearTimeout(timer);
      this.opening.delete(recheck);
      release();
    };
    const release = (): void => {
      socket.removeListener("error", onError);
      socket.removeListener("end", onEnd);
      socket.removeListener("data", onData);
    };
    const drop = (): void => {
      cleanup();
      handshake?.destroy();
      socket.destroy();
    };
    const fail = (e: Error): void => {
      if (settled) return;
      drop();
      done(e);
    };
    const refuse = (cause?: string, status?: number, refusal?: string): void =>
      fail(new TunnelRefused(target, status, refusal, cause));
    const name = this.getName(options);
    // Node opens a queued request's tunnel with an earlier request's options.
    const recheck = (): void => {
      if (options.wanted?.() === false && this.requests[name] === undefined) drop();
    };
    this.opening.add(recheck);
    const timer = setTimeout(() => refuse("ETIMEDOUT"), this.connectTimeoutMs);
    const onError = (e: NodeJS.ErrnoException): void => {
      refuse(typeof e.code === "string" && SAFE_CAUSE.test(e.code) ? e.code : undefined);
    };
    const onEnd = (): void => refuse("ECONNRESET");
    const onData = (chunk: Buffer) => {
      if (settled) return;
      buffered = Buffer.concat([buffered, chunk]);
      const end = buffered.indexOf("\r\n\r\n");
      if (end === -1) return buffered.length > MAX_CONNECT_REPLY_BYTES ? refuse("BAD_REPLY") : undefined;
      const head = buffered.subarray(0, end).toString("latin1");
      const m = /^HTTP\/1\.[01] (\d{3})/.exec(head);
      if (m === null) return refuse("BAD_REPLY");
      const status = Number(m[1]);
      if (status !== 200) {
        const values = head
          .split("\r\n")
          .slice(1)
          .filter((l) => l.toLowerCase().startsWith("x-wardensec-egress:"))
          .map((l) => l.slice("x-wardensec-egress:".length).trim());
        const refusal = values.length === 1 && REFUSAL_CODE.test(values[0] ?? "") ? values[0] : undefined;
        return refuse(undefined, status, refusal);
      }
      // Whatever followed the reply belongs to the target's TLS; a proxy sends nothing before the client hello.
      if (buffered.length > end + 4) return refuse("BAD_REPLY");
      release();
      // The request's TLS options minus the tcp ones.
      const { port: _p, path: _path, ...tls } = options as Record<string, unknown>;
      const secure = tlsConnect({
        ...(tls as object),
        socket,
        servername: (tls.servername as string | undefined) ?? (isIP(host) === 0 ? host : undefined),
      });
      handshake = secure;
      secure.once("error", fail);
      secure.once("secureConnect", () => {
        if (settled) return;
        cleanup();
        secure.removeListener("error", fail);
        done(null, secure);
      });
    };
    socket.on("error", onError);
    socket.on("end", onEnd);
    socket.on("data", onData);
    socket.once(viaTls ? "secureConnect" : "connect", () => {
      socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${this.proxyAuth}Proxy-Connection: close\r\n\r\n`);
    });
    return undefined;
  }
}

/** Takes a settled request out of its agent's queue and drops each opening tunnel nobody needs. */
export function retire(agent: Agent, request: ClientRequest): void {
  const queues = agent.requests as Record<string, ClientRequest[]>;
  for (const [name, queue] of Object.entries(queues)) {
    if (queue.includes(request)) queue.splice(queue.indexOf(request), 1);
    if (queue.length === 0) delete queues[name];
  }
  if (agent instanceof ConnectTunnelAgent) for (const recheck of agent.opening) recheck();
}
