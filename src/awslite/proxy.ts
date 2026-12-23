import { Agent, type RequestOptions } from "node:https";
import { isIP, connect as tcpConnect } from "node:net";
import { connect as tlsConnect } from "node:tls";

// The proxy environment as the product reads it, for every outbound path: the scanner's SDK handler (src/net/http.ts)
// and the awslite transport (http.ts here) share this one resolver, and the awslite transport tunnels with the agent
// below (an http or https proxy; user:pass becomes Basic proxy credentials). Node builtins only: this file is in the closure of the Lambda zips (the notary, the gate), which reach no
// third-party code.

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
const SAFE_CAUSE = /^[A-Z][A-Z0-9_]{1,31}$/;

// A TLS agent whose sockets are CONNECT tunnels through an HTTP proxy. TLS is the request's own, end to end with the
// target: the proxy sees the host and port and nothing more. The tunnel opens within `connectTimeoutMs`.
export class ConnectTunnelAgent extends Agent {
  private readonly proxy: URL;
  constructor(
    proxyUrl: string,
    private readonly connectTimeoutMs: number,
    opts: { readonly keepAlive: boolean; readonly maxSockets: number; readonly timeout?: number },
  ) {
    super(opts);
    this.proxy = new URL(proxyUrl);
    if (this.proxy.protocol !== "http:" && this.proxy.protocol !== "https:") {
      throw new TypeError("the egress proxy is reached over http or https");
    }
    this.proxyAuth =
      this.proxy.username === "" && this.proxy.password === ""
        ? ""
        : `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(this.proxy.username)}:${decodeURIComponent(this.proxy.password)}`).toString("base64")}\r\n`;
  }
  private readonly proxyAuth: string;

  // Node calls this with the request's connection options and a callback (the asynchronous form of createConnection).
  override createConnection(options: RequestOptions, cb?: (err: Error | null, stream: Duplex) => void): undefined {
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
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const cleanup = (): void => {
      settled = true;
      clearTimeout(timer);
      socket.removeListener("error", onError);
      socket.removeListener("end", onEnd);
      socket.removeListener("data", onData);
    };
    const fail = (e: TunnelRefused): void => {
      if (settled) return;
      cleanup();
      socket.destroy();
      done(e);
    };
    const timer = setTimeout(
      () => fail(new TunnelRefused(target, undefined, undefined, "ETIMEDOUT")),
      this.connectTimeoutMs,
    );
    const onError = (e: NodeJS.ErrnoException): void => {
      const code = typeof e.code === "string" && SAFE_CAUSE.test(e.code) ? e.code : undefined;
      fail(new TunnelRefused(target, undefined, undefined, code));
    };
    const onEnd = (): void => fail(new TunnelRefused(target, undefined, undefined, "ECONNRESET"));
    const onData = (chunk: Buffer): void => {
      if (settled) return;
      chunks.push(chunk);
      size += chunk.length;
      const buffered = Buffer.concat(chunks, size);
      const end = buffered.indexOf("\r\n\r\n");
      if (end === -1) {
        if (size > MAX_CONNECT_REPLY_BYTES) fail(new TunnelRefused(target, undefined, undefined, "BAD_REPLY"));
        return;
      }
      const head = buffered.subarray(0, end).toString("latin1");
      const m = /^HTTP\/1\.[01] (\d{3})/.exec(head);
      if (m === null) {
        fail(new TunnelRefused(target, undefined, undefined, "BAD_REPLY"));
        return;
      }
      const status = Number(m[1]);
      if (status !== 200) {
        const values = head
          .split("\r\n")
          .slice(1)
          .filter((l) => l.toLowerCase().startsWith("x-wardensec-egress:"))
          .map((l) => l.slice("x-wardensec-egress:".length).trim());
        const refusal = values.length === 1 && REFUSAL_CODE.test(values[0] ?? "") ? values[0] : undefined;
        fail(new TunnelRefused(target, status, refusal, undefined));
        return;
      }
      // Whatever followed the reply belongs to the target's TLS; a proxy sends nothing before the client hello.
      if (buffered.length > end + 4) {
        fail(new TunnelRefused(target, undefined, undefined, "BAD_REPLY"));
        return;
      }
      cleanup();
      // The request's TLS options minus the tcp ones.
      const { port: _p, path: _path, ...tls } = options as Record<string, unknown>;
      const secure = tlsConnect({
        ...(tls as object),
        socket,
        servername: (tls.servername as string | undefined) ?? (isIP(host) === 0 ? host : undefined),
      });
      done(null, secure);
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
