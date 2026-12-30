import { type ClientRequest, Agent as HttpAgent, request as httpRequest, type IncomingMessage } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { isIP, type Socket, connect as tcpConnect } from "node:net";
import { PassThrough, Readable } from "node:stream";
import { type TLSSocket, connect as tlsConnect } from "node:tls";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import { HttpsProxyAgent, type HttpsProxyAgentOptions } from "https-proxy-agent";
import { EGRESS_REFUSAL_HEADER, type EgressRefusal, egressRefusalOf } from "../egress/refusals.js";

// Every HTTP request the scanner makes goes through this module: SDK clients receive the routing handler, the sink and
// k8s callers use `request`.

import {
  checkProxyScheme,
  defaultPort,
  getEnv,
  type ProxyEnv,
  parseProxyUrl,
  proxyAuthorization,
  proxyForUrl,
  shouldProxy,
} from "../awslite/proxy.js";

export { defaultPort, noProxyList, type ProxyEnv, proxyForUrl, shouldProxy } from "../awslite/proxy.js";

export interface AgentOptions {
  keepAlive?: boolean;
  maxSockets?: number;
  maxProxySockets?: number;
  // Bound on opening a tunnel (TCP connect, the proxy's reply and the target's TLS handshake); the handler's connection
  // timeout.
  connectTimeoutMs?: number;
}

export interface HttpAgents {
  https: HttpsAgent;
  http: HttpAgent;
  // null when the environment names no HTTPS proxy: every request is direct.
  proxy: HttpsProxyAgent<string> | null;
  proxyUrl: string | null;
}

export const DEFAULT_CONNECTION_TIMEOUT_MS = 5_000;
export const DEFAULT_REQUEST_TIMEOUT_MS = 60_000;
// One response is one page; the collectors' byte budgets are per scope, this is the guard against a body that never
// ends being buffered without bound.
export const DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
// A CONNECT reply is a status line and a few headers; more is not a proxy.
export const MAX_CONNECT_REPLY_BYTES = 16 * 1024;

export type TunnelFailure = "ProxyDenied" | "TunnelFailed";

// The CONNECT to the egress proxy did not become a tunnel. ProxyDenied: the proxy answered with a status other than 200,
// and `refusal` is the closed code its X-Wardensec-Egress header named (src/egress/proxy.ts). Whether it is retried is
// the collectors' call by that code (collectors/aws/errors.ts): a policy refusal never is, a busy proxy is.
export class ProxyTunnelError extends Error {
  readonly refusal: EgressRefusal | undefined;
  constructor(
    readonly code: TunnelFailure,
    message: string,
    readonly status?: number,
    options?: ErrorOptions & { refusal?: EgressRefusal },
  ) {
    super(message, options);
    this.name = code;
    this.refusal = options?.refusal;
  }
}

// The refusal code a CONNECT reply's head names: one header line, its value checked against the closed set and the
// reply's status, so no other text from the reply is ever carried.
function refusalIn(head: string, status: number): EgressRefusal | undefined {
  const name = `${EGRESS_REFUSAL_HEADER.toLowerCase()}:`;
  const values = head
    .split("\r\n")
    .slice(1)
    .filter((l) => l.toLowerCase().startsWith(name))
    .map((l) => l.slice(name.length).trim());
  return values.length === 1 ? egressRefusalOf(values[0], status) : undefined;
}

// The subset of AbortSignal the SDK hands its handler (@smithy/types declares its own shape).
interface AbortLike {
  readonly aborted: boolean;
  addEventListener?(type: "abort", listener: () => void, options?: { once?: boolean }): void;
  removeEventListener?(type: "abort", listener: () => void): void;
}

function abortError(): Error {
  const e = new Error("request aborted");
  e.name = "AbortError";
  return e;
}

function timeoutError(message: string, code?: string): Error {
  return Object.assign(
    new Error(message),
    code === undefined ? { name: "TimeoutError" } : { name: "TimeoutError", code },
  );
}

// The routing handler's abort signal, keyed by the request's headers object: NodeHttpHandler hands its agent no signal,
// but builds the ClientRequest from `request.headers` by reference and Node passes that object through to the agent's
// connect(), so a tunnel can be torn down at the abort instead of at its timeout.
const TUNNEL_SIGNALS = new WeakMap<object, AbortLike>();

type ConnectOpts = Parameters<HttpsProxyAgent<string>["connect"]>[1];

function servernameFor(host: string | undefined): string | undefined {
  return host === undefined || host === "" || isIP(host) !== 0 ? undefined : host;
}

// https-proxy-agent with its CONNECT replaced.
export class TunnelAgent extends HttpsProxyAgent<string> {
  constructor(
    proxy: string,
    private readonly connectTimeoutMs: number,
    opts?: HttpsProxyAgentOptions<string>,
  ) {
    super(parseProxyUrl(proxy), opts);
  }

  override async connect(req: ClientRequest, opts: ConnectOpts): Promise<Socket> {
    // Refused here and not at construction: a proxy no request uses stops nothing.
    checkProxyScheme(this.proxy);
    const host = opts.host ?? "";
    const target = `${isIP(host) === 6 ? `[${host}]` : host}:${opts.port}`;
    const signal = TUNNEL_SIGNALS.get((opts as { headers?: object }).headers ?? {});
    return await new Promise<Socket>((resolve, reject) => {
      const socket =
        this.proxy.protocol === "https:"
          ? tlsConnect({
              ...this.connectOpts,
              servername: this.connectOpts.servername ?? servernameFor(this.proxy.hostname),
            })
          : tcpConnect(this.connectOpts);
      const chunks: Buffer[] = [];
      let size = 0;
      let settled = false;
      const tunnelFailed = (what: string, cause?: Error): ProxyTunnelError =>
        new ProxyTunnelError("TunnelFailed", `CONNECT ${target}: ${what}`, undefined, cause && { cause });
      let handshake: TLSSocket | undefined;
      const finish = (): void => {
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener?.("abort", onAbort);
        release();
      };
      const release = (): void => {
        socket.removeListener("error", onError);
        socket.removeListener("end", onEnd);
        socket.removeListener("readable", read);
      };
      const fail = (e: Error): void => {
        if (settled) return;
        finish();
        handshake?.destroy();
        socket.destroy();
        reject(e);
      };
      const timer = setTimeout(
        () =>
          fail(
            tunnelFailed(`no ${handshake === undefined ? "reply" : "TLS session"} within ${this.connectTimeoutMs} ms`),
          ),
        this.connectTimeoutMs,
      );
      const onAbort = (): void => fail(abortError());
      const onError = (e: NodeJS.ErrnoException): void => fail(tunnelFailed(e.code ?? e.name, e));
      const onEnd = (): void => fail(tunnelFailed("closed before a reply"));
      const read = (): void => {
        const chunk = socket.read() as Buffer | null;
        if (chunk === null) {
          socket.once("readable", read);
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
        const buffered = Buffer.concat(chunks, size);
        const end = buffered.indexOf("\r\n\r\n");
        if (end === -1) {
          if (size > MAX_CONNECT_REPLY_BYTES) fail(tunnelFailed("reply headers exceed the cap"));
          else read();
          return;
        }
        const head = buffered.subarray(0, end).toString("latin1");
        const status = /^HTTP\/1\.[01] (\d{3})/.exec(head);
        if (status === null) {
          fail(tunnelFailed("reply is not HTTP"));
          return;
        }
        const code = Number(status[1]);
        if (code !== 200) {
          const refusal = refusalIn(head, code);
          fail(
            new ProxyTunnelError(
              "ProxyDenied",
              `CONNECT ${target}: proxy answered ${code}`,
              code,
              refusal === undefined ? undefined : { refusal },
            ),
          );
          return;
        }
        release();
        const rest = buffered.subarray(end + 4);
        if (rest.length > 0) socket.unshift(rest);
        // Data may only flow once the HTTP client has attached its listeners to the socket it is handed.
        req.once("socket", (s) => setImmediate(() => s.resume()));
        if (!opts.secureEndpoint) {
          finish();
          resolve(socket);
          return;
        }
        // The request's TLS options minus the tcp ones; `path` would read as an IPC path.
        const {
          host: _host,
          port: _port,
          path: _path,
          ...tls
        } = opts as ConnectOpts & {
          path?: string;
          servername?: string;
        };
        const secure = tlsConnect({ ...tls, socket, servername: tls.servername ?? servernameFor(host) });
        handshake = secure;
        secure.once("error", fail);
        secure.once("secureConnect", () => {
          if (settled) return;
          finish();
          secure.removeListener("error", fail);
          resolve(secure);
        });
      };
      if (signal?.aborted) {
        fail(abortError());
        return;
      }
      signal?.addEventListener?.("abort", onAbort, { once: true });
      socket.on("error", onError);
      socket.on("end", onEnd);
      socket.write(this.connectPayload(target));
      read();
    });
  }

  private connectPayload(target: string): string {
    const headers = typeof this.proxyHeaders === "function" ? this.proxyHeaders() : { ...this.proxyHeaders };
    const authorization = proxyAuthorization(this.proxy);
    if (authorization !== null) headers["Proxy-Authorization"] = authorization;
    headers.Host = target;
    headers["Proxy-Connection"] ??= this.keepAlive ? "Keep-Alive" : "close";
    let payload = `CONNECT ${target} HTTP/1.1\r\n`;
    for (const [name, value] of Object.entries(headers)) {
      if (value === undefined) continue;
      payload += `${name}: ${Array.isArray(value) ? value.join(", ") : String(value)}\r\n`;
    }
    return `${payload}\r\n`;
  }
}

export function createAgents(env: ProxyEnv, options: AgentOptions = {}): HttpAgents {
  const base = { keepAlive: options.keepAlive ?? true, maxSockets: options.maxSockets ?? 32 };
  // A bounded pool must release idle tunnels to let requests for other destinations use its slots.
  const proxyOptions =
    options.maxProxySockets === undefined
      ? base
      : { ...base, keepAlive: false, maxTotalSockets: options.maxProxySockets };
  const proxyUrl = getEnv(env, "https_proxy") || getEnv(env, "all_proxy") || null;
  return {
    https: new HttpsAgent(base),
    http: new HttpAgent(base),
    proxy:
      proxyUrl === null
        ? null
        : new TunnelAgent(proxyUrl, options.connectTimeoutMs ?? DEFAULT_CONNECTION_TIMEOUT_MS, proxyOptions),
    proxyUrl,
  };
}

function raceAbort<T>(p: Promise<T>, signal: AbortLike | undefined): Promise<T> {
  if (signal === undefined || typeof signal.addEventListener !== "function") return p;
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(abortError());
    signal.addEventListener?.("abort", onAbort, { once: true });
    p.then(resolve, reject).finally(() => signal.removeEventListener?.("abort", onAbort));
  });
}

/** A body cut off past `maxBytes`. The object's ETag, when the headers named one, outlives the body. */
export class ResponseTooLarge extends Error {
  override readonly name = "ResponseTooLarge";
  constructor(
    readonly maxBytes: number,
    readonly etag: string | undefined,
  ) {
    super(`response body exceeds ${maxBytes} bytes`);
  }
}

interface BodyBounds {
  timeoutMs: number;
  maxBytes: number;
  etag: string | undefined;
  signal?: AbortLike;
}

// Reads a response body to its end under a timer and the abort signal, or destroys it.
function collectBounded(body: Readable, bounds: BodyBounds): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const done = (): void => {
      settled = true;
      clearTimeout(timer);
      bounds.signal?.removeEventListener?.("abort", onAbort);
      body.removeListener("data", onData);
      body.removeListener("end", onEnd);
      body.removeListener("error", onError);
      body.removeListener("close", onClose);
    };
    const fail = (e: Error): void => {
      if (settled) return;
      done();
      // The caller has this error. The stream repeats it, and a repeat nobody hears would end the process.
      body.on("error", () => undefined);
      body.destroy(e);
      reject(e);
    };
    const timer = setTimeout(
      () => fail(timeoutError(`response body not complete within ${bounds.timeoutMs} ms`)),
      bounds.timeoutMs,
    );
    const onAbort = (): void => fail(abortError());
    const onData = (chunk: Buffer): void => {
      size += chunk.length;
      if (size > bounds.maxBytes) {
        fail(new ResponseTooLarge(bounds.maxBytes, bounds.etag));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = (): void => {
      if (settled) return;
      done();
      resolve(Buffer.concat(chunks, size));
    };
    const onError = (e: Error): void => {
      if (settled) return;
      done();
      reject(e);
    };
    const onClose = (): void => fail(timeoutError("response body closed before its end", "ECONNRESET"));
    if (body.destroyed) {
      fail(timeoutError("response body closed before its end", "ECONNRESET"));
      return;
    }
    if (bounds.signal?.aborted) {
      fail(abortError());
      return;
    }
    bounds.signal?.addEventListener?.("abort", onAbort, { once: true });
    body.on("data", onData);
    body.on("end", onEnd);
    body.on("error", onError);
    body.on("close", onClose);
  });
}

type HandleArgs = Parameters<NodeHttpHandler["handle"]>;
type HandlerConfigs = ReturnType<NodeHttpHandler["httpHandlerConfigs"]>;

export interface RouteCounts {
  direct: number;
  proxied: number;
}

const MAX_TRACKED_HOSTS = 512;

export interface ResponseBounds {
  requestTimeoutMs?: number;
  maxResponseBytes?: number;
}

/** One request's options. The SDK hands a command's send options to the handler as they are. */
export type HandleOptions = HandleArgs[1] & {
  // The most a successful answer may hold, within the handler's own bound. An error keeps that bound, so a small limit
  // never hides what the service said.
  maxResponseBytes?: number;
};

// One SDK request handler for every client; picks the direct or the proxied Node handler per request host.
export class RoutingHttpHandler {
  readonly metadata = { handlerProtocol: "http/1.1" };
  private readonly counts: RouteCounts = { direct: 0, proxied: 0 };
  private readonly byHost = new Map<string, RouteCounts>();

  constructor(
    private readonly direct: NodeHttpHandler,
    private readonly proxied: NodeHttpHandler | null,
    private readonly env: ProxyEnv,
    private readonly bounds: ResponseBounds = {},
  ) {}

  async handle(
    request: HandleArgs[0],
    options?: HandleOptions,
  ): Promise<Awaited<ReturnType<NodeHttpHandler["handle"]>>> {
    const port = request.port ?? defaultPort(request.protocol);
    const viaProxy = this.proxied !== null && shouldProxy(request.hostname, port, this.env);
    this.record(request.hostname, viaProxy);
    const signal = options?.abortSignal as AbortLike | undefined;
    if (viaProxy && signal !== undefined) TUNNEL_SIGNALS.set(request.headers, signal);
    const inner = viaProxy && this.proxied !== null ? this.proxied : this.direct;
    const result = await raceAbort(inner.handle(request, options), signal);
    const { statusCode, headers } = result.response;
    const body: unknown = result.response.body;
    if (body instanceof Readable) {
      const most = this.bounds.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
      const succeeded = statusCode >= 200 && statusCode < 300;
      const collected = await collectBounded(body, {
        timeoutMs: options?.requestTimeout ?? this.bounds.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
        maxBytes: succeeded ? Math.min(options?.maxResponseBytes ?? most, most) : most,
        etag: headers?.etag,
        signal,
      });
      // Bounded, then handed back as a stream: the SDK's deserializers require a Readable and S3's throws on a Buffer
      // ("Unexpected stream implementation"), which failed every state read at the scope step.
      const complete = new PassThrough();
      complete.end(collected);
      result.response.body = complete;
    }
    return result;
  }

  updateHttpClientConfig<K extends keyof HandlerConfigs>(key: K, value: HandlerConfigs[K]): void {
    this.direct.updateHttpClientConfig(key, value);
    this.proxied?.updateHttpClientConfig(key, value);
  }

  httpHandlerConfigs(): HandlerConfigs {
    return this.direct.httpHandlerConfigs();
  }

  destroy(): void {
    this.direct.destroy();
    this.proxied?.destroy();
  }

  routeCounts(): Readonly<RouteCounts> {
    return { ...this.counts };
  }

  hostCounts(): ReadonlyMap<string, Readonly<RouteCounts>> {
    return new Map([...this.byHost].map(([h, c]) => [h, { ...c }]));
  }

  // The proxied hosts with their attempt counts, sorted: the manifest's proxied_hosts, the scanner's side of the
  // per-host CONNECT reconciliation (alarm ii).
  proxiedHosts(): Record<string, number> {
    return Object.fromEntries(
      [...this.byHost]
        .filter(([, c]) => c.proxied > 0)
        .map(([h, c]) => [h, c.proxied] as const)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    );
  }

  private record(hostname: string, viaProxy: boolean): void {
    const host = hostname.toLowerCase();
    let entry = this.byHost.get(host);
    if (entry === undefined) {
      if (this.byHost.size >= MAX_TRACKED_HOSTS) entry = { direct: 0, proxied: 0 };
      else {
        entry = { direct: 0, proxied: 0 };
        this.byHost.set(host, entry);
      }
    }
    if (viaProxy) {
      entry.proxied += 1;
      this.counts.proxied += 1;
    } else {
      entry.direct += 1;
      this.counts.direct += 1;
    }
  }
}

export interface RequestHandlerOptions extends AgentOptions {
  connectionTimeoutMs?: number;
  requestTimeoutMs?: number;
}

export function createRequestHandler(env: ProxyEnv, options: RequestHandlerOptions = {}): RoutingHttpHandler {
  const timeouts = {
    connectionTimeout: options.connectionTimeoutMs ?? DEFAULT_CONNECTION_TIMEOUT_MS,
    requestTimeout: options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
    throwOnRequestTimeout: true,
  };
  const agents = createAgents(env, { ...options, connectTimeoutMs: timeouts.connectionTimeout });
  const direct = new NodeHttpHandler({ ...timeouts, httpsAgent: agents.https, httpAgent: agents.http });
  // HttpsProxyAgent tunnels both schemes over CONNECT; the handler's agent slots only carry the base Agent type.
  const proxied =
    agents.proxy === null
      ? null
      : new NodeHttpHandler({
          ...timeouts,
          httpsAgent: agents.proxy as unknown as HttpsAgent,
          httpAgent: agents.proxy as unknown as HttpAgent,
        });
  return new RoutingHttpHandler(direct, proxied, env, { requestTimeoutMs: timeouts.requestTimeout });
}

export interface RequestOptions {
  method?: string;
  headers?: Readonly<Record<string, string>>;
  body?: string | Uint8Array;
  timeoutMs?: number;
  // Bodies above this are rejected without being buffered further (sink and k8s payloads are bounded by design).
  maxBytes?: number;
  // Told of the body's bytes as they arrive, those of an answer that is refused or breaks off included.
  onData?: (bytes: number) => void;
  signal?: AbortSignal;
  agents?: HttpAgents;
  servername?: string;
  rejectUnauthorized?: true;
  ca?: string;
}

export interface Response {
  status: number;
  headers: Readonly<Record<string, string>>;
  body: Buffer;
}

export class HttpError extends Error {
  // ProxyDenied is an answer from the egress proxy, not a transport failure: cell 15 proves the allowlist by observing
  // it, so it stays distinguishable from Network and carries the proxy's status and the closed code it named. The code
  // tells a busy proxy, which a caller may retry, from a policy refusal, which it never does (collectors/aws/errors.ts).
  constructor(
    readonly code: "Timeout" | "BodyTooLarge" | "Aborted" | "Network" | "ProxyDenied",
    message: string,
    options?: ErrorOptions & { status?: number; refusal?: EgressRefusal },
  ) {
    super(message, options);
    this.name = "HttpError";
    this.status = options?.status;
    this.refusal = options?.refusal;
  }

  readonly status: number | undefined;
  readonly refusal: EgressRefusal | undefined;
}

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;

function flattenHeaders(res: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(res.headers)) {
    if (v === undefined) continue;
    out[k] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

// Minimal client with the same routing rules as the SDK handler: proxy by env, NO_PROXY honoured, capped body, hard
// timeout. Used for the sink and any non-SDK endpoint; never for AWS APIs.
export function request(
  url: string | URL,
  options: RequestOptions = {},
  env: ProxyEnv = process.env,
): Promise<Response> {
  const u = typeof url === "string" ? new URL(url) : url;
  const agents = options.agents ?? createAgents(env);
  const proxyUrl = proxyForUrl(u, env);
  const secure = u.protocol === "https:";
  const agent = proxyUrl !== null && agents.proxy !== null ? agents.proxy : secure ? agents.https : agents.http;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BODY_BYTES;
  const timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const doRequest = secure ? httpsRequest : httpRequest;

  return new Promise<Response>((resolve, reject) => {
    const req = doRequest(u, {
      method: options.method ?? "GET",
      headers: options.headers,
      agent,
      signal: options.signal,
      ...(options.servername === undefined ? {} : { servername: options.servername }),
      ...(options.rejectUnauthorized === undefined ? {} : { rejectUnauthorized: options.rejectUnauthorized }),
      ...(options.ca === undefined ? {} : { ca: options.ca }),
    });
    const fail = (e: HttpError): void => {
      req.destroy();
      reject(e);
    };
    const timer = setTimeout(
      () => fail(new HttpError("Timeout", `request to ${u.host} exceeded ${timeoutMs} ms`)),
      timeoutMs,
    );
    timer.unref();
    req.on("error", (e: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      const tunnel = e instanceof ProxyTunnelError ? e : e.cause instanceof ProxyTunnelError ? e.cause : null;
      if (tunnel?.code === "ProxyDenied")
        reject(
          new HttpError("ProxyDenied", `proxy refused ${u.host}: ${tunnel.status ?? "no status"}`, {
            cause: tunnel,
            ...(tunnel.status === undefined ? {} : { status: tunnel.status }),
            ...(tunnel.refusal === undefined ? {} : { refusal: tunnel.refusal }),
          }),
        );
      else if (e.name === "AbortError") reject(new HttpError("Aborted", "request aborted", { cause: e }));
      else reject(new HttpError("Network", `${e.code ?? e.name}: ${u.host}`, { cause: e }));
    });
    req.on("response", (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        options.onData?.(chunk.length);
        if (size > maxBytes) {
          clearTimeout(timer);
          res.destroy();
          fail(new HttpError("BodyTooLarge", `response from ${u.host} exceeds ${maxBytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        clearTimeout(timer);
        resolve({ status: res.statusCode ?? 0, headers: flattenHeaders(res), body: Buffer.concat(chunks) });
      });
      res.on("error", (e) => {
        clearTimeout(timer);
        reject(new HttpError("Network", `response error from ${u.host}`, { cause: e }));
      });
    });
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

export type ProbeResult = "connected" | "timeout" | "refused" | "unreachable" | "error";

// Raw TCP connect that bypasses every proxy setting: the step-1 egress probe expects "timeout" for a cross-region AWS
// host (NetworkPolicy drops it); "connected" there is SELF_DRIFT.
export function probeTcp(host: string, port: number, timeoutMs: number): Promise<ProbeResult> {
  return new Promise<ProbeResult>((resolve) => {
    const socket = tcpConnect({ host, port });
    const done = (r: ProbeResult): void => {
      socket.destroy();
      resolve(r);
    };
    socket.setTimeout(timeoutMs, () => done("timeout"));
    socket.once("connect", () => done("connected"));
    socket.once("error", (e: NodeJS.ErrnoException) => {
      if (e.code === "ECONNREFUSED") done("refused");
      else if (
        e.code === "EHOSTUNREACH" ||
        e.code === "ENETUNREACH" ||
        e.code === "ENOTFOUND" ||
        e.code === "EAI_AGAIN"
      )
        done("unreachable");
      else done("error");
    });
  });
}
