import type { IncomingMessage } from "node:http";
import { Agent, request as httpsRequest } from "node:https";
import { createSecureContext, type TLSSocket } from "node:tls";
import { awsProxyFor, ConnectTunnelAgent, type ProxyEnv, retire, type TunnelOptions, TunnelRefused } from "./proxy.js";

// One HTTPS exchange with AWS, bounded, and the errors every awslite call shares. Redirects are never followed. TLS
// verification is always on, whatever NODE_TLS_REJECT_UNAUTHORIZED says. Node's proxy support does not reach the
// transport's own agents, so it reads HTTPS_PROXY and NO_PROXY with the scanner's resolver (./proxy.ts): a host not in
// NO_PROXY goes through a CONNECT tunnel, with TLS and the signature end to end.

export interface HttpRequest {
  readonly method: string;
  readonly host: string;
  // The encoded path and query, exactly as they go on the request line (no "?" in the path).
  readonly path: string;
  readonly queryString: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
  readonly maxResponseBytes: number;
  readonly deadlineMs: number;
  // A shorter deadline for opening the connection (TCP and TLS), within deadlineMs.
  readonly connectDeadlineMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

export interface HttpResponse {
  /** Absent for injected transports. A runtime that hides the group reports null. */
  readonly tlsGroup?: string | null;
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

export type Transport = (req: HttpRequest) => Promise<HttpResponse>;

export const MAX_RESPONSE_CEILING = 64 * 1024 * 1024;
export const MAX_DEADLINE_MS = 120_000;
export const MAX_INVOKE_DEADLINE_MS = 900_000 + 30_000;
const INVOKE = /^\/2015-03-31\/functions\/[A-Za-z0-9_%:.-]{1,256}\/invocations$/;
export const deadlineCap = (host: string, path: string): number =>
  /^lambda\.[a-z0-9-]+\.amazonaws\.com$/.test(host) && INVOKE.test(path) ? MAX_INVOKE_DEADLINE_MS : MAX_DEADLINE_MS;
// The defaults the Defend design set for its client: 1 MiB per response, 4 MiB for a ListObjectVersions page.
export const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
export const LIST_PAGE_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_DEADLINE_MS = 10_000;
export const KEEPALIVE_IDLE_MS = 30_000;
const FREE_SOCKET_TIMEOUT_MS = 4_000;
// How long a tunnel through the egress proxy has to open, TLS included; the request's own deadlines cut it shorter.
const PROXY_CONNECT_MS = 5_000;

export type TransportFailure = "bad_request" | "deadline" | "too_large" | "network";

// No complete response. The host comes from the request. Never carries a path, header value or body.
export class TransportError extends Error {
  override readonly name: string = "TransportError";
  constructor(
    readonly failure: TransportFailure,
    message: string,
    readonly host?: string,
    readonly beforeConnection = false,
  ) {
    super(message);
  }
}

// The egress proxy would not tunnel to the host: it answered the CONNECT with a refusal (proxyStatus, and the closed
// refusal code its header named) or could not be reached or timed out (proxyStatus undefined, cause an errno-style
// code). A network failure to every caller that only reads `failure`. Never carries a credential, header or path.
export class ProxyRefusedError extends TransportError {
  override readonly name = "ProxyRefusedError";
  constructor(
    host: string,
    readonly proxyStatus: number | undefined,
    readonly refusal: string | undefined,
    readonly cause_: string | undefined,
  ) {
    super(
      "network",
      proxyStatus === undefined
        ? `the egress proxy could not tunnel to ${host}${cause_ === undefined ? "" : ` (${cause_})`}`
        : `the egress proxy refused to tunnel to ${host} (HTTP ${proxyStatus}${refusal === undefined ? "" : `, ${refusal}`})`,
      host,
    );
  }
}

/** What is wrong with the session itself, not with what it may do: AWS answers these with the status of a denial. */
export type SessionProblem = "expired" | "clock" | "credentials";

const SESSION_CODES: ReadonlyMap<string, SessionProblem> = new Map([
  ["ExpiredToken", "expired"],
  ["ExpiredTokenException", "expired"],
  ["RequestExpired", "expired"],
  ["TokenRefreshRequired", "expired"],
  ["RequestTimeTooSkewed", "clock"],
  ["RequestInTheFuture", "clock"],
  ["InvalidAccessKeyId", "credentials"],
  ["InvalidClientTokenId", "credentials"],
  ["InvalidSignatureException", "credentials"],
  ["InvalidToken", "credentials"],
  ["SignatureDoesNotMatch", "credentials"],
  ["UnrecognizedClientException", "credentials"],
]);

const SESSION_WORDS: Readonly<Record<SessionProblem, string>> = {
  expired: "the session has expired",
  clock: "this machine's clock differs from AWS's",
  credentials: "AWS did not accept the credentials",
};

// What a caller can act on. "throttled" is never an empty result: a caller that is throttled knows it. A session problem
// is "client": AWS refused the call, and no permission would change that.
export type AwsErrorKind =
  | "denied"
  | "not_found"
  | "precondition"
  | "conflict"
  | "throttled"
  | "client"
  | "server"
  | "malformed";

const sessionProblemOf = (kind: AwsErrorKind, code: string): SessionProblem | null =>
  kind === "client" ? (SESSION_CODES.get(code) ?? null) : null;

// AWS answered, and the answer was an error or could not be read. `code` is AWS's error code when it has the shape of
// one, otherwise "Unrecognised". The provider message is accessible only to explicit diagnostic readers.
export class AwsError extends Error {
  override readonly name = "AwsError";
  readonly #providerMessage: string | null;
  constructor(
    readonly service: string,
    readonly operation: string,
    readonly kind: AwsErrorKind,
    readonly status: number,
    readonly code: string,
    readonly requestId: string | null,
    providerMessage: string | null = null,
  ) {
    const problem = sessionProblemOf(kind, code);
    super(
      `${service} ${operation} failed: ${problem === null ? kind : SESSION_WORDS[problem]} (HTTP ${status}, ${code})`,
    );
    this.#providerMessage = providerMessage;
  }

  /** Set when the session or the clock is at fault, so a caller never reports it as a missing permission. */
  get sessionProblem(): SessionProblem | null {
    return sessionProblemOf(this.kind, this.code);
  }

  get providerMessage(): string | null {
    return this.#providerMessage;
  }
}

const ERROR_CODE = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;
const REQUEST_ID = /^[A-Za-z0-9+/=_-]{1,128}$/;
// Every code the AWS SDK treats as throttling, in every protocol (src/awslite/protocols.test.ts reads the SDK's own
// list and holds this one to it). Over-reading here is the safe side: a throttled read is "unread", never "absent".
export const THROTTLE_CODES: ReadonlySet<string> = new Set([
  "BandwidthLimitExceeded",
  "EC2ThrottledException",
  "LimitExceededException",
  "PriorRequestNotComplete",
  "ProvisionedThroughputExceededException",
  "RequestLimitExceeded",
  "RequestThrottled",
  "RequestThrottledException",
  "SlowDown",
  "ThrottledException",
  "Throttling",
  "ThrottlingException",
  "TooManyRequestsException",
  "TransactionInProgressException",
]);

export function safeErrorCode(code: string | null | undefined): string {
  return code !== null && code !== undefined && ERROR_CODE.test(code) ? code : "Unrecognised";
}

export function safeRequestId(id: string | null | undefined): string | null {
  return id !== null && id !== undefined && REQUEST_ID.test(id) ? id : null;
}

export const REFUSAL_CODES: ReadonlySet<string> = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "AuthorizationError",
  "UnauthorizedOperation",
  "UnauthorizedException",
]);

export function errorKind(status: number, code: string): AwsErrorKind {
  if (status === 429 || THROTTLE_CODES.has(code)) return "throttled";
  if ((status === 400 || status === 401 || status === 403) && SESSION_CODES.has(code)) return "client";
  if (status === 403 || (status === 400 && REFUSAL_CODES.has(code))) return "denied";
  if (status === 404 || (status === 400 && (code === "ResourceNotFoundException" || code === "NotFoundException")))
    return "not_found";
  if (status === 412) return "precondition";
  if (status === 409) return "conflict";
  if (status >= 500) return "server";
  return "client";
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const IMF_FIXDATE =
  /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;

// An HTTP date in the one form AWS sends (RFC 9110 IMF-fixdate), or null.
export function parseHttpDate(value: string | undefined): Date | null {
  if (value === undefined) return null;
  const m = IMF_FIXDATE.exec(value);
  if (m === null) return null;
  const [, , dd, mon, yyyy, hh, mi, ss] = m;
  const month = MONTHS.indexOf(mon as (typeof MONTHS)[number]);
  const ms = Date.UTC(Number(yyyy), month, Number(dd), Number(hh), Number(mi), Number(ss));
  const d = new Date(ms);
  // Refuse a date that rolled over (31 Feb) rather than read it as another day.
  if (d.getUTCDate() !== Number(dd) || d.getUTCHours() !== Number(hh) || d.getUTCSeconds() !== Number(ss)) return null;
  return d;
}

const WIRE = /^[\x21-\x7e]*$/;
const HOST = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
// RFC 9110 token characters.
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$/;
// Visible ASCII, spaces and tabs: no CR, LF, NUL or other control character, nothing outside ASCII.
const HEADER_VALUE = /^[\t\x20-\x7e]*$/;
export const MAX_REQUEST_HEADERS = 64;
export const MAX_REQUEST_HEADER_VALUE = 8192;
// x-amz-security-token carries the session token: AWS documents no maximum, and EKS Pod Identity tokens are longer than
// STS ones, so that one header may be up to 32 KiB (the same cap as the signer's, sigv4.ts). Every other value keeps 8192.
export const MAX_SECURITY_TOKEN_HEADER_VALUE = 32 * 1024;
// The response header block, status line included. Set on every request, so no NODE_OPTIONS flag can widen it.
export const MAX_RESPONSE_HEADER_BYTES = 16 * 1024;

// Headers that frame or carry the message.
const TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "te",
  "trailer",
  "upgrade",
  "expect",
]);

function checkHeaders(req: HttpRequest): void {
  const names = Object.keys(req.headers);
  if (names.length > MAX_REQUEST_HEADERS) throw new TransportError("bad_request", "too many request headers");
  const seen = new Set<string>();
  for (const name of names) {
    if (!HEADER_NAME.test(name)) throw new TransportError("bad_request", "a request header name is not a token");
    const lower = name.toLowerCase();
    if (seen.has(lower)) throw new TransportError("bad_request", "a request header is named twice");
    seen.add(lower);
    if (TRANSPORT_HEADERS.has(lower) || lower.startsWith("proxy-")) {
      throw new TransportError("bad_request", `request header ${lower} is the transport's, not the caller's`);
    }
    const value = req.headers[name];
    if (
      typeof value !== "string" ||
      value.length > (lower === "x-amz-security-token" ? MAX_SECURITY_TOKEN_HEADER_VALUE : MAX_REQUEST_HEADER_VALUE) ||
      !HEADER_VALUE.test(value)
    ) {
      throw new TransportError("bad_request", `request header ${lower} holds a character a header cannot carry`);
    }
    // The host that was signed is the host connected to.
    if (lower === "host" && value !== req.host) {
      throw new TransportError("bad_request", "the host header names another host");
    }
  }
}

export function checkHttpRequest(req: HttpRequest): void {
  if (!/^[A-Z]{1,16}$/.test(req.method)) throw new TransportError("bad_request", "method is malformed");
  if (!HOST.test(req.host)) throw new TransportError("bad_request", "host is malformed");
  if (!Buffer.isBuffer(req.body)) throw new TransportError("bad_request", "body is not bytes");
  if (!req.path.startsWith("/") || !WIRE.test(req.path) || req.path.includes("?") || req.path.includes("#")) {
    throw new TransportError("bad_request", "path is not an encoded absolute path");
  }
  if (!WIRE.test(req.queryString) || req.queryString.includes("#")) {
    throw new TransportError("bad_request", "query is not encoded");
  }
  if (
    !Number.isInteger(req.maxResponseBytes) ||
    req.maxResponseBytes < 1 ||
    req.maxResponseBytes > MAX_RESPONSE_CEILING
  ) {
    throw new TransportError("bad_request", "response size cap is out of range");
  }
  if (!Number.isInteger(req.deadlineMs) || req.deadlineMs < 1 || req.deadlineMs > deadlineCap(req.host, req.path)) {
    throw new TransportError("bad_request", "deadline is out of range");
  }
  const c = req.connectDeadlineMs;
  if (c !== undefined && (!Number.isInteger(c) || c < 1 || c > req.deadlineMs)) {
    throw new TransportError("bad_request", "connect deadline is out of range");
  }
  checkHeaders(req);
}

// Lower-case names, repeated headers joined with ", ", in an object with no prototype.
export function headerObject(raw: readonly string[]): Readonly<Record<string, string>> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const name = (raw[i] ?? "").toLowerCase();
    const value = raw[i + 1] ?? "";
    out[name] = Object.hasOwn(out, name) ? `${out[name]}, ${value}` : value;
  }
  return Object.freeze(out);
}

// Reads a response body up to `cap` bytes. A declared length over the cap is refused before a byte is read; a body that
// runs past the cap is cut off and refused.
export async function readBounded(
  stream: AsyncIterable<Buffer | string> & { destroy(error?: Error): unknown },
  cap: number,
  declaredLength: string | undefined,
): Promise<Buffer> {
  if (declaredLength !== undefined) {
    if (!/^\d{1,16}$/.test(declaredLength)) {
      stream.destroy();
      throw new TransportError("network", "response declared a malformed length");
    }
    if (Number(declaredLength) > cap) {
      stream.destroy();
      throw new TransportError("too_large", `response declared ${declaredLength} bytes, over the cap of ${cap}`);
    }
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    total += buf.length;
    if (total > cap) {
      stream.destroy();
      throw new TransportError("too_large", `response ran past the cap of ${cap} bytes`);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks, total);
}

export interface HttpsTransportOptions {
  // Sockets kept per host. The default suits a Lambda function making a few calls at a time.
  readonly maxSockets?: number;
  // Test seam for exercising free-pool eviction with a local peer.
  readonly freeSocketTimeoutMs?: number;
  // Test seam: the port to connect to. Production always uses 443.
  readonly port?: number;
  // The only roots trusted, in place of the platform's: a Kubernetes API server's own cluster CA (PEM).
  readonly ca?: string;
  // Where HTTPS_PROXY / NO_PROXY are read from, at each request. Default: process.env. `{}` is a direct transport.
  readonly env?: ProxyEnv;
}

export const HYBRID_TLS_GROUP = "X25519MLKEM768";

function outboundTlsGroups(): string {
  const ecdhCurve = `${HYBRID_TLS_GROUP}:DEFAULT`;
  try {
    createSecureContext({ ecdhCurve });
    return ecdhCurve;
  } catch {
    return "auto";
  }
}

const OUTBOUND_TLS_GROUPS = outboundTlsGroups();

export function negotiatedGroup(socket: Pick<TLSSocket, "getEphemeralKeyInfo">): string | null {
  try {
    const key = socket.getEphemeralKeyInfo();
    if (key && "name" in key && typeof key.name === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(key.name)) return key.name;
  } catch {
    // A runtime without key information must still be able to read the response.
  }
  return null;
}

function proxyRefusal(e: unknown, host: string): ProxyRefusedError | null {
  return e instanceof TunnelRefused ? new ProxyRefusedError(host, e.status, e.refusal, e.causeCode) : null;
}

export function httpsTransport(opts: HttpsTransportOptions = {}): Transport {
  // No shared global state: one direct agent, and one tunnel agent per proxy URL the environment names.
  const timeout = opts.freeSocketTimeoutMs ?? FREE_SOCKET_TIMEOUT_MS;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > MAX_DEADLINE_MS) throw new RangeError("idle timeout");
  const pool = { keepAlive: true, maxSockets: opts.maxSockets ?? 16, timeout };
  const direct = new Agent(pool);
  const tunnels = new Map<string, ConnectTunnelAgent>();
  const port = opts.port ?? 443;
  const agentFor = (host: string): Agent => {
    const proxy = awsProxyFor(`https://${host}:${port}/`, opts.env ?? process.env);
    if (proxy === null) return direct;
    let tunnel = tunnels.get(proxy);
    if (tunnel === undefined) {
      tunnel = new ConnectTunnelAgent(proxy, PROXY_CONNECT_MS, pool);
      tunnels.set(proxy, tunnel);
    }
    return tunnel;
  };
  return (req) =>
    new Promise<HttpResponse>((resolve, reject) => {
      checkHttpRequest(req);
      req.signal?.throwIfAborted();
      const headers: Record<string, string> = { ...req.headers };
      if (req.body.length > 0 || req.method === "PUT" || req.method === "POST") {
        headers["content-length"] = String(req.body.length);
      }
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let connectTimer: ReturnType<typeof setTimeout> | undefined;
      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearTimeout(connectTimer);
        req.signal?.removeEventListener("abort", onAbort);
        retire(agent, outgoing);
        fn();
      };
      let outgoing: ReturnType<typeof httpsRequest>;
      let agent: Agent;
      try {
        agent = agentFor(req.host);
      } catch {
        const message = `the proxy for ${req.host} is not usable: write it as http://host:port`;
        throw new TransportError("bad_request", message, req.host);
      }
      try {
        outgoing = httpsRequest({
          agent,
          host: req.host,
          servername: req.host,
          port,
          method: req.method,
          path: req.queryString === "" ? req.path : `${req.path}?${req.queryString}`,
          headers,
          wanted: () => !settled,
          rejectUnauthorized: true,
          ...(opts.ca === undefined ? {} : { ca: opts.ca }),
          minVersion: "TLSv1.2",
          ecdhCurve: OUTBOUND_TLS_GROUPS,
          // Stated, not inherited: --insecure-http-parser or --max-http-header-size cannot loosen the reader.
          insecureHTTPParser: false,
          maxHeaderSize: MAX_RESPONSE_HEADER_BYTES,
        } as TunnelOptions);
      } catch {
        // Node refused the request before sending it. Its message may quote what it refused, so it is not kept.
        throw new TransportError("bad_request", `request to ${req.host} could not be built`, req.host);
      }
      // Once assigned, the socket is governed by the request and connection deadlines below.
      outgoing.once("socket", (socket) => socket.setTimeout(0).setKeepAlive(true, KEEPALIVE_IDLE_MS));
      const { connectDeadlineMs: connectMs, deadlineMs, host } = req;
      const giveUp = (e: unknown) => {
        outgoing.destroy(e as Error);
        finish(() => reject(e));
      };
      const late = (message: string, early: boolean) => giveUp(new TransportError("deadline", message, host, early));
      const onAbort = () => giveUp(req.signal?.reason);
      req.signal?.addEventListener("abort", onAbort);
      timer = setTimeout(() => late(`no whole response from ${host} within ${deadlineMs} ms`, false), deadlineMs);
      // Time a new connection from its start to the end of its TLS handshake. The tunnel agent hands over a socket only
      // once both are done, and a request still queued for a socket has not begun to connect.
      const armConnectionDeadline = (ms: number) => {
        clearTimeout(connectTimer);
        connectTimer = setTimeout(() => late(`no connection to ${host} within ${ms} ms`, true), ms);
      };
      if (connectMs !== undefined) {
        const queued = Object.values(agent.requests).flat().includes(outgoing);
        if (agent !== direct && !queued) armConnectionDeadline(connectMs);
        outgoing.once("socket", (socket) => {
          clearTimeout(connectTimer);
          if (!socket.connecting) return;
          armConnectionDeadline(connectMs);
          socket.once("secureConnect", () => clearTimeout(connectTimer));
        });
      }
      const fail = (e: unknown, message: string) =>
        finish(() => reject(e instanceof TransportError ? e : new TransportError("network", message, host)));
      outgoing.on("error", (e: Error) => fail(proxyRefusal(e, host) ?? e, `request to ${host} failed`));
      outgoing.on("response", (res: IncomingMessage) => {
        const tlsGroup = negotiatedGroup(res.socket as TLSSocket);
        const status = res.statusCode ?? 0;
        const bodyless = req.method === "HEAD" || status === 204 || status === 304;
        readBounded(res, req.maxResponseBytes, bodyless ? undefined : res.headers["content-length"])
          .then((body) => finish(() => resolve({ tlsGroup, status, headers: headerObject(res.rawHeaders), body })))
          .catch((e: unknown) => fail(e, `response from ${host} broke`));
      });
      outgoing.end(req.body);
    });
}
