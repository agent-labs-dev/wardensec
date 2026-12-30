import { readFile } from "node:fs/promises";
import https from "node:https";
import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import { type Sha256Hex, sha256Hex } from "../../model/index.js";
import { USER_AGENT } from "../../version.js";
import { type Clock, systemClock } from "../aws/clock.js";
import { backoffMs, type RetryPolicy } from "../aws/ratelimit.js";

// The only path to the kube-apiserver (`k8s`): GET-only, projected SA token, in-cluster CA, no proxy (the apiserver
// ClusterIP is in NO_PROXY). Secrets and every subresource are refused here as well as by RBAC, so a caller cannot
// reach them even through a bug elsewhere.

export const DEFAULT_PAGE_LIMIT = 500;
export const SERVICEACCOUNT_DIR = "/var/run/secrets/kubernetes.io/serviceaccount";
const TOKEN_REFRESH_MS = 60_000;
// One response is held whole while it is parsed, so no caller's budget raises this.
export const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
// A page this small that is still too large is one the read cannot take. Etcd refuses an object past about 1.5 MiB, so
// a page of ten fits the response cap on any cluster that keeps that limit.
export const MIN_PAGE_LIMIT = 10;
export const K8S_RETRY: RetryPolicy = { maxAttempts: 4, baseMs: 200, capMs: 2_000 };
// A server that asks for a longer wait than this, or than the read has left, is taken at its word and not asked again.
const RETRY_AFTER_MAX_MS = 10_000;

// Never listed, never read: the credential-harvest surface a compromised scanner would reach first, and every
// pod/node passthrough.
const REFUSED_SEGMENTS: ReadonlySet<string> = new Set([
  "secrets",
  "exec",
  "attach",
  "portforward",
  "proxy",
  "log",
  "ephemeralcontainers",
  "token",
  "binding",
  "eviction",
  "tokenreviews",
  "subjectaccessreviews",
  "selfsubjectaccessreviews",
  "selfsubjectrulesreviews",
  "localsubjectaccessreviews",
  "tokenrequests",
]);
const ALLOWED_ROOTS = ["/api", "/apis", "/metrics", "/version", "/readyz", "/livez"];

export class K8sPathError extends Error {
  constructor(
    readonly path: string,
    reason: string,
  ) {
    super(`refused kube-apiserver path: ${reason}`);
    this.name = "K8sPathError";
  }
}

export class K8sApiError extends Error {
  constructor(
    readonly status: number,
    readonly path: string,
    readonly reason: string,
  ) {
    super(`kube-apiserver ${status} on ${path} (${reason})`);
    this.name = "K8sApiError";
  }
}

export class K8sByteBudgetError extends Error {
  constructor(readonly path: string) {
    super(`response byte budget exceeded on ${path}`);
    this.name = "K8sByteBudgetError";
  }
}

export function assertReadablePath(path: string): void {
  if (!path.startsWith("/") || /[\s%?#\\]/.test(path) || path.includes("..") || path.includes("//")) {
    throw new K8sPathError(path, "malformed");
  }
  if (!ALLOWED_ROOTS.some((r) => path === r || path.startsWith(`${r}/`)))
    throw new K8sPathError(path, "outside the read set");
  for (const seg of path.split("/")) {
    if (REFUSED_SEGMENTS.has(seg.toLowerCase())) throw new K8sPathError(path, `segment ${seg}`);
  }
}

export interface K8sGetOptions {
  signal?: AbortSignal;
  // "application/json" (default) or "text/plain" for /metrics.
  accept?: string;
  maxBytes?: number;
  // Called by the transport as the request leaves, once it holds the credential.
  onDispatch?: () => void;
  // Told of the body's bytes as they arrive, so an answer cut off half-way still counts for what it took.
  onData?: (bytes: number) => void;
}

/** The error of a read its signal ended, whatever reason the signal carries. */
export function abortError(cause?: unknown): Error {
  return Object.assign(new Error("aborted", { cause }), { name: "AbortError" });
}

export interface K8sResponse {
  status: number;
  bytes: number;
  sha256: Sha256Hex;
  // Parsed JSON body when the response was JSON; otherwise undefined.
  body: unknown;
  // Raw text only for a 2xx text/plain response (the /metrics exposition).
  text?: string;
  // The least wait the server asked for before the next request.
  retry_after_ms?: number;
}

export interface K8sTransport {
  get(path: string, query?: Readonly<Record<string, string>>, opts?: K8sGetOptions): Promise<K8sResponse>;
  // The cluster CA the kubelet mounted into this pod, when the transport has one.
  readonly clusterCa?: string;
}

export function buildQuery(query: Readonly<Record<string, string>> | undefined): string {
  if (query === undefined) return "";
  const keys = Object.keys(query).sort();
  if (keys.length === 0) return "";
  return `?${keys.map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(query[k] ?? "")}`).join("&")}`;
}

export interface InClusterOptions {
  host: string;
  port: number;
  ca: Buffer;
  tokenFile: string;
  userAgent?: string;
  tokenRefreshMs?: number;
  maxBytes?: number;
}

export class InClusterTransport implements K8sTransport {
  readonly #agent: https.Agent;
  readonly #o: Required<InClusterOptions>;
  // Projected by the kubelet from the kube-root-ca.crt of THIS pod's namespace, so no ConfigMap write elsewhere in the
  // cluster reaches it, and that one object is held by the wardensec-guard VAP and namespace RBAC: the one certificate
  // this scanner is entitled to trust without parsing it.
  readonly clusterCa: string;
  #token: string | undefined;
  #tokenReadAt = 0;

  constructor(o: InClusterOptions) {
    this.clusterCa = o.ca.toString("utf8");
    this.#o = {
      ...o,
      userAgent: o.userAgent ?? USER_AGENT,
      tokenRefreshMs: o.tokenRefreshMs ?? TOKEN_REFRESH_MS,
      maxBytes: o.maxBytes ?? MAX_RESPONSE_BYTES,
    };
    this.#agent = new https.Agent({ ca: o.ca, keepAlive: true, maxSockets: 8 });
  }

  // KUBERNETES_SERVICE_HOST/PORT plus the projected token and CA (sa-token volume).
  static async fromEnv(env: NodeJS.ProcessEnv = process.env, dir = SERVICEACCOUNT_DIR, userAgent?: string) {
    const host = env.KUBERNETES_SERVICE_HOST;
    const port = Number(env.KUBERNETES_SERVICE_PORT ?? "443");
    if (host === undefined || host === "" || !Number.isInteger(port) || port <= 0) {
      throw new Error("not in cluster: KUBERNETES_SERVICE_HOST/PORT unset");
    }
    const ca = await readFile(`${dir}/ca.crt`);
    return new InClusterTransport({ host, port, ca, tokenFile: `${dir}/token`, userAgent });
  }

  // The projected token rotates on disk (600 s lifetime); re-read it every minute like client-go does.
  async #bearer(): Promise<string> {
    const now = Date.now();
    if (this.#token === undefined || now - this.#tokenReadAt > this.#o.tokenRefreshMs) {
      this.#token = (await readFile(this.#o.tokenFile, "utf8")).trim();
      this.#tokenReadAt = now;
    }
    return this.#token;
  }

  async get(path: string, query?: Readonly<Record<string, string>>, opts: K8sGetOptions = {}): Promise<K8sResponse> {
    assertReadablePath(path);
    if (opts.signal?.aborted) throw abortError(opts.signal.reason);
    const token = await this.#bearer();
    if (opts.signal?.aborted) throw abortError(opts.signal.reason);
    const maxBytes = Math.min(opts.maxBytes ?? this.#o.maxBytes, MAX_RESPONSE_BYTES);
    const host = this.#o.host.includes(":") ? `[${this.#o.host}]` : this.#o.host;
    return new Promise<K8sResponse>((resolve, reject) => {
      const req = https.request(
        {
          method: "GET",
          host: this.#o.host,
          port: this.#o.port,
          path: `${path}${buildQuery(query)}`,
          agent: this.#agent,
          signal: opts.signal,
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: opts.accept ?? "application/json",
            "User-Agent": this.#o.userAgent,
            Host: `${host}:${this.#o.port}`,
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on("data", (chunk: Buffer) => {
            size += chunk.length;
            opts.onData?.(chunk.length);
            if (size > maxBytes) {
              res.destroy();
              reject(new K8sByteBudgetError(path));
              return;
            }
            chunks.push(chunk);
          });
          res.on("error", reject);
          res.on("end", () => {
            const raw = Buffer.concat(chunks);
            resolve(decodeResponse(res.statusCode ?? 0, res.headers, raw));
          });
        },
      );
      req.on("error", reject);
      opts.onDispatch?.();
      req.end();
    });
  }
}

// The three forms RFC 9110 gives a date, all in GMT; the oldest does not say so.
const HTTP_DATE = /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,? .*\d{2}:\d{2}:\d{2}/;
function httpDateMs(value: string | undefined): number | undefined {
  if (value === undefined || !HTTP_DATE.test(value)) return undefined;
  const at = Date.parse(value.endsWith("GMT") ? value : `${value} GMT`);
  return Number.isFinite(at) ? at : undefined;
}

// Whole seconds however many digits, or a date read against the response's own Date header, else this host's clock.
function retryAfterMs(headers: ResponseHeaders, now: number): number | undefined {
  const value = headers["retry-after"]?.trim();
  if (value === undefined) return undefined;
  if (/^\d+$/.test(value)) return Math.min(Number(value) * 1_000, Number.MAX_SAFE_INTEGER);
  const until = httpDateMs(value);
  return until === undefined ? undefined : Math.max(0, until - (httpDateMs(headers.date) ?? now));
}

type ResponseHeaders = Readonly<{ "content-type"?: string; "retry-after"?: string; date?: string }>;

export function decodeResponse(
  status: number,
  headers: ResponseHeaders,
  raw: Buffer,
  now: number = Date.now(),
): K8sResponse {
  const contentType = headers["content-type"] ?? "";
  const out: K8sResponse = { status, bytes: raw.length, sha256: sha256Hex(raw), body: undefined };
  const wait = retryAfterMs(headers, now);
  if (wait !== undefined) out.retry_after_ms = wait;
  const text = raw.toString("utf8");
  if (/json/i.test(contentType) || text.startsWith("{")) {
    try {
      out.body = parseUnknown(text);
    } catch {
      out.body = undefined;
    }
  } else if (status >= 200 && status < 300) {
    out.text = text;
  }
  return out;
}

/** A byte budget that requests side by side share. */
export interface SharedBytes {
  // Nothing is left, whatever the requests still out hand back.
  readonly spent: boolean;
  // Holds up to `most` bytes for one request before it leaves, once the requests ahead leave room. Zero when spent.
  reserve(most: number, signal?: AbortSignal): Promise<number>;
  // Ends that hold: `used` of the `held` bytes are gone and the rest is free again.
  settle(held: number, used: number): void;
}

export interface RetryOptions {
  clock?: Pick<Clock, "sleep">;
  // What the read's own time has left, asked before each wait.
  remainingMs?: () => number;
  // Told of each request as it leaves, so one that never answers is counted too and one that never left is not.
  onRequest?: () => void;
  // The caller's byte budget. No request goes out once it is spent.
  budget?: SharedBytes;
  // Told once of the bytes each answer took, whether it is kept, an error, or asked for again.
  onBytes?: (bytes: number) => void;
}

/**
 * One GET, asked again a bounded number of times when the API server answers 429 or 5xx. Waits at least as long as
 * Retry-After asks, plus jitter. Returns the last answer; an abort during a wait rejects like an aborted request, and a
 * byte budget that ran out like an answer too large for it.
 */
export async function getWithRetry(
  transport: K8sTransport,
  path: string,
  query: Readonly<Record<string, string>> | undefined,
  opts: K8sGetOptions,
  retry: RetryOptions = {},
): Promise<K8sResponse> {
  const clock = retry.clock ?? systemClock;
  const responseCap = Math.min(opts.maxBytes ?? MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES);
  for (let attempts = 1; ; attempts += 1) {
    if (opts.signal?.aborted) throw abortError(opts.signal.reason);
    const maxBytes = (await retry.budget?.reserve(responseCap, opts.signal)) ?? responseCap;
    if (maxBytes <= 0) throw new K8sByteBudgetError(path);
    let sent = false;
    let received = 0;
    const onDispatch = (): void => {
      if (!sent) retry.onRequest?.();
      sent = true;
    };
    const onData = (bytes: number): void => {
      received += bytes;
    };
    const settle = (used: number): void => {
      retry.budget?.settle(maxBytes, used);
      if (used > 0) retry.onBytes?.(used);
    };
    let response: K8sResponse;
    try {
      response = await transport.get(path, query, { ...opts, maxBytes, onDispatch, onData });
    } catch (e) {
      // An answer dropped at its cap was read up to it, and one cut off up to there. Those bytes count like any other.
      settle(e instanceof K8sByteBudgetError ? maxBytes : Math.min(received, maxBytes));
      throw e;
    }
    settle(response.bytes);
    // An answer is proof of a request, from a transport that does not say when it sent one.
    onDispatch();
    const asked = response.retry_after_ms ?? 0;
    const passing = response.status === 429 || response.status >= 500;
    const longest = Math.min(RETRY_AFTER_MAX_MS, retry.remainingMs?.() ?? RETRY_AFTER_MAX_MS);
    if (!passing || attempts >= K8S_RETRY.maxAttempts || asked > longest) return response;
    if (retry.budget?.spent) throw new K8sByteBudgetError(path);
    await clock.sleep(asked + backoffMs(K8S_RETRY, attempts - 1), opts.signal).catch((cause: unknown) => {
      if (opts.signal?.aborted !== true) throw cause;
      throw abortError(cause);
    });
  }
}

const ListBody = z.looseObject({
  metadata: z
    .looseObject({
      continue: z.string().optional(),
      resourceVersion: z.string().optional(),
      remainingItemCount: z.number().int().nonnegative().optional(),
    })
    .optional(),
  // An empty collection still answers with its list. A body without one says nothing of what the cluster holds.
  items: z.array(z.unknown()),
});

const StatusBody = z.looseObject({ reason: z.string().optional(), code: z.number().optional() });

export interface ListPage {
  page: number;
  // The limit this page was asked for with.
  limit: number;
  items: unknown[];
  bytes: number;
  sha256: Sha256Hex;
  resource_version?: string;
}

export interface ListOutcome {
  pages: number;
  items: number;
  // Every answer's bytes, those of errors and refused pages included.
  bytes: number;
  api_calls: number;
  // false when a continue token expired (410), the caller stopped early, or the list failed.
  exhausted: boolean;
  // A non-2xx status other than an expired continue token; pages received before it stay counted.
  error?: K8sApiError;
}

export interface ListOptions extends RetryOptions {
  limit?: number;
  signal?: AbortSignal;
  // The most one response may hold; never above MAX_RESPONSE_BYTES.
  maxBytes?: number;
  // Return false to stop draining (byte budget reached); the outcome is then not exhausted.
  onPage: (page: ListPage) => boolean | undefined;
}

// Drains a collection: limit=500 pages until `continue` is empty. A page over the response cap is asked for again at
// half the limit, which then holds for the rest of the list; a continue token does not fix the limit it was made with.
// A non-2xx status other than an expired continue token ends the list unexhausted with `error` set, and so does a
// `continue` equal to the one just sent, which would read the same page for ever, and a page that counts items after it
// and gives no `continue` to read them with; transport failures (abort, byte cap) propagate (caps are receipts, never
// silent).
export async function listAll(transport: K8sTransport, path: string, opts: ListOptions): Promise<ListOutcome> {
  const out: ListOutcome = { pages: 0, items: 0, bytes: 0, api_calls: 0, exhausted: false };
  const responseCap = Math.min(opts.maxBytes ?? MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES);
  let limit = opts.limit ?? DEFAULT_PAGE_LIMIT;
  let cont: string | undefined;
  const retry: RetryOptions = {
    clock: opts.clock,
    remainingMs: opts.remainingMs,
    budget: opts.budget,
    onBytes: (bytes) => {
      out.bytes += bytes;
      opts.onBytes?.(bytes);
    },
    onRequest: () => {
      out.api_calls += 1;
      opts.onRequest?.();
    },
  };
  for (;;) {
    const query: Record<string, string> = { limit: String(limit) };
    if (cont !== undefined) query.continue = cont;
    let res: K8sResponse;
    try {
      res = await getWithRetry(transport, path, query, { signal: opts.signal, maxBytes: responseCap }, retry);
    } catch (e) {
      if (!(e instanceof K8sByteBudgetError)) throw e;
      // When the budget is what ran out, the list cannot complete at any page size.
      if (opts.budget?.spent || limit <= MIN_PAGE_LIMIT) throw e;
      limit = Math.max(MIN_PAGE_LIMIT, Math.floor(limit / 2));
      continue;
    }
    if (res.status === 410 && cont !== undefined) return out;
    if (res.status < 200 || res.status >= 300) {
      const st = StatusBody.safeParse(res.body);
      out.error = new K8sApiError(res.status, path, st.success ? (st.data.reason ?? "Status") : "Status");
      return out;
    }
    const parsed = ListBody.safeParse(res.body);
    if (!parsed.success) {
      out.error = new K8sApiError(res.status, path, "MalformedList");
      return out;
    }
    out.pages += 1;
    out.items += parsed.data.items.length;
    const page: ListPage = {
      page: out.pages,
      limit,
      items: parsed.data.items,
      bytes: res.bytes,
      sha256: res.sha256,
    };
    if (parsed.data.metadata?.resourceVersion !== undefined)
      page.resource_version = parsed.data.metadata.resourceVersion;
    if (opts.onPage(page) === false) return out;
    const sent = cont;
    cont = parsed.data.metadata?.continue;
    if (cont === undefined || cont === "") {
      if ((parsed.data.metadata?.remainingItemCount ?? 0) > 0)
        out.error = new K8sApiError(res.status, path, "MissingContinue");
      else out.exhausted = true;
      return out;
    }
    if (cont === sent) {
      out.error = new K8sApiError(res.status, path, "RepeatedContinue");
      return out;
    }
  }
}
