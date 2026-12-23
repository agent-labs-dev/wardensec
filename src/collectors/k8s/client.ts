import { readFile } from "node:fs/promises";
import https from "node:https";
import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import { type Sha256Hex, sha256Hex } from "../../model/index.js";
import { USER_AGENT } from "../../version.js";

// The only path to the kube-apiserver (`k8s`): GET-only, projected SA token, in-cluster CA, no proxy (the apiserver
// ClusterIP is in NO_PROXY). Secrets and every subresource are refused here as well as by RBAC, so a caller cannot
// reach them even through a bug elsewhere.

export const DEFAULT_PAGE_LIMIT = 500;
export const SERVICEACCOUNT_DIR = "/var/run/secrets/kubernetes.io/serviceaccount";
const TOKEN_REFRESH_MS = 60_000;
const DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024;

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
}

export interface K8sResponse {
  status: number;
  bytes: number;
  sha256: Sha256Hex;
  // Parsed JSON body when the response was JSON; otherwise undefined.
  body: unknown;
  // Raw text only for a 2xx text/plain response (the /metrics exposition).
  text?: string;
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
      maxBytes: o.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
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
    const token = await this.#bearer();
    const maxBytes = opts.maxBytes ?? this.#o.maxBytes;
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
            resolve(decodeResponse(res.statusCode ?? 0, res.headers["content-type"] ?? "", raw));
          });
        },
      );
      req.on("error", reject);
      req.end();
    });
  }
}

export function decodeResponse(status: number, contentType: string, raw: Buffer): K8sResponse {
  const out: K8sResponse = { status, bytes: raw.length, sha256: sha256Hex(raw), body: undefined };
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

const ListBody = z.looseObject({
  metadata: z
    .looseObject({
      continue: z.string().optional(),
      resourceVersion: z.string().optional(),
      remainingItemCount: z.number().int().optional(),
    })
    .optional(),
  items: z.array(z.unknown()).default([]),
});

const StatusBody = z.looseObject({ reason: z.string().optional(), code: z.number().optional() });

export interface ListPage {
  page: number;
  items: unknown[];
  bytes: number;
  sha256: Sha256Hex;
  resource_version?: string;
}

export interface ListOutcome {
  pages: number;
  items: number;
  bytes: number;
  api_calls: number;
  // false when a continue token expired (410), the caller stopped early, or the list failed.
  exhausted: boolean;
  // A non-2xx status other than an expired continue token; pages received before it stay counted.
  error?: K8sApiError;
}

export interface ListOptions {
  limit?: number;
  signal?: AbortSignal;
  maxBytes?: number;
  // Return false to stop draining (byte budget reached); the outcome is then not exhausted.
  onPage: (page: ListPage) => boolean | undefined;
}

// Drains a collection: limit=500 pages until `continue` is empty. A non-2xx status other than an expired continue token
// ends the list unexhausted with `error` set; transport failures (abort, byte cap) propagate (caps are receipts, never
// silent).
export async function listAll(transport: K8sTransport, path: string, opts: ListOptions): Promise<ListOutcome> {
  const out: ListOutcome = { pages: 0, items: 0, bytes: 0, api_calls: 0, exhausted: false };
  let cont: string | undefined;
  for (;;) {
    const query: Record<string, string> = { limit: String(opts.limit ?? DEFAULT_PAGE_LIMIT) };
    if (cont !== undefined) query.continue = cont;
    const res = await transport.get(path, query, { signal: opts.signal, maxBytes: opts.maxBytes });
    out.api_calls += 1;
    out.bytes += res.bytes;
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
    const page: ListPage = { page: out.pages, items: parsed.data.items, bytes: res.bytes, sha256: res.sha256 };
    if (parsed.data.metadata?.resourceVersion !== undefined)
      page.resource_version = parsed.data.metadata.resourceVersion;
    if (opts.onPage(page) === false) return out;
    cont = parsed.data.metadata?.continue;
    if (cont === undefined || cont === "") {
      out.exhausted = true;
      return out;
    }
  }
}
