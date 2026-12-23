import { PassThrough, Readable } from "node:stream";
import type { HttpRequest, HttpResponse, Transport } from "../awslite/http.js";
import { AwsError, TransportError } from "../awslite/http.js";
import type { Credentials } from "../awslite/sigv4.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import type { RoutingHttpHandler } from "../net/http.js";
import type { AwsTimeSink } from "../time/trusted.js";

// The run's awslite clients: the services the run reads with no SDK client in the lockfile (IAM Identity Center
// administration and IAM Roles Anywhere).

export interface LiteHooks {
  userAgent: string;
  // Spends one call of the account budget; throws when the budget is spent.
  spend: () => void;
  timeSink?: AwsTimeSink | undefined;
}

export interface LiteBinding {
  // The options an awslite service client takes for one region.
  options(region: string): ServiceOptions;
  // Resolves the scope's credentials; call before every request.
  ready(): Promise<void>;
}

function sdkShaped(e: unknown): unknown {
  if (e instanceof AwsError) {
    return Object.assign(new Error(`${e.service} ${e.operation} failed`), {
      name: e.code,
      $metadata: { httpStatusCode: e.status },
    });
  }
  if (e instanceof TransportError) {
    const name =
      e.failure === "deadline" ? "RequestTimeout" : e.failure === "network" ? "NetworkingError" : "ResponseUnreadable";
    return Object.assign(new Error(`transport failed: ${e.failure}`), { name });
  }
  return e;
}

/** Keep one attempt per call. The collector owns retries, deadlines and denial accounting. */
export async function sdkRead<T>(read: () => Promise<T>, ready?: () => Promise<void>): Promise<T> {
  try {
    if (ready) await ready();
    return await read();
  } catch (error) {
    throw sdkShaped(error);
  }
}

type Handle = RoutingHttpHandler["handle"];
type SmithyRequest = Parameters<Handle>[0];

async function bounded(body: unknown, cap: number): Promise<Buffer> {
  if (body === undefined || body === null) return Buffer.alloc(0);
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (!(body instanceof Readable) && !(body instanceof PassThrough)) {
    throw new TransportError("network", "response body is not a stream");
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of body as AsyncIterable<Buffer | string>) {
    const b = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    total += b.length;
    if (total > cap) throw new TransportError("too_large", `response ran past the cap of ${cap} bytes`);
    chunks.push(b);
  }
  return Buffer.concat(chunks, total);
}

function headersOf(raw: Record<string, string | string[] | undefined>): Record<string, string> {
  const out = Object.create(null) as Record<string, string>;
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

function isAbortLike(e: unknown): boolean {
  return e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError");
}

// An awslite transport over the run's SDK request handler.
export function liteTransport(handler: Pick<RoutingHttpHandler, "handle">, hooks: LiteHooks): Transport {
  return async (req: HttpRequest): Promise<HttpResponse> => {
    hooks.spend();
    const headers: Record<string, string> = { ...req.headers, "user-agent": hooks.userAgent };
    if (req.body.length > 0 || req.method === "PUT" || req.method === "POST") {
      headers["content-length"] = String(req.body.length);
    }
    const request = {
      protocol: "https:",
      hostname: req.host,
      port: 443,
      method: req.method,
      // The query is already encoded and signed: it rides in the path, never re-encoded by the handler.
      path: req.queryString === "" ? req.path : `${req.path}?${req.queryString}`,
      query: {},
      headers,
      body: req.body.length > 0 ? req.body : undefined,
    } as unknown as SmithyRequest;
    const sent = hooks.timeSink?.sent();
    let out: Awaited<ReturnType<Handle>>;
    try {
      out = await handler.handle(request, {
        abortSignal: AbortSignal.timeout(req.deadlineMs) as never,
        requestTimeout: req.deadlineMs,
      });
    } catch (e) {
      if (isAbortLike(e)) throw new TransportError("deadline", `no whole response from ${req.host} in time`);
      // ProxyDenied / TunnelFailed and socket errors keep their own names: the collectors classify them by name.
      throw e;
    }
    const res = out.response;
    const resHeaders = headersOf(res.headers as Record<string, string>);
    if (hooks.timeSink !== undefined && sent !== undefined) hooks.timeSink.observe("other", resHeaders.date, sent);
    return { status: res.statusCode, headers: resHeaders, body: await bounded(res.body, req.maxResponseBytes) };
  };
}

// The SDK's credential identity, as awslite signs with it.
export interface CredentialIdentity {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | undefined;
}

export function liteBinding(
  transport: Transport,
  resolve: () => Promise<CredentialIdentity>,
  deadlineMs: number,
): LiteBinding {
  let current: Credentials | null = null;
  return {
    options: (region) => ({
      region,
      transport,
      deadlineMs,
      credentials: () => {
        if (current === null) throw new Error("credentials were not resolved before the call");
        return current;
      },
    }),
    async ready() {
      const c = await resolve();
      current = {
        accessKeyId: c.accessKeyId,
        secretAccessKey: c.secretAccessKey,
        ...(c.sessionToken === undefined ? {} : { sessionToken: c.sessionToken }),
      };
    },
  };
}
