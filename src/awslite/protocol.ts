import {
  AwsError,
  DEFAULT_DEADLINE_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  deadlineCap,
  errorKind,
  type HttpResponse,
  httpsTransport,
  MAX_RESPONSE_CEILING,
  parseHttpDate,
  safeErrorCode,
  safeRequestId,
  type Transport,
  TransportError,
} from "./http.js";
import { readConnectDeadline, sendRead } from "./retry.js";
import { type Credentials, sign } from "./sigv4.js";

// What every awslite protocol shares: where a call goes, how it is signed and sent, and how an answer becomes a typed
// error.

export class ProtocolInputError extends Error {
  override readonly name = "ProtocolInputError";
}

// Where a call is sent and what it is signed for.
export interface Endpoint {
  readonly host: string;
  readonly signingRegion: string;
  readonly signingName: string;
}

const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
const DNS_SUFFIX = /^[a-z0-9]+(\.[a-z0-9]+){1,3}$/;
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const HOST = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const SIGNING_NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

function checkEndpoint(e: Endpoint): Endpoint {
  if (!HOST.test(e.host)) throw new ProtocolInputError("endpoint host is malformed");
  if (!REGION.test(e.signingRegion)) throw new ProtocolInputError("signing region is not a region name");
  if (!SIGNING_NAME.test(e.signingName)) throw new ProtocolInputError("signing name is malformed");
  return Object.freeze({ host: e.host, signingRegion: e.signingRegion, signingName: e.signingName });
}

// <prefix>.<region>.<suffix>, signed for that region.
export function regionalEndpoint(
  prefix: string,
  region: string,
  opts: { readonly signingName?: string; readonly dnsSuffix?: string } = {},
): Endpoint {
  if (!LABEL.test(prefix)) throw new ProtocolInputError("endpoint prefix is malformed");
  if (!REGION.test(region)) throw new ProtocolInputError("region is not a region name");
  const suffix = opts.dnsSuffix ?? "amazonaws.com";
  if (!DNS_SUFFIX.test(suffix)) throw new ProtocolInputError("DNS suffix is malformed");
  return checkEndpoint({
    host: `${prefix}.${region}.${suffix}`,
    signingRegion: region,
    signingName: opts.signingName ?? prefix,
  });
}

// A service with one endpoint for every region (IAM, Organizations, Account), signed for the region it lives in.
export function globalEndpoint(host: string, signingRegion: string, signingName: string): Endpoint {
  return checkEndpoint({ host, signingRegion, signingName });
}

export interface ClientOptions {
  readonly endpoint: Endpoint;
  // Called for every request, so rotated credentials are used at once.
  readonly credentials: () => Credentials;
  readonly transport?: Transport | undefined;
  // The clock that dates each signature. Trusted time comes from the Date header of the reply, not from here.
  readonly now?: (() => Date) | undefined;
  readonly deadlineMs?: number | undefined;
  // A shorter deadline for opening a connection, within deadlineMs. Absent, a retried read has its own (retry.ts) and
  // deadlineMs covers any other request.
  readonly connectDeadlineMs?: number | undefined;
  // False for a caller that paces and repeats its own reads: each is sent once, so the two never multiply (retry.ts).
  readonly retryReads?: boolean | undefined;
}

export interface CallOptions {
  // Default 1 MiB; at most 64 MiB.
  readonly maxResponseBytes?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

// A successful answer: the value read through the call's shape, and what the reply said about itself.
export interface Reply<T> {
  readonly value: T;
  readonly status: number;
  // The response's Date header, for trusted time.
  readonly date: Date | null;
  readonly requestId: string | null;
  // Lower-case names, no prototype. REST-JSON calls read header-bound fields from here.
  readonly headers: Readonly<Record<string, string>>;
}

const CALL_NAME = /^[A-Z][A-Za-z0-9]{0,127}$/;

export function checkCallName(operation: string): void {
  if (!CALL_NAME.test(operation)) throw new ProtocolInputError("operation name is malformed");
}

export function serviceOf(opts: ClientOptions): string {
  return checkEndpoint(opts.endpoint).signingName;
}

let sharedTransport: Transport | null = null;
function defaultTransport(): Transport {
  sharedTransport ??= httpsTransport();
  return sharedTransport;
}

export interface WireRequest {
  readonly method: string;
  // The path as it goes on the request line, already encoded.
  readonly path: string;
  readonly query?: ReadonlyArray<readonly [string, string]> | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly body?: Buffer | undefined;
  /** Sent after signing, unsigned (the signer refuses it, as the SDK never signs it); checked by its caller. */
  readonly userAgent?: string | undefined;
  /** Set only for a call that reads (retry.ts): how its protocol names an error. Absent, it is sent exactly once. */
  readonly readErrorCode?: ((res: HttpResponse) => string | null) | undefined;
}

// Signs and sends one request; a read is signed and sent again when its failure is a passing one. Throws TransportError
// when no whole response came back.
export async function exchange(opts: ClientOptions, req: WireRequest, call: CallOptions): Promise<HttpResponse> {
  const endpoint = checkEndpoint(opts.endpoint);
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  if (!Number.isInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > deadlineCap(endpoint.host, req.path)) {
    throw new ProtocolInputError("deadline is out of range");
  }
  const connect = opts.connectDeadlineMs;
  if (connect !== undefined && (!Number.isInteger(connect) || connect < 1 || connect > deadlineMs)) {
    throw new ProtocolInputError("connect deadline is out of range");
  }
  const cap = call.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isInteger(cap) || cap < 1 || cap > MAX_RESPONSE_CEILING) {
    throw new ProtocolInputError("response size cap must be 1 byte to 64 MiB");
  }
  const now = opts.now ?? (() => new Date());
  const transport = opts.transport ?? defaultTransport();
  const codeOf = opts.retryReads === false ? undefined : req.readErrorCode;
  const send = async (leftMs: number): Promise<HttpResponse> => {
    call.signal?.throwIfAborted();
    const connectMs = connect === undefined ? codeOf && readConnectDeadline(leftMs) : Math.min(connect, leftMs);
    const signed = sign(
      {
        method: req.method,
        host: endpoint.host,
        path: req.path,
        query: req.query,
        headers: req.headers,
        body: req.body,
      },
      opts.credentials(),
      { region: endpoint.signingRegion, service: endpoint.signingName, at: now() },
    );
    const res = await transport({
      method: signed.method,
      host: signed.host,
      path: signed.path,
      queryString: signed.queryString,
      headers: { ...signed.headers, "user-agent": req.userAgent ?? "wardensec" },
      body: signed.body,
      maxResponseBytes: cap,
      deadlineMs: leftMs,
      ...(connectMs === undefined ? {} : { connectDeadlineMs: connectMs }),
      ...(call.signal === undefined ? {} : { signal: call.signal }),
    });
    // A transport that ignored the cap does not get to widen it.
    if (res.body.length > cap) throw new TransportError("too_large", `response ran past the cap of ${cap} bytes`);
    return res;
  };
  return codeOf === undefined ? await send(deadlineMs) : await sendRead(deadlineMs, send, codeOf, call.signal);
}

// AWS answered with an error. Typed by status and code; throttling is "throttled" in every protocol.
export function failure(
  service: string,
  operation: string,
  res: HttpResponse,
  code: string | null,
  requestId: string | null,
  providerMessage: string | null = null,
): AwsError {
  const safe = safeErrorCode(code);
  return new AwsError(
    service,
    operation,
    errorKind(res.status, safe),
    res.status,
    safe,
    safeRequestId(requestId),
    providerMessage,
  );
}

// AWS answered 2xx with something that is not the declared shape.
export function malformed(service: string, operation: string, res: HttpResponse, requestId: string | null): AwsError {
  return new AwsError(service, operation, "malformed", res.status, "MalformedResponse", safeRequestId(requestId));
}

export function reply<T>(res: HttpResponse, value: T, requestId: string | null): Reply<T> {
  return {
    value,
    status: res.status,
    date: parseHttpDate(res.headers.date),
    requestId: safeRequestId(requestId),
    headers: res.headers,
  };
}

// True only for an AwsError of kind "throttled". The Witness reads this as "unread", never as "absent".
export function isThrottled(e: unknown): boolean {
  return e instanceof AwsError && e.kind === "throttled";
}

// ---------------------------------------------------------------------------------------------------------------
//
// Listings.

export type PageLimitReason = "loop" | "too_many_pages" | "too_many_items";

// A listing that never ends or grows past what the caller allowed. Refused whole, never cut short.
export class PageLimitError extends Error {
  override readonly name = "PageLimitError";
  constructor(readonly reason: PageLimitReason) {
    super(`listing refused: ${reason.replace(/_/g, " ")}`);
  }
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly next: string | null;
}

export interface PageBounds {
  readonly maxPages: number;
  readonly maxItems: number;
}

// Reads every page of a listing. Any page's error, a throttle included, fails the whole listing: the pages read before
// it are never returned as the answer. A token seen before is a loop, and refused; so is a listing past either bound.
export async function collectPages<T>(
  fetch: (token: string | null) => Promise<Page<T>>,
  bounds: PageBounds,
): Promise<T[]> {
  for (const n of [bounds.maxPages, bounds.maxItems]) {
    if (!Number.isSafeInteger(n) || n < 1) throw new ProtocolInputError("page bounds must be whole numbers above 0");
  }
  const out: T[] = [];
  const seen = new Set<string>();
  let token: string | null = null;
  for (let pages = 0; ; ) {
    if (pages >= bounds.maxPages) throw new PageLimitError("too_many_pages");
    const page: Page<T> = await fetch(token);
    pages += 1;
    if (out.length + page.items.length > bounds.maxItems) throw new PageLimitError("too_many_items");
    out.push(...page.items);
    if (page.next === null) return out;
    if (page.next === "") throw new ProtocolInputError("the listing returned an empty continuation");
    if (seen.has(page.next)) throw new PageLimitError("loop");
    seen.add(page.next);
    token = page.next;
  }
}
