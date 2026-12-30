import { AwsError, REFUSAL_CODES, type Transport } from "../http.js";
import {
  type ClientOptions,
  type Endpoint,
  globalEndpoint,
  ProtocolInputError,
  regionalEndpoint,
} from "../protocol.js";
import type { Credentials } from "../sigv4.js";

// What every per-service client in svc/ takes, and the small checks they share.

export interface ServiceOptions {
  readonly region: string;
  // Called for every request, so rotated credentials are used at once.
  readonly credentials: () => Credentials;
  readonly transport?: Transport | undefined;
  // The clock that dates each signature. Trusted time comes from the Date header of a reply, never from here.
  readonly now?: (() => Date) | undefined;
  readonly deadlineMs?: number | undefined;
  // False for a caller that paces and repeats its own reads: each is sent once, so the two never multiply (retry.ts).
  readonly retryReads?: boolean | undefined;
  readonly dnsSuffix?: string | undefined;
  // A host to call instead of the regional one, such as an interface endpoint's DNS name. It is signed for the same
  // region and service.
  readonly host?: string | undefined;
}

// The endpoint a service client calls: <prefix>.<region>.<suffix>, or the host the caller named.
export function serviceEndpoint(prefix: string, opts: ServiceOptions): Endpoint {
  const regional = regionalEndpoint(prefix, opts.region, { dnsSuffix: opts.dnsSuffix });
  if (opts.host === undefined) return regional;
  return { host: opts.host, signingRegion: regional.signingRegion, signingName: regional.signingName };
}

// The endpoint of a service with one endpoint per partition (IAM, Organizations, Account).
export function partitionEndpoint(
  signingName: string,
  commercial: { readonly host: string; readonly signingRegion: string },
  opts: ServiceOptions,
): Endpoint {
  // Checks the region and suffix in the one place every client does.
  const regional = regionalEndpoint(signingName, opts.region, { dnsSuffix: opts.dnsSuffix });
  if (opts.host !== undefined) return globalEndpoint(opts.host, regional.signingRegion, signingName);
  const suffix = opts.dnsSuffix ?? "amazonaws.com";
  if (suffix !== "amazonaws.com" || /^(cn|us-gov|us-iso[a-z]?|eu-isoe)-/.test(opts.region)) {
    throw new ProtocolInputError("outside the commercial partition this service's host must be named");
  }
  return globalEndpoint(commercial.host, commercial.signingRegion, signingName);
}

export function clientOptionsAt(endpoint: Endpoint, opts: ServiceOptions): ClientOptions {
  return {
    endpoint,
    credentials: opts.credentials,
    transport: opts.transport,
    now: opts.now,
    deadlineMs: opts.deadlineMs,
    retryReads: opts.retryReads,
  };
}

// AWS answered 2xx with something a service's own rule refuses (a page that says it is cut short with no token, a
// policy document that does not decode).
export function malformedAnswer(
  service: string,
  operation: string,
  r: { readonly status: number; readonly requestId: string | null },
): AwsError {
  return new AwsError(service, operation, "malformed", r.status, "MalformedResponse", r.requestId);
}

export function clientOptions(prefix: string, opts: ServiceOptions): ClientOptions {
  return clientOptionsAt(serviceEndpoint(prefix, opts), opts);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Input checks. Each refuses before any request, and never quotes the value it refused.

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

export function checkText(v: string, what: string, o: { readonly min?: number; readonly max: number }): string {
  if (typeof v !== "string") throw new ProtocolInputError(`${what} is not text`);
  if (v.length < (o.min ?? 1) || v.length > o.max) throw new ProtocolInputError(`${what} is empty or too long`);
  if (LONE_SURROGATE.test(v)) throw new ProtocolInputError(`${what} holds a lone surrogate`);
  return v;
}

export function checkPattern(v: string, re: RegExp, what: string): string {
  if (typeof v !== "string" || !re.test(v)) throw new ProtocolInputError(`${what} is malformed`);
  return v;
}

export function checkWhole(v: number, min: number, max: number, what: string): number {
  if (!Number.isSafeInteger(v) || v < min || v > max) throw new ProtocolInputError(`${what} is out of range`);
  return v;
}

export function checkDate(v: Date, what: string): Date {
  if (!(v instanceof Date) || !Number.isFinite(v.getTime())) throw new ProtocolInputError(`${what} is not a time`);
  return v;
}

// A next-page token as a caller passes it back: printable, bounded. A token is AWS's text, so it is only ever sent
// back as a value.
export function checkToken(token: string | null, max = 8192): string | undefined {
  if (token === null) return undefined;
  return checkText(token, "page token", { max });
}

// An ARN in the form every service here takes: arn:<partition>:<service>:<region>:<account>:<resource>.
export const ARN = /^arn:aws(-[a-z]+)*:[a-z0-9-]{1,63}:[a-z0-9-]{0,32}:(\d{12}|aws)?:[\x21-\x7e]{1,1600}$/;

export function utf8Bytes(s: string): number {
  return Buffer.byteLength(s, "utf8");
}

export function isRefusal(e: unknown): e is AwsError {
  return e instanceof AwsError && e.kind !== "throttled" && (e.kind === "denied" || REFUSAL_CODES.has(e.code));
}
