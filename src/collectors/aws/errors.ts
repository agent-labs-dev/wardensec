import {
  EGRESS_REFUSAL_CODES,
  EGRESS_REFUSAL_HEADER,
  EGRESS_REFUSALS,
  type EgressRefusal,
  egressRefusalOf,
} from "../../egress/refusals.js";
import type { Token } from "../../model/primitives.js";
import type { DenialCause as KnownDenialCause } from "../../model/receipt.js";

// How an SDK failure lands in a receipt: the class picks the ReceiptReason and the retry decision, the code is counted
// (never quoted, CollectorReceipt.errors).
export type AwsErrorClass = "Throttled" | "AccessDenied" | "Timeout" | "Transient" | "NotFound" | "Other";

export interface ClassifiedError {
  code: Token;
  cls: AwsErrorClass;
  retryable: boolean;
  status?: number;
  // AccessDenied only: which policy layer refused. See denialCause().
  cause?: DenialCause;
  // The egress proxy named this host as not on its allow list (EGRESS_HOST_REFUSED): the one refusal that says a
  // service's regional host is closed to this install, and not a passing state or an address refusal.
  hostRefused?: true;
}

const THROTTLING = new Set([
  "Throttling",
  "ThrottlingException",
  "ThrottledException",
  "RequestThrottledException",
  "TooManyRequestsException",
  "ProvisionedThroughputExceededException",
  "TransactionInProgressException",
  "RequestLimitExceeded",
  "BandwidthLimitExceeded",
  "LimitExceededException",
  "RequestThrottled",
  "SlowDown",
  "PriorRequestNotComplete",
  "EC2ThrottledException",
]);

const ACCESS_DENIED = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "UnauthorizedAccess",
  "UnauthorizedOperation",
  "AuthorizationError",
  "AuthFailure",
  "Forbidden",
  "ForbiddenException",
  "InsufficientIAMAccessPermissionException",
  "NotAuthorized",
  "OptInRequired",
]);

const TIMEOUT = new Set([
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "RequestTimeTooSkewed",
  "ETIMEDOUT",
  "ESOCKETTIMEDOUT",
  "AbortError",
]);

const TRANSIENT = new Set([
  "InternalError",
  "InternalFailure",
  "InternalServerError",
  "InternalServiceError",
  "ServiceUnavailable",
  "ServiceUnavailableException",
  "ServiceFailureException",
  "ECONNRESET",
  "ECONNREFUSED",
  "EPIPE",
  "EAI_AGAIN",
  "ENOTFOUND",
  "NetworkingError",
  // The egress proxy's CONNECT never became a tunnel (net/http.ts ProxyTunnelError): the proxy silent past its timeout
  // or its reply not HTTP, a network fault the SDK does not retry through.
  "TunnelFailed",
]);

const NOT_FOUND = new Set([
  "NoSuchEntity",
  "NoSuchEntityException",
  "NotFoundException",
  "ResourceNotFoundException",
  "TrailNotFoundException",
  "CredentialReportNotPresentException",
  // 400-coded absences of a resource listed moments earlier (orgs DescribePolicy, ec2 attribute reads).
  "PolicyNotFoundException",
  "InvalidSnapshot.NotFound",
  "InvalidAMIID.NotFound",
  // ECR's answers for a repository with no policy, and one deleted since it was listed.
  "RepositoryPolicyNotFoundException",
  "RepositoryNotFoundException",
]);

// Token charset only: an error name is service-authored text until proven otherwise.
export function tokenOf(raw: unknown, fallback = "UnknownError"): Token {
  const s = typeof raw === "string" ? raw : "";
  const cleaned = s.replace(/[^A-Za-z0-9_.:/*+=-]/g, "_").slice(0, 128);
  return cleaned.length > 0 ? cleaned : fallback;
}

interface ErrorLike {
  name?: unknown;
  code?: unknown;
  // ProxyTunnelError (net/http.ts): the proxy's own answer, before any AWS response exists.
  status?: unknown;
  refusal?: unknown;
  $metadata?: { httpStatusCode?: unknown };
  $retryable?: { throttling?: unknown };
  $response?: { headers?: Record<string, unknown> };
}

// The egress proxy refusing a CONNECT (src/egress/proxy.ts). Two shapes reach here: TunnelAgent's ProxyTunnelError
// (net/http.ts), named ProxyDenied and carrying the proxy's status and the closed code its X-Wardensec-Egress header
// named; and an agent that replays the proxy's answer as the response, so the SDK raises the bare status with no AWS
// error code and the header among the response's.
export const PROXY_DENIED = "ProxyDenied";

// How each closed refusal is retried. The policy refusals (the request, the port, the host, the address) are the
// allowlist's answer and the same request gets the same answer, so they are never retried; a busy proxy, a head that
// timed out and a resolve or upstream dial that failed are the proxy's passing state.
const EGRESS_REFUSAL_CLASS: Readonly<Record<EgressRefusal, AwsErrorClass>> = {
  EGRESS_NOT_CONNECT: "Other",
  EGRESS_BAD_REQUEST: "Other",
  EGRESS_PORT_REFUSED: "Other",
  EGRESS_HOST_REFUSED: "Other",
  EGRESS_ADDRESS_REFUSED: "Other",
  EGRESS_HEAD_TIMEOUT: "Timeout",
  EGRESS_RESOLVE_FAILED: "Transient",
  EGRESS_UPSTREAM_FAILED: "Transient",
  EGRESS_BUSY: "Transient",
};

// A refusal with no code read by its status alone: the class every code with that status shares, and a policy
// refusal for any status the proxy never answers or answers with codes of different classes.
function refusalClassOfStatus(status: number | undefined): AwsErrorClass {
  const classes = new Set(
    EGRESS_REFUSAL_CODES.filter((c) => EGRESS_REFUSALS[c] === status).map((c) => EGRESS_REFUSAL_CLASS[c]),
  );
  const [only] = classes;
  return classes.size === 1 && only !== undefined ? only : "Other";
}

function proxyRefusal(
  cls: AwsErrorClass,
  refusal: EgressRefusal | undefined,
  status: number | undefined,
): ClassifiedError {
  if (cls === "Other") {
    const host = refusal === "EGRESS_HOST_REFUSED" ? { hostRefused: true as const } : {};
    return { code: PROXY_DENIED, cls, retryable: false, status, ...host };
  }
  return { code: refusal ?? PROXY_DENIED, cls, retryable: true, status };
}

function headerValue(headers: Record<string, unknown> | undefined, name: string): unknown {
  if (headers === undefined) return undefined;
  const lower = name.toLowerCase();
  const hits = Object.keys(headers).filter((h) => h.toLowerCase() === lower);
  return hits.length === 1 ? headers[hits[0] as string] : undefined;
}

function proxyDenied(e: ErrorLike, status: number | undefined, name: string): ClassifiedError | null {
  if (name === PROXY_DENIED && e.$metadata?.httpStatusCode === undefined) {
    const tunnelStatus = typeof e.status === "number" ? e.status : undefined;
    const refusal = egressRefusalOf(e.refusal, tunnelStatus);
    const cls = refusal === undefined ? refusalClassOfStatus(tunnelStatus) : EGRESS_REFUSAL_CLASS[refusal];
    return proxyRefusal(cls, refusal, tunnelStatus);
  }
  const refusal = egressRefusalOf(headerValue(e.$response?.headers, EGRESS_REFUSAL_HEADER), status);
  if (refusal !== undefined && (name === "" || /^[0-9]+$/.test(name))) {
    return proxyRefusal(EGRESS_REFUSAL_CLASS[refusal], refusal, status);
  }
  if (status === 403 && (name === "" || /^[0-9]+$/.test(name))) return proxyRefusal("Other", undefined, status);
  return null;
}

// Why a denial happened, as a token. The message is read here and never leaves: only the enum is carried, so "an error
// message is untrusted text, counted never quoted" still holds.
export type DenialCause = KnownDenialCause | "Unknown";

// The cause a receipt carries: the layer when AWS named one, nothing when it did not.
export function knownCause(cause: DenialCause | undefined): KnownDenialCause | undefined {
  return cause === undefined || cause === "Unknown" ? undefined : cause;
}

const DENIAL_CAUSES: readonly (readonly [RegExp, DenialCause])[] = [
  [/explicit deny in a service control policy/i, "ScpDeny"],
  [/no service control policy allows/i, "ScpDeny"],
  [/explicit deny in a VPC endpoint policy/i, "VpceDeny"],
  [/no VPC endpoint policy allows/i, "VpceDeny"],
  [/explicit deny in a permissions boundary/i, "PermissionBoundary"],
  [/no permissions boundary allows/i, "PermissionBoundary"],
  [/explicit deny in a resource-based policy/i, "ResourcePolicy"],
  [/no resource-based policy allows/i, "ResourcePolicy"],
  [/explicit deny in an identity-based policy/i, "IdentityPolicy"],
  [/no identity-based policy allows/i, "IdentityPolicy"],
];

export function denialCause(err: unknown): DenialCause {
  const e = (typeof err === "object" && err !== null ? err : {}) as ErrorLike & { message?: unknown };
  const message = typeof e.message === "string" ? e.message : "";
  for (const [re, cause] of DENIAL_CAUSES) if (re.test(message)) return cause;
  return "Unknown";
}

// The plain client (net/http.ts request) names its errors HttpError and puts the kind in `code`; a proxy refusal from
// it is read as the tunnel's own, by the same closed code.
function errorName(e: ErrorLike): string {
  if (e.name === "HttpError" && e.code === PROXY_DENIED) return PROXY_DENIED;
  return typeof e.name === "string" && e.name !== "Error" ? e.name : typeof e.code === "string" ? e.code : "";
}

export function classifyAwsError(err: unknown): ClassifiedError {
  const e = (typeof err === "object" && err !== null ? err : {}) as ErrorLike;
  const status = typeof e.$metadata?.httpStatusCode === "number" ? e.$metadata.httpStatusCode : undefined;
  const name = errorName(e);
  const code = tokenOf(name, status !== undefined ? `Http${status}` : "UnknownError");
  const throttling = e.$retryable?.throttling === true;

  if (throttling || THROTTLING.has(name) || status === 429) {
    return { code, cls: "Throttled", retryable: true, status };
  }
  const refused = proxyDenied(e, status, name);
  if (refused !== null) return refused;
  if (ACCESS_DENIED.has(name) || (status === 403 && !THROTTLING.has(name)) || status === 401) {
    return { code, cls: "AccessDenied", retryable: false, status, cause: denialCause(err) };
  }
  if (NOT_FOUND.has(name) || status === 404) {
    return { code, cls: "NotFound", retryable: false, status };
  }
  if (TIMEOUT.has(name) || status === 408 || status === 504) {
    return { code, cls: "Timeout", retryable: true, status };
  }
  if (TRANSIENT.has(name) || (status !== undefined && status >= 500)) {
    return { code, cls: "Transient", retryable: true, status };
  }
  return { code, cls: "Other", retryable: false, status };
}
