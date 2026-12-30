import {
  errorKind,
  type HttpResponse,
  ProxyRefusedError,
  parseHttpDate,
  safeErrorCode,
  TransportError,
} from "./http.js";

// Writes and unknown operations go out once. An unanswered write may have landed, and the journal and notary
// account for each signed request. Callers that pace their own reads set retryReads to false.

export const READ_ATTEMPTS = 4;
export const RETRY_BASE_MS = 200;
export const RETRY_CAP_MS = 2_000;
// TCP, a proxy's CONNECT and TLS on a slow path take about a second: this leaves room for one lost SYN, and time to ask
// again.
const READ_CONNECT_DEADLINE_MS = 3_000;

/** How long one attempt of a retried read may take to open its connection. */
export const readConnectDeadline = (leftMs: number): number => Math.min(READ_CONNECT_DEADLINE_MS, leftMs);

// Exclude operations that hide messages, issue sessions or use keys, even if they return data.
const READ_NAME = /^(?:Get|List|Describe|Head|Lookup|Filter|BatchGet)[A-Z]/;

/** Whether an operation, by AWS's own name for it, only reads. */
export const isReadOperation = (operation: string): boolean => READ_NAME.test(operation);

const SECONDS = /^\d{1,6}$/;

// The least wait AWS asked for: whole seconds, or a date read against the answer's own Date header.
function retryAfterMs(res: HttpResponse | null): number {
  const value = res?.headers["retry-after"];
  if (value === undefined) return 0;
  if (SECONDS.test(value)) return Number(value) * 1_000;
  const until = parseHttpDate(value);
  const from = parseHttpDate(res?.headers.date);
  return until === null || from === null ? 0 : Math.max(0, until.getTime() - from.getTime());
}

const transient = (res: HttpResponse, code: string | null): boolean =>
  ["throttled", "server"].includes(errorKind(res.status, safeErrorCode(code)));

// The proxy's passing states, as the collectors read them (collectors/aws/errors.ts). Any other answer is its policy or
// its configuration, and stays the same however often it is asked.
const PASSING_PROXY_STATUS: ReadonlySet<number> = new Set([408, 502, 503, 504]);
const PASSING_PROXY_CAUSE: ReadonlySet<string> = new Set([
  "EAI_AGAIN",
  "ECONNREFUSED",
  "ECONNRESET",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENOTFOUND",
  "EPIPE",
  "ETIMEDOUT",
]);

// Whether a request that got no answer may get one if it is sent again.
function passing(e: TransportError): boolean {
  if (e instanceof ProxyRefusedError) {
    return e.proxyStatus === undefined
      ? e.cause_ !== undefined && PASSING_PROXY_CAUSE.has(e.cause_)
      : PASSING_PROXY_STATUS.has(e.proxyStatus);
  }
  return e.failure === "network" || (e.failure === "deadline" && e.beforeConnection);
}

/** An abort ends the wait at once. */
async function pause(ms: number, signal: AbortSignal | undefined): Promise<void> {
  signal?.throwIfAborted();
  await new Promise<void>((resolve) => {
    const wake = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", wake);
      resolve();
    };
    const timer = setTimeout(wake, ms);
    signal?.addEventListener("abort", wake);
  });
  signal?.throwIfAborted();
}

/**
 * Retry throttling, server, network and passing proxy failures within one deadline. Each attempt signs afresh with the
 * remaining budget. Full jitter follows any Retry-After delay. Return the last AWS response if a retry runs out of time.
 */
export async function sendRead(
  deadlineMs: number,
  attempt: (leftMs: number) => Promise<HttpResponse>,
  codeOf: (res: HttpResponse) => string | null,
  signal?: AbortSignal,
): Promise<HttpResponse> {
  const until = performance.now() + deadlineMs;
  let answer: HttpResponse | null = null;
  let left = deadlineMs;
  for (let n = 1; ; n++) {
    let lost: TransportError | null = null;
    try {
      answer = await attempt(left);
      if ((answer.status >= 200 && answer.status <= 299) || !transient(answer, codeOf(answer))) return answer;
    } catch (e) {
      signal?.throwIfAborted();
      if (!(e instanceof TransportError)) throw e;
      if (!passing(e)) {
        if (e.failure === "deadline" && answer !== null) return answer;
        throw e;
      }
      lost = e;
    }
    const jitter = Math.random() * Math.min(RETRY_CAP_MS, RETRY_BASE_MS * 2 ** (n - 1));
    const wait = Math.ceil((lost === null ? retryAfterMs(answer) : 0) + jitter);
    if (n < READ_ATTEMPTS && performance.now() + wait < until) {
      await pause(wait, signal);
      left = Math.floor(until - performance.now());
      if (left >= 1) continue;
    }
    if (lost !== null && (lost.failure !== "deadline" || answer === null)) throw lost;
    return answer as HttpResponse;
  }
}
