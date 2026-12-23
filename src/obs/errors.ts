// Closed errors (closes LS P2). The message, the stack text and every own property are never read into it.

import { WARDEN_ERROR_CODES, type WardenErrorCode } from "../model/errors.js";
import { type Untrusted, untrusted } from "./untrusted.js";

// ---- Classes ----

export const ERROR_CLASSES = Object.freeze([
  "throttle",
  "access_denied",
  "not_found",
  "timeout",
  "server",
  "client",
  "other",
] as const);
export type ErrorClass = (typeof ERROR_CLASSES)[number];

// The exception names and codes we classify.
const THROTTLE = [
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
] as const;

const ACCESS_DENIED = [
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
  // Credential failures. The collectors reach the same class through the 403 status.
  "ExpiredToken",
  "ExpiredTokenException",
  "InvalidClientTokenId",
  "UnrecognizedClientException",
  "SignatureDoesNotMatch",
  "IncompleteSignature",
  "MissingAuthenticationToken",
] as const;

const NOT_FOUND = [
  "NoSuchEntity",
  "NoSuchEntityException",
  "NotFoundException",
  "ResourceNotFoundException",
  "TrailNotFoundException",
  "CredentialReportNotPresentException",
  "PolicyNotFoundException",
  "InvalidSnapshot.NotFound",
  "InvalidAMIID.NotFound",
  // S3 absences. The collectors reach the same class through the 404 status.
  "NoSuchBucket",
  "NoSuchKey",
  "NotFound",
] as const;

const TIMEOUT = [
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "RequestTimeTooSkewed",
  "ETIMEDOUT",
  "ESOCKETTIMEDOUT",
  "AbortError",
] as const;

// Faults on the far side of the call, the network between included: the collectors' transient class.
const SERVER = [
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
  "TunnelFailed",
] as const;

// Requests the service refused as malformed. The collectors call these Other.
const CLIENT = [
  "ValidationException",
  "ValidationError",
  "InvalidParameterValue",
  "InvalidParameterValueException",
  "InvalidParameterException",
  "InvalidParameterCombination",
  "InvalidInput",
  "InvalidInputException",
  "InvalidRequest",
  "InvalidRequestException",
  "MalformedPolicyDocument",
  "MalformedPolicyDocumentException",
  "MissingParameter",
  "SerializationException",
] as const;

export const CLASSIFIED_CODES: Readonly<Record<Exclude<ErrorClass, "other">, readonly string[]>> = Object.freeze({
  throttle: Object.freeze([...THROTTLE]),
  access_denied: Object.freeze([...ACCESS_DENIED]),
  not_found: Object.freeze([...NOT_FOUND]),
  timeout: Object.freeze([...TIMEOUT]),
  server: Object.freeze([...SERVER]),
  client: Object.freeze([...CLIENT]),
});

const CLASS_OF: ReadonlyMap<string, ErrorClass> = new Map(
  (Object.entries(CLASSIFIED_CODES) as [ErrorClass, readonly string[]][]).flatMap(([cls, codes]) =>
    codes.map((code) => [code, cls] as const),
  ),
);

// The class of a service error code. A code we do not know falls back to the HTTP status when there is one; the code
// string itself is never a label.
export function classifyAwsError(code: string, httpStatus?: number | null): ErrorClass {
  const known = typeof code === "string" ? CLASS_OF.get(code) : undefined;
  if (known !== undefined) return known;
  if (typeof httpStatus !== "number" || !Number.isInteger(httpStatus)) return "other";
  if (httpStatus === 429) return "throttle";
  if (httpStatus === 401 || httpStatus === 403) return "access_denied";
  if (httpStatus === 404) return "not_found";
  if (httpStatus === 408 || httpStatus === 504) return "timeout";
  if (httpStatus >= 500 && httpStatus <= 599) return "server";
  if (httpStatus >= 400 && httpStatus <= 499) return "client";
  return "other";
}

// ---- Names ----

// Closed: the exception names we classify, plus the runtime's own and `other`.
const SYSTEM_CODES = [
  "ETIMEDOUT",
  "ESOCKETTIMEDOUT",
  "ECONNRESET",
  "ECONNREFUSED",
  "EPIPE",
  "EAI_AGAIN",
  "ENOTFOUND",
] as const;
type SystemCode = (typeof SYSTEM_CODES)[number];
const SYSTEM_SET: ReadonlySet<string> = new Set(SYSTEM_CODES);

export const ERROR_NAMES = Object.freeze([
  ...[...THROTTLE, ...ACCESS_DENIED, ...NOT_FOUND, ...TIMEOUT, ...SERVER, ...CLIENT].filter((n) => !SYSTEM_SET.has(n)),
  "Error",
  "TypeError",
  "other",
]) as readonly ErrorName[];

export type ErrorName =
  | Exclude<
      | (typeof THROTTLE)[number]
      | (typeof ACCESS_DENIED)[number]
      | (typeof NOT_FOUND)[number]
      | (typeof TIMEOUT)[number]
      | (typeof SERVER)[number]
      | (typeof CLIENT)[number],
      SystemCode
    >
  | "Error"
  | "TypeError"
  | "AbortError"
  | "other";

const NAME_SET: ReadonlySet<string> = new Set(ERROR_NAMES);

// ---- The record ----

declare const ERROR_INFO: unique symbol;
declare const REQUEST_ID: unique symbol;
declare const FRAME_ID: unique symbol;

export type RequestId = string & { readonly [REQUEST_ID]: true };
// "file:line", the file relative to the image's /app/dist.
export type FrameId = string & { readonly [FRAME_ID]: true };

// Made only by errorInfo().
export interface ErrorInfo {
  readonly name: ErrorName;
  readonly code: Untrusted;
  readonly error_class: ErrorClass;
  readonly http_status: number | null;
  readonly request_id: RequestId | null;
  readonly fault: "client" | "server" | null;
  readonly frames: readonly FrameId[];
  // A product error's own closed code (a WardenError's), when the error is one; the fields above then describe the
  // error it wraps, so a refused write reads LEDGER_WRITE_FAILED over AccessDenied 400 rather than one hashed class name.
  readonly wrapped?: WardenErrorCode;
  readonly [ERROR_INFO]: true;
}

export const REQUEST_ID_PATTERN = /^[A-Za-z0-9-]{8,64}$/;
export const FRAMES_MAX = 8;

// One V8 frame line, and one inside the image's own code (/app/dist, the Dockerfile's build output).
const FRAME_SHAPE = /^ {4}at \S.*$/;
const OWN_FRAME =
  /^ {4}at (?:\S.* \()?(?:file:\/\/)?\/app\/dist\/((?:[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\/){0,8}[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\.(?:js|mjs|cjs)):([1-9][0-9]{0,5}):[0-9]{1,6}\)?$/;
const LINE_BREAK = /[\r\n\u2028\u2029]/;

// A property read that never throws: an error can be a Proxy or carry a getter.
function read(o: unknown, key: string): unknown {
  if ((typeof o !== "object" && typeof o !== "function") || o === null) return undefined;
  try {
    return (o as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

// The frames of our own code, from the lines after the header. V8 writes the header as `name: message` from the error's
// values when the stack is first read, so the header is cut by its exact text: a message that carries newlines and
// lines shaped like frames stays in the header and is never parsed.
function framesOf(e: unknown): readonly FrameId[] {
  const stack = str(read(e, "stack"));
  if (stack === undefined) return [];
  const rawName = read(e, "name");
  const rawMessage = read(e, "message");
  const name = rawName === undefined ? "Error" : str(rawName);
  const message = rawMessage === undefined ? "" : str(rawMessage);
  if (name === undefined || message === undefined) return [];
  const header = name === "" ? message : message === "" ? name : `${name}: ${message}`;
  if (!stack.startsWith(header)) return [];
  const rest = stack.slice(header.length);
  if (rest === "") return [];
  if (!rest.startsWith("\n")) return [];
  const frames: FrameId[] = [];
  for (const line of rest.slice(1).split("\n")) {
    if (!FRAME_SHAPE.test(line) || LINE_BREAK.test(line)) return [];
    const m = OWN_FRAME.exec(line);
    if (m === null || frames.length >= FRAMES_MAX) continue;
    const [, file, lineNo] = m;
    if (file === undefined || lineNo === undefined || file.split("/").some((seg) => seg === "." || seg === "..")) {
      continue;
    }
    frames.push(`${file}:${lineNo}` as FrameId);
  }
  return frames;
}

// The service's code: the exception name, or a system error's `code` when the name is the runtime's generic one.
function codeOf(e: unknown, name: string | undefined): string {
  if (name !== undefined && name !== "" && name !== "Error") return name;
  return str(read(e, "code")) ?? "";
}

function statusOf(e: unknown): number | null {
  const s = read(read(e, "$metadata"), "httpStatusCode");
  return typeof s === "number" && Number.isInteger(s) && s >= 100 && s <= 599 ? s : null;
}

function requestIdOf(e: unknown): RequestId | null {
  const id = str(read(read(e, "$metadata"), "requestId"));
  return id !== undefined && REQUEST_ID_PATTERN.test(id) ? (id as RequestId) : null;
}

function faultOf(e: unknown): "client" | "server" | null {
  const f = read(e, "$fault");
  return f === "client" || f === "server" ? f : null;
}

function build(fields: Omit<ErrorInfo, typeof ERROR_INFO>): ErrorInfo {
  return Object.freeze({ ...fields, frames: Object.freeze([...fields.frames]) }) as ErrorInfo;
}

const WARDEN_CODES: ReadonlySet<string> = new Set(WARDEN_ERROR_CODES);

// A product error's closed code: an Error whose `code` is one of ours and whose `exitCode` says it is a WardenError.
function wardenCodeOf(e: unknown): WardenErrorCode | null {
  const code = read(e, "code");
  return e instanceof Error &&
    typeof read(e, "exitCode") === "number" &&
    typeof code === "string" &&
    WARDEN_CODES.has(code)
    ? (code as WardenErrorCode)
    : null;
}

// The closed record of any thrown value. Never throws.
export function errorInfo(e: unknown): ErrorInfo {
  try {
    const wrapped = wardenCodeOf(e);
    if (wrapped !== null) {
      let cause = read(e, "cause");
      for (let i = 0; i < 3 && wardenCodeOf(cause) !== null; i++) cause = read(cause, "cause");
      const inner = cause === undefined || wardenCodeOf(cause) !== null ? null : errorInfo(cause);
      return build({
        name: inner?.name ?? "other",
        code: inner?.code ?? untrusted(""),
        error_class: inner?.error_class ?? "other",
        http_status: inner?.http_status ?? null,
        request_id: inner?.request_id ?? null,
        fault: inner?.fault ?? null,
        frames: framesOf(e),
        wrapped,
      });
    }
    const rawName = str(read(e, "name"));
    const name: ErrorName = rawName !== undefined && NAME_SET.has(rawName) ? (rawName as ErrorName) : "other";
    const code = codeOf(e, rawName);
    const http_status = statusOf(e);
    const throttled = read(read(e, "$retryable"), "throttling") === true;
    return build({
      name,
      code: untrusted(code),
      error_class: throttled ? "throttle" : classifyAwsError(code, http_status),
      http_status,
      request_id: requestIdOf(e),
      fault: faultOf(e),
      frames: framesOf(e),
    });
  } catch {
    return build({
      name: "other",
      code: untrusted(""),
      error_class: "other",
      http_status: null,
      request_id: null,
      fault: null,
      frames: [],
    });
  }
}
