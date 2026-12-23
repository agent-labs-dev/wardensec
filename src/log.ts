import pino, { type DestinationStream, type LogFn, type Logger } from "pino";
import { type ObsLog, obsLog } from "./obs/log.js";
import { untrustedOut } from "./obs/untrusted.js";
import { redactString } from "./redact/log-text.js";
import { VERSION } from "./version.js";

export { redactString, shannonEntropy } from "./redact/log-text.js";

// JSON logger to stdout.

export const REDACTED = "[REDACTED]";

const SECRET_KEYS: ReadonlySet<string> = new Set([
  "external_id",
  "fingerprint_hmac_key",
  "fingerprint_hmac_key_prev",
  "slack_webhook_url",
  "slack_bot_token",
  "openrouter_api_key",
  "secretaccesskey",
  "sessiontoken",
  "accesskeyid",
  "authorization",
  "proxy_authorization",
  "cookie",
  "set_cookie",
  "password",
  "passwd",
  "secret",
  "secret_key",
  "secretstring",
  "secretbinary",
  "client_secret",
  "clientsecret",
  "private_key",
  "privatekey",
  "api_key",
  "apikey",
  "token",
  "id_token",
  "access_token",
  "refresh_token",
  "x_amz_security_token",
  "credentials",
  "webhook",
  "webhook_url",
  "hmac_key",
]);

function isSecretKey(key: string): boolean {
  return SECRET_KEYS.has(key.toLowerCase().replace(/-/g, "_"));
}

function isErrorObject(value: object): boolean {
  return value instanceof Error || Object.prototype.toString.call(value) === "[object Error]";
}

// An error's name when it is shaped like one (an exception name, a class name), else "other".
const ERROR_TYPE = /^[A-Za-z][A-Za-z0-9_.]{0,63}$/;

function readSafe(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null) return undefined;
  try {
    return (o as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

// The second fence behind ErrorInfo: an Error that reaches the logger raw keeps its type and its HTTP status only. Its
// message, stack and own properties carry estate text (bucket names, object keys, users) and are never written.
export function redactError(value: object): { type: string; $metadata?: { httpStatusCode: number } } {
  const name = readSafe(value, "name");
  const type = typeof name === "string" && ERROR_TYPE.test(name) ? name : "other";
  const status = readSafe(readSafe(value, "$metadata"), "httpStatusCode");
  return typeof status === "number" && Number.isInteger(status)
    ? { type, $metadata: { httpStatusCode: status } }
    : { type };
}

// An error, or a record whose `err` is one: pino would take the error's message as the line's message.
function carriesError(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  if (isErrorObject(value)) return true;
  const err = readSafe(value, "err");
  return typeof err === "object" && err !== null;
}

// The message written when a raw error is logged without one.
export const ERROR_MESSAGE = "error";

export function redactDeep(value: unknown, depth = 0): unknown {
  if (typeof value === "string") return redactString(value);
  if (value === null || typeof value !== "object") return value;
  if (depth > 12) return "[depth]";
  const untrustedForm = untrustedOut(value);
  if (untrustedForm !== undefined) return { h: untrustedForm.h, len: untrustedForm.len, class: untrustedForm.class };
  if (isErrorObject(value)) return redactError(value);
  if (value instanceof Uint8Array) return `[bytes:${value.byteLength}]`;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, depth + 1));
  return redactOwnProps(value as Record<string, unknown>, depth);
}

function redactOwnProps(value: object, depth: number): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) out[k] = isSecretKey(k) ? REDACTED : redactDeep(v, depth + 1);
  return out;
}

export interface LoggerOptions {
  level?: string;
  destination?: DestinationStream;
  base?: Record<string, unknown>;
}

export function createLogger(options: LoggerOptions = {}): Logger {
  const destination = options.destination ?? pino.destination({ fd: 1, sync: true });
  return pino(
    {
      level: options.level ?? process.env.WARDEN_LOG_LEVEL ?? "info",
      base: { service: "wardensec", version: VERSION, ...options.base },
      timestamp: pino.stdTimeFunctions.isoTime,
      messageKey: "msg",
      errorKey: "err",
      formatters: {
        level: (label) => ({ level: label }),
        log: (obj) => redactDeep(obj) as Record<string, unknown>,
      },
      hooks: {
        // Pino formats the message with every argument after it (%s, %d, %o, %j).
        logMethod(this: Logger, args: Parameters<LogFn>, method: LogFn) {
          const kept = typeof args[0] === "string" ? args.slice(0, 1) : args.slice(0, 2);
          if (kept.length === 1 && carriesError(kept[0])) kept.push(ERROR_MESSAGE);
          else if (kept.length === 2 && typeof kept[1] !== "string" && carriesError(kept[0])) kept[1] = ERROR_MESSAGE;
          const swept = kept.map((a) => (typeof a === "string" ? redactString(a) : a)) as Parameters<LogFn>;
          method.apply(this, swept);
        },
      },
      redact: { paths: [...SECRET_KEYS].map((k) => `*.${k}`), censor: REDACTED },
    },
    destination,
  );
}

export const log: Logger = createLogger();

// The process logger behind the closed catalogue: every pod log call goes through this (src/obs/log.ts).
export const obs: ObsLog = obsLog(log);

// A closed logger over a pino logger of its own: for an entry point or a test that writes somewhere else.
export function createObsLogger(options: LoggerOptions = {}): ObsLog {
  return obsLog(createLogger(options));
}

export function flushLog(): Promise<void> {
  return new Promise<void>((done) => log.flush(() => done()));
}
