import { UNUSABLE_SESSION_CODES, WardenError } from "../model/errors.js";
import { shortCommand } from "../release/command.js";
import { awsErrorName, awsHttpStatus } from "../state/errors.js";
import { StateStore } from "../state/s3.js";
import type { Command } from "./args.js";
import { formatStop } from "./stop-format.js";
import { SESSION_UNUSABLE_CAUSE, stateReadCause } from "./words.js";

// How a read of the install's records failed for the caller's own session, shared by every report command: refused by
// IAM, or no usable session at all. Anything else is not a refusal and keeps its own handling.

const DENIED_CODES: ReadonlySet<string> = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "KMSAccessDeniedException",
  "KMS.AccessDeniedException",
]);

function errorCodeOf(e: unknown): string {
  const name = awsErrorName(e);
  if (UNUSABLE_SESSION_CODES.has(name) || DENIED_CODES.has(name)) return name;
  if (typeof e === "object" && e !== null) {
    const o = e as { code?: unknown; Code?: unknown };
    if (typeof o.code === "string" && (UNUSABLE_SESSION_CODES.has(o.code) || DENIED_CODES.has(o.code))) return o.code;
    if (typeof o.Code === "string" && (UNUSABLE_SESSION_CODES.has(o.Code) || DENIED_CODES.has(o.Code))) return o.Code;
  }
  return name;
}

export function readRefusalOf(e: unknown): "denied" | "session" | null {
  let denied = false;
  let cur: unknown = e;
  for (let depth = 0; cur !== undefined && cur !== null && depth < 5; depth += 1) {
    const code = errorCodeOf(cur);
    if (UNUSABLE_SESSION_CODES.has(code)) return "session";
    if (DENIED_CODES.has(code) || awsHttpStatus(cur) === 403) denied = true;
    cur = typeof cur === "object" && "cause" in cur ? (cur as { cause?: unknown }).cause : undefined;
  }
  return denied ? "denied" : null;
}

const READ_REFUSAL_COMMANDS: ReadonlySet<string> = new Set([
  "show",
  "cluster",
  "verify",
  "authority",
  "license",
  "assurance",
]);

export function readRefusalMessage(
  command: Command,
  argv: readonly string[],
  e: unknown,
  stateBucket: string | undefined,
  logGroup: string | undefined,
) {
  if (!READ_REFUSAL_COMMANDS.has(command.name)) return null;
  const refusal = readRefusalOf(e);
  const next =
    command.name === "authority" && command.action !== "verify" && command.action !== "show"
      ? shortCommand("authority", "verify")
      : command.name === "verify" && argv.length <= 1
        ? shortCommand("verify", undefined, ["--chain"])
        : shortCommand(command.name, undefined, argv.slice(1));
  if (refusal === "session") return formatStop({ code: "SESSION_UNUSABLE", cause: SESSION_UNUSABLE_CAUSE, next });
  if (refusal !== "denied") return null;
  const kind =
    (e instanceof WardenError && e.code === "AUTHORITY_UNREAD") ||
    command.name === "authority" ||
    command.name === "license"
      ? "identity"
      : command.name === "verify" && command.ledger
        ? "ledger"
        : command.name === "verify" && command.defend
          ? "defend"
          : "state";
  return formatStop({ code: "STATE_READ_REFUSED", cause: stateReadCause(kind, stateBucket, logGroup), next });
}

/**
 * The store as a walk reads it, noting the first refusal of any read, even one the walk then counts as unread, so the
 * command stops with the refusal instead of printing a verdict.
 */
export function noticeRefusals(store: StateStore, seen: { refusal?: unknown }): StateStore {
  return new Proxy(store, {
    get(target, key, receiver) {
      const value: unknown = Reflect.get(target, key, receiver);
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        const out: unknown = value.apply(receiver, args);
        if (out instanceof StateStore) return noticeRefusals(out, seen);
        if (!(out instanceof Promise)) return out;
        return out.catch((e: unknown) => {
          if (seen.refusal === undefined && readRefusalOf(e) !== null) seen.refusal = e;
          throw e;
        });
      };
    },
  });
}
