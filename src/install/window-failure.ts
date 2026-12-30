import { errorCode, WINDOW_ACTIONS, WindowDiagnostic } from "./deploy-window-fuse.js";

/** A failed deploy-window call in a report: its operation when it is one the window makes, and AWS's code. */
export function nameOf(e: unknown, reportedAction?: string): string {
  if (e instanceof WindowDiagnostic) return e.message;
  const code = errorCode(e);
  const o = e as {
    service?: unknown;
    action?: unknown;
    operation?: unknown;
  } | null;
  const action = o?.action ?? o?.operation;
  const calls = [
    ...WINDOW_ACTIONS,
    ["lambda", "InvokeFunction"],
    ["iam", "GetRole"],
    ["s3", "GetObject"],
    ["s3", "PutObject"],
  ];
  if (!calls.some(([svc, op]) => svc === o?.service && op === action)) return code;
  const operation = `${o?.service}:${action}`;
  return operation === reportedAction ? code : `${operation} (${code})`;
}

/** AWS failed the call itself. Both callers' errors carry the HTTP status, each under its own name. */
export function serviceFailed(e: unknown): boolean {
  const { status, httpStatus = status } = (e ?? {}) as { status?: unknown; httpStatus?: unknown };
  return typeof httpStatus === "number" && httpStatus >= 500;
}
