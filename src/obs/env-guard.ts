// Debug variables and the break-glass log level (closes AB M10 steps 1 and 2). Only the exact name DEBUG and names
// beginning DEBUG_ are debug variables. It never stops a start; it is reported instead (LOG_OVERRIDE, the ledger's
// obs.log_override and the log.override health check read it).

import { ExitCode } from "../model/exit.js";

// The reasons a start is refused, in the order they are checked. The line names the first one found.
export const ENV_REFUSALS = Object.freeze(["NODE_DEBUG", "AWS_SDK_JS_LOG", "DEBUG", "NODE_OPTIONS"] as const);
export type EnvRefusal = (typeof ENV_REFUSALS)[number];

// The exact NODE_OPTIONS values a Warden process may start under.
export const ADMITTED_NODE_OPTIONS: readonly string[] = Object.freeze(["--disallow-code-generation-from-strings"]);

// A refusal is a configuration problem found before anything ran: the same code as an invalid config.
export const ENV_REFUSAL_EXIT = ExitCode.CONFIG_INVALID;

export const LOG_LEVEL_OVERRIDE_VARIABLE = "WARDEN_LOG_LEVEL";

export type Env = Readonly<Record<string, string | undefined>>;

const isSet = (value: string | undefined): value is string => typeof value === "string" && value.trim() !== "";

function debugVariable(name: string): boolean {
  return name === "DEBUG" || name.startsWith("DEBUG_");
}

// The first reason this environment may not start a Warden process, or null when it may.
export function envRefusal(env: Env): EnvRefusal | null {
  if (isSet(env.NODE_DEBUG) || isSet(env.NODE_DEBUG_NATIVE)) return "NODE_DEBUG";
  if (isSet(env.AWS_SDK_JS_LOG)) return "AWS_SDK_JS_LOG";
  for (const name of Object.keys(env)) if (debugVariable(name) && isSet(env[name])) return "DEBUG";
  const options = env.NODE_OPTIONS;
  if (isSet(options) && !ADMITTED_NODE_OPTIONS.includes(options)) return "NODE_OPTIONS";
  return null;
}

// One fixed line per reason. It names the variable and never its value.
const LINES: Readonly<Record<EnvRefusal, string>> = Object.freeze({
  NODE_DEBUG:
    "warden: refusing to start: NODE_DEBUG is set. Node's debug output bypasses log redaction. Unset it and start again.",
  AWS_SDK_JS_LOG:
    "warden: refusing to start: AWS_SDK_JS_LOG is set. The SDK's own log bypasses log redaction. Unset it and start again.",
  DEBUG:
    "warden: refusing to start: DEBUG or a DEBUG_ variable is set. Debug output bypasses log redaction. Unset it and start again.",
  NODE_OPTIONS:
    "warden: refusing to start: NODE_OPTIONS is set. Warden's Node flags are fixed on its own command line. Unset it and start again.",
});

export function refusalLine(reason: EnvRefusal): string {
  return `${LINES[reason]}\n`;
}

// For a dispatcher: write the one line and return the exit code when this environment is refused, else null.
export function refuseDebugVariables(env: Env, stderr: (text: string) => void): number | null {
  const reason = envRefusal(env);
  if (reason === null) return null;
  stderr(refusalLine(reason));
  return ENV_REFUSAL_EXIT;
}

// Whether the break-glass log level is set. It raises LOG_OVERRIDE and sets obs.log_override; it never refuses.
export function logLevelOverride(env: Env): boolean {
  return isSet(env[LOG_LEVEL_OVERRIDE_VARIABLE]);
}
