// obsLog: the pods' only way to log (rule 4.0.1). `obsLog(logger).info(event, fields)` calls pino as
// `logger.info(fields, event)`: exactly two arguments, the object first, so pino's format directives never run.

import type { LogEvent } from "./events.js";
import { closeRecord, type LogFields, sanitiseFields } from "./fields.js";
import { admitUntrusted } from "./untrusted.js";

// The part of a pino logger the wrapper uses. A pino Logger satisfies it.
export interface LogTarget {
  debug(obj: object, msg: string): void;
  info(obj: object, msg: string): void;
  warn(obj: object, msg: string): void;
  error(obj: object, msg: string): void;
  fatal(obj: object, msg: string): void;
  child(bindings: Record<string, unknown>): LogTarget;
}

export type ObsLevel = "debug" | "info" | "warn" | "error" | "fatal";

export type ObsMethod = <const F extends object>(event: LogEvent, fields: LogFields<F>) => void;

declare const OBS_LOG: unique symbol;

// Made only by obsLog(). The mark is type-only: a pino logger, whose methods would also take (event, fields), is not an
// ObsLog, so a raw logger cannot be handed to code that logs through the catalogue.
export interface ObsLog {
  readonly [OBS_LOG]: true;
  readonly debug: ObsMethod;
  readonly info: ObsMethod;
  readonly warn: ObsMethod;
  readonly error: ObsMethod;
  readonly fatal: ObsMethod;
  // A logger whose every line also carries these fields, as a pino child does (run_id, step, trace_id, span_id).
  child<const B extends object>(bindings: LogFields<B>): ObsLog;
}

export function obsLog(target: LogTarget): ObsLog {
  const at =
    (level: ObsLevel): ObsMethod =>
    (event, fields) => {
      try {
        const record = closeRecord(event, fields, admitUntrusted);
        target[level](record.fields, record.event);
      } catch {
        // Logging never takes a run down.
      }
    };
  const log = {
    debug: at("debug"),
    info: at("info"),
    warn: at("warn"),
    error: at("error"),
    fatal: at("fatal"),
    child(bindings: object): ObsLog {
      try {
        return obsLog(target.child(sanitiseFields(bindings, admitUntrusted)));
      } catch {
        return obsLog(target);
      }
    },
  };
  return Object.freeze(log) as Omit<ObsLog, typeof OBS_LOG> as ObsLog;
}
