// obsLine: the log writer of the independent bundles and of the two release Lambdas.

import type { LogEvent } from "./events.js";
import { closeRecord, type LineFields } from "./fields.js";

// The five bundles' components, then the two Lambda functions by their key in LAMBDA_ENTRIES.
export const LINE_COMPONENTS = Object.freeze([
  "notary",
  "gate",
  "applier",
  "verifier",
  "witness",
  "updater",
  "helper",
  "responder",
] as const);
export type LineComponent = (typeof LINE_COMPONENTS)[number];

export const LINE_LEVELS = Object.freeze(["debug", "info", "warn", "error"] as const);
export type LineLevel = (typeof LINE_LEVELS)[number];

export interface LineOptions {
  component: LineComponent;
  // Lines below this level are dropped. Default info.
  level?: LineLevel;
  // Where a finished line goes. Default stdout.
  write?: (line: string) => void;
  // Milliseconds since the epoch. Default Date.now.
  now?: () => number;
}

export type LineMethod = <const F extends object>(event: LogEvent, fields: LineFields<F>) => void;

export interface ObsLine {
  readonly debug: LineMethod;
  readonly info: LineMethod;
  readonly warn: LineMethod;
  readonly error: LineMethod;
}

const RANK: Readonly<Record<LineLevel, number>> = { debug: 20, info: 30, warn: 40, error: 50 };

// The stdout guard's own write, which boot.ts sets once it guards stdout: through the guarded stream a line would
// become a `stdout.foreign` hash, and an embedded metric no metric at all. Null: the stream's write.
export const lineStdout: { write: ((line: string) => void) | null } = { write: null };
export const writeLine = (line: string): void =>
  void (lineStdout.write ?? ((l: string) => process.stdout.write(l)))(line);

export function obsLine(options: LineOptions): ObsLine {
  const floor = RANK[options.level ?? "info"];
  const write = options.write ?? writeLine;
  const at =
    (level: LineLevel): LineMethod =>
    (event, fields) => {
      if (RANK[level] < floor) return;
      try {
        const record = closeRecord(event, fields);
        const line = JSON.stringify({
          level,
          time: new Date((options.now ?? Date.now)()).toISOString(),
          service: "wardensec",
          component: options.component,
          ...record.fields,
          msg: record.event,
        });
        write(`${line}\n`);
      } catch {
        // Logging never takes a bundle down. A line that cannot be written is lost, not thrown.
      }
    };
  return Object.freeze({ debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") });
}
