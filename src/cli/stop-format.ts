import type { WardenErrorCode } from "../model/errors.js";
import { type ExitCode, exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
import { wrapLine } from "./terminal.js";

export interface Stop {
  readonly code: keyof typeof STOP_CLASSES;
  readonly cause: string;
  readonly detail?: readonly string[];
  readonly next?: string;
  readonly origin?: "warden" | "aws" | "machine";
}

function stopLines(stop: Omit<Stop, "code"> & { code: string }, columns: number): string[] {
  return [
    ...wrapLine(`${stop.code}: ${stop.cause}`, columns),
    ...(stop.detail ?? []).flatMap((detail) => wrapLine(detail, columns)),
    ...(stop.next === undefined ? [] : ["Next:", `  ${stop.next}`]),
  ];
}

export function formatStop(stop: Stop, columns = 80) {
  return { lines: stopLines(stop, columns), exit: exitCodeForStopClass(STOP_CLASSES[stop.code]) };
}

export function writeCommandFailure(
  write: (text: string) => void,
  stop: Omit<Stop, "code"> & { code: WardenErrorCode | "COMMAND_FAILED" },
  exit: ExitCode,
): number {
  write(`${stopLines(stop, 80).join("\n")}\n`);
  return exit;
}

export function writeStop(write: (text: string) => void, stop: Stop): number {
  const result = formatStop(stop);
  write(`${result.lines.join("\n")}\n`);
  return result.exit;
}
