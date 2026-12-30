import { RETIRED_SLACK_SENTENCE } from "../model/config.js";
import type { ConfigInvalidError, ConfigIssue, WardenError, WardenErrorCode } from "../model/errors.js";
import { type ExitCode, exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
import { awsMessageLine, redactString } from "../redact/log-text.js";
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

/** Codes whose message Warden wrote for the person at the terminal. Every other code keeps its fixed sentence. */
const OWN_WORDS: ReadonlySet<WardenErrorCode> = new Set([
  "NOT_FOUND",
  "FILE_UNREADABLE",
  "FILE_UNWRITABLE",
  "EXPORT_INVALID",
  "SIGN_OFFLINE_REFUSED",
  "SUBMIT_REFUSED",
  "RECORD_INVALID",
  "AWS_CREDENTIALS_MISSING",
  "USAGE",
]);
export const hasOwnWords = (e: WardenError): boolean => OWN_WORDS.has(e.code);

/** A refusal in Warden's own words. Any other error's message can hold what a file, AWS or the network answered. */
export class PublicationRefusal extends Error {}

const CAUSE_LENGTH = 300;
const ISSUE_LENGTH = 160;
const SOURCE_LENGTH = 512;
const ISSUES_SHOWN = 3;

function bounded(text: string, length: number): string {
  const characters = Array.from(text);
  return characters.length <= length
    ? text
    : `${characters
        .slice(0, length - 1)
        .join("")
        .trimEnd()}…`;
}

// The verb and the closed reason a thrown message leads with: the stop's code already says both.
const THROWN_PREFIX = /^(?:sign-offline|submit):(?: [a-z]+(?:_[a-z]+)+:)? */;

/** What a stop says for this error: its own first line, as a sentence, when Warden wrote it; else the fixed one. */
export function operatorCause(e: WardenError, fallback: string): string {
  if (!hasOwnWords(e)) return fallback;
  const line = awsMessageLine(e.message.split(/[\r\n]/, 1)[0] ?? "");
  const said = line.replace(THROWN_PREFIX, "");
  if (said === "") return fallback;
  // An id leads some messages, so a letter is raised only where a prefix was taken off it.
  const cause = said === line ? said : said.charAt(0).toUpperCase() + said.slice(1);
  return bounded(/[.!?…]$/.test(cause) ? cause : `${cause}.`, CAUSE_LENGTH);
}

// A parser quotes the text it stopped at, which can be a secret: only the place it names is printed.
function issueReason(message: string): string {
  if (message === RETIRED_SLACK_SENTENCE) return message;
  const parser = /^(YAML|JSON):/.exec(message)?.[1];
  if (parser === undefined) return bounded(awsMessageLine(message), ISSUE_LENGTH);
  const at = parser === "YAML" ? /\bat line (\d{1,9}), column (\d{1,9})/.exec(message) : null;
  return `not valid ${parser}${at === null ? "" : ` (line ${at[1]}, column ${at[2]})`}`;
}

const issueLine = (issue: ConfigIssue): string =>
  `  ${bounded(awsMessageLine(issue.path), ISSUE_LENGTH) || "top level"}: ${issueReason(issue.message)}`;

const ASSIGNED_SECRET = /((?:secret|password|passwd|token|credential|key)[\w-]*[=:]).+$/i;

// The environment can name the file. The redaction takes a long path of ordinary names for one secret, so it judges
// each name alone; a URL's sign-in crosses the slashes, so a URL is judged whole.
function sourceLine(source: string): string {
  const line = source
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ")
    .replace(ASSIGNED_SECRET, "$1[REDACTED:assigned_secret]");
  const safe = line.includes("://") ? awsMessageLine(line) : line.split("/").map(redactString).join("/");
  return bounded(safe, SOURCE_LENGTH);
}

/** The configuration file and the first problems in it. A namespace mismatch names neither namespace. */
export function configIssueLines(e: ConfigInvalidError): string[] {
  const source = sourceLine(e.source);
  if (e.code === "NAMESPACE_MISMATCH") return [source];
  const more = e.issues.length - ISSUES_SHOWN;
  return [source, ...e.issues.slice(0, ISSUES_SHOWN).map(issueLine), ...(more > 0 ? [`  and ${more} more`] : [])];
}
