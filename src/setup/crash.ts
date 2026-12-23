import { mkdirSync, writeFileSync } from "node:fs";
import { JOURNAL_HOST_VAR, SETUP_JOURNAL_DIR } from "../cli/mode.js";
import { AwsCallError } from "../install/aws-call.js";
import { ExitCode } from "../model/exit.js";
import { sweep } from "../redact/redact.js";
import { releaseCommand } from "../release/command.js";
import { scrubConfirmationText } from "./alert-routes.js";
import { journalDirOf, parseArgs, type SetupDeps } from "./dispatch-surface.js";
import { nodeJournalIo } from "./journal.js";
import { classifyExpiry } from "./session.js";

// An error nobody planned for becomes a few plain sentences (step, AWS call, what to do next) and a log file; the stack
// trace is for whoever fixes the product, never for the person installing it.

export const CRASH_LOG_PREFIX = "setup-error-";

export interface CrashInput {
  readonly error: unknown;
  readonly argv: readonly string[];
  readonly step: string | null;
  readonly stackId: string | null;
  readonly dir: string;
  /** Where `dir` sits on the person's own machine (the launcher mounts it), when the launcher said. */
  readonly hostDir?: string | null;
  readonly release?: string;
  readonly at: Date;
  readonly mkdir: (dir: string) => void;
  readonly write: (file: string, text: string) => void;
}

export interface CrashReport {
  readonly lines: readonly string[];
  readonly logPath: string;
  readonly logged: boolean;
}

const SERVICE_WORDS: Readonly<Record<string, string>> = {
  cloudformation: "CloudFormation",
  s3: "S3",
  iam: "IAM",
  sts: "STS",
  eks: "EKS",
  ec2: "EC2",
  route53: "Route 53",
  lambda: "Lambda",
  kms: "KMS",
  ecr: "ECR",
  "cognito-idp": "Cognito",
  organizations: "AWS Organizations",
};

const THROTTLE = /^(?:Throttl|TooManyRequests|RequestLimitExceeded|SlowDown|Rate)/i;

function awsErrorOf(e: unknown): AwsCallError | null {
  if (e instanceof AwsCallError) return e;
  if (typeof e !== "object" || e === null || (e as { name?: unknown }).name !== "AwsCallError") return null;
  const o = e as Partial<Record<"service" | "action" | "code", unknown>>;
  return typeof o.service === "string" && typeof o.action === "string" && typeof o.code === "string"
    ? (e as AwsCallError)
    : null;
}

function commandOf(argv: readonly string[]): string {
  const words = argv.filter((w) => !w.startsWith("-"));
  const at = words[0] === "setup" ? 1 : 0;
  return words[at] ?? "setup";
}

const LEFT_OUT = "<value left out>";

/**
 * The command words and the flag names, nothing else: every other argument can be a typed answer, a token or a secret
 * (an email, a zone, a node role, the confirmation token of an alert subscription), so it is written as a placeholder.
 */
function typedWords(argv: readonly string[]): string {
  const out: string[] = [];
  let flagged = false;
  let seen = 0;
  let afterConfirm = false;
  for (const w of argv) {
    if (w.startsWith("--")) {
      flagged = true;
      const eq = w.indexOf("=");
      out.push(eq < 0 ? w : `${w.slice(0, eq)}=${LEFT_OUT}`);
    } else if (!flagged && seen < 3 && !afterConfirm && /^[a-z][a-z-]{0,15}$/.test(w)) {
      seen += 1;
      afterConfirm = w === "confirm";
      out.push(w);
    } else out.push(LEFT_OUT);
  }
  return out.join(" ");
}

function chain(e: unknown): string[] {
  const out: string[] = [];
  let cur: unknown = e;
  for (let depth = 0; depth < 5 && cur !== undefined && cur !== null; depth++) {
    if (cur instanceof Error) {
      out.push(cur.stack ?? `${cur.name}: ${cur.message}`);
      cur = cur.cause;
    } else {
      out.push(String(cur));
      break;
    }
  }
  return out;
}

// A run of 100 or more base64 characters is a session token, a licence or a key whatever the words around it say.
const LONG_BASE64 = /[A-Za-z0-9+/_-]{100,}={0,2}/g;

// No keep list: this file is for whoever fixes the product, so an email, an address or a phone number in an error
// message does not belong in it.
const clean = (text: string): string =>
  sweep(scrubConfirmationText(text)).text.replace(LONG_BASE64, "[REDACTED:long_base64]");

function logText(i: CrashInput, aws: AwsCallError | null): string {
  const e = i.error;
  return clean(
    [
      `warden setup stopped on an unexpected error at ${i.at.toISOString()}`,
      `command: ${typedWords(i.argv)}`,
      `step: ${i.step ?? "(none reached)"}`,
      ...(i.stackId === null ? [] : [`stack operation submitted: ${i.stackId}`]),
      ...(aws === null
        ? []
        : [
            `aws call: ${aws.service}:${aws.action}`,
            `aws code: ${aws.code}${aws.httpStatus === null ? "" : ` (HTTP ${aws.httpStatus})`}`,
            `tries: ${aws.attempts}`,
          ]),
      `node: ${process.version} on ${process.platform}`,
      "",
      ...chain(e),
      "",
    ].join("\n"),
  );
}

function what(i: CrashInput, aws: AwsCallError | null): { cause: string; next: string } {
  const again = "then run the same command again; setup carries on from where it stopped";
  const plan = releaseCommand("setup", "plan", [], i.release);
  if (aws === null) {
    return {
      cause: "Warden hit a problem it did not expect",
      next: `Run \`${plan}\` to see which steps are done, ${again}. If it stops the same way, keep the log file for whoever helps you`,
    };
  }
  const service = SERVICE_WORDS[aws.service] ?? aws.service;
  const call = `${service} (${aws.service}:${aws.action})`;
  const verdict = classifyExpiry(aws);
  if (verdict === "expired") {
    return {
      cause: `your AWS session expired while calling ${call}`,
      next: `Sign in to AWS again, ${again}`,
    };
  }
  if (verdict === "denied") {
    return {
      cause: `AWS refused ${call}, which this session is not allowed to do`,
      next: `Use a session that may do it (\`${releaseCommand("setup", "show", ["--step", i.step ?? "A02"], i.release)}\` lists what the step needs), ${again}`,
    };
  }
  if (verdict === "network") {
    return { cause: `Warden could not reach AWS for ${call}`, next: `Check the network connection, ${again}` };
  }
  if (THROTTLE.test(aws.code)) {
    return {
      cause: `AWS asked Warden to slow down on ${call}`,
      next: `Wait a few minutes, ${again}`,
    };
  }
  if (aws.code === "AlreadyExistsException") {
    return {
      cause: `${call} found something an earlier try left behind (${aws.code})`,
      next: `Run the same command again; if it stops here the same way, run \`${plan}\` and keep the log file for whoever helps you`,
    };
  }
  return {
    cause: `AWS answered ${aws.code} to ${call}`,
    next: `Run \`${plan}\` to see which steps are done, ${again}. If it stops the same way, keep the log file for whoever helps you`,
  };
}

/** Whether the AWS call was tried more than once, said as it was. */
function tried(aws: AwsCallError | null): string {
  return aws !== null && aws.attempts > 1 ? `Warden tried it ${aws.attempts} times.` : "Warden retried nothing.";
}

/** The plain report; a failed log write is said, never thrown. */
export function crashReport(i: CrashInput): CrashReport {
  const aws = awsErrorOf(i.error);
  const stamp = i.at
    .toISOString()
    .replace(/\.\d+Z$/, "Z")
    .replace(/[-:]/g, "");
  const file = `${CRASH_LOG_PREFIX}${stamp}.log`;
  const logPath = `${i.dir.replace(/\/+$/, "")}/${file}`;
  const host = i.hostDir?.replace(/[^\x20-\x7e]/g, "").replace(/\/+$/, "") ?? "";
  // /journal is a path inside the container; the person reads the folder on their own machine.
  const where = host === "" ? `${file} in your Warden folder (the one mounted as ${i.dir})` : `${host}/${file}`;
  let logged = true;
  let why = "";
  try {
    i.mkdir(i.dir);
    i.write(logPath, logText(i, aws));
  } catch (e) {
    logged = false;
    why = e instanceof Error ? e.message : "unknown";
  }
  const subject = i.step ?? `warden setup ${commandOf(i.argv)}`;
  const { cause, next } = what(i, aws);
  const plan = releaseCommand("setup", "plan", [], i.release);
  return {
    logPath,
    logged,
    lines: [
      `${subject} stopped: ${cause}.`,
      i.stackId === null
        ? `${tried(aws)} The steps already done stay done; \`${plan}\` reads your account and says where things stand.`
        : `Warden submitted the stack operation you approved (${i.stackId}). Read its current status with \`${plan}\`.`,
      `${next}.`,
      logged
        ? `The full detail is in ${where}`
        : `The detail could not be written to ${where} (${clean(why).slice(0, 120)}), so it is not kept.`,
    ],
  };
}

function stepOfArgv(argv: readonly string[]): string | null {
  const at = argv.findIndex((w) => w === "--step" || w === "--act");
  const id = at < 0 ? undefined : argv[at + 1];
  return id !== undefined && /^A\d{2}[a-z]?$/.test(id) ? id : null;
}

export function reportCrash(
  e: unknown,
  argv: readonly string[],
  deps: Pick<SetupDeps, "env" | "stderr" | "files" | "now" | "progress" | "releaseDir">,
): number {
  const parsed = parseArgs(argv);
  const dir = "error" in parsed ? (deps.env.WARDEN_JOURNAL_DIR ?? SETUP_JOURNAL_DIR) : journalDirOf(parsed, deps.env);
  // Private to the person: an owner-only directory and log.
  const io = deps.files ?? {
    ...nodeJournalIo(),
    mkdir: (d: string) => void mkdirSync(d, { recursive: true, mode: 0o700 }),
    write: (file: string, text: string) => void writeFileSync(file, text, { encoding: "utf8", mode: 0o600 }),
  };
  const hostDir = deps.env[JOURNAL_HOST_VAR];
  const report = crashReport({
    error: e,
    argv,
    step: deps.progress?.act ?? stepOfArgv(argv),
    stackId: deps.progress?.stackId ?? null,
    dir,
    release: "error" in parsed ? undefined : (parsed.to ?? deps.releaseDir?.()?.release.verified.text.release),
    ...(hostDir === undefined || hostDir === "" ? {} : { hostDir }),
    at: new Date(deps.now?.() ?? Date.now()),
    mkdir: (d) => io.mkdir(d),
    write: (file, text) => io.write(file, text),
  });
  deps.stderr(`${report.lines.join("\n")}\n`);
  return ExitCode.FAILED;
}
