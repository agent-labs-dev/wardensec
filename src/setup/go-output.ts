import { randomBytes } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  constants,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { formatStop, type Stop, writeStop } from "../cli/stop-format.js";
import { terminalWidth, wrapLines } from "../cli/terminal.js";
import { GATE_CODES } from "../gate/codes.js";
import {
  BOOTSTRAP_WINDOW_MS,
  type BootstrapWindowState,
  bootstrapWindowState,
  CLOSE_PROOF_NEXT,
} from "../gate/mode.js";
import { footprintSizeOf } from "../install/footprint-size.js";
import { EXPIRED_SESSION_CODES } from "../model/errors.js";
import { ExitCode, exitCodeForStopClass, isStopCode, STOP_CLASSES } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { sweep } from "../redact/redact.js";
import { shortCommand } from "../release/command.js";
import { setupBootstrapLine } from "./a11.js";
import { STEP_LABELS } from "./act-record.js";
import { scrubConfirmationLinks } from "./alert-routes.js";
import { isAwsFailureFact } from "./aws-failure-words.js";
import { goLine } from "./command-lines.js";
import type { Parsed, SetupDeps } from "./dispatch-surface.js";
import { type WholePlan, wholePlanSha256 } from "./go-plan.js";
import {
  actTimings,
  JOURNAL_NDJSON,
  type Journal,
  type JournalIo,
  type JournalLine,
  journalBrokenLines,
  nodeJournalIo,
  verifyJournal,
} from "./journal.js";
import { formatSetupRefusal, raiseSetupRefusal, SETUP_REFUSALS } from "./refusal.js";
import { ssoLoginCommand } from "./session.js";

// The launcher reserves 75 for an installer-session handoff while an approved run is in flight.
export const GO_PUBLIC_RETRY_REPLY = 80;
export const GO_RUN_ENV = "WARDEN_SETUP_RUN";
const RUN_ID = /^(?:tmp\.[A-Za-z0-9]{6,32}|[0-9a-f]{24})$/;
const GATE_CODE = /\bGATE_[A-Z0-9_]+\b/g;

export const newGoRunId = (): string => randomBytes(12).toString("hex");
export const validGoRunId = (id: string | undefined): id is string => id !== undefined && RUN_ID.test(id);

// The launcher carries the run id from planning to execution. Only IAM-user runs carry an approval deadline.
export function goSessionStage(
  value: string | undefined,
): { run: string; planning: boolean; deadlineMs: number | null } | null {
  const [run, stage, extra] = value?.split(":") ?? [];
  if (!validGoRunId(run) || extra !== undefined || stage === undefined) return null;
  if (stage === "plan" || stage === "0") return { run, planning: stage === "plan", deadlineMs: null };
  return /^[1-9][0-9]{9}$/.test(stage) ? { run, planning: false, deadlineMs: Number(stage) * 1000 } : null;
}

/** Parse one terminal reply. A bare hash never approves an IAM key's interactive plan. */
export function goApproval(reply: string, short: string, needsMfa: boolean): { readonly mfa: string | null } | null {
  const [hash, mfa, extra] = reply.trim().split(/\s+/);
  if (hash !== short || extra !== undefined) return null;
  if (!needsMfa) return mfa === undefined ? { mfa: null } : null;
  return mfa !== undefined && /^[0-9]{6}$/.test(mfa) ? { mfa } : null;
}

/** The first three positions retain the signed plan, IAM window and source-expiry meanings. */
export function goSessionReceipt(sha: string, seconds: number, expiry: number, mfa: string): string {
  const receipt = `${sha} ${seconds} ${expiry} v=1 mfa=${mfa}\n`;
  if (!parseGoSessionReceipt(receipt)) throw new Error("Invalid setup approval receipt.");
  return receipt;
}

export function parseGoSessionReceipt(text: string) {
  const match = /^([0-9a-f]{64}) (0|[1-9][0-9]{2,3}) (0|[1-9][0-9]{12}) v=1 mfa=(none|renew|[0-9]{6})\n$/.exec(text);
  if (!match || match[0] !== text) return null;
  const [, sha, window, source, mfa] = match;
  if (!sha || !mfa) return null;
  const seconds = Number(window),
    expiry = Number(source);
  if (seconds === 0 ? expiry === 0 || mfa !== "none" : seconds < 900 || seconds > 3600 || expiry !== 0) return null;
  return { sha, seconds, expiry, mfa };
}

export function writeGoPlan(dir: string, name: string, text: string, files?: JournalIo): void {
  const path = join(dir, name);
  if (files !== undefined) {
    files.write(path, text);
    return;
  }
  const temp = `${path}.${newGoRunId()}`;
  writeFileSync(temp, text, { flag: "wx", mode: 0o600 });
  try {
    renameSync(temp, path);
  } catch (e) {
    rmSync(temp, { force: true });
    throw e;
  }
}

export function privateGoValues(parsed: Pick<Parsed, "parameters" | "license">): string[] {
  const values = Object.entries(parsed.parameters).flatMap(([key, value]) => {
    if (key === "FootprintSize" && footprintSizeOf(value) !== null) return [];
    if (key === "CreateUnusedAccessAnalyzer" && ["yes", "no", "true", "false"].includes(value)) return [];
    return value.length >= 4 ? [value] : [];
  });
  return [...values, parsed.license ?? ""];
}

// Do not feed prompts, replies, environment values or command arguments into this sink.
export function cleanGoLog(text: string, privateValues: readonly string[], planHashes: ReadonlySet<string>): string {
  const withoutValues = privateValues.reduce(
    (out, value) => (value ? out.replaceAll(value, "[redacted]") : out),
    scrubConfirmationLinks(text),
  );
  return (
    sweep(withoutValues, { packs: ["core", "crypto"], keep: ["hex64", "email", "ipv4", "ipv6", "phone"] })
      .text.replace(
        /(\b(?:mfa|setup|deployment|verification|confirmation)[ _-]?code|\b(?:aws[ _-])?(?:(?:session|security|confirmation|access|refresh)[ _-]?)?token|\bpassword|\b(?:aws[ _-])?secret(?:[ _-]?access[ _-]?key)?)(["']?[ \t]*[=:][ \t]*|[ \t]+)("[^"\n]*"|'[^'\n]*'|\S+)/gi,
        (match, label: string, separator: string, value: string) =>
          /^password$/i.test(label) &&
          !/[=:]/.test(separator) &&
          /^(?:from|that|your|with|in|for|to|and|when|is|\(uppercase,|\(valid)$/i.test(value)
            ? match
            : `${label}${separator}[redacted]`,
      )
      .replace(
        /((?<!\S)--(?:plan-sha|root-sha256)(?:=|[ \t]+))?\b([0-9a-fA-F]{64,2048})\b/g,
        (match, flag: string | undefined, hash: string) =>
          (flag && hash.length === 64) || planHashes.has(hash) ? match : `${flag ?? ""}[redacted]`,
      )
      .replace(/\b[A-Za-z0-9+/_-]{100,}={0,2}/g, "[redacted]")
      // biome-ignore lint/suspicious/noControlCharactersInRegex: Log lines must not carry terminal escapes.
      .replace(/\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]/g, "")
  );
}

export function goStopped(fail: (lines: readonly string[]) => void, stop: Stop) {
  const result = formatStop(stop);
  fail(result.lines);
  // 75 is the launcher's own resume exit inside setup go; a retry-class stop answers with the public
  // retry reply instead, so the launcher never re-assumes the installer for a stop that is not a handoff.
  return { state: "stopped" as const, code: result.exit === ExitCode.RETRY ? GO_PUBLIC_RETRY_REPLY : result.exit };
}

/** Several setup doors wrap the AWS error in a product diagnostic before returning the step result. */
export function goExpiryDiagnostic(text: string): boolean {
  return text
    .split("\n")
    .some(
      (line) =>
        !isAwsFailureFact(line) &&
        [...EXPIRED_SESSION_CODES].some(
          (code) =>
            line.includes(`(${code})`) || line.includes(`failed with ${code}`) || line.includes(`answered ${code}`),
        ),
    );
}

export const APPROVAL_LIFETIME_MS = 24 * 60 * 60_000;
export const wholeApproval = (line: JournalLine) =>
  line.act_id === "-" && line.event === "approved" && line.status === "go";
export const approvalExpired = (approvedAt: number, now: number) =>
  now < approvedAt || now >= approvedAt + APPROVAL_LIFETIME_MS;

const WINDOW_READ = "install window readback";

function recordedWindow(
  lines: readonly JournalLine[],
  sha: string | undefined,
  nowMs: number,
): BootstrapWindowState | null {
  const value = lines.filter((line) => line.status === WINDOW_READ && line.plan_sha256 === sha).at(-1)
    ?.evidence?.[0]?.value;
  const [marker, deadline] = value?.split(" ") ?? [];
  return bootstrapWindowState({ marker, stackCreatedAtMs: Date.parse(deadline ?? "") - BOOTSTRAP_WINDOW_MS, nowMs });
}

/** Keep verified readback for stop words even after AWS credentials expire. */
export function rememberGoWindow(
  journal: Journal,
  sha: string,
  window: BootstrapWindowState | null,
  nowMs: number,
): void {
  if (window === null) return;
  const previous = recordedWindow(journal.lines(), sha, nowMs);
  if (previous?.kind === window.kind && previous.expiresMs === window.expiresMs) return;
  const marker = window.kind === "closed" ? "no" : "yes";
  const value = window.expiresMs === null ? marker : `${marker} ${new Date(window.expiresMs).toISOString()}`;
  journal.append(
    {
      act_id: "-",
      event: "shown",
      status: WINDOW_READ,
      plan_sha256: sha,
      evidence: [{ label: "install window marker and UTC deadline", value }],
    },
    new Date(nowMs),
  );
}

export function goRecordedDeadlines(
  lines: readonly JournalLine[],
  sha: string | undefined,
  nowMs: number,
  window?: BootstrapWindowState | null,
): string[] {
  const approved = lines.filter((line) => wholeApproval(line) && line.plan_sha256 === sha).at(-1);
  const recorded = window == null ? recordedWindow(lines, sha, nowMs) : null;
  const detail = goDeadlineLines(
    approved === undefined ? undefined : Date.parse(approved.ts) + APPROVAL_LIFETIME_MS,
    window ?? recorded,
    nowMs,
  );
  if (recorded !== null) detail[0] = `From the last stack read: ${detail[0]}`;
  return detail;
}

export function readGoFile(deps: SetupDeps, dir: string, name: string): string {
  const path = join(dir, name);
  try {
    return deps.files ? deps.files.read(path) : readFileSync(path, "utf8");
  } catch {
    return "";
  }
}

export function readGoJournal(deps: SetupDeps, dir: string) {
  const io = deps.files ?? nodeJournalIo();
  const path = join(dir, JOURNAL_NDJSON);
  return verifyJournal(io.exists(path) ? io.read(path) : "");
}

export function localGoApprovalStop(deps: SetupDeps, parsed: Parsed, dir: string, now: number): number | null {
  const journal = readGoJournal(deps, dir);
  if (!journal.ok) {
    deps.stderr(`${journalBrokenLines(dir, journal.reason, journal.fork).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const sha = parsed.planSha?.trim().toLowerCase();
  const approved = journal.lines.filter((line) => wholeApproval(line) && line.plan_sha256 === sha).at(-1);
  if (!approved || !approvalExpired(Date.parse(approved.ts), now)) return null;
  deps.stderr(`${expiredPlanLine(parsed, goRecordedDeadlines(journal.lines, sha, now))}\n`);
  return ExitCode.CONFIG_INVALID;
}

export const expiredPlanLine = (parsed: Parsed, deadlines: readonly string[]) =>
  formatSetupRefusal(
    "GO_APPROVAL_EXPIRED",
    "APPROVED",
    ["The plan needs a new approval.", ...deadlines, "Make a new plan with:", goLine(undefined, parsed)].join("\n"),
  );

function goDeadlineLines(
  approvalEnd: number | undefined,
  window: BootstrapWindowState | null,
  nowMs: number,
): string[] {
  return [
    ...(window === null ? [] : [setupBootstrapLine(window)]),
    approvalEnd !== undefined && Number.isFinite(approvalEnd)
      ? `The setup approval ${nowMs >= approvalEnd ? "expired at" : "is valid until"} ${new Date(approvalEnd).toISOString()}.`
      : "Setup could not verify the approval's UTC deadline.",
  ];
}

export const SESSION_PROGRESS = "Nothing is lost. What setup finished stays in place.";

export function goSessionIssue(
  resume: string,
  mfa: boolean,
  cause = "The approved AWS session has ended.",
  deadlines: readonly string[] = [],
  sourceProfile: string | null = null,
): Stop {
  const profile = sourceProfile === "warden-session" ? null : sourceProfile;
  return {
    code: raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED"),
    cause,
    detail: [
      ...deadlines,
      SESSION_PROGRESS,
      ...(mfa
        ? ["Enter a fresh MFA code when you resume."]
        : [
            "Each step must fit in one sign-in, including any 1-minute safety wait.",
            `Renew your AWS sign-in or assume your role again. Only for SSO profiles, run \`${ssoLoginCommand(profile)}\`. Then run the command below.`,
          ]),
    ],
    next: resume,
  };
}

export function goSessionStop(
  resume: string,
  mfa: boolean,
  columns: number,
  cause?: string,
  deadlines?: readonly string[],
) {
  return formatStop(goSessionIssue(resume, mfa, cause, deadlines), columns);
}

export function gateStepStop(diagnostics: readonly string[], resume: string, columns: number) {
  const raw = diagnostics.join("").trim();
  const codes = new Set(
    raw
      .split("\n")
      .filter((line) => !isAwsFailureFact(line))
      .join("\n")
      .match(GATE_CODE),
  );
  if (!codes.has("GATE_DEPLOY_WINDOW_BUSY")) return null;
  const recover = raw.split("\n").some((line) => !isAwsFailureFact(line) && unresolvedWindow(line));
  return formatStop(
    {
      code: raiseSetupRefusal("GATE_DEPLOY_WINDOW_BUSY", "APPROVED"),
      cause: recover
        ? "The previous deploy window needs recovery before setup can resume."
        : "Another change to Warden is in progress. Wait for it to finish before resuming.",
      detail: raw === "GATE_DEPLOY_WINDOW_BUSY" ? [] : raw.split("\n"),
      next: recover ? shortCommand("setup", "recover", ["--window"]) : resume,
    },
    columns,
  );
}

// The line shapes the setup refusal path itself prints, anchored where that path anchors them: a stop head
// (`CODE: cause`, from formatStop and formatSetupRefusal), an act's own stop line (`A11 stopped (CODE): …`,
// `A03 stopped: CODE …`, `A02 cannot run (CODE): …`), or the bare code the gate answers. Nothing unanchored:
// a code-shaped word inside quoted provider text (a stack status, a parenthesised word mid-sentence, a
// `refused:` inside prose) is not a refusal the step emitted and never reclasses its failure.
const GATE_STOP_HEAD =
  /^A\d+[a-z]?: the install service(?:'s recovery stopped| recovery stopped| refused): ([A-Z][A-Z0-9_]{2,})\./;
const STOP_HEAD = [
  /^\s*([A-Z][A-Z0-9_]{2,})[:.]\s/,
  /^A\d+[a-z]? (?:stopped|refused|cannot run) \(([A-Z][A-Z0-9_]{2,})\)[:.]\s/,
  /^A\d+[a-z]? (?:stopped|refused|cannot run): ([A-Z][A-Z0-9_]{2,})(?=[\s.:]|$)/,
  /^\s*([A-Z][A-Z0-9_]{2,})\s*$/,
];

const GATE_CODE_SET = new Set<string>(GATE_CODES);
/** Whether `code` is one the setup refusal path can emit (a setup refusal, gate codes forwarded included). */
const isSetupRefusalCode = (code: string): boolean => Object.hasOwn(SETUP_REFUSALS, code);

/** The first refusal code a step failure's diagnostics print through the refusal path, in one of its shapes. */
export function goStepFailureCode(errors: readonly string[]): string | null {
  for (const line of errors.join("\n").split("\n")) {
    if (isAwsFailureFact(line)) continue;
    const gateCode = GATE_STOP_HEAD.exec(line)?.[1];
    if (gateCode !== undefined && isStopCode(gateCode) && GATE_CODE_SET.has(gateCode)) return gateCode;
    for (const shape of STOP_HEAD) {
      const code = shape.exec(line)?.[1];
      if (code !== undefined && isStopCode(code) && isSetupRefusalCode(code)) return code;
    }
  }
  return null;
}

/** The exit class of the refusal code a step failure names, when the step itself only answered the
 * plain failure exit: retry answers the private reply inside an approved session. A step that
 * already chose a distinct exit keeps it. */
export function goStepFailureExit(errors: readonly string[], fallback: number, publicRetry: boolean): number {
  if (fallback !== ExitCode.FAILED) return fallback;
  const code = goStepFailureCode(errors);
  if (code === null || !isStopCode(code)) return fallback;
  const exit = exitCodeForStopClass(STOP_CLASSES[code]);
  return exit === ExitCode.RETRY && !publicRetry ? GO_PUBLIC_RETRY_REPLY : exit;
}

export function unresolvedWindow(reason: string): boolean {
  if (
    reason.includes("warden setup recover --window") ||
    /\b(?:deploy(?:ment)?[- ]window|serial lease|sample1)\b.*\b(?:expired|unreadable|stalled|no longer has live authority|needs its original approved recovery)\b/i.test(
      reason,
    )
  )
    return true;
  if (/reconcile.*journal|journal.*reconcil/i.test(reason)) return true;
  return (
    /\b(?:unresolved|ambiguous)\b/i.test(reason) &&
    /\b(?:deploy(?:ment)?[- ]window|journal|IAM (?:write|change)|deployment write)\b/i.test(reason)
  );
}

export function goFailureIssue(
  errors: readonly string[],
  resume: string,
  fresh: string,
  exit: number,
  scrub: (text: string) => string = (text) => text,
): Stop {
  const code = goStepFailureCode(errors);
  const refusal =
    code !== null && isStopCode(code)
      ? { code }
      : {
          code:
            exit === ExitCode.CONFIG_INVALID
              ? raiseSetupRefusal("CONFIG_INVALID", "APPROVED")
              : raiseSetupRefusal("COMMAND_FAILED", "APPROVED"),
        };
  const known = refusal.code;
  const lines = errors.flatMap((line) => line.trimEnd().split("\n")).filter((line) => line.trim() !== "");
  const firstRefusal = code === null ? -1 : lines.findIndex((line) => goStepFailureCode([line]) === code);
  const diagnostic = lines.filter((line, index) => index >= firstRefusal || isAwsFailureFact(line));
  const origin = diagnostic.some(isAwsFailureFact) ? "aws" : "warden";
  const resumeOnConfigurationFailure = diagnostic.some(
    (line) => !isAwsFailureFact(line) && line.includes(scrub(resume)),
  );
  const journalHeld =
    known === "GATE_DEPLOY_WINDOW_BUSY" && diagnostic.some((line) => !isAwsFailureFact(line) && unresolvedWindow(line));
  const next = journalHeld
    ? shortCommand("setup", "recover", ["--window"])
    : diagnostic.some((line) => line.includes(CLOSE_PROOF_NEXT))
      ? CLOSE_PROOF_NEXT
      : known === "GO_PLAN_DRIFT" || (known === "CONFIG_INVALID" && !resumeOnConfigurationFailure)
        ? fresh
        : known === "BOOTSTRAP_FOUNDING_CLOSED" || (exit === ExitCode.FAILED && known === "COMMAND_FAILED")
          ? undefined
          : resume;
  const detail =
    next === undefined
      ? diagnostic
      : diagnostic.flatMap((line) => {
          const forms = [next, scrub(next), "Next:", "Resume this approved plan with:"];
          if (forms.includes(line.trim())) return [];
          return [
            [next, scrub(next)].reduce(
              (words, command) =>
                words
                  .replaceAll(`Resume with ${command}.`, "")
                  .replaceAll(`\`${command}\``, "the command below")
                  .replaceAll(command, "the command below")
                  .trimEnd(),
              line,
            ),
          ];
        });
  return {
    ...refusal,
    origin,
    cause: journalHeld
      ? "The deploy window is held. Reconcile its journal before resuming."
      : known === "GATE_DEPLOY_WINDOW_BUSY"
        ? "Another change to Warden is in progress. Wait for it to finish before resuming."
        : "The approved step stopped.",
    detail,
    ...(next === undefined ? {} : { next }),
  };
}

export function goLog(path: string, resumed: boolean, files?: JournalIo): (text: string) => void {
  if (files !== undefined) {
    if (!resumed) files.write(path, "");
    return (text) => files.append(path, text);
  }
  const append = constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW;
  if (!resumed) writeFileSync(path, "", { flag: "wx", mode: 0o600 });
  return (text) => {
    const fd = openSync(path, append);
    try {
      appendFileSync(fd, text);
    } finally {
      closeSync(fd);
    }
  };
}

export async function pageGoPlan(
  lines: readonly string[],
  size: { columns: number; rows: number },
  print: (lines: readonly string[]) => void,
  ask: (question: string) => Promise<string>,
): Promise<boolean> {
  const width = Math.max(1, size.columns);
  const height = Math.max(1, size.rows - 2);
  let used = 0;
  let from = 0;
  for (const [at, line] of lines.entries()) {
    const needed = Math.max(1, Math.ceil(line.length / width));
    if (at > from && used + needed > height) {
      print(lines.slice(from, at));
      if ((await ask("Enter for more, or type q to quit: ")).trim().toLowerCase() === "q") return false;
      used = 0;
      from = at;
    }
    used += needed;
  }
  print(lines.slice(from));
  return true;
}

const duration = (ms: number): string => {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  const minutes = Math.floor(seconds / 60);
  return minutes === 0 ? `${seconds}s` : `${minutes}m${String(seconds % 60).padStart(2, "0")}s`;
};

/** Work journaled since this plan's approval. Skipped steps and incomplete attempts add no invented time. */
export function goRecordedWork(lines: readonly JournalLine[], approval: string, ids: ReadonlySet<string>): string[] {
  const start = lines.reduce(
    (previous, line, index) => (wholeApproval(line) && line.plan_sha256 === approval ? index : previous),
    -1,
  );
  if (start < 0) return [];
  const nextApproval = lines.findIndex((line, index) => index > start && wholeApproval(line));
  const slice = lines.slice(start + 1, nextApproval < 0 ? undefined : nextApproval);
  const measured = actTimings(slice.filter((line) => line.duration_ms !== undefined)).filter(
    (step) => ids.has(step.act) && (step.outcome === "executed" || step.outcome === "verified"),
  );
  return recordedWorkLines(measured);
}

export function recordedWorkLines(measured: readonly { act: string; duration_ms: number }[]): string[] {
  const timed = measured.filter((step) => step.duration_ms > 0);
  if (timed.length === 0) return [];
  const ms = timed.reduce((sum, step) => sum + step.duration_ms, 0);
  const elapsed = (value: number) => (value < 1000 ? `${value} ms` : duration(value));
  return [
    `Recorded step work: ${elapsed(ms)} across ${timed.length} ${timed.length === 1 ? "step" : "steps"}.`,
    ...timed.map((step) => `  ${STEP_LABELS[step.act] ?? step.act}: ${elapsed(step.duration_ms)}`),
  ];
}

export const WINDOW_SETTLING_REASON =
  "Warden removed its temporary deploy permissions. It reads the deploy role empty twice, at least 1 minute apart, " +
  "because AWS IAM can show a change late. Leave this running: Warden continues on its own.";

const settlingClock = (until: number) => new Date(Math.ceil(until / 60_000) * 60_000).toISOString().slice(11, 16);

/** The settle's words where no progress line runs: the interactive walk and uninstall. */
export function windowSettlingLines(until: number): string[] {
  return [WINDOW_SETTLING_REASON, `Continues at ${settlingClock(until)} UTC.`];
}

/** The go session's settle report: the countdown on screen and a timed line in the run log. */
export function goSettling(
  progress: Pick<ReturnType<typeof goProgress>, "waitingUntil">,
  log: (text: string) => void,
  now: () => number,
) {
  return (until: number) => {
    log(`${new Date(now()).toISOString()} Deploy role settling until ${new Date(until).toISOString()}.\n`);
    progress.waitingUntil(WINDOW_SETTLING_REASON, until);
  };
}

export function goProgress(out: (text: string) => void, rewrite: boolean, now: () => number, columns: () => number) {
  let row: { label: string; at: number; resource: string; condition?: string; until?: number } | undefined;
  let timer: ReturnType<typeof setInterval> | undefined;
  const resources = new Set<string>();
  const shown = (current: NonNullable<typeof row>) => {
    if (current.until !== undefined && now() < current.until) {
      const left = Math.ceil((current.until - now()) / 60_000);
      return `Continues at ${settlingClock(current.until)} UTC, ${left} min left`;
    }
    return current.condition ?? `${duration(now() - current.at)}  ${current.label}${current.resource}`;
  };
  const draw = () => {
    if (row === undefined) return;
    const line = shown(row);
    const width = Math.max(1, terminalWidth(columns()) - 1);
    out(`\r\x1b[2K${line.length <= width ? line : `${line.slice(0, width - 1)}…`}`);
  };
  const beat = () => {
    if (row !== undefined) out(`${shown(row)}\n`);
  };
  const clear = () => {
    if (timer !== undefined) clearInterval(timer);
    if (rewrite && row !== undefined) out("\r\x1b[2K");
    row = undefined;
    resources.clear();
  };
  const waiting = (condition: string) => {
    if (row === undefined || row.condition === condition) return;
    row.condition = condition;
    if (rewrite) {
      out("\r\x1b[2K");
      out(`${condition}\n`);
    } else beat();
  };
  return {
    waiting,
    /** A timed wait: its reason once, wrapped to the terminal, then the countdown in the step's line. */
    waitingUntil(reason: string, until: number): void {
      if (rewrite) out("\r\x1b[2K");
      out(`${wrapLines([reason], terminalWidth(rewrite ? columns() : undefined)).join("\n")}\n`);
      if (row === undefined) return;
      row = { label: row.label, at: row.at, resource: row.resource, until };
      if (rewrite) draw();
      else beat();
    },
    resume(): void {
      if (row === undefined) return;
      row = { label: row.label, at: row.at, resource: row.resource };
      if (rewrite) draw();
      else beat();
    },
    begin(label: string): void {
      if (timer !== undefined) clearInterval(timer);
      row = { label, at: now(), resource: "" };
      if (rewrite) draw();
      // Without a terminal the line cannot be redrawn: a plain line every 15 seconds shows the step is still running.
      timer = rewrite ? setInterval(draw, 1000) : setInterval(beat, 15_000);
      timer.unref();
    },
    note(text: string): void {
      if (row === undefined) return;
      const condition = text
        .trim()
        .split("\n")
        .find((line) => line.startsWith("Waiting on CloudFormation stack "));
      if (condition !== undefined) {
        waiting(condition);
        return;
      }
      const events = [...text.matchAll(/^\d{2}:\d{2}:\d{2} {2}[A-Z_]+\s+([A-Za-z0-9-]{1,60}) \(AWS::/gm)];
      const resource = events.at(-1)?.[1];
      if (resource === undefined) return;
      row.resource = ` · ${resource}`;
      if (rewrite) draw();
    },
    recordChanges(stack: string, logicalIds: readonly string[]): void {
      for (const id of logicalIds) resources.add(`${stack}/${id}`);
    },
    say(text: string): void {
      if (rewrite && row !== undefined) out("\r\x1b[2K");
      out(text);
      if (rewrite) draw();
    },
    done(complete = true, word: "applied" | "done" = "done"): void {
      const count = resources.size;
      const changes = count === 0 ? "" : ` · ${count} resource${count === 1 ? "" : "s"}`;
      const line =
        row === undefined || !complete ? "" : `${row.label}  ${word} in ${duration(now() - row.at)}${changes}\n`;
      clear();
      if (line !== "") out(wrapLines([line], terminalWidth(rewrite ? columns() : undefined)).join("\n"));
    },
    clear,
  };
}

/** Keep the step's diagnostics and leave its parameter provenance in the log. */
export function goFailureDiagnostics(progress: readonly string[], errors: readonly string[]): readonly string[] {
  return [
    ...progress.filter((line) => line.trim() !== "WHERE EACH VALUE CAME FROM" && !line.includes(" ← ")),
    ...errors,
  ];
}

/** This object path is a content address from the runtime reader, rather than credential material. */
export function goRuntimeScreenDetail(text: string, safe: string): string {
  const address =
    /^A11e could not verify the workload update inventory \(ConfigVersion object (gate\/runtime\/[a-f0-9]{64}) could not be read by version/.exec(
      text,
    )?.[1];
  return address === undefined
    ? safe
    : safe.replace("ConfigVersion object gate/runtime/[redacted]", `ConfigVersion object ${address}`);
}

export function collectStepErrors(errors: string[], text: string) {
  for (const line of text.split("\n")) {
    if (line.trim()) errors.push(`${line}\n`);
  }
  if (errors.length > 40) errors.splice(0, errors.length - 40);
}

export function refuseGoApproval(
  deps: SetupDeps,
  parsed: Parsed,
  reason: string,
  command = goLine(parsed.planSha, parsed),
) {
  return writeStop(deps.stderr, {
    code: raiseSetupRefusal("GO_APPROVAL", "APPROVED"),
    cause: reason,
    detail: ["Nothing was applied in this session."],
    next: command,
  });
}

const terminalStop = (cause: string, verb?: string) =>
  formatStop({
    code: raiseSetupRefusal("SETUP_TERMINAL_REQUIRED", "PREFLIGHT"),
    cause,
    detail: ["Use your own terminal as the same user with the same AWS profile."],
    next: shortCommand("setup", verb),
  }).lines.join("\n");

export const GO_TERMINAL_WORDS = Object.freeze({
  handOff: terminalStop("no setup words are drawn yet. Setup needs a terminal.", "go"),
  drawBeforeHash: terminalStop("no setup words are drawn yet. Review a plan without passing a hash.", "go"),
  walkHandOff: terminalStop("Setup needs a terminal to show your setup words before creating the hub."),
});

export const APPROVED_GO_INPUTS = "approved execution inputs";
export const goInputsFile = (sha: string) => `go-${sha}.inputs`;

export function readApprovedGoInputs<T extends { plan: WholePlan }>(
  deps: SetupDeps,
  dir: string,
  prior: JournalLine,
  sha: string,
): T | null {
  const digest = prior.evidence?.find(({ label }) => label === APPROVED_GO_INPUTS)?.value;
  if (digest === undefined) return null;
  const raw = readGoFile(deps, dir, goInputsFile(sha));
  if (sha256Hex(raw) !== digest) return null;
  try {
    const inputs = JSON.parse(raw) as T;
    return wholePlanSha256(inputs.plan) === sha ? inputs : null;
  } catch {
    return null;
  }
}
