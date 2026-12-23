import { statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { trimLicenseText } from "../authority/kernel/license.js";
import { formatStop } from "../cli/stop-format.js";
import type { AwsCaller } from "../install/aws-call.js";
import { checkSetupLicenseText, licenseStateWords, readLicenseFile } from "../license/boot.js";
import { ExitCode } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { recordedBootstrapCreates, standingShellLines } from "./a02.js";
import { type AnswersRead, readAnswers } from "./answers.js";
import { setupHint } from "./command-lines.js";
import type { SetupDeps } from "./dispatch-surface.js";
import { goApproval, wholeApproval, writeGoPlan } from "./go-output.js";
import { heldHosting } from "./hosting.js";
import { ecsWalkAnswers } from "./hosting-view.js";
import type { Journal, JournalIo } from "./journal.js";
import { raiseSetupRefusal } from "./refusal.js";

// The shared setup entry helpers: private setup-words delivery, the bounded approval prompt and
// the licence lines both entry commands print beside the plan.

/** Setup words are written only here: a private file (mode 0600, atomic rename) in the data dir. */
export function setupWordsFileName(key: string): string {
  return `setup-words-${key.slice(0, 16)}.txt`;
}

/** An explicitly named words file must not be readable by group or others when it already exists. */
export function setupWordsFileProblem(path: string): string | null {
  try {
    const mode = statSync(path).mode & 0o777;
    return (mode & 0o077) === 0 ? null : `${path} is readable beyond its owner (mode ${mode.toString(8)})`;
  } catch {
    return null;
  }
}

export class SetupWordsWriteError extends Error {
  constructor(readonly reason: string) {
    super(`the setup words file was not written: ${reason}`);
  }
}

function wordsWriteReason(e: unknown): string {
  if (e instanceof SetupWordsWriteError) return e.reason;
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && /^[A-Z0-9_]+$/.test(code)) return `filesystem error ${code}`;
  return "the destination could not be written";
}

export function setupWordsRefusal(e: SetupWordsWriteError, next: string): string {
  const code = raiseSetupRefusal("SETUP_WORDS_UNWRITABLE", "PREFLIGHT");
  return `${formatStop({ code, cause: e.message, detail: ["Nothing was committed or changed."], next }).lines.join("\n")}\n`;
}

/**
 * Writes the words to the private file and returns its name. The words themselves are never
 * returned for printing: the caller prints only the path (see setupWordsSavedLines).
 */
export function writeSetupWordsFile(
  dir: string,
  key: string,
  lines: readonly string[],
  files?: JournalIo,
  explicitPath?: string,
): string {
  const body = `${lines.join("\n")}\n`;
  if (explicitPath !== undefined) {
    const target = isAbsolute(explicitPath) ? explicitPath : resolve(explicitPath);
    // The mode check and the write name the same file: the path as given, never its basename elsewhere.
    const problem = files === undefined ? setupWordsFileProblem(target) : null;
    if (problem !== null) throw new SetupWordsWriteError(problem);
    try {
      writeGoPlan(dirname(target), basename(target), body, files);
    } catch (e) {
      throw new SetupWordsWriteError(wordsWriteReason(e));
    }
    return target;
  }
  const name = setupWordsFileName(key);
  try {
    writeGoPlan(dir, name, body, files);
  } catch (e) {
    throw new SetupWordsWriteError(wordsWriteReason(e));
  }
  return name;
}

/** What is printed instead of the words, at a terminal or without one. */
export function setupWordsSavedLines(hostDir: string, name: string): string[] {
  return [
    `Your setup words are saved privately at ${isAbsolute(name) ? name : join(hostDir, name)}.`,
    "Use the words for your first signature in the console. Keep the file private until then.",
    "Setup shows the path again at the end.",
  ];
}

/** Runs an action and turns any setup-words file write failure into a clean refusal exit. */
export async function withSetupWordsRefusal(
  run: () => number | Promise<number>,
  stderr: (text: string) => void,
  next: string,
): Promise<number> {
  try {
    return await run();
  } catch (e) {
    if (e instanceof SetupWordsWriteError) {
      stderr(setupWordsRefusal(e, next));
      return ExitCode.CONFIG_INVALID;
    }
    throw e;
  }
}

/**
 * Writes the private setup words file first, commits any journal/pending artifacts only after the write
 * succeeds, and returns the saved file name or explicit path.
 */
export function commitSetupWords(i: {
  readonly dir: string;
  readonly key: string;
  readonly lines: readonly string[];
  readonly files?: JournalIo;
  readonly explicitPath?: string;
  readonly sealed?: { readonly file: string; readonly bytes: Buffer };
  readonly keep?: () => void;
}): string {
  const name = writeSetupWordsFile(i.dir, i.key, i.lines, i.files, i.explicitPath);
  if (i.sealed !== undefined) writeGoPlan(i.dir, i.sealed.file, i.sealed.bytes.toString("base64url"), i.files);
  i.keep?.();
  writeGoPlan(i.dir, "founding-receipt.pending", i.key, i.files);
  return name;
}

/** Writes the setup words file first; only after it succeeds does it commit the journal/pending state. */
export function saveSetupWordsOrRefuse(
  commit: () => string,
  next: string,
): { readonly ok: true; readonly name: string } | { readonly ok: false; readonly refusal: string } {
  try {
    return { ok: true, name: commit() };
  } catch (e) {
    if (e instanceof SetupWordsWriteError) return { ok: false, refusal: setupWordsRefusal(e, next) };
    throw e;
  }
}

export const GO_APPROVAL_ATTEMPTS = 3;

export type GoApprovalAsk =
  | { readonly kind: "approved"; readonly mfa: string | null }
  | { readonly kind: "declined"; readonly attempts: number }
  | { readonly kind: "cancelled"; readonly attempts: number };

/**
 * Up to three tries at the typed approval id. An empty reply declines (the plan-display exit:
 * approve later by hash); three mistyped ids cancel, which the caller exits non-zero.
 */
export async function askGoApproval(
  ask: (question: string) => Promise<string>,
  short: string,
  needsMfa: boolean,
  question: string,
): Promise<GoApprovalAsk> {
  for (let attempt = 1; attempt <= GO_APPROVAL_ATTEMPTS; attempt++) {
    const reply = await ask(attempt === 1 ? question : `That was not the plan id. ${question}`);
    if (reply.trim() === "") return { kind: "declined", attempts: attempt };
    const approval = goApproval(reply, short, needsMfa);
    if (approval !== null) return { kind: "approved", mfa: approval.mfa };
  }
  return { kind: "cancelled", attempts: GO_APPROVAL_ATTEMPTS };
}

/** Records the release string being planned in the journal directory. */
export function recordPlanningRelease(deps: SetupDeps, io: JournalIo, dir: string): void {
  const release = deps.releaseDir?.()?.release.verified.text.release;
  if (release === undefined) return;
  io.mkdir(dir);
  (io.replace ?? io.write).call(io, join(dir, "planning-release"), `${release}\n`);
}

/** Whether interactive setup answers may be prompted for this command. */
export function canAskSetupAnswers(deps: SetupDeps, command: string): boolean {
  return (command === "walk" || command === "go") && deps.isTTY && deps.prompt !== undefined;
}

/** Setup words reach only a person: standard input and standard output are both terminals. */
export function wordsAtTerminal(deps: Pick<SetupDeps, "isTTY" | "stdoutIsTTY">): boolean {
  return deps.isTTY && deps.stdoutIsTTY === true;
}

/** The journal file that holds a licence explicitly loaded on an earlier setup command, as its content. */
export const SAVED_LICENSE_FILE = "setup-license.txt";

export type SavedLicenseResult = "saved" | "skipped" | "unreadable";

/**
 * Remember the licence a person explicitly loaded, as its validated content (never its path: the next
 * launcher invocation may run in a fresh container where that path is not mounted). Written 0600.
 */
export function recordSavedLicensePath(
  io: JournalIo,
  journalDir: string,
  licensePath: string,
  nowMs = Date.now(),
  accountId?: string,
): SavedLicenseResult {
  const token = readLicenseFile(licensePath);
  if (token === null) return "unreadable";
  const checked = checkSetupLicenseText(token, nowMs);
  if (checked.kind !== "checked" || (checked.status.state !== "valid" && checked.status.state !== "expiring")) {
    return "skipped";
  }
  if (accountId !== undefined && checked.bound_to !== null && checked.bound_to !== accountId) {
    return "skipped";
  }
  io.mkdir(journalDir);
  const file = join(journalDir, SAVED_LICENSE_FILE);
  if (io.replace) io.replace(file, trimLicenseText(token));
  else io.write(file, trimLicenseText(token));
  return "saved";
}

function savedLicenseToken(io: JournalIo, journalDir: string): string | undefined {
  const file = join(journalDir, SAVED_LICENSE_FILE);
  if (!io.exists(file)) return undefined;
  const text = io.read(file);
  return text.trim() === "" ? undefined : text;
}

/**
 * Resolves any carried sealed licence for `setup go` (sealing a fresh usable licence before words are drawn,
 * or reading back a previously sealed sidecar once words are drawn) and the resulting `defendLicensed` flag.
 */
export function resolveCarriedLicence(i: {
  readonly pending: { readonly sealLicense: (token: string) => Buffer } | null;
  readonly licensePath: string | undefined;
  readonly account: string;
  readonly nowMs: number;
  readonly io: JournalIo;
  readonly journalDir: string;
  readonly sidecarFile: string;
  readonly journal: Journal;
}): {
  readonly sealed: Buffer | undefined;
  readonly defendLicensed: boolean | undefined;
  readonly check?: LicenceCheckLine;
} {
  // A licence explicitly loaded on the bare setup command is remembered in the journal: `setup go` without
  // `--license` then carries that same file. It seals only while words are being drawn, as an explicit
  // `--license` on this command does; after words are drawn it never retroactively changes the product.
  const savedToken = i.licensePath === undefined ? savedLicenseToken(i.io, i.journalDir) : undefined;
  const supplied = (token: string | null): LicenceCheckLine => {
    const verdict = setupLicenceCheck(token, i.account, i.nowMs);
    return {
      source: i.licensePath ?? "the licence saved in the install directory",
      checkedAt: new Date(i.nowMs).toISOString(),
      words: verdict.words,
      usable: verdict.usable,
    };
  };
  if (i.pending !== null && (i.licensePath !== undefined || savedToken !== undefined)) {
    const token = i.licensePath !== undefined ? readLicenseFile(i.licensePath) : (savedToken ?? null);
    const check = supplied(token);
    if (token !== null && check.usable) {
      return {
        sealed: i.pending.sealLicense(trimLicenseText(token)),
        defendLicensed: setupLicenceVerdict(token, i.account, i.nowMs).defend,
        check,
      };
    }
    return { sealed: undefined, defendLicensed: undefined, check };
  }
  if (i.pending === null && i.io.exists(join(i.journalDir, i.sidecarFile))) {
    const sealed = Buffer.from(i.io.read(join(i.journalDir, i.sidecarFile)), "base64url");
    const digest = sha256Hex(sealed);
    const approval = i.journal
      .lines()
      .filter(wholeApproval)
      .filter((l) => l.evidence?.some((e) => e.label === "sealed licence" && e.value === digest))
      .at(-1);
    if (approval) {
      return {
        sealed,
        defendLicensed: approval.evidence?.some((e) => e.label === "licensed product" && e.value === "defend"),
      };
    }
    if (i.licensePath !== undefined || savedToken !== undefined) {
      const token = i.licensePath !== undefined ? readLicenseFile(i.licensePath) : (savedToken ?? null);
      return { sealed, defendLicensed: setupLicenceVerdict(token, i.account, i.nowMs).defend, check: supplied(token) };
    }
    return { sealed, defendLicensed: undefined };
  }
  if (i.pending === null && (i.licensePath !== undefined || savedToken !== undefined)) {
    const token = i.licensePath !== undefined ? readLicenseFile(i.licensePath) : (savedToken ?? null);
    return { sealed: undefined, defendLicensed: undefined, check: supplied(token) };
  }
  return { sealed: undefined, defendLicensed: undefined };
}

/** One offline licence check for setup entry, with the state in words so a dropped licence is never silent. */
export function setupLicenceCheck(
  token: string | null,
  account: string,
  nowMs: number,
): { readonly usable: boolean; readonly defend: boolean; readonly words: string } {
  if (token === null) return { usable: false, defend: false, words: "could not read the file" };
  const checked = checkSetupLicenseText(token, nowMs);
  if (checked.kind !== "checked") return { usable: false, defend: false, words: "not checked" };
  const bound = checked.bound_to !== null && checked.bound_to !== account;
  const usable = (checked.status.state === "valid" || checked.status.state === "expiring") && !bound;
  // A licence for another account is named by that mismatch first: its validity dates are not this
  // account's, so no positive validity wording is shown for it here.
  const words = bound
    ? `bound to account ${checked.bound_to}, not this account`
    : licenseStateWords(checked.status, checked.now);
  return { usable, defend: usable && checked.status.features?.includes("defend") === true, words };
}

/** One offline licence verdict for setup entry: usable for this account, and whether it licenses Defend. */
export function setupLicenceVerdict(
  token: string | null,
  account: string,
  nowMs: number,
): { readonly usable: boolean; readonly defend: boolean } {
  const { usable, defend } = setupLicenceCheck(token, account, nowMs);
  return { usable, defend };
}

/** Where a supplied licence was read from and when it was checked, for the line printed beside the plan. */
export interface LicenceCheckLine {
  readonly source: string;
  readonly checkedAt: string;
  readonly words: string;
  readonly usable: boolean;
}

/** The licence line printed beside the plan, naming the intended product either way. */
export function licenceEntryLines(i: {
  readonly carried: boolean;
  readonly defendLicensed: boolean;
  readonly carryCommand: string;
  readonly wordsDrawn?: boolean;
  readonly check?: LicenceCheckLine;
}): string[] {
  if (i.carried)
    return [
      `Intended product: ${i.defendLicensed ? "Defend" : "Watch"}.${i.check ? ` Licence from ${i.check.source}, checked at ${i.check.checkedAt}: ${i.check.words}.` : ""}`,
    ];
  if (i.check) {
    // The boot line already states the watching-only outcome once for this run; this line names why the
    // licence cannot be carried, without repeating that outcome in its check words or its own sentence.
    const state = i.check.words.replace(/; watching only$/, "");
    return [
      i.wordsDrawn
        ? `License: the licence from ${i.check.source} was checked at ${i.check.checkedAt} and cannot be carried (${state}), so this install is unlicensed. After install, open Settings › License › Add license. To check a file offline, run \`warden license check <license-file>\`.`
        : `License: the licence from ${i.check.source} was checked at ${i.check.checkedAt} and cannot be carried (${state}), so this install is unlicensed. To check a file offline, run \`warden license check <license-file>\`.`,
    ];
  }
  if (i.wordsDrawn)
    return [
      "License: none on this install. Watch runs without one. Add one later in Settings › License › Add license.",
    ];
  return [`License: unlicensed. Watch installs without it. To carry one, run: ${i.carryCommand}`];
}

/** The supported unattended forms, named by the one refusal a missing live MFA code gets. */
export const UNATTENDED_MFA_LINE =
  "Without a terminal, run setup from an assumed role, or from a profile or environment that already holds an MFA session.";

/** Whoami's answers read, in the held hosting's own format: ECS answers are never misread as absent. */
export function readWhoamiAnswers(
  dir: string,
  io: JournalIo,
  release?: string,
): { readonly read: AnswersRead; readonly hosting: "eks" | "ecs" | undefined; readonly dir: string } {
  const held = heldHosting(dir, io);
  return {
    read: held.hosting === "ecs" ? ecsWalkAnswers(held.raw, release) : readAnswers(dir, io, release),
    hosting: held.hosting,
    dir,
  };
}

/**
 * Whoami's closing lines: each stack setup made on this machine for a preview or an unexecuted step that CloudFormation
 * still lists (read live, never called deleted), then the answers line.
 */
export async function whoamiLines(
  aws: AwsCaller,
  answers: ReturnType<typeof readWhoamiAnswers>,
  deps: SetupDeps,
): Promise<string[]> {
  const standing = await standingShellLines(aws, recordedBootstrapCreates(answers.dir));
  return [...standing, whoamiAnswersLine(answers.read, answers.hosting, deps)];
}

/** The whoami answers line: unread saved answers are never reported as absent. */
export function whoamiAnswersLine(
  read: { readonly ok: boolean; readonly reason?: string; readonly message?: string },
  hosting: string | undefined,
  deps: SetupDeps,
): string {
  const hint = (verb: "plan" | "answers" | "go"): string => setupHint(deps, verb);
  if (read.ok)
    return `Your answers are on file. \`${hint("plan")}\` reads your environment and says which steps are done.\n\n`;
  if (read.reason !== "absent")
    return `Your saved answers could not be read (${read.message ?? "unread"}). Nothing was changed.\n\n`;
  return hosting === "ecs"
    ? `Nothing has been answered yet. On ECS, \`${hint("go")}\` plans from the choices already made and asks no questions; \`${hint("plan")}\` then reads your environment.\n\n`
    : `Nothing has been answered yet. \`${hint("answers")}\` asks the questions a step needs; \`${hint("plan")}\` then reads your environment.\n\n`;
}
