import { randomBytes } from "node:crypto";
import { rmdir } from "node:fs/promises";
import { constants } from "node:os";
import { join } from "node:path";
import type { Manifest, ReleaseBinding } from "./contract.js";
import {
  clearTrialSnapshot,
  holdTrialSession,
  prepareTrialSnapshot,
  publishTrialSnapshot,
  recheckTrialSession,
  reserveTrialRun,
} from "./files.js";
import { HelperRefused, readVerifiedHelper, stageVerifiedHelper } from "./helper.js";
import type { TrialSigner } from "./host-seal.js";
import type { IsolationMode } from "./isolation.js";
import { eraseTrialKeys, type TrialKeys } from "./seal.js";
import { type ReportEvidence, readWorkerReport } from "./worker-schema.js";

// The host side of one local look, in the only order that keeps the session and the result apart: a preflight that
// starts nothing; the capture marker, taken before any runtime starts, so no viewer can open while one may hold a
// session; the capture; the teardown and a readback of everything the run made; only then the marker's release, the
// snapshot's publication and the viewer helper, verified by digest and started with an empty environment over IPC.
// A readback that is not clean in every row keeps the marker held: no viewer opens while any part of the run may
// still hold the session.

export type HostCode =
  | "TRIAL_PREFLIGHT"
  | "TRIAL_IN_USE"
  | "TRIAL_CAPTURE"
  | "TRIAL_ACCOUNT"
  | "TRIAL_ISOLATION"
  | "TRIAL_MARKER_RELEASE"
  | "TRIAL_TEARDOWN_UNVERIFIED"
  | "TRIAL_PUBLISH"
  | "TRIAL_HELPER"
  | "TRIAL_VIEWER";

const WORDS: Readonly<Record<HostCode, string>> = {
  TRIAL_PREFLIGHT: "The look did not start, so nothing was read.",
  TRIAL_IN_USE: "Another local look or viewer is open on this machine. Close it, then run this again.",
  TRIAL_ISOLATION: "The runtime did not pass its checks. It was removed before it received a session.",
  TRIAL_CAPTURE: "The read did not finish. Its runtime was removed and checked, and no snapshot was saved.",
  TRIAL_ACCOUNT: "This AWS sign-in is in a different account, so no inventory was read.",
  TRIAL_MARKER_RELEASE: "The runtime was removed and checked, but its local session marker could not be released.",
  TRIAL_TEARDOWN_UNVERIFIED: "The look's runtime could not be shown to be gone.",
  TRIAL_PUBLISH: "The snapshot could not be saved. The runtime was removed and checked.",
  TRIAL_HELPER: "The local viewer did not start.",
  TRIAL_VIEWER: "The local viewer refused to open the snapshot.",
};

export class HostRefused extends Error {
  override readonly name = "HostRefused";
  constructor(
    readonly code: HostCode,
    readonly detail: readonly string[] = [],
  ) {
    super(`${code}: ${[WORDS[code], ...detail].join(" ")}`);
  }
}

export type StopSignal = "SIGINT" | "SIGTERM";

/** A stop somebody asked for. It keeps its identity up to the exit code and carries no advice about Docker or AWS. */
export class HostInterrupted extends HostRefused {
  constructor(
    code: "TRIAL_PREFLIGHT" | "TRIAL_CAPTURE" = "TRIAL_CAPTURE",
    readonly signal: StopSignal = "SIGINT",
  ) {
    super(code, ["The read was stopped on request. Run warden try to start again."]);
  }
}

/** What a shell reports for a command that Ctrl-C ended: 128 and the number of SIGINT. */
export const INTERRUPTED_EXIT = 130;

// Ctrl-C reaches every process of the terminal at once, so a Docker or AWS CLI call can end before this host hears it.
export function endedByInterrupt(end: unknown): boolean {
  if (typeof end !== "object" || end === null) return false;
  return ("code" in end && end.code === INTERRUPTED_EXIT) || ("signal" in end && end.signal === "SIGINT");
}

/**
 * The sign-in is in another account, said the same way wherever it is found: in the AWS CLI's own answer, before the
 * session leaves the host and with no AWS call at all, or, when that answer names no account, by the one identity read
 * a look makes first (`identityRead`), which no inventory read follows.
 */
export function otherAccount(found: string, expected: string, identityRead = false): HostRefused {
  return new HostRefused("TRIAL_ACCOUNT", [
    `It is in account ${found}, not ${expected}.`,
    ...(identityRead
      ? ["AWS named it in the one identity check a look makes first; nothing else was asked of AWS."]
      : []),
    "Check the account ID, or choose another profile with --profile=<name>.",
  ]);
}

/** What one run made, named by the host before anything starts, so the readback covers a run that failed midway. */
export interface RunPlan {
  readonly id: string;
  readonly containers: readonly string[];
  readonly channels: readonly string[];
  readonly credentials: string;
}

export type Gone = "removed" | "present" | "unread";

export interface TeardownReadback {
  readonly containers: ReadonlyArray<{ readonly name: string; readonly state: Gone }>;
  readonly channels: ReadonlyArray<{
    readonly path: string;
    readonly listening: boolean;
    readonly socket: "unlinked" | "present" | "unread";
  }>;
  readonly credentials: Gone;
}

export interface Captured {
  readonly bytes: Buffer;
  readonly transcript?: string;
  readonly evidence: ReportEvidence;
  readonly isolation?: IsolationMode;
}

export interface ViewerChild {
  readonly connected: boolean;
  send(message: unknown): boolean;
  on(event: "message", listener: (message: unknown) => void): unknown;
  once(event: "exit", listener: (code: number | null, signal: NodeJS.Signals | null) => void): unknown;
  disconnect(): void;
  kill(signal?: NodeJS.Signals): boolean;
}

export interface SignalPort {
  on(signal: StopSignal, listener: () => void): unknown;
  off(signal: StopSignal, listener: () => void): unknown;
}

export interface HostPorts {
  // Reads the person's sign-in and the verified image; starts nothing and writes nothing in AWS.
  preflight(): Promise<void>;
  signer?(): TrialSigner;
  plan(id: string): RunPlan;
  // Starts the broker, relay and worker of the plan and resolves with the worker's sealed report and the broker's
  // own evidence for it. `signedIn` is called once the sign-in is over and nothing else will ask the terminal.
  capture(plan: RunPlan, signal: AbortSignal, signedIn?: () => void): Promise<Captured>;
  teardown(plan: RunPlan): Promise<void>;
  readback(plan: RunPlan): Promise<TeardownReadback>;
  recover?(id: string, clear: boolean): Promise<readonly string[]>;
  // Starts the verified viewer helper with an empty environment and an IPC channel.
  startViewer(entry: string): ViewerChild;
  readonly signals: SignalPort;
  readonly viewerWaitMs?: number;
  readonly now?: () => number;
}

export interface TrialInput {
  readonly progress?: (line: string) => void;
  readonly disclose?: () => void;
  readonly directory: string;
  readonly retain: boolean;
  readonly release: ReleaseBinding;
  readonly manifest: Manifest;
  readonly helper: { readonly file: string; readonly sha256: string | undefined };
  // A directory of its own (created mode 0700, removed after) where the verified helper copy is started from.
  readonly staging: string;
}

// Every row the plan named must read back gone: a container removed, a channel closed and its socket unlinked, the
// credential file removed. A row missing from the readback, or read as present or unread, is a problem.
export function teardownProblems(plan: RunPlan, readback: TeardownReadback): string[] {
  const problems: string[] = [];
  // Every row a readback gives for a name counts: a second row cannot hide behind a first that reads removed.
  for (const name of plan.containers) {
    const rows = readback.containers.filter((row) => row.name === name);
    if (rows.length === 0) problems.push(`container ${name} unread`);
    for (const { state } of rows) if (state !== "removed") problems.push(`container ${name} ${state}`);
  }
  for (const path of plan.channels) {
    const rows = readback.channels.filter((channel) => channel.path === path);
    if (rows.length === 0) problems.push(`channel ${path} unread`);
    for (const row of rows) {
      if (row.listening) problems.push(`channel ${path} listening`);
      if (row.socket !== "unlinked") problems.push(`channel ${path} ${row.socket}`);
    }
  }
  if (readback.credentials !== "removed") problems.push(`credentials ${readback.credentials}`);
  return problems;
}

export type ViewerEnd = "closed" | "unopened" | "idle" | "expired" | "cleared" | "cleanup-failed" | "ended";

export interface ViewerSession {
  readonly url: string;
  // Resolves "cleared" only when the viewer reported the snapshot removed.
  clear(): Promise<ViewerEnd>;
  close(): Promise<ViewerEnd>;
  readonly done: Promise<ViewerEnd>;
}

function exitOf(child: ViewerChild): Promise<void> {
  return new Promise((resolve) => child.once("exit", () => resolve()));
}

async function openViewer(
  input: TrialInput,
  ports: HostPorts,
  staging: string,
  keys?: TrialKeys,
): Promise<ViewerSession> {
  let staged: Awaited<ReturnType<typeof stageVerifiedHelper>> | undefined;
  // The private copy and its directory go on every path out: a refusal, a start that throws, or an answer.
  const cleanup = async () => {
    await staged?.remove();
    await rmdir(staging).catch(() => undefined);
  };
  try {
    staged = await stageVerifiedHelper(input.helper.file, input.helper.sha256, staging);
  } catch (error) {
    await cleanup();
    throw new HostRefused("TRIAL_HELPER", [error instanceof HelperRefused ? error.message : "TRIAL_HELPER_UNREAD"]);
  }
  let child: ViewerChild;
  try {
    child = ports.startViewer(staged.path);
  } catch {
    await cleanup();
    throw new HostRefused("TRIAL_HELPER");
  }
  const messages: unknown[] = [];
  const waiters: Array<() => void> = [];
  child.on("message", (message) => {
    messages.push(message);
    for (const wake of waiters.splice(0)) wake();
  });
  const exited = exitOf(child);
  let ended = false;
  void exited.then(() => {
    ended = true;
    for (const wake of waiters.splice(0)) wake();
  });
  const next = async (kinds: readonly string[], waitMs?: number): Promise<{ kind: string; [key: string]: unknown }> => {
    for (;;) {
      const found = messages.find(
        (message): message is { kind: string } =>
          typeof message === "object" &&
          message !== null &&
          "kind" in message &&
          typeof message.kind === "string" &&
          kinds.includes(message.kind),
      );
      if (found !== undefined) return found;
      if (ended) return { kind: "ended" };
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timedOut = await new Promise<boolean>((resolve) => {
        waiters.push(() => resolve(false));
        if (waitMs !== undefined) timer = setTimeout(() => resolve(true), waitMs);
      });
      if (timer !== undefined) clearTimeout(timer);
      if (timedOut) return { kind: "timeout" };
    }
  };
  try {
    child.send({ directory: input.directory, release: input.release, manifest: input.manifest, keys });
    const first = await next(["open", "refused"], ports.viewerWaitMs ?? 30_000);
    if (first.kind !== "open" || typeof first.url !== "string") {
      // The helper is gone before the host touches the snapshot again.
      if (!ended) {
        child.kill("SIGTERM");
        const gone = await Promise.race([exited.then(() => true), sleep(5_000).then(() => false)]);
        if (!gone) {
          child.kill("SIGKILL");
          await exited;
        }
      }
      throw new HostRefused("TRIAL_VIEWER", typeof first.message === "string" ? [first.message] : []);
    }
    const url = first.url;
    const finals = ["closed", "unopened", "idle", "expired", "cleared", "cleanup-failed"] as const;
    const done = next(finals).then((last) => last.kind as ViewerEnd);
    // The final state is whatever the viewer reported: a person is told the snapshot is gone only on "cleared".
    const ask = (command: "clear" | "close") => (): Promise<ViewerEnd> => {
      if (child.connected) child.send(command);
      return done;
    };
    return { url, clear: ask("clear"), close: ask("close"), done };
  } finally {
    await cleanup();
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms).unref());
}

export type TrialResult =
  | {
      readonly kind: "open";
      readonly file: string;
      readonly report: ReturnType<typeof readWorkerReport>;
      readonly viewer: ViewerSession;
    }
  | { readonly kind: "refused"; readonly error: HostRefused; readonly held: boolean };

export const CLEAR_SNAPSHOT_HINT = "Run warden try --clear.";
const checkAgain = CLEAR_SNAPSHOT_HINT;

// The publisher throws both filesystem errors and fixed validation codes.
// Never echo an arbitrary exception, provider string or file contents.
const snapshotCodes = new Set([
  "TRIAL_DIRECTORY_NAME",
  "TRIAL_DIRECTORY_NOT_PRIVATE",
  "TRIAL_DIRECTORY_HAS_LINK",
  "TRIAL_DIRECTORY_LIMIT",
  "TRIAL_IN_USE",
  "TRIAL_SNAPSHOT_EXISTS",
  "TRIAL_SNAPSHOT_CHANGED",
  "TRIAL_SNAPSHOT_SCOPE",
  "TRIAL_SNAPSHOT_OPERATION",
  "TRIAL_SNAPSHOT_SIZE",
  "TRIAL_RUN_MISMATCH",
  "TRIAL_SEAL_MISSING",
  "TRIAL_SEAL_ENCODING",
  "TRIAL_SEAL_INVALID",
  "TRIAL_SEAL_KEY",
]);

function publishAdvice(directory: string, error: unknown): string {
  const value = error instanceof Error ? ("code" in error ? error.code : error.message) : null;
  const code =
    typeof value === "string" && (Object.hasOwn(constants.errno, value) || snapshotCodes.has(value))
      ? value
      : "TRIAL_PUBLISH";
  const path = JSON.stringify(directory);
  switch (code) {
    case "ENOSPC":
    case "EDQUOT":
      return `No space left in ${path} (${code}). Free some space and run the same command again.`;
    case "EACCES":
    case "EPERM":
    case "EROFS":
      return `Cannot write to ${path} (${code}). Check directory permissions and that the filesystem is writable, then retry.`;
    case "TRIAL_SNAPSHOT_EXISTS":
      return `A snapshot is already saved. ${CLEAR_SNAPSHOT_HINT}`;
    default:
      return `Check the snapshot directory ${path} and retry. If this happens again, report ${code} to support.`;
  }
}

async function recoverTrial(
  directory: string,
  recover: NonNullable<HostPorts["recover"]>,
  clear: boolean,
): Promise<void> {
  await recheckTrialSession(
    directory,
    async (id) => {
      const problems = await recover(id, clear).catch((error: unknown) => {
        if (error instanceof HostRefused) throw error;
        throw new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [
          "Check the Docker daemon and socket access, then run warden try --clear.",
        ]);
      });
      if (problems.length) throw new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [...problems, checkAgain]);
    },
    process.env.DOCKER_HOST,
  ).catch((error: unknown) => {
    if (error instanceof Error && error.message === "TRIAL_SOCKET_CHANGED")
      throw new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [
        "Set DOCKER_HOST to the original local socket and run warden try --clear.",
      ]);
    throw error;
  });
}

const refuse = (error: HostRefused, held = false): TrialResult => ({ kind: "refused", error, held });

// One local look. The returned viewer stays open until the person closes it (or a signal, or its own expiry).
export async function runTrial(input: TrialInput, ports: HostPorts): Promise<TrialResult> {
  if (ports.recover) {
    try {
      await recoverTrial(input.directory, ports.recover, false);
    } catch (error) {
      if (error instanceof HostRefused) return refuse(error, true);
      return refuse(new HostRefused(inUse(error) ? "TRIAL_IN_USE" : "TRIAL_PREFLIGHT"));
    }
  }
  try {
    await ports.preflight();
  } catch (error) {
    return refuse(
      error instanceof HostRefused
        ? error
        : new HostRefused("TRIAL_PREFLIGHT", [
            "Run docker info to check the local engine and socket access, then retry warden try.",
          ]),
    );
  }
  // A build with no signed helper, or a helper that is missing or changed, is refused before anything is read. The
  // helper is read again when it is staged, after teardown.
  try {
    await readVerifiedHelper(input.helper.file, input.helper.sha256);
  } catch (error) {
    return refuse(
      new HostRefused("TRIAL_HELPER", [error instanceof HelperRefused ? error.message : "TRIAL_HELPER_UNREAD"]),
    );
  }
  // The plan is named before the marker is taken, so a plan that cannot be made leaves no marker behind.
  let plan: RunPlan;
  try {
    plan = ports.plan(randomBytes(16).toString("hex"));
  } catch {
    return refuse(new HostRefused("TRIAL_PREFLIGHT"));
  }
  let signer: TrialSigner | undefined;
  try {
    signer = ports.signer?.();
  } catch {
    return refuse(
      new HostRefused("TRIAL_PREFLIGHT", [
        "This host cannot create and verify both parts of a local receipt. Use Node.js 22.21 or later with signing support.",
      ]),
    );
  }
  try {
    return await captureTrial(input, ports, plan, signer);
  } finally {
    eraseTrialKeys(signer?.keys);
  }
}

async function captureTrial(
  input: TrialInput,
  ports: HostPorts,
  plan: RunPlan,
  signer: TrialSigner | undefined,
): Promise<TrialResult> {
  let releaseMarker: (clean: boolean) => Promise<void>;
  const recoverable = ports.recover && /^wd-trial-[a-f0-9]{32}$/.test(plan.id);
  try {
    if (recoverable) {
      releaseMarker = await reserveTrialRun(
        input.directory,
        plan.id.slice("wd-trial-".length),
        process.env.DOCKER_HOST,
      );
    } else {
      const release = await holdTrialSession(input.directory);
      releaseMarker = async (clean) => {
        if (clean) await release();
      };
    }
  } catch (error) {
    return refuse(new HostRefused(inUse(error) ? "TRIAL_IN_USE" : "TRIAL_PREFLIGHT"));
  }
  let state: "absent" | "expired" | "live" | "unreadable" = "unreadable";
  try {
    state = await prepareTrialSnapshot(input.directory, input.release, input.manifest, ports.now?.() ?? Date.now());
  } catch {
    // Leave an unreadable file intact for explicit removal.
  }
  if (state === "live" || state === "unreadable") {
    const path = join(input.directory, "snapshot.json");
    const why =
      state === "live"
        ? `A saved snapshot is still available at ${path}. It blocks a new capture until it expires or you remove it.`
        : `Cannot read the saved snapshot at ${path}.`;
    try {
      await releaseMarker(true);
    } catch {
      return refuse(new HostRefused("TRIAL_MARKER_RELEASE", [checkAgain]), true);
    }
    return refuse(new HostRefused("TRIAL_PREFLIGHT", [why, checkAgain]));
  }
  const stop = new AbortController();
  const stopped: { by?: StopSignal } = {};
  const halt = (signal: StopSignal) => () => {
    stopped.by ??= signal;
    stop.abort();
  };
  const interrupt = halt("SIGINT");
  const terminate = halt("SIGTERM");
  ports.signals.on("SIGINT", interrupt);
  ports.signals.on("SIGTERM", terminate);
  let captured: Captured | undefined;
  let captureRefusal: HostRefused | undefined;
  let problems: string[];
  try {
    try {
      if (state === "expired") input.progress?.("Removed the expired local snapshot.");
      input.disclose?.();
      captured = await ports.capture(plan, stop.signal);
    } catch (error) {
      // A stop also ends the Docker or AWS CLI call in progress, whose own advice would blame the wrong thing. What
      // failed before the stop is still the thing to fix, and so is a sign-in in another account.
      const refusal = error instanceof HostRefused ? error : undefined;
      if (refusal ? stopped.by && refusal.code !== "TRIAL_ACCOUNT" : stopped.by || endedByInterrupt(error))
        captureRefusal = new HostInterrupted("TRIAL_CAPTURE", stopped.by);
      else
        captureRefusal =
          refusal ??
          new HostRefused("TRIAL_CAPTURE", [
            "Check docker info, the selected AWS profile and direct HTTPS access to AWS, then retry warden try.",
          ]);
    }
    await ports.teardown(plan).catch(() => undefined);
    problems = teardownProblems(plan, await ports.readback(plan));
  } catch {
    problems = ["readback unread"];
  }
  try {
    await releaseMarker(problems.length === 0);
    if (problems.length > 0) {
      if (recoverable) problems.push(checkAgain);
      return refuse(new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", problems), true);
    }
  } catch (error) {
    const code =
      error instanceof Error && "code" in error && typeof error.code === "string" && /^E[A-Z0-9]+$/.test(error.code)
        ? error.code
        : "unknown";
    if (!problems.length) return refuse(new HostRefused("TRIAL_MARKER_RELEASE", [code, checkAgain]), true);
    return refuse(
      new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [
        ...problems,
        `The session marker could not be released (${code}).`,
        checkAgain,
      ]),
      true,
    );
  } finally {
    ports.signals.off("SIGINT", interrupt);
    ports.signals.off("SIGTERM", terminate);
  }
  if (captureRefusal) return refuse(captureRefusal);
  if (captured === undefined || stopped.by) return refuse(new HostInterrupted("TRIAL_CAPTURE", stopped.by));
  let file: string;
  let report: ReturnType<typeof readWorkerReport>;
  try {
    if (Boolean(signer) !== Boolean(captured.transcript)) throw new Error("TRIAL_SEAL_MISSING");
    // Read before it is saved: a report that cannot be shown must not leave a snapshot behind.
    report = readWorkerReport(captured.bytes, captured.evidence);
    file = await publishTrialSnapshot(input.directory, captured.bytes, captured.evidence, {
      retain: input.retain,
      now: ports.now?.(),
      isolation: captured.isolation,
      ...(signer && captured.transcript ? { seal: { signer, run: plan.id, transcript: captured.transcript } } : {}),
    });
  } catch (error) {
    return refuse(new HostRefused("TRIAL_PUBLISH", [publishAdvice(input.directory, error)]));
  }
  try {
    const viewer = await openViewer(input, ports, input.staging, signer?.keys);
    return { kind: "open", file, report, viewer };
  } catch (error) {
    const refusal = error instanceof HostRefused ? error : new HostRefused("TRIAL_VIEWER");
    if (input.retain) return refuse(refusal);
    // An ephemeral snapshot no viewer will show is removed now, so it neither lingers nor blocks the next look.
    const removed = await clearTrialSnapshot(input.directory).then(
      () => true,
      () => false,
    );
    return refuse(removed ? refusal : new HostRefused(refusal.code, [...refusal.detail, LEFT_ON_DISK]));
  }
}

export const LEFT_ON_DISK = `The snapshot is still on disk. ${CLEAR_SNAPSHOT_HINT}`;

// Keeps an open viewer until it ends, closing it on a terminal interrupt or a termination request so an ephemeral
// snapshot is removed before the host exits.
export async function holdViewer(viewer: ViewerSession, signals: SignalPort): Promise<ViewerEnd> {
  const close = () => void viewer.close();
  signals.on("SIGINT", close);
  signals.on("SIGTERM", close);
  try {
    return await viewer.done;
  } finally {
    signals.off("SIGINT", close);
    signals.off("SIGTERM", close);
  }
}

export type ClearResult = "cleared" | "nothing";

// Clearing a trial is local only. A live look or viewer keeps the snapshot; the person closes it first.
export async function clearTrial(directory: string, recover?: HostPorts["recover"]): Promise<ClearResult> {
  try {
    if (recover) await recoverTrial(directory, recover, true);
    return (await clearTrialSnapshot(directory)) ? "cleared" : "nothing";
  } catch (error) {
    if (inUse(error)) throw new HostRefused("TRIAL_IN_USE");
    throw error;
  }
}

function inUse(error: unknown): boolean {
  return error instanceof Error && (error.message === "TRIAL_IN_USE" || ("code" in error && error.code === "EEXIST"));
}
