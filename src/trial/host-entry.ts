// biome-ignore lint/style/noRestrictedImports: the trial's host entry starts the verified viewer helper; nothing the scanner runs imports it.
import { fork, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { lstat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { ExitCode } from "../model/exit.js";
import { hasCloudFront, productionArtifacts, productionManifest, regionPartition } from "./artifacts.js";
import { dockerCapture, localDocker, recoverDockerCapture } from "./capture-docker.js";
import { capturePorts } from "./capture-runtime.js";
import { ChannelRefused, privateSocketDirectory } from "./channel.js";
import type { ReleaseBinding, WorkerBinding } from "./contract.js";
import { installHandoverCommand } from "./handover.js";
import {
  CLEAR_SNAPSHOT_HINT,
  clearTrial,
  endedByInterrupt,
  HostInterrupted,
  type HostPorts,
  HostRefused,
  holdViewer,
  INTERRUPTED_EXIT,
  otherAccount,
  runTrial,
  type StopSignal,
  type ViewerChild,
  type ViewerEnd,
} from "./host.js";
import { trialSigner } from "./host-seal.js";
import {
  exportArgv,
  exportEnvironment,
  exportRemedy,
  parseProcessCredentials,
  readSourceStream,
  SessionError,
  selectSource,
} from "./session.js";
import {
  beforeRerun,
  caveats,
  countThings,
  isPartial,
  quietVerdict,
  recovery,
  sortFindings,
} from "./viewer-verdict.js";
import { readWorkerBinding, type readWorkerReport } from "./worker-schema.js";

// The local look's host entry: `node trial-host.mjs [--keep | --clear] --directory=<dir> --helper=<file>
// --release=<name>`. The release build compiles the viewer helper's SHA-256 into this file; a copy built without it
// starts no viewer.
declare const __WD_TRIAL_VIEWER_SHA256__: string | undefined;
export const SIGNED_VIEWER_SHA256: string | undefined =
  typeof __WD_TRIAL_VIEWER_SHA256__ === "string" ? __WD_TRIAL_VIEWER_SHA256__ : undefined;

// The inherited IPC descriptor carries a binary buffer for a local MAC key.
// Never stringify it into JSON, a command argument or the environment.
export function viewerStarter(execArgv: readonly string[] = []): (entry: string) => ViewerChild {
  return (entry) =>
    fork(entry, [], {
      env: {},
      execArgv: [...execArgv],
      stdio: ["ignore", "ignore", "ignore", "ipc"],
      serialization: "advanced",
    });
}

// A bare host entry cannot start capture. The launcher must supply an admitted image and bound scope.
export function unavailablePreflight(): Promise<void> {
  const reads = productionManifest.operations.filter(
    ({ phase, commands }) => phase === "inventory" && commands.includes("try"),
  ).length;
  return Promise.reject(
    new HostRefused("TRIAL_PREFLIGHT", [
      reads === 0
        ? "This build's signed read list admits no AWS read for a local look yet."
        : "A verified image and confirmed account and Region are required for a local look.",
    ]),
  );
}

/** Stands for the SSH host in the port-forwarding line: a plain word, so the line parses in any shell as printed. */
const SSH_HOST_PLACEHOLDER = "YOUR_SSH_HOST";

// The AWS CLI names the account of a session when it knows it. One that is not the confirmed account stops here, with
// both accounts named, before the broker receives the session and before any AWS call. A session that names no account
// is held to the confirmed one by the broker's first read, its identity: that one read happens, no inventory read
// follows it, and the refusal names both accounts the same way (capture-docker.ts).
export function requireExpectedAccount(found: string | null, expected: string | undefined): void {
  if (expected === undefined || found === null || found === expected) return;
  throw otherAccount(found, expected);
}

// Resolve the same provider chain as setup, only after the running roles
// pass isolation checks. No credential file, argument or diagnostic escapes.
export async function resolveTrialSource(
  profile: string | undefined,
  signal: AbortSignal,
  expectedAccount?: string,
): Promise<Buffer> {
  const source = selectSource(process.env, profile);
  const child = spawn("aws", exportArgv(source), {
    env: exportEnvironment(process.env, source),
    // Only a terminal can answer an MFA prompt. Keep both output streams private and bounded.
    stdio: [process.stdin.isTTY ? "inherit" : "ignore", "pipe", "pipe"],
    timeout: productionManifest.limits.sourceMs,
    signal,
  });
  const capture = (stream: typeof child.stdout) =>
    readSourceStream(stream).catch((error) => {
      child.kill();
      throw error;
    });
  const [exit, out, err] = await Promise.allSettled([
    once(child, "close"),
    capture(child.stdout),
    capture(child.stderr),
  ]);
  const stderr = err.status === "fulfilled" ? err.value : Buffer.alloc(0);
  try {
    if (exit.status === "rejected") throw exit.reason;
    if (endedByInterrupt({ code: exit.value[0], signal: exit.value[1] })) throw new HostInterrupted();
    if (out.status === "rejected" || err.status === "rejected") throw new SessionError("SOURCE_TOO_LARGE");
    // Only a signal this host sent marks the child killed, and here that is its own time limit.
    if (child.killed) throw new SessionError("SOURCE_TIMEOUT");
    if (exit.value[1] !== null)
      throw new HostRefused("TRIAL_CAPTURE", [
        `The AWS CLI was stopped before it answered (${exit.value[1]}). Run the same command again.`,
      ]);
    if (exit.value[0] !== 0) throw new Error("Credential export failed");
    requireExpectedAccount(parseProcessCredentials(out.value, new Date()).accountId, expectedAccount);
    signal.throwIfAborted();
    return out.value;
  } catch (failure) {
    if (out.status === "fulfilled") out.value.fill(0);
    signal.throwIfAborted();
    if (failure instanceof HostRefused) throw failure;
    throw new HostRefused("TRIAL_CAPTURE", [exportRemedy(source.profile, stderr, failure)]);
  } finally {
    stderr.fill(0);
  }
}

export function productionPorts(
  directory: string,
  binding?: WorkerBinding,
  image?: string,
  source?: { profile?: string },
): HostPorts {
  const run = localDocker(directory);
  const recover = (id: string, clear: boolean) => recoverDockerCapture(id, clear, run);
  if (binding && image && process.getuid) {
    let signedIn: (() => void) | undefined;
    const readSession = async (signal: AbortSignal): Promise<Buffer> => {
      signal.throwIfAborted();
      if (source) return resolveTrialSource(source.profile, signal, binding.scope.account);
      const stop = () => process.stdin.destroy();
      const timer = setTimeout(stop, productionManifest.limits.sourceMs).unref();
      signal.addEventListener("abort", stop, { once: true });
      try {
        const bytes = await readSourceStream(process.stdin);
        try {
          requireExpectedAccount(parseProcessCredentials(bytes, new Date()).accountId, binding.scope.account);
          signal.throwIfAborted();
          return bytes;
        } catch (error) {
          bytes.fill(0);
          throw error;
        }
      } finally {
        clearTimeout(timer);
        signal.removeEventListener("abort", stop);
      }
    };
    const runtime = capturePorts(
      dockerCapture(image, binding, run),
      async (signal) => {
        const session = await readSession(signal);
        signedIn?.();
        return session;
      },
      process.getuid(),
    );
    return {
      signer: trialSigner,
      ...runtime,
      capture: (plan, signal, done) => {
        signedIn = done;
        return runtime.capture(plan, signal);
      },
      recover,
      startViewer: viewerStarter(),
      signals: process,
    };
  }
  const none = () => Promise.reject(new HostRefused("TRIAL_CAPTURE"));
  return {
    preflight: unavailablePreflight,
    plan: (id) => ({ id, containers: [], channels: [], credentials: "" }),
    capture: none,
    teardown: () => Promise.resolve(),
    readback: () => Promise.resolve({ containers: [], channels: [], credentials: "unread" }),
    recover,
    startViewer: viewerStarter(),
    signals: process,
  };
}

interface Input {
  readonly isTTY: boolean;
  on(event: "data", listener: (data: Buffer | string) => void): unknown;
  on(event: "end", listener: () => void): unknown;
  off(event: "data", listener: (data: Buffer | string) => void): unknown;
  off(event: "end", listener: () => void): unknown;
  pause(): unknown;
}

interface Terminal {
  write(text: string): unknown;
}

interface Io {
  readonly input?: Input;
  /** Present only when the output is a terminal, where a line can be redrawn and a question can end without a break. */
  readonly terminal?: Terminal | undefined;
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
  /** The caller's environment, read only for whether this is an SSH session. */
  readonly env?: Readonly<Record<string, string | undefined>>;
}

function option(argv: readonly string[], name: string): string | undefined {
  const values = argv.filter((arg) => arg.startsWith(`--${name}=`)).map((arg) => arg.slice(name.length + 3));
  return values.length === 1 ? values[0] : undefined;
}

// Only confirmed scope and launcher selections enter the command. The worker
// cannot supply flags, file paths, or text to the terminal.
export function trialHandover(binding: WorkerBinding, argv: readonly string[]): string {
  return installHandoverCommand({
    ...binding.scope,
    root: option(argv, "root-sha256") ?? "",
    release: binding.release.release,
    profile: option(argv, "profile-name"),
    bundle: option(argv, "bundle"),
    early: argv.includes("--early"),
    hosting: argv.includes("--hosting=eks") ? "eks" : argv.includes("--hosting=ecs") ? "ecs" : undefined,
    clusterHint: option(argv, "hint-cluster"),
  });
}

const ERASE_LINE = "\r\x1b[2K";

/** One redrawn line that says a step is still running. A pipe cannot be redrawn, so it gets nothing. */
export function progressLine(terminal: Terminal | undefined, now: () => number = Date.now) {
  let timer: ReturnType<typeof setInterval> | undefined;
  const clear = () => {
    if (timer === undefined) return;
    clearInterval(timer);
    timer = undefined;
    terminal?.write(ERASE_LINE);
  };
  return {
    show(step: string): void {
      if (terminal === undefined) return;
      clear();
      const start = now();
      const draw = () => terminal.write(`${ERASE_LINE}${step}... ${Math.floor((now() - start) / 1000)}s`);
      draw();
      timer = setInterval(draw, 1000);
      timer.unref();
    },
    clear,
  };
}

/**
 * Enter closes the report only after a yes. The terminal keeps what a person types during the read and hands it over
 * as soon as anyone listens, so `ready` drops those keys first: none of them can answer a link not yet on screen.
 * Ctrl+D ends the input for good, so once the link is on screen it closes the report. Before that it closes nothing,
 * and `ready` says whether Enter can still answer.
 */
export function closeOnEnter(input: Input, io: Pick<Io, "out" | "terminal">, question: string, close: () => void) {
  let state: "early" | "open" | "asked" | "closing" = "early";
  let dropped = 0;
  let ended = false;
  let answer = "";
  const listen = (data: Buffer | string) => {
    const text = String(data);
    if (state === "early") dropped++;
    else if (state === "open" && /[\r\n]/.test(text)) {
      // The rest of this text was typed before the question was on screen, so it does not answer it.
      state = "asked";
      answer = "";
      if (io.terminal) io.terminal.write(`${question} `);
      else io.out(question);
    } else if (state === "asked") {
      answer += text;
      const end = answer.search(/[\r\n]/);
      if (end < 0) return;
      if (/^\s*y(?:es)?\s*$/i.test(answer.slice(0, end))) {
        state = "closing";
        close();
      } else {
        state = "open";
        io.out("The report is still open. Press Enter when you are done.");
      }
    }
  };
  const onEnd = () => {
    ended = true;
    if (state === "early" || state === "closing") return;
    if (state === "asked") io.terminal?.write("\n");
    state = "closing";
    close();
  };
  input.on("data", listen);
  input.on("end", onEnd);
  return {
    async ready(): Promise<boolean> {
      // A terminal hands over one line at a time. A key held down never goes quiet, so the wait has an end.
      for (let round = 0, seen = -1; seen !== dropped && round < 10; round++) {
        seen = dropped;
        await pause(50);
      }
      state = "open";
      return !ended;
    },
    stop(): void {
      input.off("data", listen);
      input.off("end", onEnd);
      input.pause();
      if (state === "asked") io.terminal?.write("\n");
      state = "closing";
    },
  };
}

const plural = (count: number, one: string, many: string) => (count === 1 ? one : many);

/**
 * What the report found, for the terminal. It holds only counts of closed kinds: no name or text from the worker
 * reaches a terminal. The counts are the ones the report itself leads with.
 */
export function verdictLine(report: ReturnType<typeof readWorkerReport>): string {
  const { review } = sortFindings(report);
  const plain = review.filter(({ detailKind }) => detailKind === "plainListener" || detailKind === "plainViewer");
  const later = review.filter((row) => !plain.includes(row));
  const said: string[] = [];
  if (plain.length)
    said.push(`${countThings(plain)} ${plural(plain.length, "accepts", "accept")} unencrypted traffic.`);
  if (later.length) {
    const more = plain.length > 0 && review.every(({ edge }) => !edge);
    said.push(
      `${more ? `${later.length} more` : countThings(later)} ${plural(later.length, "is", "are")} not ready for post-quantum encryption.`,
    );
  }
  const quiet = review.length ? undefined : quietVerdict(report);
  if (quiet)
    said.push(`${quiet.headline}.`, ...(quiet.detail ? [quiet.detail] : []), ...(quiet.command ? [quiet.command] : []));
  said.push(...caveats(report));
  if (isPartial(report))
    said.push(
      quiet?.kind === "unknown" || quiet?.kind === "unread"
        ? "The report lists each read."
        : "Some reads did not finish. The report lists them.",
    );
  return said.join(" ");
}

/** What to do about reads that failed, for the terminal, where it outlives the report. No text comes from the worker. */
export function recoveryLines(report: ReturnType<typeof readWorkerReport>, retained = false): string[] {
  const fix = recovery(report);
  // The verdict on an account with nothing in it names a command too.
  if (!fix) return quietVerdict(report).command ? [beforeRerun(retained)] : [];
  return [
    `${fix.advice} ${fix.command} again${fix.permissions.length ? ":" : "."}`,
    ...fix.permissions.map((name) => `  ${name}`),
    ...(fix.elsewhere ? ["Meant another sign-in or Region? Run:", `  ${fix.elsewhere}`] : []),
    beforeRerun(retained),
  ];
}

// After the viewer: a close or a clear it reported is the only clean end. A viewer that stopped without reporting
// either (killed, crashed) fails the command, and an ephemeral snapshot it left is named with the command that removes
// it.
export async function afterViewer(end: ViewerEnd, root: string, retain: boolean, io: Io): Promise<number> {
  if (end === "closed" || end === "cleared") {
    io.out(
      end === "closed" && retain ? "Report closed. It is still saved on this machine." : "Report closed and deleted.",
    );
    return ExitCode.OK;
  }
  if (end === "idle" || end === "expired") {
    const why = end === "idle" ? "after 15 minutes without a reload" : "at its time limit";
    io.out(
      retain
        ? `The viewer closed ${why}. The kept snapshot remains on disk. Run warden try --clear before starting a new look.`
        : `The viewer closed ${why} and the local snapshot was removed. Run the same command again for a new look.`,
    );
    return ExitCode.OK;
  }
  if (end === "unopened") {
    // Nothing failed: the link's two minutes passed unused. Say so, and what became of the snapshot.
    io.out(
      retain
        ? "The link was not opened within 2 minutes, so the viewer closed. The kept snapshot remains on disk and blocks a new capture until it expires. To remove it now, run warden try --clear. Then repeat the original command."
        : "The link was not opened within 2 minutes, so the viewer closed and the local snapshot was removed. Run the same command again for a new link.",
    );
    return ExitCode.OK;
  }
  if (end === "cleanup-failed") {
    io.err(`The local viewer closed, but the snapshot could not be removed. ${CLEAR_SNAPSHOT_HINT}`);
    return ExitCode.FAILED;
  }
  const left = await lstat(join(root, "snapshot.json")).then(
    () => true,
    () => false,
  );
  io.err(
    left && !retain
      ? `The local viewer stopped before it closed, and the snapshot is still on disk. ${CLEAR_SNAPSHOT_HINT}`
      : "The local viewer stopped before it closed.",
  );
  return ExitCode.FAILED;
}

export async function main(
  argv: readonly string[],
  io: Io,
  ports?: HostPorts,
  signed: string | undefined = SIGNED_VIEWER_SHA256,
): Promise<number> {
  const usage = [
    "Usage: trial-host --clear --directory=<dir>",
    "       trial-host [--keep] --directory=<dir> --helper=<file> --release=<name>",
    "         --image=<digest> --root-sha256=<digest> --expect-account=<id>",
    "         --expect-partition=<partition> --region=<region>",
    "         [--profile-name=<name>] [--bundle=<file>] [--early]",
  ].join("\n");
  const known =
    /^--(?:keep|clear|resolve-source|post-quantum|hosting=(?:ecs|eks)|hint-cluster=[A-Za-z0-9][A-Za-z0-9_-]{0,99}|directory=.+|helper=.+|release=[A-Za-z0-9._+-]{1,128}|root-sha256=[0-9a-f]{64}|profile-name=.+|bundle=.+|early|image=sha256:[0-9a-f]{64}|expect-account=[0-9]{12}|expect-partition=aws(?:-cn|-us-gov)?|region=[a-z0-9-]+)$/;
  const directory = option(argv, "directory");
  if (
    argv.some((arg) => !known.test(arg)) ||
    new Set(argv.map((arg) => arg.split("=", 1)[0])).size !== argv.length ||
    directory === undefined ||
    (argv.includes("--keep") && argv.includes("--clear"))
  ) {
    io.err(usage);
    return ExitCode.USAGE;
  }
  try {
    if (argv.includes("--clear")) {
      // Clearing makes nothing: a directory that is not there holds no snapshot.
      const absent = await lstat(resolve(directory)).then(
        () => false,
        (error: unknown) => error instanceof Error && "code" in error && error.code === "ENOENT",
      );
      if (absent) {
        io.out("There is no local snapshot to remove.");
        return ExitCode.OK;
      }
      const root = await privateSocketDirectory(resolve(directory));
      const result = await clearTrial(root, (ports ?? productionPorts(root)).recover);
      io.out(result === "cleared" ? "Removed the local snapshot." : "There is no local snapshot to remove.");
      return ExitCode.OK;
    }
    const helper = option(argv, "helper");
    const name = option(argv, "release");
    if (helper === undefined || name === undefined) {
      io.err(usage);
      return ExitCode.USAGE;
    }
    const { manifest, authorities } = productionArtifacts();
    const release: ReleaseBinding = {
      release: name,
      manifestSha256: manifest.sha256,
      authoritySha256: authorities.sha256,
    };
    const image = option(argv, "image");
    let binding: WorkerBinding | undefined;
    let handover: string | undefined;
    if (image !== undefined) {
      if (!option(argv, "root-sha256")) {
        io.err("Usage: trial-host with --image requires --root-sha256 from the verified launcher.");
        return ExitCode.USAGE;
      }
      try {
        binding = readWorkerBinding({
          version: 1,
          command: argv.includes("--post-quantum") ? "post-quantum" : "try",
          release,
          scope: {
            account: option(argv, "expect-account"),
            partition: option(argv, "expect-partition"),
            region: option(argv, "region"),
          },
        });
        const { region, partition } = binding.scope;
        const knownPartition = regionPartition(region);
        if (!knownPartition) {
          io.err(
            `Warden ${name} does not know the AWS Region ${region}. Check the spelling, for example --region us-east-1.`,
          );
          return ExitCode.USAGE;
        }
        if (knownPartition !== partition) {
          io.err(`AWS Region ${region} belongs to ${knownPartition}. Check --region and --expect-partition.`);
          return ExitCode.USAGE;
        }
        handover = trialHandover(binding, argv);
      } catch {
        io.err(usage);
        return ExitCode.USAGE;
      }
    }
    let selected: ReturnType<typeof selectSource>;
    try {
      selected = selectSource(argv.includes("--resolve-source") ? process.env : {}, option(argv, "profile-name"));
    } catch {
      io.err("Invalid AWS profile name. Use --profile=<name> without spaces or a leading dash.");
      return ExitCode.USAGE;
    }
    const root = await privateSocketDirectory(resolve(directory));
    const disclose = () => {
      if (!binding) return;
      const cloudFront = hasCloudFront(binding.scope.partition);
      const account = binding.scope.account.replace(/^(\d{4})(\d{4})(\d{4})$/, "$1-$2-$3");
      const signIn = !argv.includes("--resolve-source")
        ? ""
        : selected.profile
          ? `, with profile ${selected.profile}`
          : ", with your default AWS sign-in";
      io.out(
        `Reading load balancers in ${binding.scope.region}${cloudFront ? " and CloudFront across" : ","} account ${account}${signIn}.`,
      );
      io.out("Warden makes no AWS writes and sends us no findings or inventory.");
      if (argv.includes("--resolve-source"))
        io.out("The AWS CLI may run your configured sign-in helper or ask for an MFA code.");
      io.out("For the exact AWS reads, see warden help try.");
    };
    const activePorts =
      ports ??
      productionPorts(
        root,
        binding,
        image,
        argv.includes("--resolve-source") ? { profile: option(argv, "profile-name") } : undefined,
      );
    const retain = argv.includes("--keep");
    const progress = progressLine(io.terminal);
    const result = await runTrial(
      {
        directory: root,
        disclose,
        progress: io.out,
        retain,
        release,
        manifest: productionManifest,
        helper: { file: resolve(helper), sha256: signed },
        // Inside the private trial directory, under a name no one can know before this run makes it.
        staging: join(root, `helper-${randomBytes(16).toString("hex")}`),
      },
      {
        ...activePorts,
        capture: async (plan, signal) => {
          try {
            const captured = await activePorts.capture(plan, signal, () => progress.show("Reading"));
            progress.show("Preparing the report");
            return captured;
          } catch (error) {
            progress.clear();
            throw error;
          }
        },
      },
    ).finally(progress.clear);
    if (result.kind === "refused") {
      io.err(result.error.message);
      return result.error instanceof HostInterrupted && result.error.signal === "SIGINT"
        ? INTERRUPTED_EXIT
        : ExitCode.FAILED;
    }
    const input = io.input ?? process.stdin;
    const stopped: { by?: StopSignal } = {};
    const halt = (signal: StopSignal) => () => {
      stopped.by ??= signal;
      void result.viewer.close();
    };
    const interrupt = halt("SIGINT");
    const terminate = halt("SIGTERM");
    const { signals } = activePorts;
    signals.on("SIGINT", interrupt);
    signals.on("SIGTERM", terminate);
    const enter = input.isTTY
      ? closeOnEnter(
          input,
          io,
          retain ? "Close the report? It stays saved on this machine. [y/N]" : "Close the report and delete it? [y/N]",
          () => void result.viewer.close(),
        )
      : undefined;
    try {
      const answers = await enter?.ready();
      if (!stopped.by) {
        io.out("");
        io.out(verdictLine(result.report));
        for (const line of recoveryLines(result.report, retain)) io.out(line);
        io.out("");
        // The viewer listens on this machine's loopback only. Over SSH the person's browser is on another machine.
        const port = /^http:\/\/127\.0\.0\.1:(\d{1,5})\//.exec(result.viewer.url)?.[1];
        if ((io.env ?? process.env).SSH_CONNECTION && port !== undefined) {
          // The host is a word a shell takes as it stands, never text from this machine's environment: the person
          // replaces it with what they connected to.
          io.out("You are connected over SSH, so the link below opens only on this server.");
          io.out(`On your own computer, run this first. Replace ${SSH_HOST_PLACEHOLDER} with the host you use:`);
          io.out(`  ssh -L ${port}:127.0.0.1:${port} ${SSH_HOST_PLACEHOLDER}`);
          io.out(
            `Keep both ports the same. If that port is busy, close this report${retain ? ", run warden try --clear" : ""} and run warden try again.`,
          );
          io.out("");
        }
        io.out("Open the report (works once, for 2 minutes):");
        io.out(`  ${result.viewer.url}`);
        io.out("");
        if (retain) io.out(`Saved at ${result.file}. To delete it, run warden try --clear.`);
        io.out(`When you are done, click Finish in the report${answers ? " or press Enter here" : ""}.`);
      }
      const end = await holdViewer(result.viewer, signals);
      enter?.stop();
      const code = await afterViewer(end, root, retain, io);
      // A snapshot that could not be removed still fails the command, however the viewer was closed.
      if (stopped.by) return stopped.by === "SIGINT" && code === ExitCode.OK ? INTERRUPTED_EXIT : ExitCode.FAILED;
      // The setup command follows a look that was seen. A link nobody opened ends with how to get a new one.
      if (code === ExitCode.OK && end !== "unopened" && handover) {
        io.out("");
        io.out(
          quietVerdict(result.report).kind === "unread"
            ? "Nothing was read. Fix that and look again, or start setup:"
            : "Start setup:",
        );
        io.out(`  ${handover}`);
        if (!argv.some((arg) => arg.startsWith("--hosting=")))
          io.out("Setup installs on ECS Fargate by default. To install on an EKS cluster you run, add --hosting eks.");
      }
      return code;
    } finally {
      signals.off("SIGINT", interrupt);
      signals.off("SIGTERM", terminate);
      enter?.stop();
    }
  } catch (error) {
    if (error instanceof ChannelRefused && error.problem === "directory") {
      io.err(
        `Cannot use the local snapshot directory ${JSON.stringify(resolve(directory))}. Check write permission on its parent. An existing directory must belong to you and have mode 0700.`,
      );
    } else io.err(error instanceof HostRefused ? error.message : "The local look could not use its directory.");
    return ExitCode.FAILED;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2), {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
    terminal: process.stdout.isTTY && process.env.TERM !== "dumb" ? process.stdout : undefined,
  });
}
