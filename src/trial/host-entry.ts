// biome-ignore lint/style/noRestrictedImports: the trial's host entry starts the verified viewer helper; nothing the scanner runs imports it.
import { fork, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { lstat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ExitCode } from "../model/exit.js";
import { productionArtifacts, productionManifest } from "./artifacts.js";
import { dockerCapture, recoverDockerCapture } from "./capture-docker.js";
import { capturePorts } from "./capture-runtime.js";
import { ChannelRefused, privateSocketDirectory } from "./channel.js";
import type { ReleaseBinding, WorkerBinding } from "./contract.js";
import { installHandoverCommand } from "./handover.js";
import {
  CLEAR_SNAPSHOT_HINT,
  clearTrial,
  type HostPorts,
  HostRefused,
  holdViewer,
  otherAccount,
  runTrial,
  type ViewerChild,
  type ViewerEnd,
} from "./host.js";
import { trialSigner } from "./host-seal.js";
import { TRY_READ_ACTIONS } from "./operations.js";
import {
  exportArgv,
  exportEnvironment,
  exportRemedy,
  parseProcessCredentials,
  readSourceStream,
  selectSource,
} from "./session.js";
import { readWorkerBinding } from "./worker-schema.js";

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
    if (out.status === "rejected" || err.status === "rejected" || exit.value[0] !== 0)
      throw new Error("Credential export failed");
    requireExpectedAccount(parseProcessCredentials(out.value, new Date()).accountId, expectedAccount);
    signal.throwIfAborted();
    return out.value;
  } catch (failure) {
    if (out.status === "fulfilled") out.value.fill(0);
    if (failure instanceof HostRefused) throw failure;
    throw new HostRefused("TRIAL_CAPTURE", [exportRemedy(source.profile, stderr, failure)]);
  } finally {
    stderr.fill(0);
  }
}

export function productionPorts(binding?: WorkerBinding, image?: string, source?: { profile?: string }): HostPorts {
  if (binding && image && process.getuid) {
    return {
      signer: trialSigner,
      ...capturePorts(
        dockerCapture(image, binding),
        async (signal) => {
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
        },
        process.getuid(),
      ),
      recover: recoverDockerCapture,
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
    recover: recoverDockerCapture,
    startViewer: viewerStarter(),
    signals: process,
  };
}

interface Io {
  readonly input?: {
    readonly isTTY: boolean;
    on(event: "data", listener: (data: Buffer | string) => void): unknown;
    off(event: "data", listener: (data: Buffer | string) => void): unknown;
    pause(): unknown;
  };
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

// After the viewer: a close or a clear it reported is the only clean end. A viewer that stopped without reporting
// either (killed, crashed) fails the command, and an ephemeral snapshot it left is named with the command that removes
// it.
export async function afterViewer(end: ViewerEnd, root: string, retain: boolean, io: Io): Promise<number> {
  if (end === "closed" || end === "cleared") return ExitCode.OK;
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
      const result = await clearTrial(
        await privateSocketDirectory(resolve(directory)),
        ports === undefined ? recoverDockerCapture : ports.recover,
      );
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
      if (argv.includes("--resolve-source"))
        io.out(
          `AWS sign-in: ${selected.profile ?? "default chain"}. The AWS CLI may run a configured provider or refresh its cache.`,
        );
      io.out(
        `This look checks TLS and post-quantum settings on load balancers and CloudFront in ${binding.scope.account}, ${binding.scope.region}. Warden makes no AWS writes.`,
      );
      io.out(
        `Broker reads: ${TRY_READ_ACTIONS.filter((row) => row.phase !== "mfa")
          .map((row) =>
            row.id.endsWith(".load-balancers")
              ? `${row.action} (${row.id.startsWith("pq.classic.") ? "Classic" : "Application/Network"})`
              : row.action,
          )
          .join(", ")}.`,
      );
      io.out(`Read list SHA-256: ${manifest.sha256}. Up to ${productionManifest.limits.attemptStarts} attempts.`);
      io.out("No findings or inventory are sent to us. The viewer opens only after capture stops.");
      io.out(`Reading AWS account ${binding.scope.account} in ${binding.scope.region}...`);
    };
    const activePorts =
      ports ??
      productionPorts(
        binding,
        image,
        argv.includes("--resolve-source") ? { profile: option(argv, "profile-name") } : undefined,
      );
    const result = await runTrial(
      {
        directory: root,
        disclose,
        progress: io.out,
        retain: argv.includes("--keep"),
        release,
        manifest: productionManifest,
        helper: { file: resolve(helper), sha256: signed },
        // Inside the private trial directory, under a name no one can know before this run makes it.
        staging: join(root, `helper-${randomBytes(16).toString("hex")}`),
      },
      activePorts,
    );
    if (result.kind === "refused") {
      io.err(result.error.message);
      return ExitCode.FAILED;
    }
    io.out(`Local snapshot: ${result.file}`);
    io.out("Viewer ready.");
    const input = io.input ?? process.stdin;
    let interrupted = false;
    const interrupt = () => {
      interrupted = true;
    };
    const enter = (data: Buffer | string) => {
      if (/[\r\n]/.test(String(data))) {
        input.off("data", enter);
        void result.viewer.close();
      }
    };
    const { signals } = activePorts;
    signals.on("SIGINT", interrupt);
    signals.on("SIGTERM", interrupt);
    if (input.isTTY) input.on("data", enter);
    try {
      // The viewer listens on this machine's loopback only. Over SSH the person's browser is on another machine.
      const port = /^http:\/\/127\.0\.0\.1:(\d{1,5})\//.exec(result.viewer.url)?.[1];
      if ((io.env ?? process.env).SSH_CONNECTION && port !== undefined) {
        // The host is a word a shell takes as it stands, never text from this machine's environment: the person
        // replaces it with what they connected to.
        io.out(
          `This link opens only on this machine. You are connected over SSH: from your own computer, run this in another window with ${SSH_HOST_PLACEHOLDER} replaced by the SSH host you connected to, then open the link there. Both ports must match. If the local port is busy, close the viewer and rerun the same command for a new port.`,
        );
        io.out(`  ssh -L ${port}:127.0.0.1:${port} ${SSH_HOST_PLACEHOLDER}`);
      }
      io.out(`Open this link once within 2 minutes: ${result.viewer.url}`);
      io.out(
        input.isTTY
          ? "When finished, click Finish in the viewer or press Enter here to close the viewer and print the setup command."
          : "When finished, click Finish in the viewer to close it and print the setup command.",
      );
      const end = await holdViewer(result.viewer, signals);
      const code = await afterViewer(end, root, argv.includes("--keep"), io);
      if (interrupted) return ExitCode.FAILED;
      // The setup command follows a look that was seen. A link nobody opened ends with how to get a new one.
      if (code === ExitCode.OK && end !== "unopened" && handover) {
        io.out("Start setup:");
        io.out(`  ${handover}`);
        if (!argv.some((arg) => arg.startsWith("--hosting=")))
          io.out("Setup installs on ECS Fargate by default. To install on an EKS cluster you run, add --hosting eks.");
      }
      return code;
    } finally {
      signals.off("SIGINT", interrupt);
      signals.off("SIGTERM", interrupt);
      if (input.isTTY) {
        input.off("data", enter);
        input.pause();
      }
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
  });
}
