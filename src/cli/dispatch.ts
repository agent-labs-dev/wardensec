import { type ConfigNeeds, loadConfig } from "../config/index.js";
import { type ConfigPaths, resolvePaths } from "../config/paths.js";
import { bootLicense, LICENSE_BOOT_TIMEOUT_MS, type LicenseSource } from "../license/boot.js";
import { foldLicenseSource } from "../license/source.js";
import { obs as rootLog } from "../log.js";
import { ConfigInvalidError, UsageError, WardenError } from "../model/errors.js";
import { ExitCode, exitCodeForRun, type RunOutcome } from "../model/exit.js";
import { refuseDebugVariables } from "../obs/env-guard.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { ownStderr, ownStdout } from "../obs/stdio-guard.js";
import { untrusted } from "../obs/untrusted.js";
import { statusBuildLabel } from "../release/build-kind.js";
import { shortCommand } from "../release/command.js";
import type { EcsStarted } from "../runtime/ecs-boot.js";
import {
  ECS_SCANNER_REFUSALS,
  ecsScannerRequested,
  type ReadEcsScannerInstallation,
  verifyEcsScannerStartup,
} from "../runtime/ecs-scanner.js";
import { VERSION } from "../version.js";
import { type Command, type CommandName, parseArgv, USAGE } from "./args.js";
import { type AuthorityCliDeps, readLedger } from "./authority.js";
import { COMMANDS } from "./commands.js";
import { readRefusalMessage } from "./read-refusal.js";
import { formatStop, writeCommandFailure } from "./stop-format.js";
import type { CommandTable } from "./types.js";
import {
  CLI_FAILURE_CAUSES,
  ECS_SCANNER_NO_KUBERNETES,
  ECS_START_WORDS,
  LAUNCHER_SETUP_GUIDANCE,
  READER_COMMAND_HELP,
  UNEXPECTED_CLI_FAILURE,
} from "./words.js";

/** The record reads whose own answer, or refusal, leads; the licence line follows a report that succeeded. */
const REPORT_FIRST: ReadonlySet<CommandName> = new Set(["show", "cluster"]);
/** Commands that fold the ledger themselves when `main.ts` wires `fromLedger`. */
const LEDGER_OWNED: ReadonlySet<CommandName> = new Set(["license", "authority"]);

export interface DispatchDeps {
  commands?: CommandTable;
  readEcsScannerInstallation?: ReadEcsScannerInstallation;
  // A completed ECS start (runtime/ecs-boot.ts): the task's own evidence and the scanner's run lease. Absent on EKS.
  ecs?: EcsStarted;
  paths?: Partial<ConfigPaths>;
  env?: NodeJS.ProcessEnv;
  log?: ObsLog;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  // A supplied licence source is usable offline. The live ledger needs the install and its session.
  license?: { source?: LicenseSource; timeoutMs?: number } | { fromLedger: LicenseSource };
}

// What each command loads before it runs; `null` = hermetic, no config at all.
const NEEDS: Readonly<Record<CommandName, Partial<ConfigNeeds> | null>> = {
  // The sink is assembled inside the run (sink/local.ts) and holds no secret file, so it adds no need of its own.
  run: { policy: true, secrets: true, namespace: true, models: true },
  // the roster decides who may enter; the console holds no secret file of its own.
  console: { policy: true },
  preflight: null,
  // The chain walk reads the state bucket and nothing else: no secret, no namespace, no model.
  verify: { policy: true },
  // The Defend undo ledger is in the same state bucket: the same needs as verify.
  defend: { policy: true },
  show: { policy: true },
  // The same needs `show` has.
  cluster: { policy: true },
  // The fold needs the instance id and the generation, and no policy file, secret or namespace.
  authority: {},
  license: {},
  // The panel's facts come from the fold and the install's facts: the instance id and the generation, as authority.
  assurance: {},
  try: null,
  "post-quantum": null,
  // The inventory is read from the state bucket by the reader the entry wires: no policy file, secret or namespace.
  footprint: {},
  // the replay reads one map file and runs code the image carries: no config, no secret, no AWS.
  selfplay: null,
  // the fingerprint key and the org egress from policy, as the tick reads them.
  lane: { policy: true, secrets: true, namespace: true },
  // the same as the lane.
  preview: { policy: true, secrets: true, namespace: true },
  // egress: its mounted allowlist only.
  egress: null,
};

function readsLocalFiles(command: Command): boolean {
  return (
    command.name === "selfplay" ||
    (command.name === "license" && command.action === "check") ||
    (command.name === "authority" && "from" in command && command.from !== undefined)
  );
}

/**
 * the boot's licence source for the deployed entries, over this install's fold read with the caller's own session
 * (cli/authority.ts readLedger) under the boot's own deadline.
 */
export function ledgerLicenseSource(o: {
  env: NodeJS.ProcessEnv;
  log: ObsLog;
  paths?: Partial<ConfigPaths>;
  open?: AuthorityCliDeps["open"];
  ecs?: EcsStarted;
}): LicenseSource {
  return foldLicenseSource(async (entry) => {
    if (!Object.hasOwn(NEEDS, entry) || NEEDS[entry] === null) return null;
    if (entry === "run" && ecsScannerRequested(o.env) && o.ecs === undefined) return null;
    const paths = resolvePaths(o.paths, o.env);
    const config = loadConfig({ paths, env: o.env, needs: {} });
    const command = { name: entry } as Command;
    const r = await readLedger(
      { command, config, log: o.log, paths, env: o.env },
      { deadlineMs: LICENSE_BOOT_TIMEOUT_MS, ...(o.open === undefined ? {} : { open: o.open }) },
    );
    // A read that did not finish folds an empty ledger: that is no licence verdict, so it is not read.
    if (r.report === null || r.input.hub === null) return null;
    return { input: r.input, state: r.state, now: r.now };
  });
}

// The scheduled Job runs the bare entry: its finished PARTIAL or DEGRADED run exits 0, so the Job is not Failed.
export function processExitForRun(outcome: RunOutcome, scheduled: boolean): ExitCode {
  const code = exitCodeForRun(outcome);
  return scheduled && (code === ExitCode.PARTIAL || code === ExitCode.DEGRADED) ? ExitCode.OK : code;
}

// Parses argv, loads what the command needs, runs it and returns the process exit code.
export async function dispatch(argv: readonly string[], deps: DispatchDeps = {}): Promise<number> {
  // The CLI's own words go through the streams' own writes: the stdout guard (src/obs/boot.ts) replaces every other
  // line that is not a log record.
  const stdout = deps.stdout ?? ownStdout;
  const stderr = deps.stderr ?? ownStderr;
  const log = deps.log ?? rootLog;
  const env = deps.env ?? process.env;

  // Debug variables, before anything else: one fixed line and the configuration exit code. Boot has already refused the
  // process's own environment; this holds the rule for the environment this call was given.
  const refused = refuseDebugVariables(env, stderr);
  if (refused !== null) return refused;
  const buildLabel = statusBuildLabel(argv);
  if (buildLabel) stderr(buildLabel);

  let command: Command;
  try {
    command = parseArgv(argv);
  } catch (e) {
    if (e instanceof UsageError) {
      const name = argv[0];
      const next =
        name !== undefined && Object.hasOwn(READER_COMMAND_HELP, name)
          ? shortCommand("help", name)
          : shortCommand("help");
      const [cause = e.message, ...detail] = e.message.split("\n");
      const stop = formatStop({ code: "USAGE", cause, detail, next });
      stderr(`${stop.lines.join("\n")}\n`);
      return stop.exit;
    }
    throw e;
  }
  if (command.name === "help") {
    stdout(command.topic === "setup" ? LAUNCHER_SETUP_GUIDANCE : USAGE);
    return ExitCode.OK;
  }
  if (command.name === "version") {
    stdout(`warden ${VERSION}\n`);
    return ExitCode.OK;
  }

  if (command.name === "run" && ecsScannerRequested(env) && deps.ecs === undefined) {
    // A deployed reader requires the gate to publish the active, applied ECS installation under independent access.
    const boot = await verifyEcsScannerStartup(env, deps.readEcsScannerInstallation);
    if (boot.ok) {
      stderr(ECS_SCANNER_NO_KUBERNETES);
    }
    // The EKS cadence relies on CronJob exclusion and deadlines. Until its writes are actually fenced across
    // task sessions, there is no path from verified ECS startup to secrets, licence boot or the run handler.
    stderr(`warden: ECS scanner: ${ECS_SCANNER_REFUSALS[boot.ok ? "fence" : boot.reason]}\n`);
    return ExitCode.CONFIG_INVALID;
  }

  // The license check is informational here and never changes the exit. When both the report and the license
  // notice need the same live AWS session, let the report lead with its own diagnosis.
  const local = readsLocalFiles(command);
  const fromLedger = deps.license && "fromLedger" in deps.license ? deps.license.fromLedger : undefined;
  const license = fromLedger !== undefined ? (local ? undefined : { source: fromLedger }) : deps.license;
  const skipLicense =
    command.name === "verify" ||
    command.name === "assurance" ||
    command.name === "try" ||
    command.name === "post-quantum" ||
    (fromLedger !== undefined && LEDGER_OWNED.has(command.name));
  const reportFirst = !skipLicense && fromLedger !== undefined && REPORT_FIRST.has(command.name);
  if (!skipLicense && !reportFirst) await bootLicense(command.name, { stderr, ...license });

  const commands = deps.commands ?? COMMANDS;
  const clog = log.child({ command: command.name });
  let config: ReturnType<typeof loadConfig> | undefined;
  try {
    const paths = resolvePaths(deps.paths, env);
    const needs = local ? null : NEEDS[command.name];
    const ecsTask = deps.ecs === undefined ? {} : { ecsTask: deps.ecs.task };
    config = needs === null ? undefined : loadConfig({ paths, env, needs, ...ecsTask });
    // A warning names files and config entries: written as its hash. `warden preflight` prints them in full.
    for (const w of config?.warnings ?? []) clog.warn("config.warning", { warning: untrusted(w) });
    // On ECS the scanner runs one at a time by its lease in the state bucket, as the CronJob's Forbid gives on EKS.
    const runLease = command.name === "run" ? deps.ecs?.runLease : null;
    const lease = runLease == null || config === undefined ? null : await runLease(config);
    if (lease?.status === "busy") {
      stderr(ECS_START_WORDS.inProgress);
      return ExitCode.OK;
    }
    if (lease?.status === "unread") {
      stderr(ECS_START_WORDS.leaseUnread);
      return ExitCode.FAILED;
    }
    try {
      const egress =
        command.name === "egress" && deps.ecs?.webhookAllowed ? { webhookAllowed: deps.ecs.webhookAllowed } : {};
      const writer =
        lease?.status === "held" && deps.ecs?.workload === "scanner"
          ? { ecsWriter: { task: deps.ecs.task, stillHeld: lease.stillHeld } }
          : {};
      const result = await commands[command.name]({
        command,
        config,
        log: clog,
        paths,
        env,
        stdout,
        ...ecsTask,
        ...egress,
        ...writer,
      });
      if (reportFirst) await bootLicense(command.name, { stderr, ...license });
      return result.kind === "run" ? processExitForRun(result.outcome, argv.length === 0) : result.code;
    } finally {
      if (lease?.status === "held") await lease.release();
    }
  } catch (e) {
    const refused = readRefusalMessage(command, argv, e, config?.config.state.bucket, config?.config.ledger.log_group);
    if (refused !== null) {
      stderr(`${refused.lines.join("\n")}\n`);
      return refused.exit;
    }
    const next = Object.hasOwn(READER_COMMAND_HELP, command.name)
      ? shortCommand("help", command.name)
      : shortCommand("help");
    if (e instanceof WardenError) {
      const cause =
        (command.name === "post-quantum" || command.name === "try") &&
        (e.code === "AWS_CREDENTIALS_MISSING" || e.code === "USAGE")
          ? e.message
          : CLI_FAILURE_CAUSES[e.code];
      clog.fatal("process.failed", { code: e.code, exit_code: e.exitCode, error: errorInfo(e) });
      if (config === undefined && e instanceof ConfigInvalidError) return e.exitCode;
      return writeCommandFailure(stderr, { code: e.code, cause, next }, e.exitCode);
    }
    clog.fatal("process.unhandled", { error: errorInfo(e) });
    return writeCommandFailure(
      stderr,
      { code: "COMMAND_FAILED", cause: UNEXPECTED_CLI_FAILURE, next },
      ExitCode.FAILED,
    );
  }
}
