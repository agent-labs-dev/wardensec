import type { ConfigPaths } from "../config/paths.js";
import type { LoadedConfig } from "../model/config.js";
import type { EcsWriter } from "../model/ecs-task.js";
import type { RunOutcome } from "../model/exit.js";
import type { ObsLog } from "../obs/log.js";
import type { WorkerBinding, WorkerReport } from "../trial/contract.js";
import type { BrokeredReader } from "../trial/operations-runtime.js";
import type { Command, CommandName } from "./args.js";

export interface CommandContext {
  command: Command;
  localRead?: {
    reader: BrokeredReader;
    binding: WorkerBinding;
    report: (checks: WorkerReport<string>["checks"]) => void;
  };
  config?: LoadedConfig;
  log: ObsLog;
  // Wired by dispatch: the resolved mounts, the process environment and where a report is printed.
  paths?: ConfigPaths;
  env?: NodeJS.ProcessEnv;
  stdout?: (text: string) => void;
  // Where a failure is said, so a piped report holds the report alone.
  stderr?: (text: string) => void;
  // On ECS, the task evidence the ECS start read (runtime/ecs-boot.ts), so a command that loads another config (the
  // scanner's log profile) asserts the namespace as dispatch did. Absent everywhere else.
  ecsTask?: { readonly clusterArn: string };
  ecsWriter?: EcsWriter;
  // On ECS, aborted when the scan must stop: ECS ends the task, the one-hour limit passed or the run lease was lost.
  signal?: AbortSignal;
  /** Called by a run that returns with work it could not stop in time, so its lease is not given up. */
  undrained?: () => void;
  webhookAllowed?: (host: string) => Promise<boolean>;
}

/** What the shared readers take of a command's context: everything but the command itself. */
export type ReadContext = Omit<CommandContext, "command"> & { readonly command?: unknown };

export type CommandResult = { kind: "exit"; code: number } | { kind: "run"; outcome: RunOutcome };
export type CommandHandler = (ctx: CommandContext) => Promise<CommandResult>;
export type CommandTable = Readonly<Record<CommandName, CommandHandler>>;
