import type { LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { ownStderr, ownStdout } from "../obs/stdio-guard.js";
import type { DefendStore } from "../verifier/store.js";
import type { AuthorityCliDeps } from "./authority.js";
import { openDefendStore } from "./defend-store.js";
import { undoFromLedger } from "./defend-undo-print.js";
import type { CommandContext, CommandResult } from "./types.js";
import { type AnchorJudge, cliAnchorJudge } from "./verify-defend.js";

// `warden defend undo --print <act12>` (.8, 3.13): the CLI command over src/cli/defend-undo-print.ts, which holds
// the plan, its words and the checks (moved them there so the setup tree the launcher runs prints the same undo).
export * from "./defend-undo-print.js";

export interface DefendUndoDeps {
  readonly store?: (config: LoadedConfig) => DefendStore;
  /** Tests hand in the authority ledger's read (an in-memory ledger); production reads it with the caller's session. */
  readonly authority?: AuthorityCliDeps;
  /** Unit tests of the walk's words hand in the anchor verdicts; production judges with cliAnchorJudge. */
  readonly anchors?: (ctx: CommandContext) => Promise<AnchorJudge>;
}

export async function defendUndoCommand(ctx: CommandContext, deps: DefendUndoDeps = {}): Promise<CommandResult> {
  const command = ctx.command;
  if (command.name !== "defend") throw new UsageError("not a defend command");
  const config = ctx.config;
  if (config === undefined) throw new UsageError("defend undo --print needs this install's config");
  const handle =
    deps.store === undefined
      ? openDefendStore(config, ctx.env ?? process.env, ctx.log)
      : { store: deps.store(config), close: () => undefined };
  try {
    const out = await undoFromLedger(
      handle.store,
      () => (deps.anchors === undefined ? cliAnchorJudge(ctx, deps.authority) : deps.anchors(ctx)),
      command.act12,
    );
    // stdout is a script a person saves and runs: only an undo that was printed goes there.
    (out.code === ExitCode.OK ? (ctx.stdout ?? ownStdout) : (ctx.stderr ?? ownStderr))(out.text);
    return { kind: "exit", code: out.code };
  } finally {
    handle.close();
  }
}
