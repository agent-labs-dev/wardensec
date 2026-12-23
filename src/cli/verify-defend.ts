import type { LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import type { DefendStore } from "../verifier/store.js";
import { type AuthorityCliDeps, readLedger } from "./authority.js";
import {
  type AnchorJudge,
  anchorJudgeFrom,
  type DefendVerification,
  readDefendTexts,
  renderDefendVerification,
  verifyDefendEntries,
} from "./defend-judge.js";
import { openDefendStore } from "./defend-store.js";
import type { CommandContext, CommandResult } from "./types.js";

// `warden verify --defend` (.8): the command over src/cli/defend-judge.ts, which holds the walk and its words
// (moved them there so the setup tree can judge the same way).
export * from "./defend-judge.js";

export interface VerifyDefendDeps {
  /** Tests hand in a store over an in-memory bucket. */
  readonly store?: (config: LoadedConfig) => DefendStore;
  /** Tests hand in the authority ledger's read (an in-memory ledger); production reads it with the caller's session. */
  readonly authority?: AuthorityCliDeps;
  /** Unit tests of the walk's words hand in the anchor verdicts; production judges with cliAnchorJudge. */
  readonly anchors?: (ctx: CommandContext) => Promise<AnchorJudge>;
}

/** The CLI's anchor judge: the authority ledger read with the caller's own session, judged as the scanner judges it. */
export async function cliAnchorJudge(ctx: CommandContext, authority: AuthorityCliDeps = {}): Promise<AnchorJudge> {
  return anchorJudgeFrom(await readLedger(ctx, authority));
}

function unreadReasonOf(ledger: Awaited<ReturnType<typeof readLedger>>): string | undefined {
  if (ledger.report === null) return "read error: no answer";
  if (ledger.state.status === "awaiting_genesis" && ledger.state.degraded === null) {
    return "awaiting the first signature";
  }
  if (ledger.state.degraded === "unread" && (ledger.report.unread_codes?.length ?? 0) > 0) {
    const codes = ledger.report.unread_codes?.map((c) => `${c.part}: ${c.code}`).join(", ");
    return `read error (${codes})`;
  }
  if (ledger.state.degraded !== null) {
    const cause = ledger.state.degraded_cause ?? null;
    return `degraded (${cause === null || cause === ledger.state.degraded ? ledger.state.degraded : `${ledger.state.degraded}: ${cause}`})`;
  }
  return undefined;
}

export async function verifyDefendCommand(ctx: CommandContext, deps: VerifyDefendDeps = {}): Promise<CommandResult> {
  const config = ctx.config;
  if (config === undefined) throw new UsageError("verify --defend needs this install's config");
  const print = ctx.stdout ?? ((t: string) => void process.stdout.write(t));
  const handle =
    deps.store === undefined
      ? openDefendStore(config, ctx.env ?? process.env, ctx.log)
      : { store: deps.store(config), close: () => undefined };
  let v: DefendVerification;
  try {
    const read = await readDefendTexts(handle.store);
    if (!read.ok) {
      v = { verdict: read.reason, entries: 0, broken: null, acts: [], refused: [] };
    } else if (deps.anchors === undefined) {
      const ledger = await readLedger(ctx, deps.authority ?? {});
      if (ledger.refusal !== undefined) throw ledger.refusal;
      v = verifyDefendEntries(read.texts, anchorJudgeFrom(ledger));
      if (v.verdict === "unread") {
        const reason = unreadReasonOf(ledger);
        if (reason !== undefined) v = { ...v, unreadReason: reason };
      }
    } else {
      v = verifyDefendEntries(read.texts, await deps.anchors(ctx));
    }
  } finally {
    handle.close();
  }
  print(renderDefendVerification(v));
  return { kind: "exit", code: v.verdict === "verified" || v.verdict === "empty" ? ExitCode.OK : ExitCode.FAILED };
}
