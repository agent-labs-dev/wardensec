import type { AccountReads } from "../../model/account-reads.js";
import { RunId } from "../../model/primitives.js";
import type { ReadManagement } from "../../model/read-management.js";
import type { RuleSummaryRule } from "../../model/rule-summary.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { RequestContext } from "../types.js";

export async function acceptedFullBoard(
  ctx: Pick<RequestContext, "deps">,
  board: DashboardInput,
  generation: number,
  requireComplete = false,
): Promise<boolean> {
  const head = await ctx.deps.store.state.getLedgerHead();
  return (
    head?.run_id === board.run.run_id &&
    head.instance_id === board.run.instance_id &&
    head.started === board.run.started &&
    head.profile === "full" &&
    (requireComplete ? head.state === "COMPLETE" : head.state !== "FAILED") &&
    Date.parse(board.run.finished) <= Date.parse(head.finished) &&
    (head.authority?.generation ?? 1) === generation
  );
}

export async function readManagementOf(
  ctx: Pick<RequestContext, "deps">,
  board: DashboardInput | null,
): Promise<ReadManagement | null> {
  if (board === null || board.run.state === "FAILED") return null;
  const generation = ctx.deps.config.config.authority.generation;
  try {
    return (await acceptedFullBoard(ctx, board, generation))
      ? await ctx.deps.store.state.getDashboardReadManagement(board, generation)
      : null;
  } catch {
    return null;
  }
}

/** Current pages can see the board before the full scan's ledger head, or after a newer failed run. */
export async function accountReadsOf(
  ctx: Pick<RequestContext, "deps">,
  board: DashboardInput | null,
  historical = false,
): Promise<AccountReads | null> {
  if (board === null || board.run.state === "FAILED") return null;
  const { config } = ctx.deps;
  const generation = config.config.authority.generation;
  try {
    if (!historical && !(await acceptedFullBoard(ctx, board, generation))) return null;
    return await runAccountReads(ctx, board);
  } catch {
    return null;
  }
}

export function runAccountReads(ctx: Pick<RequestContext, "deps">, board: DashboardInput) {
  return board.run.state === "FAILED"
    ? null
    : ctx.deps.store.state.getDashboardAccountReads(board, ctx.deps.config.config.authority.generation);
}

export async function runRuleSummary(ctx: Pick<RequestContext, "deps">, board: DashboardInput) {
  return board.run.state === "FAILED"
    ? null
    : ((await ctx.deps.store.state.getRuleSummary(RunId.parse(board.run.run_id)))?.rules ?? null);
}

/** What each rule did on the board's scan (its rule summary), for the checks that could not run; null when not read. */
export async function ruleSummaryOf(
  ctx: Pick<RequestContext, "deps">,
  board: DashboardInput | null,
): Promise<readonly RuleSummaryRule[] | null> {
  if (board === null || board.run.state === "FAILED") return null;
  try {
    return await runRuleSummary(ctx, board);
  } catch {
    return null;
  }
}

/** The records beside a board that its coverage counts, and whether one of them could not be read. */
export async function coverageReadsOf(ctx: Pick<RequestContext, "deps">, board: DashboardInput) {
  if (board.run.state === "FAILED") return { reads: {}, unread: false };
  const { generation } = ctx.deps.config.config.authority;
  const [accounts, rules] = await Promise.allSettled([
    acceptedFullBoard(ctx, board, generation).then((accepted) => (accepted ? runAccountReads(ctx, board) : null)),
    runRuleSummary(ctx, board),
  ]);
  return {
    reads: {
      accountReads: accounts.status === "fulfilled" ? accounts.value : null,
      rules: rules.status === "fulfilled" ? rules.value : null,
    },
    unread: accounts.status === "rejected" || rules.status === "rejected",
  };
}
