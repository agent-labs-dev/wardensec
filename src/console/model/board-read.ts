import { z } from "zod";
import { stateKeys } from "../../model/manifest.js";
import { errorInfo } from "../../obs/errors.js";
import { DashboardDisplayFinding, DashboardInput, DashboardRunSummary } from "../../render/dashboard-types.js";
import { isStateError } from "../../state/errors.js";
import { readCallersOn } from "../decoy-callers.js";
import { displayReadOwner, noteDisplayReadFailure } from "../display-reads.js";
import type { RequestContext } from "../types.js";
import { type ReadCause, readCauseOf } from "./read-model.js";

const counts = DashboardRunSummary.shape.counts.shape;
export const displayRunSummary = z.object({
  ...DashboardRunSummary.shape,
  counts: z.object({ ...counts, estate: z.object(counts.estate.unwrap().shape).optional() }),
  model: z.object(DashboardRunSummary.shape.model.shape),
});
export const displayRunHistory = z.object({ schema_version: z.literal(1), runs: z.array(z.unknown()).max(400) });

const boardShape = DashboardInput.shape;
const displayBoardInput = z.object({
  ...boardShape,
  run: z.object(boardShape.run.shape),
  findings: z.array(z.unknown()).max(5000),
  history: displayRunHistory,
});

export function readRows<T>(rows: readonly unknown[], schema: z.ZodType<T>): T[] {
  return rows.flatMap((row) => {
    const parsed = schema.safeParse(row);
    return parsed.success ? [parsed.data] : [];
  });
}

async function recoverBoard(ctx: Pick<RequestContext, "deps" | "now">): Promise<ConfirmedBoardRead | undefined> {
  const state = ctx.deps.store.state;
  const raw = await state.getJson(displayBoardInput, stateKeys.dashboardCurrent(state.scope));
  if (raw === null) return { board: null, failed: false, skipped: 0 };
  if (raw.run.instance_id !== state.instance_id) return undefined;
  const findings = readRows(raw.findings, DashboardDisplayFinding);
  const runs = readRows(raw.history.runs, displayRunSummary);
  const skipped = raw.findings.length - findings.length + raw.history.runs.length - runs.length;
  const board = { ...raw, findings, history: { ...raw.history, runs } };
  await readCallersOn(ctx.deps, board);
  return { board, failed: false, skipped };
}

type ConfirmedBoardRead = { board: DashboardInput | null; failed: false; skipped: number };
type BoardRead = ConfirmedBoardRead | { board: DashboardInput | null; failed: true; cause: ReadCause; skipped: number };
const previousBoards = new WeakMap<RequestContext["deps"]["store"], ConfirmedBoardRead>();

function rememberBoard(store: RequestContext["deps"]["store"], read: ConfirmedBoardRead): ConfirmedBoardRead {
  const board = read.board;
  if (board === null) previousBoards.delete(displayReadOwner(store));
  else if (board.run.instance_id === store.state.instance_id && Number.isFinite(Date.parse(board.run.finished))) {
    const earlier = previousBoards.get(displayReadOwner(store))?.board;
    if (earlier == null || Date.parse(board.run.finished) >= Date.parse(earlier.run.finished)) {
      previousBoards.set(displayReadOwner(store), read);
    }
  }
  return read;
}

/** Only page renderers use the last confirmed board. Action and record routes keep their current reads. */
export async function displayBoard(ctx: Pick<RequestContext, "deps" | "now">, keep = true): Promise<BoardRead> {
  const { store, log } = ctx.deps;
  try {
    const read = { board: await store.dashboard(), failed: false, skipped: 0 } as const;
    await readCallersOn(ctx.deps, read.board);
    return keep ? rememberBoard(store, read) : read;
  } catch (e) {
    if (isStateError(e, "STATE_OBJECT_INVALID")) {
      try {
        const recovered = await recoverBoard(ctx);
        if (recovered !== undefined) return keep ? rememberBoard(store, recovered) : recovered;
        noteDisplayReadFailure("store.dashboard", e);
      } catch (error) {
        noteDisplayReadFailure("store.dashboard", error);
      }
    } else {
      noteDisplayReadFailure("store.dashboard", e);
    }
    log.debug("console.read.failed", { read: "dashboard", error: errorInfo(e) });
    const earlier = keep ? previousBoards.get(displayReadOwner(store)) : undefined;
    return { board: earlier?.board ?? null, failed: true, cause: readCauseOf(e), skipped: earlier?.skipped ?? 0 };
  }
}
