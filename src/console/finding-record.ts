import { aboutDecoy } from "../model/decoy-words.js";
import { errorInfo } from "../obs/errors.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { decoyWasTarget, nameable, saysDecoyWasTarget } from "../rules/evidence-view.js";
import { callersOn, readCallersOn, readCallersOnAll } from "./decoy-callers.js";
import type { KnownCallers } from "./model/decoy-case.js";
import { estateBoard, wholeBoard } from "./model/own-health.js";
import { type BoardFinding, isOpen, newerHourly } from "./pages/findings.js";
import type { ConsoleDeps } from "./types.js";

type FindingReads = Pick<ConsoleDeps, "store" | "log"> & Partial<Pick<ConsoleDeps, "config">>;

// One sweep per board object the store hands out, shared by the pages and the live poll: the swept copy lives exactly
// as long as that object does, or until its callers were read.
const SWEPT = new WeakMap<DashboardInput, { readonly known: KnownCallers; readonly board: DashboardInput }>();

/** A brief for an agent without the names it lists: each stands in ‹›, cut short on a long line. */
const unnamed = (brief: string): string => brief.replace(/ ‹[^›"\n]*›?/g, "");

/** The board without the names of decoys that an older release stored: among a finding's things and in its words. */
function withoutDecoys(board: DashboardInput, known: KnownCallers): DashboardInput {
  const findings = board.findings.map((stored) => {
    if (!aboutDecoy(stored)) return stored;
    const said = saysDecoyWasTarget(stored);
    const f = !said && known.get(stored.fid) === true ? decoyWasTarget(stored) : stored;
    const resources = [...nameable(f, f.resources)];
    const hidden = f.resources.length - resources.length;
    return {
      ...f,
      // The title is the check's own sentence. A row that says whom the decoy was used by was written without its name.
      ...(said ? {} : { observed: f.title, ...(f.agent && { agent: unnamed(f.agent) }) }),
      resources,
      ...(f.resources_total === undefined ? {} : { resources_total: f.resources_total - hidden }),
    };
  });
  return { ...board, findings };
}

/** The board swept and whole, Warden's own findings included: the live facts decide which rows count. */
export function sweptWholeBoard(raw: DashboardInput): DashboardInput {
  const known = callersOn(raw);
  const held = SWEPT.get(raw);
  if (held?.known === known) return held.board;
  const board = withoutDecoys(sweepDashboardInput(raw), known);
  SWEPT.set(raw, { known, board });
  return board;
}

/** The estate's view of that sweep, as every page reads it: Warden's own self codes are Install's, never counted here. */
export function swept(raw: DashboardInput): DashboardInput {
  return estateBoard(sweptWholeBoard(raw));
}

async function hourlyBoard(deps: FindingReads): Promise<DashboardInput | null | "unread"> {
  try {
    const got = await deps.store.state.withProfile("log").getDashboardCurrent();
    if (got === null) return null;
    await readCallersOn(deps, got.input, true);
    return swept(got.input);
  } catch (e) {
    deps.log.warn("console.read.failed", { read: "findings", error: errorInfo(e) });
    return "unread";
  }
}

export async function findingRecord(
  deps: FindingReads,
  full: DashboardInput | null,
  fid: string,
): Promise<
  | { board: DashboardInput; finding: BoardFinding; hourly: boolean; older?: boolean; hourlyUnread?: true }
  | "unread"
  | null
> {
  if (full === null) return null;
  const onFull = wholeBoard(full).findings.find((row) => row.fid === fid);
  const hourly = await hourlyBoard(deps);
  const candidates: DashboardInput[] = [];
  let newest = Date.parse(full.run.started);
  let incomplete = hourly === "unread";
  if (hourly !== null && hourly !== "unread") {
    candidates.push(hourly);
    newest = Math.max(newest, Date.parse(hourly.run.started));
  }
  if (typeof deps.store.hourly === "function") {
    try {
      const current = await deps.store.hourly();
      const last = current.history?.runs.at(-1);
      if (last) newest = Math.max(newest, Date.parse(last.started));
      const prior = await deps.store.earlierChangeBoards(full.run.finished, current);
      incomplete ||= prior.incomplete;
      await readCallersOnAll(deps, prior.boards);
      candidates.push(...prior.boards.map(swept));
    } catch (e) {
      deps.log.warn("console.read.failed", { read: "findings", error: errorInfo(e) });
      incomplete = true;
    }
  }
  const matches = candidates
    .sort((a, b) => b.run.started.localeCompare(a.run.started))
    .flatMap((board) => {
      const finding = wholeBoard(board).findings.find((row) => row.fid === fid);
      return finding === undefined ? [] : [{ board, finding }];
    });
  const latest = matches.find(({ finding }) => finding.state !== "UNOBSERVED") ?? matches[0];
  if (
    latest &&
    (onFull === undefined ||
      (Date.parse(latest.board.run.started) > Date.parse(full.run.finished) &&
        ((!isOpen(onFull) && isOpen(latest.finding)) || newerHourly(onFull, latest.finding))))
  ) {
    return { ...latest, hourly: true, older: Date.parse(latest.board.run.started) < newest };
  }
  if (onFull === undefined) return incomplete ? "unread" : null;
  return { board: full, finding: onFull, hourly: false, ...(incomplete ? { hourlyUnread: true } : {}) };
}
