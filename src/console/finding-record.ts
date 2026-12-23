import { errorInfo } from "../obs/errors.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { estateBoard, wholeBoard } from "./model/own-health.js";
import { type BoardFinding, isOpen, newerHourly } from "./pages/findings.js";
import type { ConsoleDeps } from "./types.js";

type FindingReads = Pick<ConsoleDeps, "store" | "log">;

// One sweep per board object the store hands out: the store caches the input for seconds, and the swept copy lives
// exactly as long as that object does. Every page reads the estate's view of it: Warden's own self codes are Install's
// (src/console/model/own-health.ts), never the estate's findings or counts.
const SWEPT = new WeakMap<DashboardInput, DashboardInput>();

export function swept(raw: DashboardInput): DashboardInput {
  let out = SWEPT.get(raw);
  if (out === undefined) {
    out = estateBoard(sweepDashboardInput(raw));
    SWEPT.set(raw, out);
  }
  return out;
}

async function hourlyBoard(deps: FindingReads): Promise<DashboardInput | null | "unread"> {
  try {
    const got = await deps.store.state.withProfile("log").getDashboardCurrent();
    return got === null ? null : swept(got.input);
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
