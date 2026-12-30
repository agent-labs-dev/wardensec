import { aboutDecoy } from "../model/decoy-words.js";
import type { Finding } from "../model/finding.js";
import { RunId } from "../model/primitives.js";
import { errorInfo } from "../obs/errors.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { callerHadNoDecoy, saysDecoyWasTarget, scanRecordedFinding } from "../rules/evidence-view.js";
import { displayReadOwner } from "./display-reads.js";
import type { LiveSnapshot } from "./model/cases.js";
import { type KnownCallers, speaksOfDecoy, withoutStoredDecoys } from "./model/decoy-case.js";
import type { ConsoleDeps } from "./types.js";

// Who called, in a finding about a decoy that an older release stored. That release named the caller of every such call
// and did not say when the caller was the decoy itself. The saved calls of the scan do. Until they are read, and
// wherever they do not prove it, no page names the caller.

type Reads = Pick<ConsoleDeps, "store" | "log"> & Partial<Pick<ConsoleDeps, "config">>;

const NOBODY: KnownCallers = new Map();
/** A saved scan is read whole for its calls, so one board asks for few of them. */
const SCANS_READ = 4;
const BOARDS_HELD = 16;

const boards = new WeakMap<DashboardInput, KnownCallers>();
const held = new WeakMap<object, Map<string, Promise<KnownCallers>>>();

/** What was read about the callers of this board's findings; no caller may be named before that. */
export const callersOn = (board: DashboardInput): KnownCallers => boards.get(board) ?? NOBODY;

const unsaid = (row: DashboardInput["findings"][number]): boolean =>
  aboutDecoy(row) && !saysDecoyWasTarget(row) && row.resources.length > 0;

/** The scan that saved a finding's calls: the board's own, or the one before it that the finding was last seen in. */
function scanOf(board: DashboardInput, finding: Finding): string | undefined {
  if (scanRecordedFinding(board.run, finding)) return board.run.run_id;
  const at = Date.parse(finding.last_seen);
  return board.history.runs.filter((r) => r.run_id !== board.run.run_id && Date.parse(r.started) <= at).at(-1)?.run_id;
}

async function readCallers(deps: Reads, board: DashboardInput, hourly: boolean) {
  const full = displayReadOwner(deps.store.state);
  const state = hourly ? full.withProfile("log") : full;
  const known = new Map<string, boolean>();
  const saved = await state.getFindings(RunId.parse(board.run.run_id));
  if (saved?.run_id !== board.run.run_id) return { known, whole: false };
  const byScan = new Map<string, Finding[]>();
  for (const f of saved.findings) {
    const said = !aboutDecoy(f) || saysDecoyWasTarget(f);
    known.set(f.finding_id, said);
    const scan = said || f.resources.length === 0 ? undefined : scanOf(board, f);
    if (scan !== undefined) byScan.set(scan, [...(byScan.get(scan) ?? []), f]);
  }
  let whole = byScan.size <= SCANS_READ;
  for (const [scan, findings] of [...byScan].slice(0, SCANS_READ)) {
    const calls = await state.getSnapshot(RunId.parse(scan));
    if (calls?.run_id !== scan || calls.instance_id !== deps.config?.config.instance_id) {
      whole = false;
      continue;
    }
    const events = new Map(calls.events.map((e) => [e.tid as string, e]));
    for (const f of findings) known.set(f.finding_id, callerHadNoDecoy(f, events));
  }
  return { known, whole };
}

function callersOf(deps: Reads, board: DashboardInput, hourly: boolean): Promise<KnownCallers> {
  const owner = displayReadOwner(deps.store.state);
  const reads = held.get(owner) ?? new Map<string, Promise<KnownCallers>>();
  held.set(owner, reads);
  const key = `${hourly ? "log" : "full"}/${board.run.run_id}`;
  const kept = reads.get(key);
  if (kept !== undefined) return kept;
  const read = readCallers(deps, board, hourly).then(
    ({ known, whole }) => {
      if (!whole) reads.delete(key);
      return known;
    },
    (e: unknown) => {
      reads.delete(key);
      deps.log.debug("console.read.failed", { read: "evidence", error: errorInfo(e) });
      return NOBODY;
    },
  );
  if (reads.size >= BOARDS_HELD) reads.clear();
  reads.set(key, read);
  return read;
}

/** Before a stored board is swept: which of its callers may be named. A read that fails leaves them unnamed. */
export async function readCallersOn(deps: Reads, board: DashboardInput | null, hourly = false): Promise<void> {
  if (board?.findings?.some(unsaid) !== true || boards.has(board)) return;
  const known = await callersOf(deps, board, hourly);
  if (known.size > 0) boards.set(board, known);
}

/** As readCallersOn, for the change checks since a full scan, the newest first. */
export async function readCallersOnAll(deps: Reads, checks: readonly DashboardInput[]): Promise<void> {
  for (const board of checks.slice(0, SCANS_READ)) await readCallersOn(deps, board, true);
}

/** The live record as a page may read it: its cases without the name of a decoy, and with every caller who is none. */
export async function namedCases(deps: Partial<Reads>, s: LiveSnapshot): Promise<LiveSnapshot> {
  const { store, log } = deps;
  const cases = [...s.cases, ...(s.advisory_cases ?? [])];
  if (cases.length === 0 || store === undefined || log === undefined) return withoutStoredDecoys(s);
  const source = displayReadOwner(store);
  const [full, checks] = await Promise.all([
    Promise.resolve()
      .then(() => source.dashboard())
      .catch(() => null),
    Promise.resolve()
      .then(() => source.hourly())
      .catch(() => null),
  ]);
  const newest = checks === null || checks.board === "unreadable" ? null : checks.board;
  const read = [
    ...(full === null ? [] : [{ board: full, hourly: false }]),
    ...(newest === null ? [] : [{ board: newest, hourly: true }]),
  ];
  const decoys = read.flatMap(({ board }) => (board.findings ?? []).filter(aboutDecoy).map((f) => f.fid));
  const known = new Map(decoys.map((fid) => [fid, false]));
  if (!cases.some((c) => speaksOfDecoy(c, known))) return s;
  const seen = await Promise.all(read.map(({ board, hourly }) => callersOf({ ...deps, store, log }, board, hourly)));
  // Two scans may have judged one finding from different calls: the caller is named only where every one allows it.
  const said = new Map<string, boolean>();
  for (const [fid, may] of seen.flatMap((callers) => [...callers])) said.set(fid, may && said.get(fid) !== false);
  return withoutStoredDecoys(s, new Map([...known, ...said]));
}
