import type { Finding, RunId } from "../model/index.js";
import { CHANGE_CHECK_ANSWERED, isSelfCode } from "../rules/selfcodes/index.js";
import { postConfirmed } from "../state/manifest.js";
import { OPEN_STATES } from "./digest.js";
import { type Announced, announcedOn, type LogBoardReader } from "./log-announced.js";
import { scanRead } from "./scan-read.js";

// The burst rows the full scan's newest board told, for a log run: a repeat or a row the full scan told is not told
// again, and the row keeps the full scan's count and first burst.
export function fullAnnouncedOn(findings: readonly Finding[]): Announced {
  return announcedOn([findings.filter((f) => typeof f.facts.last_burst_at === "string")]);
}

// Null when unread: the log run tells as if nothing was told. A notice not confirmed delivered told nothing.
export async function fullAnnounced(
  full: Pick<LogBoardReader, "getFindings" | "getPost">,
  run_id: RunId | null,
  instance_id: string,
): Promise<Announced | null> {
  if (run_id === null) return new Map();
  const res = await scanRead("board_continuity", async () => {
    if (!postConfirmed(await full.getPost(run_id))) return new Map();
    const board = await full.getFindings(run_id);
    if (board === null || board.run_id !== run_id || board.instance_id !== instance_id) return null;
    return fullAnnouncedOn(board.findings);
  });
  return res.kind === "ok" ? res.value : null;
}

const HELD_STATES: ReadonlySet<Finding["state"]> = new Set([...OPEN_STATES, "UNOBSERVED"]);

/** The full scan's open findings of the self codes a change check answers (selfcodes CHANGE_CHECK_ANSWERED). */
export function fullSelfHeldOn(findings: readonly Finding[]): Finding[] {
  return findings.filter((f) => {
    const code = f.facts.code;
    return (
      f.rule_id === "V-025" &&
      f.mode === "meta" &&
      HELD_STATES.has(f.state) &&
      typeof code === "string" &&
      isSelfCode(code) &&
      CHANGE_CHECK_ANSWERED.has(code)
    );
  });
}

// For a log run: the full scan's newest board's open self codes a change check answers. Null when unread.
export async function fullSelfHeld(
  full: Pick<LogBoardReader, "getFindings">,
  run_id: RunId | null,
  instance_id: string,
): Promise<Finding[] | null> {
  if (run_id === null) return [];
  const res = await scanRead("board_continuity", async () => {
    const board = await full.getFindings(run_id);
    if (board === null) return [];
    if (board.run_id !== run_id || board.instance_id !== instance_id) return null;
    return fullSelfHeldOn(board.findings);
  });
  return res.kind === "ok" ? res.value : null;
}
