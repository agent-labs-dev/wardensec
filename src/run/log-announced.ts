import { eventWindow } from "../collectors/aws/cloudtrail-events.js";
import { toldBurst, untold } from "../diff/lifecycle.js";
import type { AccountId, Finding, IsoDateTime, RunId, Sha256Hex } from "../model/index.js";
import {
  type BurstPrior,
  laterPrior,
  ON_PACE,
  PACED_RULES,
  priorOfFacts,
  type ToldElsewhere,
} from "../rules/shared/bursts.js";
import type { SelfSignal } from "../rules/types.js";
import { postConfirmed } from "../state/manifest.js";
import type { FindingsBoard, PostRecord, RunListing } from "../state/s3.js";
import { scanRead } from "./scan-read.js";

// The log findings the change checks' and hourly checks' boards announced inside a full scan's event window, so the
// full scan does not announce the same finding again (diff/lifecycle.ts `announced`). Reading the other profile's
// boards is a read and nothing else.

export interface LogBoardReader {
  listRunsSince(sinceMs: number): Promise<{ runs: RunListing[]; truncated: boolean }>;
  getFindings(runId: RunId): Promise<FindingsBoard | null>;
  getPost(runId: RunId): Promise<PostRecord | null>;
}

// Per fingerprint: when it was first announced, and for a finding that counts bursts the latest burst told about and
// the count, first and latest burst the newest board holding it says.
export interface AnnouncedEntry {
  readonly first_seen: IsoDateTime;
  readonly announced_burst_at?: string;
  readonly paced_burst_at?: string;
  readonly history?: true;
  readonly prior?: BurstPrior;
  readonly sync_predecessor?: Finding;
}
export type Announced = ReadonlyMap<Sha256Hex, AnnouncedEntry>;

export interface LogAnnounced {
  readonly byFingerprint: Announced;
  /** Boards read whole. */
  readonly boards: number;
  /** Finished runs whose board could not be read or did not parse: taken as announcing nothing. */
  readonly unread: number;
  /** Finished runs whose notice was not confirmed delivered, or that stand outside the chain: announcing nothing. */
  readonly undelivered: number;
  /** The listing of runs was cut short, so boards past it were not read. */
  readonly truncated: boolean;
}

const announcing = (f: Finding): boolean =>
  f.mode === "log" && f.state !== "RESOLVED" && f.facts.declared_unobserved !== true && !untold(f);

// Folds one board's announcing rows into `into`, boards in any order.
export function announceOn(into: Map<Sha256Hex, AnnouncedEntry>, findings: readonly Finding[]): void {
  for (const f of findings) {
    if (!announcing(f)) continue;
    const prev = into.get(f.fingerprint);
    const first_seen = prev === undefined || f.first_seen < prev.first_seen ? f.first_seen : prev.first_seen;
    // Only a finding that counts bursts says which one it told of.
    const told = typeof f.facts.last_burst_at === "string" ? toldBurst(f) : undefined;
    const burst = [prev?.announced_burst_at, told]
      .filter((t) => t !== undefined)
      .sort()
      .at(-1);
    const pacedNow =
      PACED_RULES.has(f.rule_id) && f.facts[ON_PACE] === true && typeof f.facts.last_burst_at === "string"
        ? f.facts.last_burst_at
        : undefined;
    const paced_burst_at = [prev?.paced_burst_at, pacedNow]
      .filter((t) => t !== undefined)
      .sort()
      .at(-1);
    // History only while every board told it as history: one told judged has been announced as such.
    const history = f.facts.before_install === true && (prev === undefined || prev.history === true);
    const prior = laterPrior(prev?.prior, priorOfFacts(f.facts));
    const earlier = prev?.sync_predecessor;
    const sync =
      f.rule_id === "V-018" &&
      f.facts.code === "SECRET_BURST" &&
      (earlier === undefined || f.last_seen >= earlier.last_seen)
        ? f
        : earlier;
    into.set(f.fingerprint, {
      first_seen,
      ...(burst === undefined ? {} : { announced_burst_at: burst }),
      ...(paced_burst_at === undefined ? {} : { paced_burst_at }),
      ...(history ? { history: true as const } : {}),
      ...(prior === undefined ? {} : { prior }),
      ...(sync === undefined ? {} : { sync_predecessor: sync }),
    });
  }
}

export function announcedOn(boards: readonly (readonly Finding[])[]): Announced {
  const into = new Map<Sha256Hex, AnnouncedEntry>();
  for (const findings of boards) announceOn(into, findings);
  return into;
}

// The other chain's burst rows, as the burst rules read them (rules/shared/bursts.ts priorOf).
export function elsewhereOf(announced: Announced | null): ToldElsewhere[] {
  return [...(announced ?? new Map<Sha256Hex, AnnouncedEntry>())].flatMap(([fingerprint, e]) =>
    e.prior === undefined ? [] : [{ fingerprint, ...e.prior }],
  );
}

export async function logAnnounced(log: LogBoardReader, instance_id: string, sinceMs: number): Promise<LogAnnounced> {
  const byFingerprint = new Map<Sha256Hex, AnnouncedEntry>();
  const listedRead = await scanRead("board_continuity", () => log.listRunsSince(sinceMs));
  if (listedRead.kind !== "ok") {
    return { byFingerprint, boards: 0, unread: 0, undelivered: 0, truncated: true };
  }
  const listed = listedRead.value;
  let boards = 0;
  let unread = 0;
  let undelivered = 0;
  for (const run of listed.runs) {
    if (!run.manifest) continue;
    // Only a board whose notice was delivered announced anything: one never posted, or posted unconfirmed, or a run
    // outside the chain, is the log profile's to post again, and the full scan files its finding NEW meanwhile.
    const boardRead = await scanRead("board_continuity", async () => {
      const delivered = run.post && run.unrecorded !== true && postConfirmed(await log.getPost(run.run_id));
      if (!delivered) return { delivered: false as const };
      return { delivered: true as const, board: await log.getFindings(run.run_id) };
    });
    if (boardRead.kind === "ok" && !boardRead.value.delivered) {
      undelivered++;
      continue;
    }
    const board: FindingsBoard | null =
      boardRead.kind === "ok" && boardRead.value.delivered ? boardRead.value.board : null;
    // A board that is absent, fails its schema and report hash (the read throws), or is not this instance's run
    // announces nothing: counted, never skipped in silence.
    if (board === null || board.run_id !== run.run_id || board.instance_id !== instance_id) {
      unread++;
      continue;
    }
    boards++;
    announceOn(byFingerprint, board.findings);
  }
  return { byFingerprint, boards, unread, undelivered, truncated: listed.truncated };
}

/** A board not read, or a listing not whole, is a coverage gap on the run's record, never a silent skip. */
export function logBoardSignals(read: LogAnnounced, account: AccountId): SelfSignal[] {
  if (read.unread === 0 && !read.truncated) return [];
  return [
    { code: "COVERAGE_GAP", account, subject: "log_boards", facts: { unread: read.unread, truncated: read.truncated } },
  ];
}

/** Where the full scan's event reads can start: a capped scope's carried-over start reaches further back than 25 h. */
export function logReadSince(now: IsoDateTime, reachedFrom: Readonly<Record<string, IsoDateTime>> | undefined): number {
  const carried = Object.values(reachedFrom ?? {}).sort()[0];
  return Date.parse(eventWindow(now, carried).from);
}
