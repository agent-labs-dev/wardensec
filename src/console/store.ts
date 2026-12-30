import { type LoadedConfig, NO_OPERATORS, type OperatorsFile } from "../model/config.js";
import type { SnapshotManifest } from "../model/manifest.js";
import { stateKeys } from "../model/manifest.js";
import { IsoDateTime, RunId } from "../model/primitives.js";
import {
  albPinsOf,
  type EnrolmentContext,
  type EnrolmentSet,
  latestEnrolmentAnchor,
  Resolution,
  readEnrolments,
  resolveOperators,
} from "../policy/enrolments.js";
import { type DashboardHistory, type DashboardInput, STOPPED_RUN_STATE } from "../render/dashboard-types.js";
import { listingFailureWords, type StateStore } from "../state/s3.js";
import type { AlbKeySource } from "./alb.js";

// What the console reads from the state bucket, cached so a page never waits on the bucket twice.

/** The change checks' history and the newest one's board, as their runs left them; a board whose read failed says so. */
export interface HourlyBoard {
  readonly history: DashboardHistory | null;
  readonly board: DashboardInput | null | "unreadable";
}

interface ListedManifest {
  manifest: SnapshotManifest | null;
  warning?: string;
}

interface Cached<T> {
  value: T;
  at: number;
  refreshing: Promise<void> | null;
  checking?: Promise<T>;
}

/** How long one check that a held read is still the newest answers for: a page load's readers share it. */
export const CHECK_HOLD_MS = 1_000;
const CHANGE_CHECK_BOARDS = 6;
const CHANGE_CHECK_HELD = 256;
/** A change check writes its board once, as it ends: this long after that, a board read whole is final. */
const CHANGE_BOARD_SETTLE_MS = 10 * 60_000;

/** Parse a strict ISO-8601 instant into exact milliseconds plus stripped sub-millisecond digits.
 * Truncating to three fractional digits before Date.parse avoids V8's nine-digit fractional overflow. */
function parseInstant(iso: string): { ms: number; subMs: string } {
  const match = /\.(\d+)/.exec(iso);
  if (!match) return { ms: Date.parse(iso), subMs: "" };
  const frac = match[1] ?? "";
  const suffix = iso.slice(match.index + 1 + frac.length);
  const normalized = `${iso.slice(0, match.index)}.${frac.slice(0, 3).padEnd(3, "0")}${suffix}`;
  return { ms: Date.parse(normalized), subMs: frac.slice(3).replace(/0+$/, "") };
}

/** A held board no later read can change. One missing, partly read or without a sound start and finish is read again. */
function settled(board: DashboardInput | null | undefined, now: number): boolean {
  if (!board || board.extras_unread) return false;
  const started = IsoDateTime.safeParse(board.run.started);
  const finished = IsoDateTime.safeParse(board.run.finished);
  if (!started.success || !finished.success) return false;
  const start = parseInstant(started.data);
  const end = parseInstant(finished.data);
  if (Number.isNaN(start.ms) || Number.isNaN(end.ms)) return false;
  if (start.ms > end.ms) return false;
  if (start.ms === end.ms && start.subMs > end.subMs) return false;
  return now - end.ms > CHANGE_BOARD_SETTLE_MS;
}

export class ConsoleStore {
  private dashboardCache: Cached<DashboardInput | null> | null = null;
  private manifestCache: Cached<ListedManifest> | null = null;
  private enrolmentCache: Cached<EnrolmentSet> | null = null;
  private hourlyCache: Cached<HourlyBoard> | null = null;
  private readonly changeBoards = new Map<RunId, DashboardInput | null>();
  private changeBoardRead: { at: number; done: Promise<void>; running: boolean } | null = null;
  // The ETag of the board the cache holds, from the read that fetched it.
  private dashboardEtag: string | null = null;
  // The ETag of the change checks' history the cache holds; undefined: not read.
  private hourlyEtag: string | null | undefined = undefined;
  private dashboardChecked = 0;
  private hourlyChecked = 0;

  constructor(
    readonly state: StateStore,
    private readonly loaded: LoadedConfig,
    private readonly clock: () => Date,
    private readonly ttlMs = 60_000,
    private readonly edgeKeys: AlbKeySource | null = null,
  ) {}

  // The cached value when there is one, refreshing behind the reader once it is older than the window; the first read
  // waits.
  private async cached<T>(
    slot: "dashboardCache" | "manifestCache" | "enrolmentCache" | "hourlyCache",
    load: () => Promise<T>,
  ): Promise<T> {
    const held = this[slot] as Cached<T> | null;
    if (held === null) {
      const value = await load();
      (this[slot] as Cached<T> | null) = { value, at: this.clock().getTime(), refreshing: null };
      return value;
    }
    const age = this.clock().getTime() - held.at;
    if (age < this.ttlMs) return held.value;
    // A window of nothing (the test harness) is no cache at all: every read waits on the bucket.
    if (this.ttlMs <= 0) {
      const value = await load();
      (this[slot] as Cached<T> | null) = { value, at: this.clock().getTime(), refreshing: null };
      return value;
    }
    if (held.refreshing === null) {
      held.refreshing = load().then(
        (value) => {
          // Only if nothing dropped or replaced this entry while the refresh ran.
          if (this[slot] === held)
            (this[slot] as Cached<T> | null) = { value, at: this.clock().getTime(), refreshing: null };
        },
        () => {
          held.refreshing = null;
          held.at = this.clock().getTime();
        },
      );
    }
    return held.value;
  }

  // Once a second one HEAD says whether the board changed: unchanged, the held board is served anew; changed or newly
  // written, the page waits for it, so a board that landed shows on the next load.
  async dashboard(): Promise<DashboardInput | null> {
    const held = this.dashboardCache;
    // The health reader and page can ask together. Share the foreground check
    // on this entry only, including a rejection, until its replacement is read.
    if (held?.checking) return held.checking;
    const now = this.clock().getTime();
    if (
      held !== null &&
      this.ttlMs > 0 &&
      now - this.dashboardChecked >= CHECK_HOLD_MS &&
      typeof this.state.headEtag === "function"
    ) {
      this.dashboardChecked = now;
      held.checking = this.checkDashboard(held, now);
      try {
        return await held.checking;
      } finally {
        delete held.checking;
      }
    }
    return this.loadDashboard();
  }

  private async checkDashboard(held: Cached<DashboardInput | null>, now: number) {
    const etag = await this.state
      .headEtag(stateKeys.dashboardCurrent(this.state.scope), "extras")
      .catch(() => undefined);
    if (etag !== undefined && etag === this.dashboardEtag && !held.value?.extras_unread && held.refreshing === null) {
      held.at = now;
      return held.value;
    }
    // A missing ETag is no evidence the cached board is current. Re-read it.
    if (this.dashboardCache === held) this.dashboardCache = null;
    return this.loadDashboard();
  }

  private async loadDashboard() {
    return await this.cached("dashboardCache", async () => {
      this.dashboardChecked = this.clock().getTime();
      const got = await this.state.getDashboardCurrent();
      this.dashboardEtag = got?.etag ?? null;
      return got?.input ?? null;
    });
  }

  // The change checks' history and newest board (the log profile's own prefix). Each check writes its history after its
  // board, so once a second one HEAD of the history says whether a check has ended since.
  async hourly(): Promise<HourlyBoard> {
    const held = this.hourlyCache;
    const now = this.clock().getTime();
    if (held !== null && this.ttlMs > 0 && now - this.hourlyChecked >= CHECK_HOLD_MS) {
      this.hourlyChecked = now;
      const etag = await this.historyEtag();
      // An unchanged history is held anew; with none written, the window alone decides.
      const extrasUnread = held.value.board !== "unreadable" && held.value.board?.extras_unread;
      if (!extrasUnread && typeof etag === "string" && etag === this.hourlyEtag && held.refreshing === null) {
        held.at = now;
        return held.value;
      }
      if (etag !== undefined && (etag !== this.hourlyEtag || extrasUnread) && this.hourlyCache === held)
        this.hourlyCache = null;
    }
    return await this.cached("hourlyCache", async () => {
      this.hourlyChecked = this.clock().getTime();
      this.hourlyEtag = await this.historyEtag();
      const log = this.state.withProfile("log");
      // Read apart: a board that cannot be read still leaves the history, which says a change check ran and when.
      const [history, board] = await Promise.all([
        log.getDashboardHistory(),
        log.getDashboardCurrent().then(
          (b) => b?.input ?? null,
          () => "unreadable" as const,
        ),
      ]);
      return { history, board };
    });
  }

  async earlierChangeBoards(
    after: string,
    { history, board }: HourlyBoard,
  ): Promise<{ boards: DashboardInput[]; incomplete: boolean }> {
    const afterMs = Date.parse(after);
    const currentId = board === "unreadable" ? null : board?.run.run_id;
    const runs = (history?.runs ?? [])
      .filter((r) => r.state !== STOPPED_RUN_STATE && Date.parse(r.started) > afterMs && r.run_id !== currentId)
      .reverse();
    const ids = runs.slice(0, CHANGE_CHECK_HELD).flatMap((r) => {
      const id = RunId.safeParse(r.run_id);
      return id.success ? [id.data] : [];
    });
    if (ids.length === 0) return { boards: [], incomplete: runs.length > 0 };
    const now = this.clock().getTime();
    const held = this.changeBoardRead;
    if (held === null || (!held.running && (now < held.at || now - held.at >= CHECK_HOLD_MS))) {
      // Try unseen runs first, then refresh the least recently attempted that can still change. A missing board
      // consumes its turn too, so a few unreadable runs cannot hide all the older ones.
      const relevant = new Set(ids);
      const wanted = [
        ...ids.filter((id) => !this.changeBoards.has(id)),
        ...[...this.changeBoards.keys()].filter((id) => relevant.has(id) && !settled(this.changeBoards.get(id), now)),
      ].slice(0, CHANGE_CHECK_BOARDS);
      const log = this.state.withProfile("log");
      const read = async () => {
        for (let start = 0; start < wanted.length; start += 4) {
          await Promise.all(
            wanted.slice(start, start + 4).map(async (id) => {
              const loaded = await log.getDashboardRunInput(id).catch(() => null);
              this.changeBoards.delete(id);
              this.changeBoards.set(id, loaded?.run.run_id === id ? loaded : null);
              if (this.changeBoards.size > CHANGE_CHECK_HELD) {
                // A settled board is never read again, so its place says nothing of its use: a run outside this
                // listing goes first.
                const drop = [...this.changeBoards.keys()].find((key) => !relevant.has(key));
                if (drop !== undefined) this.changeBoards.delete(drop);
              }
            }),
          );
        }
      };
      const next = { at: now, done: Promise.resolve(), running: true };
      next.done = read().finally(() => {
        next.running = false;
      });
      this.changeBoardRead = next;
    }
    await this.changeBoardRead?.done;
    const boards = ids.flatMap((id) => this.changeBoards.get(id) ?? []);
    return { boards, incomplete: boards.length < runs.length };
  }

  private async historyEtag(): Promise<string | null | undefined> {
    const log = this.state.withProfile("log");
    if (typeof log.headEtag !== "function") return undefined;
    return await log.headEtag(stateKeys.dashboardHistory(log.scope)).catch(() => undefined);
  }

  async runInput(runId: RunId): Promise<DashboardInput | null> {
    return await this.state.getDashboardRunInput(runId);
  }

  // The newest run that left a manifest: the anchor the scanner's next read will use.
  async latestManifest(onWarning?: (warning: string) => void): Promise<SnapshotManifest | null> {
    const read = await this.cached("manifestCache", async () => {
      const listing = await this.state.listRunsPartial();
      const newest = listing.failure ? undefined : listing.runs.find((r) => r.manifest);
      return {
        manifest: newest === undefined ? null : await this.state.getManifest(newest.run_id),
        ...(listing.failure && { warning: listingFailureWords(listing.failure) }),
      };
    });
    if (read.warning) onWarning?.(read.warning);
    return read.manifest;
  }

  // The credential ledger as the next run will read it.
  async enrolments(): Promise<EnrolmentSet> {
    return await this.cached("enrolmentCache", async () => {
      const context = this.enrolmentContext();
      try {
        const listing = await this.state.listRunsPartial();
        if (listing.failure) throw new Error(listingFailureWords(listing.failure));
        const anchor = await latestEnrolmentAnchor(this.state, listing.runs);
        return await readEnrolments(this.state, { ...context, anchor });
      } catch {
        // A ledger the console cannot read is the same answer the run gives: the passkeys are the ones
        // the roster lists, every page says so, and nothing new can be recorded until it reads again.
        return {
          head: null,
          count: 0,
          hash: null,
          broken: { why: "unreadable", at: null },
          enrolled: [],
          revoked: [],
          refused: [],
          state: new Resolution(context.operators),
        };
      }
    });
  }

  enrolmentContext(): EnrolmentContext {
    const cfg = this.loaded.config;
    const pins = albPinsOf(cfg.console);
    return {
      instanceId: cfg.instance_id,
      operators: this.loaded.operators ?? NO_OPERATORS,
      rpId: cfg.console.signing_hostname ?? undefined,
      now: this.clock(),
      edge: pins,
      edgeKeys: this.edgeKeys,
    };
  }

  // the roster as the ledger leaves it: the same people and the same quorums, with the passkeys each of them
  // actually holds.
  async operators(): Promise<OperatorsFile> {
    return resolveOperators(this.loaded.operators ?? NO_OPERATORS, await this.enrolments());
  }

  // After a successful append: the next page load must show it.
  invalidate(): void {
    this.dashboardCache = null;
    this.dashboardEtag = null;
    this.manifestCache = null;
    this.enrolmentCache = null;
  }
}
