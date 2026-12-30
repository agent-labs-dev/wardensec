import { installedInvestigationLanes } from "../authority/scanner-ai.js";
import { errorInfo } from "../obs/errors.js";
import { namedCases } from "./decoy-callers.js";
import { displayReadOwner } from "./display-reads.js";
import { type LiveSnapshot, readStoredSnapshot } from "./model/cases.js";
import { RECORD_WORDS } from "./model/live-state.js";
import type { HourlyRead } from "./model/scan-counts.js";
import { isRulesActivity } from "./scanner-ai.js";
import type { RequestContext } from "./types.js";

// The one way every page, fragment, route and the chat reads the live source. Three answers, never two: `none` when no
// source is wired (production today: "the agent is not running"), `unread` when a source is wired but threw or answered
// a snapshot the strict seam refuses, and `ok`.

/** What a page read from the live source. `none`: no source is wired. `unread`: it is wired and failed. */
export type LiveRead = { kind: "none" } | { kind: "unread" } | { kind: "ok"; snap: LiveSnapshot };

const caseLists = new WeakMap<NonNullable<RequestContext["deps"]["live"]>, { at: string; ids: string[] }>();
export function lastCaseList(deps: RequestContext["deps"]) {
  return deps.live === undefined ? undefined : caseLists.get(displayReadOwner(deps.live));
}

export const UNREAD_WORDS = RECORD_WORDS.unread;

/** Reads the live snapshot through the seam, as /live.json does: a refused snapshot is never drawn. */
export async function readLive(ctx: {
  readForCase?: () => Promise<LiveRead>;
  deps: Pick<RequestContext["deps"], "live" | "log"> &
    Partial<Pick<RequestContext["deps"], "store" | "config" | "authority">>;
}): Promise<LiveRead> {
  if (ctx.readForCase !== undefined) return ctx.readForCase();
  const source = ctx.deps.live;
  if (source === undefined) return { kind: "none" };
  try {
    const raw = await source.snapshot();
    // a wired source with no snapshot yet (no run has written one) is `none`, said in words that never claim there are
    // no cases; anything else goes through the strict seam.
    if (raw === null) {
      caseLists.delete(displayReadOwner(source));
      return { kind: "none" };
    }
    const read = readStoredSnapshot(raw);
    if (read.ok) {
      const snap = await namedCases(ctx.deps, read.value);
      caseLists.set(displayReadOwner(source), { at: read.value.at, ids: read.value.cases.map((c) => c.case_id) });
      if (ctx.deps.config?.installedScanner) {
        const fold = await Promise.resolve()
          .then(() => ctx.deps.authority?.fold())
          .catch(() => null);
        if (!installedInvestigationLanes(fold)) return { kind: "ok", snap: installedView(snap) };
      }
      return { kind: "ok", snap };
    }
    ctx.deps.log.warn("console.read.failed", { read: "live_snapshot_refused" });
  } catch (e) {
    ctx.deps.log.warn("console.read.failed", { read: "live_snapshot", error: errorInfo(e) });
  }
  caseLists.delete(displayReadOwner(source));
  return { kind: "unread" };
}

/** The snapshot of an `ok` read, else null: for code that has already said what `none` and `unread` mean. */
export const snapOf = (r: LiveRead): LiveSnapshot | null => (r.kind === "ok" ? r.snap : null);

function installedView(snap: LiveSnapshot): LiveSnapshot {
  const { agents_view: _agents, triage: _triage, ...rest } = snap;
  const { lanes: _lanes, ...agent } = snap.agent;
  return {
    ...rest,
    agent,
    activity: snap.activity.filter(isRulesActivity),
    footprint: { ...snap.footprint, lines: snap.footprint.lines.filter((line) => line.place !== "bedrock") },
    features: snap.features.filter((f) => !f.feature_id.startsWith("bedrock-")),
    harden: (snap.harden ?? []).filter((r) => r.kind === "posture.fix" && r.fix !== null),
  };
}

// The recording keeps the change-check summaries, but no older per-finding boards.
export function displayedHistory(read: HourlyRead | null | undefined, live: LiveRead | null): HourlyRead | null {
  return read?.incomplete && !read.earlierFailure && live?.kind === "ok" && live.snap.label
    ? { ...read, summariesOnly: true }
    : (read ?? null);
}
