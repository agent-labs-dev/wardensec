import { createHash } from "node:crypto";
import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import { errorInfo } from "../../obs/errors.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ordersInForce } from "../../verifier/authority.js";
import { defendStateOf } from "../defend-deployment.js";
import { readFold } from "../display-reads.js";
import { type LiveSnapshot, type LiveSource, readSnapshot } from "../model/cases.js";
import {
  inertJson,
  isLiveSnapshotStale,
  type LiveLaneJson,
  notRunningJson,
  projectLive,
  unreadJson,
} from "../model/live.js";
import { buildConsoleFacts, captureRead, type ReadResult, readAbsent, readOk } from "../model/read-model.js";
import type { HourlyRead } from "../model/scan-counts.js";
import { readOperatingState } from "../model/verdict-read.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { nextFullScanAt } from "./read.js";

// GET /live.json ("Live"): what the command center's pages poll every few seconds. No live source is an honest answer
// of its own, `live: false, reason: "none"` with the words every page uses, never an empty quiet.

function liveJson(status: number, body: string, etag?: string): ConsoleResponse {
  return {
    status,
    body,
    contentType: "application/json",
    ...(etag === undefined ? {} : { etag }),
  };
}

const VERSION_SAFE = /^[A-Za-z0-9._-]{1,64}$/;

// Only a successfully decoded snapshot can satisfy a conditional request. Freshness and console facts also change its projection.
const lastRead = new WeakMap<
  LiveSource,
  { version: string; at: string; lastEventAt: string | null; snapshot: LiveSnapshot }
>();

function projectedValidatorTag(
  projected: ReturnType<typeof projectLive>,
  explicitAsOf: string | null,
  defendReadAt: string | null,
): string {
  if (!("defend" in projected)) {
    return `.f${createHash("sha256").update(JSON.stringify(projected)).digest("hex").slice(0, 12)}`;
  }
  // Hash the entire projected response minus volatile request-time fields so advancing clocks still return 304
  // while ANY change to ANY projected fact (counts, coverage, lag, lane, forwarding, defend, install_window, verdict) invalidates ETag.
  const stable = {
    ...projected,
    snapshot_age_s: null,
    last_event_age_s: null,
    defend: { ...projected.defend, read_at: defendReadAt },
    install_window: { ...projected.install_window, read_at: null },
    ...(projected.verdict === undefined ? {} : { verdict: { ...projected.verdict, as_of: explicitAsOf } }),
    ...(projected.hourly_failure === undefined || projected.hourly_failure === null
      ? {}
      : { hourly_failure: { ...projected.hourly_failure, read_at: null } }),
  };
  return `.f${createHash("sha256").update(JSON.stringify(stable)).digest("hex").slice(0, 12)}`;
}

function validator(
  version: string,
  role: string,
  at: string,
  lastEventAt: string | null,
  now: Date,
  installed = false,
  factsTag = "",
): string {
  return `"${installed ? "p2" : "p1"}.${version}.${isLiveSnapshotStale(at, lastEventAt, now.getTime()) ? "stale" : "fresh"}.${role}${factsTag}"`;
}

async function liveHourlyResult(ctx: RequestContext, after?: string): Promise<ReadResult<HourlyRead>> {
  const store = ctx.deps.store;
  if (typeof store.hourly !== "function") return readAbsent("store.hourly", ctx.now);
  const raw = await captureRead("store.hourly", ctx.now, () => store.hourly());
  if (raw.kind === "absent") return raw;
  if (raw.kind === "failed") {
    return { kind: "failed", cause: raw.cause, source: raw.source, readAt: raw.readAt };
  }
  const newest = raw.value.history?.runs.at(-1);
  if (newest === undefined) return readAbsent("store.hourly", ctx.now);
  const held = raw.value.board;
  const board = held === null || held === "unreadable" ? null : sweepDashboardInput(held);
  const prior =
    after === undefined || typeof store.earlierChangeBoards !== "function"
      ? null
      : await captureRead("store.earlierChangeBoards", ctx.now, () => store.earlierChangeBoards(after, raw.value));
  return readOk(
    "store.hourly",
    {
      started: newest.started,
      state: newest.state,
      board,
      ...(held === "unreadable" ? { unread: true as const } : {}),
      ...(prior === null
        ? {}
        : prior.kind === "ok"
          ? { earlier: prior.value.boards.map(sweepDashboardInput), incomplete: prior.value.incomplete }
          : prior.kind === "failed"
            ? { incomplete: true }
            : {}),
    },
    ctx.now,
  );
}

const live: Route = {
  method: "GET",
  pattern: /^\/live\.json$/,
  template: "/live.json",
  role: "viewer",
  async handle(ctx) {
    const source = ctx.deps.live;
    if (source === undefined) return liveJson(200, inertJson(notRunningJson(ctx.now)));
    let version: string;
    try {
      version = await source.version();
    } catch (e) {
      ctx.deps.log.warn("console.read.failed", { read: "live_version", error: errorInfo(e) });
      return liveJson(200, inertJson(unreadJson(ctx.now)));
    }
    if (!VERSION_SAFE.test(version)) return liveJson(200, inertJson(unreadJson(ctx.now)));
    const previous = lastRead.get(source);
    const sent = ctx.req.headers["if-none-match"];
    let snapshot: LiveSnapshot;
    let drawn: string | undefined;
    if (previous?.version === version && typeof sent === "string") {
      snapshot = previous.snapshot;
      drawn = previous.version;
    } else {
      let read: ReturnType<typeof readSnapshot>;
      let objectVersion: string | null | undefined;
      try {
        const item = source.versionedSnapshot ? await source.versionedSnapshot() : undefined;
        const raw = item === undefined ? await source.snapshot() : (item?.snapshot ?? null);
        objectVersion = item?.version;
        // no snapshot written yet is the not-running answer, never unread and never an empty quiet.
        if (raw === null) return liveJson(200, inertJson(notRunningJson(ctx.now)));
        read = readSnapshot(raw);
      } catch (e) {
        ctx.deps.log.warn("console.read.failed", { read: "live_snapshot", error: errorInfo(e) });
        return liveJson(200, inertJson(unreadJson(ctx.now)));
      }
      if (!read.ok) {
        ctx.deps.log.warn("console.read.failed", { read: "live_snapshot_refused" });
        return liveJson(200, inertJson(unreadJson(ctx.now)));
      }
      snapshot = read.value;
      // The ETag names the snapshot that was actually drawn, which may be newer than the version read above.
      drawn = objectVersion === undefined ? snapshot.version : (objectVersion ?? undefined);
      if (drawn && VERSION_SAFE.test(drawn)) {
        lastRead.set(source, {
          version: drawn,
          at: snapshot.at,
          lastEventAt: snapshot.now.last_event_at,
          snapshot,
        });
      }
    }
    const [nextMs, operating, fold] = await Promise.all([
      nextFullScanAt(ctx).catch(() => null),
      readOperatingState(ctx, { notWatching: snapshot.now.state === "not_watching" }, ordersInForce),
      ctx.deps.config.installedScanner ? readFold(ctx) : null,
    ]);
    const { verdict: computedVerdict, checks, installWindow, deployment, lane, audit, laneStalledAlarm } = operating;
    const { board } = checks;
    const boardResult: ReadResult<DashboardInput> = board.failed
      ? { kind: "failed", source: "store.dashboard", readAt: ctx.now.toISOString(), cause: board.cause }
      : board.board === null
        ? readAbsent("store.dashboard", ctx.now)
        : readOk("store.dashboard", sweepDashboardInput(board.board), ctx.now);
    const laneHealth = operating.laneResult ?? readAbsent("laneHealth", ctx.now);
    const hourlyResult = await liveHourlyResult(
      ctx,
      boardResult.kind === "ok" ? boardResult.value.run.finished : undefined,
    );
    const facts = buildConsoleFacts(
      {
        board: boardResult,
        hourly: hourlyResult,
        live: readOk("live.snapshot", snapshot, ctx.now),
        laneHealth,
        laneStalled: laneStalledAlarm,
      },
      ctx.now,
    );
    const { state: laneState, lastCycleAt, incomplete: laneIncomplete } = lane;
    const forwarding = {
      receiving_regions: audit.regionalSummary.receiving.length,
      total_regions: audit.regionalSummary.total,
    };
    const defend =
      deployment === null
        ? { state: "unknown" as const, read_at: null }
        : { state: defendStateOf(deployment), read_at: deployment.readAt ?? new Date(deployment.at).toISOString() };
    const nowMs = ctx.now.getTime();
    const boardOk = boardResult.kind === "ok" ? boardResult.value : null;
    const defendReadAt = deployment?.observedReadAt === true ? defend.read_at : null;
    const explicitAsOf = lastCycleAt ?? boardOk?.run?.finished ?? defendReadAt ?? null;
    const nextIso = nextMs === null ? null : new Date(nextMs).toISOString();
    const laneJson: LiveLaneJson = { state: laneState, last_cycle_at: lastCycleAt, incomplete: laneIncomplete };
    const rulesOnly = !!ctx.deps.config.installedScanner && !installedInvestigationLanes(fold);
    const projected = projectLive(snapshot, nowMs, rulesOnly, nextIso, [], facts, {
      lane: laneJson,
      forwarding,
      defend,
      installWindow,
      verdict: {
        kind: computedVerdict.kind,
        label: computedVerdict.label,
        summary:
          computedVerdict.gaps.find((g) => g.key === "alarm" || g.key === "store_read")?.impact ??
          computedVerdict.summary,
        as_of: computedVerdict.asOfIso,
      },
    });
    const etag =
      drawn && VERSION_SAFE.test(drawn)
        ? validator(
            drawn,
            ctx.role,
            snapshot.at,
            snapshot.now.last_event_at,
            ctx.now,
            rulesOnly,
            projectedValidatorTag(projected, explicitAsOf, defendReadAt),
          )
        : undefined;
    if (etag !== undefined && typeof sent === "string" && sent.split(",").some((t) => t.trim() === etag)) {
      return { status: 304, body: "", etag };
    }
    return liveJson(200, inertJson(projected), etag);
  },
};

export const LIVE_ROUTES: Route[] = [live];
