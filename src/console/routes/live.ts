import { createHash } from "node:crypto";
import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import { errorInfo } from "../../obs/errors.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ordersInForce } from "../../verifier/authority.js";
import { beforeFirstSignature } from "../before-signature.js";
import { namedCases, readCallersOn, readCallersOnAll } from "../decoy-callers.js";
import { defendStateOf } from "../defend-deployment.js";
import { readFold } from "../display-reads.js";
import { sweptWholeBoard } from "../finding-record.js";
import { type LiveSnapshot, type LiveSource, readStoredSnapshot, sentenceText } from "../model/cases.js";
import {
  inertJson,
  isLiveSnapshotStale,
  type LiveJson,
  type LiveLaneJson,
  type LiveVerdictJson,
  notRunningJson,
  projectLive,
  unreadJson,
} from "../model/live.js";
import { buildConsoleFacts, captureRead, type ReadResult, readAbsent, readOk } from "../model/read-model.js";
import type { HourlyRead } from "../model/scan-counts.js";
import type { ConsoleVerdict } from "../model/verdict.js";
import { readNeeds, readOperatingState, unknownState } from "../model/verdict-read.js";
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
    // The summary tells one red state from another, and it holds no age. The line can hold one.
    ...(projected.verdict === undefined
      ? {}
      : { verdict: { ...projected.verdict, as_of: explicitAsOf, lead: null, rest: null } }),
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
  if (held !== "unreadable") await readCallersOn(ctx.deps, held, true);
  const board = held === null || held === "unreadable" ? null : sweptWholeBoard(held);
  const prior =
    after === undefined || typeof store.earlierChangeBoards !== "function"
      ? null
      : await captureRead("store.earlierChangeBoards", ctx.now, () => store.earlierChangeBoards(after, raw.value));
  if (prior?.kind === "ok") await readCallersOnAll(ctx.deps, prior.value.boards);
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
          ? { earlier: prior.value.boards.map(sweptWholeBoard), incomplete: prior.value.incomplete }
          : prior.kind === "failed"
            ? { incomplete: true }
            : {}),
    },
    ctx.now,
  );
}

const verdictJson = (v: ConsoleVerdict, needs: { readonly count: number } | null): LiveVerdictJson => ({
  kind: v.kind,
  label: v.label,
  summary: v.summary,
  as_of: v.asOfIso,
  state: v.state,
  lead: v.line.lead,
  rest: sentenceText(v.line.rest),
  act: v.primaryAction,
  ...(needs === null ? {} : { needs_you: needs.count }),
});

/** An answer without a record. Whoever stops the agent must not also stop the alarm, so the state is read all the same. */
async function withoutRecord(ctx: RequestContext, answer: Extract<LiveJson, { reason: string }>) {
  const [verdict, needs] = await Promise.all([
    readOperatingState(ctx, {}, ordersInForce).then(
      (operating) => operating.verdict,
      (e: unknown) => unknownState(ctx, e),
    ),
    readNeeds(ctx).catch(() => null),
  ]);
  return liveJson(200, inertJson({ ...answer, verdict: verdictJson(verdict, needs) }));
}

const live: Route = {
  method: "GET",
  pattern: /^\/live\.json$/,
  template: "/live.json",
  role: "viewer",
  async handle(ctx) {
    // Nobody has proved to be the owner yet, so this answer is built empty: no case, plan, need or state, which all can
    // name a resource. It has no ETag, or the first poll after the signature could keep it.
    if (await beforeFirstSignature(ctx.deps)) return liveJson(200, inertJson(notRunningJson(ctx.now)));
    const source = ctx.deps.live;
    if (source === undefined) return withoutRecord(ctx, notRunningJson(ctx.now));
    let version: string;
    try {
      version = await source.version();
    } catch (e) {
      ctx.deps.log.warn("console.read.failed", { read: "live_version", error: errorInfo(e) });
      return withoutRecord(ctx, unreadJson(ctx.now));
    }
    if (!VERSION_SAFE.test(version)) return withoutRecord(ctx, unreadJson(ctx.now));
    const previous = lastRead.get(source);
    const sent = ctx.req.headers["if-none-match"];
    let snapshot: LiveSnapshot;
    let drawn: string | undefined;
    if (previous?.version === version && typeof sent === "string") {
      snapshot = previous.snapshot;
      drawn = previous.version;
    } else {
      let read: ReturnType<typeof readStoredSnapshot>;
      let objectVersion: string | null | undefined;
      try {
        const item = source.versionedSnapshot ? await source.versionedSnapshot() : undefined;
        const raw = item === undefined ? await source.snapshot() : (item?.snapshot ?? null);
        objectVersion = item?.version;
        // no snapshot written yet is the not-running answer, never unread and never an empty quiet.
        if (raw === null) return withoutRecord(ctx, notRunningJson(ctx.now));
        read = readStoredSnapshot(raw);
      } catch (e) {
        ctx.deps.log.warn("console.read.failed", { read: "live_snapshot", error: errorInfo(e) });
        return withoutRecord(ctx, unreadJson(ctx.now));
      }
      if (!read.ok) {
        ctx.deps.log.warn("console.read.failed", { read: "live_snapshot_refused" });
        return withoutRecord(ctx, unreadJson(ctx.now));
      }
      snapshot = await namedCases(ctx.deps, read.value);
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
      readOperatingState(ctx, { notWatching: snapshot.now.state === "not_watching" }, ordersInForce).catch(
        (e: unknown) => unknownState(ctx, e),
      ),
      ctx.deps.config.installedScanner ? readFold(ctx) : null,
    ]);
    const rulesOnly = !!ctx.deps.config.installedScanner && !installedInvestigationLanes(fold);
    // The record was read, so its attacks still reach the page. Nothing says that the reader is current.
    if (!("checks" in operating)) {
      const nextIso = nextMs === null ? null : new Date(nextMs).toISOString();
      const unread: LiveLaneJson = { state: "unread", last_cycle_at: null, incomplete: true };
      const status = { lane: unread, verdict: verdictJson(operating, null) };
      return liveJson(
        200,
        inertJson(projectLive(snapshot, ctx.now.getTime(), rulesOnly, nextIso, [], undefined, status)),
      );
    }
    const {
      verdict: computedVerdict,
      coverageReads,
      checks,
      installWindow,
      deployment,
      lane,
      audit,
      laneStalledAlarm,
    } = operating;
    const { board } = checks;
    const boardResult: ReadResult<DashboardInput> = board.failed
      ? { kind: "failed", source: "store.dashboard", readAt: ctx.now.toISOString(), cause: board.cause }
      : board.board === null
        ? readAbsent("store.dashboard", ctx.now)
        : readOk("store.dashboard", sweptWholeBoard(board.board), ctx.now);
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
        completenessReads: coverageReads,
      },
      ctx.now,
    );
    // The menu's number is an extra: the answer about an attack never fails with it.
    const needs = await readNeeds(ctx, {
      board: board.board,
      deployment,
      hourly: hourlyResult.kind === "ok" ? hourlyResult.value : null,
      live: snapshot,
    }).catch(() => null);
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
    const projected = projectLive(snapshot, nowMs, rulesOnly, nextIso, [], facts, {
      lane: laneJson,
      forwarding,
      defend,
      installWindow,
      verdict: verdictJson(computedVerdict, needs),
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
