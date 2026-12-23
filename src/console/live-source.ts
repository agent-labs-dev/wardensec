import { createHash } from "node:crypto";
import { type ChatSnapshotView, createCodeOnlyChatResponder } from "../agent/jobs/chat.js";
import type { TripState } from "../llm/trip.js";
import type { S3VersionId } from "../model/manifest.js";
import type { StateStore } from "../state/s3.js";
import {
  ChatAnswer,
  type ChatResponder,
  LIVE_SNAPSHOT_READ_MAX_BYTES,
  type LiveSnapshot,
  type LiveSource,
} from "./model/cases.js";
import { reachVersion, restoreSnapshot } from "./model/reach-storage.js";

// (wiring audit W24; audit 2 D2, D3): the console's production live source and chat.

/** The snapshot object's bytes and ETag, as the state store reads them, and its ETag alone (a HEAD). */
export interface SnapshotObjects {
  readonly key: string;
  get(
    key: string,
    maxBytes: number,
  ): Promise<{ bytes: Uint8Array; etag: string; versionId?: S3VersionId; reach?: string; pq?: boolean } | null>;
  /** The object's ETag without its body; null when there is no object. */
  head(key: string): Promise<string | null>;
}

const objectVersion = (etag: string): string => createHash("sha256").update(etag).digest("hex");

const PQ_RECHECK_FIRST_MS = 5_000;
const PQ_RECHECK_MAX_MS = 120_000;

/** The production LiveSource over the state bucket's live/snapshot.json. */
export function stateLiveSource(objects: SnapshotObjects): LiveSource {
  type Cached = { etag: string; bytes: number; value: unknown; versionId?: S3VersionId };
  let cached: Cached | null = null;
  // A readiness publication the base promised but this read could not yet show (pending or failed) is
  // rechecked on the clock, never on a count of reads and never only when the base ETag moves: each recheck
  // waits twice as long as the last, bounded at PQ_RECHECK_MAX_MS, and a burst of polls inside the wait
  // serves the cached snapshot without touching the store again.
  let pqRecheck: { etag: string; at: number; delay: number } | null = null;
  const read = async (): Promise<Cached | null> => {
    const etag = await objects.head(objects.key);
    if (etag === null) {
      cached = null;
      pqRecheck = null;
      return null;
    }
    const recheckDue = cached !== null && pqRecheck !== null && pqRecheck.etag === etag && Date.now() >= pqRecheck.at;
    if (cached !== null && etag !== "" && cached.etag === etag && !recheckDue) return cached;
    const got = await objects.get(objects.key, LIVE_SNAPSHOT_READ_MAX_BYTES);
    if (got === null) {
      cached = null;
      pqRecheck = null;
      return null;
    }
    if (
      cached !== null &&
      got.etag !== "" &&
      cached.etag === got.etag &&
      cached.bytes === got.bytes.byteLength &&
      !recheckDue
    )
      return cached;
    // A body that is not JSON throws, and readLive reads that as unread.
    let degraded = false;
    let pqDegraded = false;
    cached = {
      etag: got.etag,
      bytes: got.bytes.byteLength,
      ...(got.versionId === undefined ? {} : { versionId: got.versionId }),
      value: await restoreSnapshot(
        JSON.parse(Buffer.from(got.bytes).toString("utf8")),
        objects.key,
        got.reach,
        async (key) => (await objects.get(key, LIVE_SNAPSHOT_READ_MAX_BYTES))?.bytes ?? null,
        () => {
          degraded = true;
        },
        undefined,
        undefined,
        () => {
          pqDegraded = true;
        },
        undefined,
        false,
        got.pq === true,
      ),
    };
    const result = cached;
    const pqState = (result.value as LiveSnapshot).pq_readiness;
    if (pqState?.report_state !== undefined) {
      // Pending or failed: keep the cached snapshot, and let the clock, not the next poll, reopen the read.
      // An unread report instead degrades through pqDegraded and retries at once, as a transient read
      // failure should; a reach failure in the same read still degrades through `degraded`.
      const delay =
        pqRecheck !== null && pqRecheck.etag === got.etag
          ? Math.min(pqRecheck.delay * 2, PQ_RECHECK_MAX_MS)
          : PQ_RECHECK_FIRST_MS;
      pqRecheck = { etag: got.etag, at: Date.now() + delay, delay };
    } else if (pqRecheck !== null && pqRecheck.etag === got.etag) {
      pqRecheck = null;
    }
    if (degraded || (pqDegraded && pqState?.report_state === undefined)) cached = null;
    return result;
  };
  return {
    async version() {
      const etag = await objects.head(objects.key);
      if (etag === null) cached = null;
      return etag ? objectVersion(etag) : "none";
    },
    async versionedSnapshot() {
      const r = await read();
      return (
        r && {
          snapshot: r.value as LiveSnapshot,
          version: r.etag ? objectVersion(r.etag) : null,
          ...(r.versionId === undefined ? {} : { versionId: r.versionId }),
        }
      );
    },
    async snapshot() {
      const r = await read();
      // Unchecked here on purpose: the one seam is readSnapshot, at every reader.
      return r === null ? null : (r.value as LiveSnapshot);
    },
  };
}

/** The live source is read-only. Defend handles signed actions through its own routes. */
export function liveSourceOf(state: Pick<StateStore, "liveSnapshotKey" | "getBytesWithEtag" | "headEtag">): LiveSource {
  return stateLiveSource({
    key: state.liveSnapshotKey(),
    get: async (key, max) => {
      const got = await state.getBytesWithEtag(key, max, false);
      return got?.reach && got.etag
        ? { ...got, etag: (await reachVersion(key, `${got.etag}:${got.reach}`, (k) => state.headEtag(k))) ?? "" }
        : got;
    },
    head: async (key) => reachVersion(key, await state.headEtag(key, "reach"), (k) => state.headEtag(k)),
  });
}

/**
 * The trip as the snapshot records it: the scanner's ledger-derived trip on the agents view. Clear only when the agents
 * ran and recorded none; a trip the console cannot name by its record (it holds no ledger) is unknown, which stops a
 * model call exactly as tripped does.
 */
export function snapshotTrip(s: LiveSnapshot): TripState {
  const v = s.agents_view;
  return v !== undefined && v.trip === undefined ? { kind: "clear" } : { kind: "unknown" };
}

/** What the responder reads of the snapshot. */
export function chatViewOf(s: LiveSnapshot): ChatSnapshotView {
  return {
    cases: s.cases.map((c) => ({
      case_id: c.case_id,
      status: c.status,
      headline: c.headline,
      findings: c.findings,
      evidence: c.evidence.map((e) => ({ id: e.id, event_id: e.event_id })),
      response: { contain_plan_id: c.response.contain_plan_id, secure_plan_id: c.response.secure_plan_id },
      dark_sources: c.dark?.length ?? 0,
    })),
    plans: s.plans.map((p) => ({ plan_id: p.plan_id, case_id: p.case_id, stage: p.stage })),
  };
}

/** The console's chat: responder code-only over the live snapshot, its answer held to the console's schema. */
export function codeOnlyChat(): ChatResponder {
  return {
    async ask(question, ctx) {
      const responder = createCodeOnlyChatResponder(() => Promise.resolve(snapshotTrip(ctx.snapshot)));
      const out = await responder.ask(question, {
        snapshot: chatViewOf(ctx.snapshot),
        case_id: ctx.case_id,
        keeper: ctx.keeper,
        now: ctx.now,
      });
      return ChatAnswer.parse(out);
    },
  };
}
