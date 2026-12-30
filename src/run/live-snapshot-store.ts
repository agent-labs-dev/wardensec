import { LANE_EVENT_SKEW_MS } from "../collectors/aws/trail-stream.js";
import { type LiveSnapshot, readStoredSnapshot } from "../console/model/cases.js";
import { readReachForMerge, storedSnapshot } from "../console/model/reach-storage.js";
import type { IsoDateTime } from "../model/primitives.js";
import type { ObsLog } from "../obs/log.js";
import { canonicalJson } from "../state/chain.js";
import { jsonWriteVersion } from "../state/conditional-json.js";
import { isStateError } from "../state/errors.js";
import { DetailReadError, detailDeadline } from "../state/optional-details.js";
import type { StateStore } from "../state/s3.js";
import { readStoredMerge, storedCondition } from "../state/stored-merge.js";
import { scanReadPass } from "./scan-read.js";

/** The bytes the snapshot is written as: canonical JSON, so the same snapshot is always the same object. */
export function snapshotBytes(s: LiveSnapshot): Uint8Array {
  return new TextEncoder().encode(canonicalJson(s as never));
}

/** The full scope's live snapshot, which the console reads. */
export type FullSnapshotStore = Pick<StateStore, "liveSnapshotKey" | "getBytesWithEtag" | "putBytesConditional"> &
  Partial<Pick<StateStore, "prefix" | "putBytesOnce">>;

export const FULL_SNAPSHOT_MAX_BYTES = 16 * 1024 * 1024;

export async function heldSnapshot(
  state: Partial<Pick<StateStore, "getBytesWithEtag" | "liveSnapshotKey">>,
  deadline = detailDeadline(),
): Promise<{
  etag: string | null;
  snapshot?: LiveSnapshot;
  reference?: string;
  pq?: boolean;
  unreadable?: boolean;
}> {
  const readBytes = state.getBytesWithEtag?.bind(state);
  const key = state.liveSnapshotKey?.();
  if (!readBytes || !key) return { etag: null };
  const held = await readStoredMerge(
    () => scanReadPass("cases_and_render_state", () => readBytes(key, FULL_SNAPSHOT_MAX_BYTES)),
    (object) => {
      const read = readStoredSnapshot(JSON.parse(Buffer.from(object.bytes).toString("utf8")));
      if (!read.ok) throw new DetailReadError("invalid fields");
      return { snapshot: read.value, reference: object.reach, pq: object.pq };
    },
    deadline,
  );
  return { ...held.value, etag: held.etag, unreadable: held.reason !== undefined };
}

/** The later of two event times, so no write moves the clock back; one past the writer's clock would never age. */
export function laterEventAt(a: IsoDateTime | null, b: IsoDateTime | null, nowMs: number): IsoDateTime | null {
  const ceiling = Number.isFinite(nowMs) ? nowMs + LANE_EVENT_SKEW_MS : Number.POSITIVE_INFINITY;
  const ok = (x: IsoDateTime | null) => (x !== null && Date.parse(x) <= ceiling ? x : null);
  const [x, y] = [ok(a), ok(b)];
  if (x === null) return y;
  if (y === null) return x;
  return Date.parse(y) > Date.parse(x) ? y : x;
}

/** The tick's write of the header's clock: moved to `at` when later; a conflict is left to the next tick. */
export async function advanceLastEvent(
  full: FullSnapshotStore,
  log: Pick<ObsLog, "info">,
  at: IsoDateTime,
  nowMs: number,
): Promise<boolean> {
  const got = await heldSnapshot(full);
  if (!got.snapshot) return false;
  const was = got.snapshot.now.last_event_at;
  const next = laterEventAt(was, at, nowMs);
  if (next === null || next === was) return false;
  const moved = readStoredSnapshot({ ...got.snapshot, now: { ...got.snapshot.now, last_event_at: next } });
  if (!moved.ok) return false;
  try {
    const prior = await readReachForMerge(
      moved.value,
      full.liveSnapshotKey(),
      got.reference,
      async (key) =>
        (await scanReadPass("cases_and_render_state", () => full.getBytesWithEtag(key, FULL_SNAPSHOT_MAX_BYTES)))
          ?.bytes ?? null,
      detailDeadline(),
      { pqExpected: got.pq === true },
    );
    const stored = storedSnapshot(
      prior.snapshot,
      full,
      got.reference ? { snapshot: moved.value, reference: prior.reference, touched: new Set() } : undefined,
    );
    await full.putBytesConditional(
      full.liveSnapshotKey(),
      jsonWriteVersion(snapshotBytes(stored.snapshot)),
      "application/json",
      storedCondition(got.etag),
      undefined,
      // The held base's marker survives a clock-only rewrite even when this read could not restore the
      // report itself: the sibling still rests under the same run.
      {
        ...(stored.reference ? { reach: stored.reference } : {}),
        ...(stored.pqExpected || got.pq ? { pq: "1" } : {}),
      },
    );
    log.info("live.snapshot.merged", { written: true, reason: "clock" });
    return true;
  } catch (e) {
    if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
    log.info("live.snapshot.merged", { written: false, reason: "superseded" });
    return false;
  }
}
