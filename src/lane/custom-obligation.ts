// Freeze the original customer output before attempting it. Rule changes govern new events only.
import { z } from "zod";
import {
  CUSTOM_HITS_MAX_BYTES,
  customHitEventKey,
  type LaneCustomHits,
  LaneCustomHitsRecord,
} from "../model/lane-custom-hits.js";
import type { TrailEvent } from "./event.js";
import type { LaneStore } from "./run.js";

export const CustomObligationRecord = z.strictObject({
  v: z.literal(1),
  key: z.string(),
  record: LaneCustomHitsRecord,
});
// The output reader allows 4 MiB; leave room for the envelope, never accept an unbounded journal.
export const CUSTOM_OBLIGATION_MAX_BYTES = CUSTOM_HITS_MAX_BYTES + 1024;
type Output = { key: string; record: LaneCustomHits };

export async function customObligation(
  store: LaneStore,
  event: TrailEvent,
  receiveCount: string | undefined,
  proposed: Output,
  acceptedOnFirstDelivery?: true,
): Promise<Output> {
  const path = `lane/obligations/${event.account}/${event.eventId}.json`;
  const read = (bytes: Uint8Array): Output => {
    if (bytes.byteLength > CUSTOM_OBLIGATION_MAX_BYTES) throw new Error("oversize customer obligation");
    const value = CustomObligationRecord.parse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    const { record, key } = value;
    if (
      Buffer.byteLength(JSON.stringify(record)) > CUSTOM_HITS_MAX_BYTES ||
      record.hits.some((h) => h.account !== event.account || h.event_id !== event.eventId)
    )
      throw new Error("invalid customer obligation");
    // Bind the destination to the stored event second and signed rule identities, never an arbitrary key.
    const stamp = key.match(/^lane\/custom\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/(\d{8}T\d{6}Z)-/);
    if (!stamp || key !== customHitEventKey(`${stamp[1]}-00000000`, event.account, event.eventId, record))
      throw new Error("invalid customer obligation destination");
    return { key, record };
  };
  const prior = await store.get(path, CUSTOM_OBLIGATION_MAX_BYTES);
  if (prior !== null) return read(prior);
  // Older inflight records never froze an answer. Its absence cannot prove there was no original hit.
  // Keep them pending through the existing retry cutoff and durable terminal rejects write.
  if (receiveCount !== "1" && acceptedOnFirstDelivery !== true) throw new Error("original customer obligation unknown");
  const bytes = Buffer.from(JSON.stringify({ v: 1, key: proposed.key, record: { v: 1, ...proposed.record } }));
  const checked = read(bytes);
  const put = await store.putIfAbsent(path, bytes);
  if (put.ok) return checked;
  if (put.reason !== "exists") throw new Error("customer obligation not persisted");
  const winner = await store.get(path, CUSTOM_OBLIGATION_MAX_BYTES);
  if (winner === null) throw new Error("customer obligation not readable");
  return read(winner);
}
