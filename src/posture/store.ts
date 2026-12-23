import { DaemonSetHealth } from "../model/daemonset-health.js";
// Where the assurance panel's facts live: one small object in the state bucket, written by the persist step after the
// fold (src/posture/facts.ts builds it) and read by every surface that shows the panel: the console, the CLI and the
// daily letter. It is never evidence.

import { z } from "zod";
import type { StateScope } from "../model/manifest.js";
import { stateKeys } from "../model/manifest.js";
import { type PostureFacts, parsePosture } from "./assurance.js";
import type { LivePosture } from "./facts.js";

/** A panel older than this was not written by a recent run: the runs have stopped, and the Health page says so. */
export const POSTURE_MAX_AGE_MS = 3 * 86_400_000;
/** The object is a few kilobytes. */
export const POSTURE_MAX_BYTES = 64 * 1024;
const FUTURE_SKEW_MS = 10 * 60_000;

export const PostureRecord = z.strictObject({
  v: z.literal(1),
  run_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  at: z.iso.datetime(),
  facts: z.unknown(),
});

/** The object the persist step writes: the facts, the run that read them and when. */
export function encodePosture(o: {
  readonly run_id: string;
  readonly at_ms: number;
  readonly facts: PostureFacts;
}): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify({ v: 1, run_id: o.run_id, at: new Date(o.at_ms).toISOString(), facts: o.facts }),
  );
}

/** The facts an object holds, or null for anything that is not exactly one, a future one, or a stale one. */
export function decodePosture(bytes: Uint8Array, nowMs: number): PostureFacts | null {
  try {
    const r = PostureRecord.safeParse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    if (!r.success) return null;
    const at = Date.parse(r.data.at);
    if (!Number.isFinite(at) || at > nowMs + FUTURE_SKEW_MS || nowMs - at > POSTURE_MAX_AGE_MS) return null;
    return parsePosture(r.data.facts);
  } catch {
    return null;
  }
}

/**
 * The reader the console (`deps.assurance`) and the CLI take: the stored facts, or null when there is no object, it is
 * not exactly the shape or it is stale.
 */
export function storedPosture(
  store: { getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null> },
  scope: StateScope,
  nowMs: () => number,
): () => Promise<PostureFacts | null> {
  return async () => {
    const bytes = await store.getBytes(stateKeys.posture(scope), POSTURE_MAX_BYTES);
    return bytes === null ? null : decodePosture(bytes, nowMs());
  };
}

// ---- the live rows ----

/** What a full run read of the account stays usable this long: the daily full run and one that slipped. */
export const POSTURE_LIVE_MAX_AGE_MS = 36 * 3_600_000;
const POSTURE_LIVE_MAX_BYTES = 8 * 1024;

const Count = z.number().int().min(0).max(1_000_000);
const LivePostureSchema = z.strictObject({
  guard: z.strictObject({ live: z.enum(["none", "organisation"]), member_account: z.boolean() }).nullable(),
  containment: z.enum(["reassertion", "organisation"]).nullable(),
  defend_code: z.strictObject({ identities: Count, at_signed: Count }).nullable(),
  defend_baseline_absent: z.literal(true).optional(),
  records_locked: z.boolean().nullable(),
  audit_log: z.strictObject({ signed: z.enum(["on", "off"]), live: z.enum(["on", "off"]) }).nullable(),
  flow_logs: z.enum(["on", "off"]).optional(),
  node_dedicated: z.boolean().nullable(),
  daemon_sets: DaemonSetHealth.optional(),
  witness_checks_ok: z.boolean().nullable(),
});

export const LiveRecord = z.strictObject({
  v: z.literal(1),
  run_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  at: z.iso.datetime(),
  live: LivePostureSchema,
});

/** The object a full run writes under posture/live.json. */
export function encodeLivePosture(o: {
  readonly run_id: string;
  readonly at_ms: number;
  readonly live: LivePosture;
}): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify({ v: 1, run_id: o.run_id, at: new Date(o.at_ms).toISOString(), live: o.live }),
  );
}

/** The live rows an object holds, or null for anything that is not exactly one, a future one, or a stale one. */
export function decodeLivePosture(bytes: Uint8Array, nowMs: number): LivePosture | null {
  try {
    const r = LiveRecord.safeParse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    if (!r.success) return null;
    const at = Date.parse(r.data.at);
    if (!Number.isFinite(at) || at > nowMs + FUTURE_SKEW_MS || nowMs - at > POSTURE_LIVE_MAX_AGE_MS) return null;
    return r.data.live;
  } catch {
    return null;
  }
}

/** The stored live rows, or null when absent, malformed, stale, or unreadable (a failed read is "not read" too). */
export async function storedLivePosture(
  store: { getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null> },
  scope: StateScope,
  nowMs: number,
): Promise<LivePosture | null> {
  try {
    const bytes = await store.getBytes(stateKeys.postureLive(scope), POSTURE_LIVE_MAX_BYTES);
    return bytes === null ? null : decodeLivePosture(bytes, nowMs);
  } catch {
    return null;
  }
}
