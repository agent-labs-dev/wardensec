// The run record's Defend integrity numbers (the telemetry's `integrity.defend`), from what the scanner reads of the
// undo ledger and the verifier's echo: never from the console's view, never from a model.

import { parseUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ReceiptReason } from "../model/receipt.js";
import type { LedgerState } from "../verifier/ledger.js";

type Obj = { readonly [key: string]: Json };

/** The age a missing tick reads as: far past any silence threshold, and a whole number every reader accepts. */
export const SILENT_TICK_AGE_S = 2_147_483_647;
const DAY_MS = 24 * 3_600_000;

/** Why one of Defend's reads ended unread: the closed words the read's log line and the run record name it by. */
export const DEFEND_READ_REASONS = [
  ...ReceiptReason.options,
  "no_session",
  "tampered",
  "ledger_broken",
  "AccessDenied",
  "AccessDeniedException",
  "NoSuchKey",
  "NoSuchBucket",
  "AbortError",
  "TimeoutError",
  "ThrottlingException",
  "Throttling",
] as const;
export type DefendReadReason = (typeof DEFEND_READ_REASONS)[number] | "other";

/** The first read the integrity numbers need that was not made: the undo ledger before the verifier's ticks. */
export interface DefendUnread {
  readonly read: "ledger" | "tick";
  readonly reason: DefendReadReason;
}

export interface DefendIntegrity {
  readonly seq: number;
  readonly live: number;
  readonly applied_24h: number;
  readonly reverted_24h: number;
  readonly refused_24h: number;
  readonly paused: boolean;
  readonly tick_age_s: number;
}

export interface DefendIntegrityInput {
  /** The ledger folded from its entries (src/verifier/ledger.ts `fold`). */
  readonly state: LedgerState;
  /** The same entries, strictly read, oldest first. */
  readonly entries: readonly Obj[];
  /** When the verifier last wrote a healthy tick, epoch ms, or null for none. */
  readonly last_healthy_tick_ms: number | null;
  /** Epoch ms. */
  readonly now: number;
}

function modeOf(e: Obj): Json | undefined {
  const call = e.call;
  if (typeof call !== "object" || call === null || Array.isArray(call)) return undefined;
  const session = (call as Obj).session;
  return typeof session === "object" && session !== null && !Array.isArray(session) ? (session as Obj).mode : undefined;
}

function actsWith(entries: readonly Obj[], kind: string, now: number): number {
  const acts = new Set<string>();
  for (const e of entries) {
    if (e.kind !== kind || e.drill === true || typeof e.act_hash !== "string") continue;
    // An inverse's call is `applied` too, in `revert` mode: only a forward call counts as applied.
    if (kind === "applied" && modeOf(e) !== "act") continue;
    const at = parseUtcSeconds(String(e.at));
    if (at !== null && at > now - DAY_MS && at <= now) acts.add(e.act_hash);
  }
  return acts.size;
}

export function defendIntegrity(i: DefendIntegrityInput): DefendIntegrity {
  const tick = i.last_healthy_tick_ms;
  return Object.freeze({
    seq: i.state.tip === null ? 0 : i.state.tip.seq + 1,
    live: i.state.active.size,
    applied_24h: actsWith(i.entries, "applied", i.now),
    reverted_24h: actsWith(i.entries, "reverted", i.now),
    refused_24h: actsWith(i.entries, "refused", i.now),
    paused: i.state.paused !== null,
    tick_age_s: tick === null ? SILENT_TICK_AGE_S : Math.max(0, Math.floor((i.now - tick) / 1000)),
  });
}
