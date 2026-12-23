// The `chain.acknowledge` kind: a keeper acknowledges one `CHAIN_FORK`, two run records of one profile that claim the
// same predecessor. It is quiet. It stops the reminders of that one fork; the fork stays recorded and every new fork
// alarms again.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { exactly, isObject, isText, type JsonObject, MAX_REASON_CHARS, ownFields } from "./read.js";

export const RUN_PROFILES = Object.freeze(["full", "log"] as const);
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

export interface ChainFork {
  readonly profile: (typeof RUN_PROFILES)[number];
  /** The two run ids, in the order the record gives them. */
  readonly run_ids: readonly [string, string];
}

export interface ChainAcknowledge {
  readonly fork: ChainFork;
  readonly reason: string;
}

/** A `chain.acknowledge` body's own fields, `{fork: {profile, run_ids}, reason}`, or null. */
export function readChainAcknowledge(body: JsonObject): ChainAcknowledge | null {
  if (!ownFields(body, ["fork", "reason"]) || !isText(body.reason, MAX_REASON_CHARS)) return null;
  const f = body.fork;
  if (!isObject(f) || !exactly(f, ["profile", "run_ids"])) return null;
  const { profile, run_ids } = f;
  if (typeof profile !== "string" || !(RUN_PROFILES as readonly string[]).includes(profile)) return null;
  if (!Array.isArray(run_ids) || run_ids.length !== 2) return null;
  const [a, b] = run_ids;
  if (typeof a !== "string" || typeof b !== "string" || !ULID.test(a) || !ULID.test(b) || a === b) return null;
  return Object.freeze({
    fork: Object.freeze({ profile: profile as ChainFork["profile"], run_ids: Object.freeze([a, b] as const) }),
    reason: body.reason,
  });
}
