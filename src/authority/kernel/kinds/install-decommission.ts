// The `install.decommission` kind.
//
// Keepers sign the uninstall of the release they run. It is root, at `min(2, K)` keepers, waiting the
// `install.decommission` lock row: at once with two keepers, 1 hour with one (a solo lock, noticed on every channel).
// A signed decommission turns a removal into an expected event; an uninstall that does not wait still works and pages
// as tampering.
//
// It is in force from the later of `not_before` and the moment it took effect, until the earlier of `expires` and
// `install.decommission_effect_max_s` (72 hours) after that start: an off switch that always runs out (insider I7).
// "In force" is judged on the strict side of the clock: it starts once the early clock passes the start and ends once
// the late clock reaches the end, so clock doubt never makes a removal look expected.
//
// Every input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import type { Now } from "../clock.js";
import { instantOf, isSha256, type JsonObject, ownFields } from "./read.js";

import { type RemovalStack, readRemovalStacks, removalStackDigest } from "./removal-stacks.js";

export const DECOMMISSION_REASONS = Object.freeze(["replace", "retire", "compromised"] as const);
export type DecommissionReason = (typeof DECOMMISSION_REASONS)[number];

export interface InstallDecommission {
  readonly release_sha256: string;
  readonly stack_targets?: readonly RemovalStack[];
  readonly stack_digest?: string;
  readonly reason: DecommissionReason;
  readonly not_before_ms: number;
  readonly expires_ms: number;
}

/** An `install.decommission` body's own fields, or null. `expires` must be after `not_before`. */
export function readInstallDecommission(body: JsonObject): InstallDecommission | null {
  if (!ownFields(body, ["release_sha256", "reason", "not_before", "expires"], ["stack_targets", "stack_digest"]))
    return null;
  const { release_sha256, reason } = body;
  if (!isSha256(release_sha256)) return null;
  if (typeof reason !== "string" || !(DECOMMISSION_REASONS as readonly string[]).includes(reason)) return null;
  const not_before_ms = instantOf(body.not_before);
  const expires_ms = instantOf(body.expires);
  if (not_before_ms === null || expires_ms === null || expires_ms <= not_before_ms) return null;
  const base = { release_sha256, reason: reason as DecommissionReason, not_before_ms, expires_ms };
  const { stack_targets, stack_digest } = body;
  if (stack_targets === undefined && stack_digest === undefined) return Object.freeze(base);
  const stacks = readRemovalStacks(stack_targets);
  if (!stacks || !isSha256(stack_digest) || removalStackDigest(stacks) !== stack_digest) return null;
  return Object.freeze({ ...base, stack_targets: stacks, stack_digest });
}

/** The window a decommission that took effect at `effective_at` is in force: [from_ms, until_ms). */
export function decommissionWindow(
  d: InstallDecommission,
  effective_at: number,
  effect_max_s: number,
): { readonly from_ms: number; readonly until_ms: number } {
  const from_ms = Math.max(d.not_before_ms, effective_at);
  return Object.freeze({ from_ms, until_ms: Math.min(d.expires_ms, from_ms + effect_max_s * 1000) });
}

export type DecommissionStatus = "waiting" | "scheduled" | "in_force" | "ended";

/**
 * Where a decommission stands at `now`: `waiting` until it takes effect, `scheduled` until the early clock reaches
 * its start, `in_force` until the late clock reaches its end, then `ended`. An empty window (it took effect after
 * `expires`) is `ended` at once.
 */
export function decommissionStatus(
  window: { readonly from_ms: number; readonly until_ms: number } | null,
  now: Now,
): DecommissionStatus {
  if (window === null) return "waiting";
  if (now.late >= window.until_ms || window.until_ms <= window.from_ms) return "ended";
  if (now.early < window.from_ms) return "scheduled";
  return "in_force";
}
