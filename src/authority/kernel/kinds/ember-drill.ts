// The `ember.drill` kind: a keeper announces a drill on some Embers, bound to one principal (its ARN's sha256) and to a
// window of at most 30 minutes. Only touches by that principal inside the window are labelled `drill`; any other touch
// in the window is `during_drill` and stays an alarm. It is quiet. At most one drill per Ember per 7 days, so drills
// cannot become a standing cover.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { hashList, instantOf, isSha256, type JsonObject, ownFields } from "./read.js";

export const MAX_DRILL_WINDOW_MS = 30 * 60_000;
export const DRILL_INTERVAL_MS = 7 * 86_400_000;
/** A drill may be announced at most this far ahead of its window. */
export const MAX_DRILL_LEAD_MS = 7 * 86_400_000;
export const MAX_EMBERS_PER_RECORD = 64;
export const DRILL_REFUSALS = Object.freeze(["drill_rate"] as const);

export interface EmberDrill {
  readonly h: readonly string[];
  readonly principal_arn_sha256: string;
  readonly not_before: string;
  readonly not_after: string;
  readonly not_before_ms: number;
  readonly not_after_ms: number;
}

/** An `ember.drill` body's own fields, or null. `createdMs` is the header's `created`. */
export function readEmberDrill(body: JsonObject, createdMs: number): EmberDrill | null {
  if (!ownFields(body, ["h", "principal_arn_sha256", "not_before", "not_after"])) return null;
  const h = hashList(body.h, 1, MAX_EMBERS_PER_RECORD);
  const { principal_arn_sha256, not_before, not_after } = body;
  const nb = instantOf(not_before);
  const na = instantOf(not_after);
  if (h === null || !isSha256(principal_arn_sha256) || nb === null || na === null) return null;
  if (na <= nb || na - nb > MAX_DRILL_WINDOW_MS) return null;
  if (nb < createdMs || nb - createdMs > MAX_DRILL_LEAD_MS) return null;
  return Object.freeze({
    h,
    principal_arn_sha256,
    not_before: not_before as string,
    not_after: not_after as string,
    not_before_ms: nb,
    not_after_ms: na,
  });
}

/** At most one drill per Ember per 7 days: no earlier drill that still stands names one of these Embers within 7 days. */
export function drillRateOk(prior: readonly EmberDrill[], next: EmberDrill): boolean {
  return !prior.some(
    (p) => Math.abs(p.not_before_ms - next.not_before_ms) < DRILL_INTERVAL_MS && p.h.some((x) => next.h.includes(x)),
  );
}
