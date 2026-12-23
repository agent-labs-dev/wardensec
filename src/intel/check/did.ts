import type { EventRecord } from "../../model/event.js";
import type { KeyedHash } from "../../model/primitives.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import {
  cite,
  confirmed,
  eventNameAbsenceVouched,
  hourInWindow,
  hourOf,
  principalOf,
  rejected,
  resourceOf,
  undecidable,
} from "./common.js";

// `did` and `attempted`: an event by that principal, with that name, in that hour (and on that target, for did), that
// succeeded (did) or failed (attempted).

export function findCall(
  c: { actor: string; action: string; at: string; target?: string | undefined },
  failed: boolean,
  store: EvidenceStore,
): CheckResult {
  const actor = principalOf(c.actor, store);
  if (!actor.ok) return actor.result;
  let target: KeyedHash | undefined;
  if (c.target !== undefined) {
    const r = resourceOf(c.target, store);
    if (!r.ok) return r.result;
    target = r.v;
  }
  const hit = (store.byPrincipal.get(actor.v) ?? [])
    .map((t) => store.events.get(t))
    .find(
      (e): e is EventRecord =>
        e !== undefined &&
        e.event_name === c.action &&
        (e.error_code !== undefined) === failed &&
        hourOf(e.time) === c.at &&
        (target === undefined || e.resources.some((r) => r.arn_h === target)),
    );
  if (hit !== undefined) {
    const fields = ["event_name", "principal.arn_h", "time"];
    if (failed) fields.push("error_code");
    if (target !== undefined) fields.push("resources");
    return confirmed([cite(hit, fields)]);
  }
  if (!hourInWindow(c.at, store)) return undecidable("OUTSIDE_WINDOW");
  return eventNameAbsenceVouched(c.action, store) ? rejected("NOT_FOUND") : undecidable("NOT_COVERED");
}

export function checkDid(c: ClaimOf<"did">, store: EvidenceStore): CheckResult {
  return findCall(c, false, store);
}
