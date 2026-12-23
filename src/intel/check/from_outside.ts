import { type EventRecord, SIGNED_NETWORK, signedNetwork } from "../../model/event.js";
import { stackStartsFor } from "../../normalise/ipclass.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, rejected, undecidable } from "./common.js";

// `from_outside`: the call's origin class is not the organisation's egress or AWS's own services.

// A signed network list decides. Without one, only hard evidence does: AWS acting for the account is inside, and a
// Tor exit or a known-bad address is outside whatever the account's own networks are (DAY2-04: absent lists carry
// zero evidence, hard indicators remain actionable).
const HARD_OUTSIDE: ReadonlySet<string> = new Set(["tor_exit", "known_bad"]);
const comparison = (e: EventRecord) =>
  signedNetwork(e) ??
  (e.src.ip_class === "aws_service" ? "inside" : HARD_OUTSIDE.has(e.src.ip_class) ? "outside" : undefined);

export function checkFromOutside(c: ClaimOf<"from_outside">, store: EvidenceStore): CheckResult {
  const r = eventOf(c.tid, store);
  if (!r.ok) return r.result;
  const e = r.v;
  if (e.invoked_by === undefined) {
    const evidence = comparison(e);
    if (evidence === undefined) return undecidable("FIELD_ABSENT");
    const cites = [cite(e, [signedNetwork(e) === undefined ? "src.ip_class" : `request.${SIGNED_NETWORK}`])];
    return evidence === "inside" ? rejected("MISMATCH", cites) : confirmed(cites);
  }
  const origin = e.src.origin_tid === undefined ? undefined : store.events.get(e.src.origin_tid);
  const evidence = origin === undefined ? undefined : comparison(origin);
  if (evidence === undefined || origin === undefined) return undecidable("FIELD_ABSENT");
  const starts = stackStartsFor(e, store.events.values());
  if (!starts.some((s) => s.tid === origin.tid) || starts.some((s) => comparison(s) !== evidence))
    return undecidable("ORIGIN_AMBIGUOUS");
  const cites = [
    cite(e, ["src.origin_tid"]),
    cite(origin, [signedNetwork(origin) === undefined ? "src.ip_class" : `request.${SIGNED_NETWORK}`]),
  ];
  return evidence === "inside" ? rejected("MISMATCH", cites) : confirmed(cites);
}
