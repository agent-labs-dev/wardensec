import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, rejected, undecidable } from "./common.js";

// `same_actor`: two events by one actor, proven only by the AWS-issued key: via `credential`, the same long-term access
// key (neither event is a session); via `session`, the same session key under the same issuer.

export function checkSameActor(c: ClaimOf<"same_actor">, store: EvidenceStore): CheckResult {
  const a = eventOf(c.a, store);
  if (!a.ok) return a.result;
  const b = eventOf(c.b, store);
  if (!b.ok) return b.result;
  const pa = a.v.principal;
  const pb = b.v.principal;
  if (pa.access_key_h === undefined || pb.access_key_h === undefined) return undecidable("FIELD_ABSENT");
  const sessions = [pa.session_issuer_h !== undefined, pb.session_issuer_h !== undefined];
  const fields = ["principal.access_key_h"];
  if (c.via === "credential") {
    if (sessions.some(Boolean) || pa.access_key_h !== pb.access_key_h) return rejected("MISMATCH");
  } else {
    if (!sessions.every(Boolean)) return rejected("MISMATCH");
    if (pa.access_key_h !== pb.access_key_h || pa.session_issuer_h !== pb.session_issuer_h) return rejected("MISMATCH");
    fields.push("principal.session_issuer_h");
  }
  return confirmed([cite(a.v, fields), cite(b.v, fields)]);
}
