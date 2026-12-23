import type { EventRecord } from "../../../model/index.js";
import type { CheckResult, ClaimOf } from "../../claims.js";
import { fingerprintKey, fingerprintOf, toolingOf } from "../../fingerprint.js";
import type { EvidenceStore } from "../../store.js";
import { cite, confirmed, type Resolved, rejected, undecidable } from "../common.js";
import { identityOf } from "./lockstep.js";
import { callsOf } from "./pace.js";

// `same_tooling(a, b)`: two distinct actors share a complete fingerprint from AWS-recorded fields
// (src/intel/fingerprint.ts) and an equal call-sequence signature. The user-agent class is a weak extra and never
// decides.

const FIELDS = [
  "conn.tls",
  "conn.cipher",
  "conn.host",
  "conn.vpce",
  "conn.key",
  "conn.console",
  "principal.type",
  "principal.mfa",
];

/** Two distinct actors' calls, or why they cannot be compared. Shared by the pairwise coordination claims. */
export function pairCalls(a: string, b: string, store: EvidenceStore): Resolved<[EventRecord[], EventRecord[]]> {
  const ia = identityOf(a, store);
  const ib = identityOf(b, store);
  const ca = callsOf(a, store);
  const cb = callsOf(b, store);
  if (ia === undefined || ib === undefined) return { ok: false, result: undecidable("REF_UNRESOLVED") };
  if (!ca.ok) return ca;
  if (!cb.ok) return cb;
  if (ia === ib) return { ok: false, result: rejected("MISMATCH") };
  return { ok: true, v: [ca.v, cb.v] };
}

export function checkSameTooling(c: ClaimOf<"same_tooling">, store: EvidenceStore): CheckResult {
  const pair = pairCalls(c.a, c.b, store);
  if (!pair.ok) return pair.result;
  const [ca, cb] = pair.v;
  const ta = toolingOf(ca);
  const tb = toolingOf(cb);
  const shared = ta.fingerprints.find((k) => tb.fingerprints.includes(k));
  if (shared === undefined) {
    if (ta.complete && tb.complete)
      return rejected("MISMATCH", [cite(ca[0] as EventRecord, FIELDS), cite(cb[0] as EventRecord, FIELDS)]);
    return undecidable(ta.fingerprints.length === 0 || tb.fingerprints.length === 0 ? "FIELD_ABSENT" : "NOT_COVERED");
  }
  const same = ta.signature.length > 0 && ta.signature.join("|") === tb.signature.join("|");
  if (!same) return undecidable("NOT_COVERED");
  const with_ = (calls: readonly EventRecord[]): EventRecord =>
    calls.find((e) => {
      const f = fingerprintOf(e);
      return f !== undefined && fingerprintKey(f) === shared;
    }) as EventRecord;
  return confirmed([cite(with_(ca), FIELDS), cite(with_(cb), FIELDS)]);
}
