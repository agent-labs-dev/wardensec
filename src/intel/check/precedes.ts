import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, rejected } from "./common.js";

// `precedes`: a.time < b.time <= a.time + within_minutes (at most a day, by the schema).
export function checkPrecedes(c: ClaimOf<"precedes">, store: EvidenceStore): CheckResult {
  const a = eventOf(c.a, store);
  if (!a.ok) return a.result;
  const b = eventOf(c.b, store);
  if (!b.ok) return b.result;
  const ta = Date.parse(a.v.time);
  const tb = Date.parse(b.v.time);
  if (!(ta < tb && tb <= ta + c.within_minutes * 60_000)) return rejected("MISMATCH");
  return confirmed([cite(a.v, ["time"]), cite(b.v, ["time"])]);
}
