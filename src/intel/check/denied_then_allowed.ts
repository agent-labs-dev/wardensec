import { EVENT_FAMILIES, familyOf } from "../../model/event.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventNameAbsenceVouched, eventsBy, principalOf, rejected, undecidable } from "./common.js";

// `denied_then_allowed`: the principal was refused a call of the family, then a call of that family succeeded. Refused
// means an authorisation error, never a throttle or a validation error.

// CloudTrail's authorisation error codes (closed; compared, never echoed).
export const DENIED_CODES: ReadonlySet<string> = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "UnauthorizedOperation",
  "Client.UnauthorizedOperation",
  "UnauthorizedAccess",
  "AuthorizationError",
  "Forbidden",
  "ForbiddenException",
  "NotAuthorized",
]);

export function checkDeniedThenAllowed(c: ClaimOf<"denied_then_allowed">, store: EvidenceStore): CheckResult {
  const p = principalOf(c.principal, store);
  if (!p.ok) return p.result;
  const calls = eventsBy(p.v, store).filter((e) => familyOf(e.event_source, e.event_name) === c.family);
  const denied = calls.find((e) => e.error_code !== undefined && DENIED_CODES.has(e.error_code));
  const allowed =
    denied === undefined
      ? undefined
      : calls.find((e) => e.error_code === undefined && Date.parse(e.time) > Date.parse(denied.time));
  if (denied !== undefined && allowed !== undefined) {
    return confirmed([
      cite(denied, ["event_name", "error_code", "principal.arn_h", "time"]),
      cite(allowed, ["event_name", "principal.arn_h", "time"]),
    ]);
  }
  const names = EVENT_FAMILIES[c.family];
  const vouched = names.length > 0 && names.every((n) => eventNameAbsenceVouched(n, store));
  return vouched ? rejected("NOT_FOUND") : undecidable("NOT_COVERED");
}
