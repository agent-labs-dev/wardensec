import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, rejected, undecidable } from "./common.js";

// `session_of`: the use event ran on the session the assume event issued.

const ROLE_MINTS: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML"]);
const SELF_MINTS: ReadonlySet<string> = new Set(["GetSessionToken", "GetFederationToken"]);

export function checkSessionOf(c: ClaimOf<"session_of">, store: EvidenceStore): CheckResult {
  const a = eventOf(c.assume, store);
  if (!a.ok) return a.result;
  const u = eventOf(c.use, store);
  if (!u.ok) return u.result;
  const assume = a.v;
  const use = u.v;
  const name = assume.event_name;
  if (!(ROLE_MINTS.has(name) || SELF_MINTS.has(name)) || assume.error_code !== undefined || assume.tid === use.tid) {
    return rejected("MISMATCH");
  }
  const issued = assume.response_ref?.access_key_h;
  const key = use.principal.access_key_h;
  const issuer = use.principal.session_issuer_h;
  if (issued === undefined || key === undefined) return undecidable("FIELD_ABSENT");
  if (key !== issued) return rejected("MISMATCH");
  if (issuer === undefined) return undecidable("FIELD_ABSENT");
  const issuers = new Set(assume.resources.map((r) => r.arn_h));
  if (SELF_MINTS.has(name)) issuers.add(assume.principal.arn_h);
  if (issuers.size === 0) return undecidable("FIELD_ABSENT");
  if (!issuers.has(issuer)) return rejected("MISMATCH");
  if (Date.parse(use.time) < Date.parse(assume.time)) return rejected("MISMATCH");
  if (Object.hasOwn(assume.request, "sourceIdentity")) return undecidable("FIELD_ABSENT");
  if (use.principal.source_identity_h !== assume.principal.source_identity_h) return rejected("MISMATCH");
  return confirmed([
    cite(assume, ["event_name", "response_ref.access_key_h", "time"]),
    cite(use, ["principal.access_key_h", "principal.session_issuer_h", "time"]),
  ]);
}
