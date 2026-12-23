import { postRevocationKeys } from "../../correlate/lineage.js";
import type { EventRecord } from "../../model/event.js";
import { KeyedHash } from "../../model/primitives.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventsBy, principalOf, undecidable } from "./common.js";

// `revoked_then_used`: the existing `post_revocation` lineage key holds (correlate/lineage.ts postRevocationKeys): a
// key the principal used was revoked by a successful DeleteAccessKey or UpdateAccessKey(Inactive) in the store, and the
// principal then made a successful call with it, with no UpdateAccessKey(Active) of that key between (V-004's
// post-revocation clause).

const IAM = "iam.amazonaws.com";

function keyOf(e: EventRecord): KeyedHash | undefined {
  const k = e.request.accessKeyId;
  return typeof k === "string" && KeyedHash.safeParse(k).success ? k : undefined;
}

function revokes(e: EventRecord): boolean {
  if (e.event_source !== IAM || e.error_code !== undefined) return false;
  return e.event_name === "DeleteAccessKey" || (e.event_name === "UpdateAccessKey" && e.request.status === "Inactive");
}

function reactivates(e: EventRecord): boolean {
  return (
    e.event_source === IAM &&
    e.error_code === undefined &&
    e.event_name === "UpdateAccessKey" &&
    e.request.status === "Active"
  );
}

export function checkRevokedThenUsed(c: ClaimOf<"revoked_then_used">, store: EvidenceStore): CheckResult {
  const p = principalOf(c.principal, store);
  if (!p.ok) return p.result;
  const own = eventsBy(p.v, store);
  const keys = new Set(own.map((e) => e.principal.access_key_h).filter((k) => k !== undefined));
  const iam = [...store.events.values()].filter((e) => e.event_source === IAM);
  const revocations = iam.filter((e) => revokes(e) && keys.has(keyOf(e) ?? ""));
  if (revocations.length === 0) return undecidable("OUTSIDE_WINDOW");
  for (const rev of revocations) {
    const key = keyOf(rev) as KeyedHash;
    const at = Date.parse(rev.time);
    const back = iam.filter((e) => reactivates(e) && keyOf(e) === key).map((e) => Date.parse(e.time));
    const use = own.find((e) => {
      const t = Date.parse(e.time);
      return (
        e.principal.access_key_h === key &&
        t > at &&
        !back.some((b) => b > at && b <= t) &&
        postRevocationKeys(e, [{ h: key, revoked_at: rev.time }]).length > 0
      );
    });
    if (use !== undefined) {
      return confirmed([
        cite(rev, ["event_name", "request.accessKeyId", "time"]),
        cite(use, ["principal.access_key_h", "principal.arn_h", "time"]),
      ]);
    }
  }
  return undecidable("NOT_COVERED");
}
