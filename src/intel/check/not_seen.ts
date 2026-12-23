import { EVENT_FAMILIES } from "../../model/event.js";
import type { CheckResult, CodeClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, principalOf, rejected, undecidable } from "./common.js";

// `not_seen`, code only: zero events of a family by the actor in one account, over the run's read window up to the
// horizon.

const EVENTS_COLLECTOR = "cloudtrail-events";

export function checkNotSeen(c: CodeClaimOf<"not_seen">, store: EvidenceStore): CheckResult {
  const actor = principalOf(c.actor, store);
  if (!actor.ok) return actor.result;
  const names = EVENT_FAMILIES[c.family];
  for (const t of store.byFamily.get(c.family) ?? []) {
    const e = store.events.get(t);
    if (e !== undefined && e.account === c.scope && e.principal.arn_h === actor.v) {
      return rejected("MISMATCH", [cite(e, ["event_name", "principal.arn_h"])]);
    }
  }
  if (names.length === 0) return undecidable("NOT_COVERED");
  const regions = store.coverage.regions_by_account[c.scope] ?? [];
  if (regions.length === 0) return undecidable("NOT_COVERED");
  const reads = store.coverage.receipts.filter((r) => r.collector === EVENTS_COLLECTOR && r.account === c.scope);
  const families = store.coverage.event_families ?? [];
  const drained = regions.every((region) => {
    const here = reads.filter((r) => r.region === region);
    const clean =
      here.length > 0 &&
      here.every(
        (r) => r.status === "OK" && r.next_token_exhausted && (r.declared === undefined || r.declared.length === 0),
      );
    const cell = families.find((f) => f.account === c.scope && f.region === region);
    const fam = cell?.families.find((f) => f.family === c.family);
    return (
      clean &&
      fam !== undefined &&
      fam.status === "OK" &&
      names.every((n) => fam.names.some((o) => o.name === n && o.exhausted))
    );
  });
  if (!drained) return undecidable("NOT_COVERED");
  const own = (store.byPrincipal.get(actor.v) ?? []).map((t) => store.events.get(t)).find((e) => e !== undefined);
  if (own === undefined) return undecidable("FIELD_ABSENT");
  return confirmed([cite(own, ["principal.arn_h"])]);
}
