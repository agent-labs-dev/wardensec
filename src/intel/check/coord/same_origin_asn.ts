import type { EventRecord } from "../../../model/index.js";
import type { CheckResult, ClaimOf } from "../../claims.js";
import type { EvidenceStore } from "../../store.js";
import { cite, confirmed, undecidable } from "../common.js";
import { pairCalls } from "./same_tooling.js";

// `same_origin_asn(a, b)`: two distinct actors called from addresses of one AS that is not AWS's, not the
// estate's own egress, and not a listed shared provider, where unrelated tenants share addresses. A coordination claim:
// only ever `linked`, never a swarm alone.

// Networks whose addresses many unrelated tenants share (large public clouds, content-delivery and hosting networks):
// one AS there says nothing about who.
export const SHARED_PROVIDER_ASNS: ReadonlySet<number> = new Set([
  16509, 14618, 15169, 396982, 8075, 13335, 20940, 54113, 31898, 45102, 14061, 24940, 16276, 63949, 20473,
]);

/** Whether a call's AS can speak for an origin: an AS number outside AWS, the egress baseline and the shared list. */
export function attributableAsn(e: EventRecord): number | undefined {
  const asn = e.src.asn;
  if (asn === undefined || SHARED_PROVIDER_ASNS.has(asn)) return undefined;
  const c = e.src.ip_class;
  return c === "org_egress" || c === "aws_service" || c === "aws_cloud" ? undefined : asn;
}

export function checkSameOriginAsn(c: ClaimOf<"same_origin_asn">, store: EvidenceStore): CheckResult {
  const pair = pairCalls(c.a, c.b, store);
  if (!pair.ok) return pair.result;
  const [ca, cb] = pair.v;
  const byAsn = new Map<number, EventRecord>();
  for (const e of ca) {
    const n = attributableAsn(e);
    if (n !== undefined && !byAsn.has(n)) byAsn.set(n, e);
  }
  for (const e of cb) {
    const n = attributableAsn(e);
    const hit = n === undefined ? undefined : byAsn.get(n);
    if (hit !== undefined)
      return confirmed([cite(hit, ["src.asn", "src.ip_class"]), cite(e, ["src.asn", "src.ip_class"])]);
  }
  const any = [...ca, ...cb].some((e) => e.src.asn !== undefined);
  return undecidable(any ? "NOT_COVERED" : "FIELD_ABSENT");
}
