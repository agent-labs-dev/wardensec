import { foreignNetwork, type IpClass } from "../../model/event.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, rejected } from "./common.js";

// `same_source`: two events from the same address with the same client type, and neither address is shared egress or a
// cloud's (an office NAT, a service call, a cloud host say nothing). Behind someone else's VPC endpoint the address is
// one its owner picked, so the two must share that network too.

const SHARED: ReadonlySet<IpClass> = new Set<IpClass>(["org_egress", "aws_service", "aws_cloud"]);

export function checkSameSource(c: ClaimOf<"same_source">, store: EvidenceStore): CheckResult {
  const a = eventOf(c.a, store);
  if (!a.ok) return a.result;
  const b = eventOf(c.b, store);
  if (!b.ok) return b.result;
  if (a.v.src.ip_h !== b.v.src.ip_h || a.v.ua_class !== b.v.ua_class) return rejected("MISMATCH");
  const behind = foreignNetwork(a.v);
  if (behind !== foreignNetwork(b.v)) return rejected("MISMATCH");
  if (SHARED.has(a.v.src.ip_class) || SHARED.has(b.v.src.ip_class)) return rejected("SOURCE_SHARED");
  const fields = ["src.ip_h", "src.ip_class", "ua_class", ...(behind === undefined ? [] : ["src.net_h"])];
  return confirmed([cite(a.v, fields), cite(b.v, fields)]);
}
