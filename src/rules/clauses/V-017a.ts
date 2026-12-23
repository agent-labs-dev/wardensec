// V-017a's order clauses (`REWITNESS`, rows `V-017a::Instance-role credentials used away from their instance` and
// `V-017a::Calls answered from a Tor exit or a known-bad address`).

import type { IpClass } from "../../model/event.js";
import { V017A_HOSTILE_TITLE, V017A_OFF_HOST_TITLE, V017A_RULE_ID } from "./titles.js";
import type { Inventory, TrailView } from "./trail-view.js";

export { V017A_HOSTILE_TITLE, V017A_OFF_HOST_TITLE, V017A_RULE_ID };

/** The classes the rule reads as outside the estate and AWS: an instance role's session there has left its host. */
export const OUTSIDE_CLASSES: ReadonlySet<IpClass> = new Set(["unknown", "tor_exit", "known_bad"]);
/** The classes the hostile-caller check reads. */
export const HOSTILE_CLASSES: ReadonlySet<IpClass> = new Set(["tor_exit", "known_bad"]);

export type Bar =
  /** The call came through a VPC endpoint. */
  | "vpc_endpoint"
  /** A service made the call on the session's behalf. */
  | "invoked_by"
  /** The source is a private IPv4 address. */
  | "private_source"
  /** The source is an IPv6 address. */
  | "ipv6_source"
  /** The source is not an address at all. */
  | "no_address"
  /** An inventory lookup the class needs failed or was throttled. */
  | "inventory_unavailable"
  /** The caller is not a role session issued by a role. */
  | "not_a_role_session"
  /** A known-bad hit is never re-proved: third-party lists drift. */
  | "known_bad_not_reproved"
  /** The baked Tor exit list is older than 30 days: orders on this row only rehearse. */
  | "tor_list_stale";

export interface ClauseVerdict {
  /** The rule's defining clause holds on this event. */
  readonly holds: boolean;
  /** Why a holding event may still never fire autonomously; empty when it may. Sorted, no repeats. */
  readonly bars: readonly Bar[];
}

function verdict(holds: boolean, bars: Bar[]): ClauseVerdict {
  return { holds, bars: holds ? [...new Set(bars)].sort() : [] };
}

function addressBars(view: TrailView): Bar[] {
  const out: Bar[] = [];
  if (view.vpc_endpoint) out.push("vpc_endpoint");
  if (view.invoked_by !== null) out.push("invoked_by");
  if (view.source.address === "ipv4_private") out.push("private_source");
  if (view.source.address === "ipv6") out.push("ipv6_source");
  if (view.source.address === "none") out.push("no_address");
  return out;
}

/**
 * An instance role's session (ec2RoleDelivery), made by no service on its behalf, from an address outside the estate's
 * egress and AWS's ranges.
 */
export function offHostClause(view: TrailView, inv: Inventory): ClauseVerdict {
  const cls = inv.ipClass(view);
  // Unclassifiable is not "inside": the session may have left its host, so it holds and is held for a keeper.
  if (cls === "unavailable") {
    return verdict(view.caller.ec2_role_delivery && view.invoked_by === null, ["inventory_unavailable"]);
  }
  const holds = view.caller.ec2_role_delivery && view.invoked_by === null && OUTSIDE_CLASSES.has(cls);
  const bars = addressBars(view);
  if (view.caller.type !== "AssumedRole" || view.caller.issuer_type !== "Role") bars.push("not_a_role_session");
  if (cls === "known_bad") bars.push("known_bad_not_reproved");
  return verdict(holds, bars);
}

/**
 * A call the account answered (no error code; a console sign-in only when it succeeded), made by no service on the
 * caller's behalf, from a Tor exit or a known-bad address.
 */
export function hostileClause(view: TrailView, inv: Inventory): ClauseVerdict {
  const cls = inv.ipClass(view);
  // A Tor exit is re-proved only once the estate's own egress is ruled out (the classifier's precedence).
  if (cls === "unavailable") return verdict(false, []);
  const answered =
    view.error_code === null &&
    view.invoked_by === null &&
    !(view.event_name === "ConsoleLogin" && view.console_login !== "Success");
  const holds = answered && HOSTILE_CLASSES.has(cls);
  const bars = addressBars(view);
  if (cls === "known_bad") bars.push("known_bad_not_reproved");
  if (!inv.tor_list_fresh) bars.push("tor_list_stale");
  return verdict(holds, bars);
}
