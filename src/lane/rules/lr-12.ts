// LR-12 (medium): a write by a principal on its first ever call from this network (feeds V-017a's
// PRINCIPAL_NEW_NETWORK).

import { netPrefix, networkBehind } from "../../normalise/ipclass.js";
import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { ACCOUNT, hit, type LaneHit, type LaneRuleContext, principalOf, succeeded, timeOf } from "./lr-shared.js";

export function networkOf(ip: string | null): string | null {
  return ip === null ? null : netPrefix(ip);
}

// The same name the scan's history keeps: an address behind an endpoint is a network of its own unless the record names a
// watched account as the endpoint's owner.
function networkOfCall(e: TrailEvent, ctx: LaneRuleContext): string | null {
  const net = networkOf(e.sourceIPAddress);
  if (net === null || e.vpcEndpointId === null) return net;
  const owner = e.record.shaped(ACCOUNT, "detail", "vpcEndpointAccountId");
  return owner !== null && ctx.estateAccounts.has(owner) ? net : networkBehind(e.vpcEndpointId, net);
}

interface Asked {
  readonly principal: string;
  readonly network: string;
  readonly seen: NonNullable<LaneRuleContext["networkBaseline"]>;
}

function askedOf(e: TrailEvent, ctx: LaneRuleContext): Asked | null {
  if (
    !succeeded(e) ||
    e.readOnly !== false ||
    e.userIdentity.type === "AWSService" ||
    ctx.networkBaseline === undefined
  ) {
    return null;
  }
  const principal = principalOf(e);
  const network = networkOfCall(e, ctx);
  return principal === null || network === null ? null : { principal, network, seen: ctx.networkBaseline };
}

/**
 * Whether the history knows this caller's address only by its bare network, as it was kept before an endpoint was part
 * of the name. Old news for an endpoint of the estate's own; for any other, the sign of a copied address.
 */
export function knownUnnamed(e: TrailEvent, ctx: LaneRuleContext): boolean {
  const asked = askedOf(e, ctx);
  const bare = networkOf(e.sourceIPAddress);
  if (asked === null || bare === null || bare === asked.network) return false;
  return asked.seen(asked.principal, asked.network, e) === "new" && asked.seen(asked.principal, bare, e) === "seen";
}

export function lr12(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  const asked = askedOf(e, ctx);
  if (asked === null || asked.seen(asked.principal, asked.network, e) !== "new") return [];
  if (ctx.ownEndpoint === true && knownUnnamed(e, ctx)) return [];
  return w.mark(`net:${asked.principal}:${asked.network}`, timeOf(e, ctx))
    ? [hit("LR-12", "medium", e, "first_network_write")]
    : [];
}
