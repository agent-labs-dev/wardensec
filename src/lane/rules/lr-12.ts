// LR-12 (medium): a write by a principal on its first ever call from this network (feeds V-017a's
// PRINCIPAL_NEW_NETWORK).

import { netPrefix } from "../../normalise/ipclass.js";
import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { hit, type LaneHit, type LaneRuleContext, principalOf, succeeded, timeOf } from "./lr-shared.js";

export function networkOf(ip: string | null): string | null {
  return ip === null ? null : netPrefix(ip);
}

export function lr12(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  if (
    !succeeded(e) ||
    e.readOnly !== false ||
    e.userIdentity.type === "AWSService" ||
    ctx.networkBaseline === undefined
  ) {
    return [];
  }
  const p = principalOf(e);
  const net = networkOf(e.sourceIPAddress);
  if (p === null || net === null) return [];
  if (ctx.networkBaseline(p, net, e) !== "new") return [];
  return w.mark(`net:${p}:${net}`, timeOf(e, ctx)) ? [hit("LR-12", "medium", e, "first_network_write")] : [];
}
