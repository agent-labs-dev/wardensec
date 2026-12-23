import { ALERT_SLOTS, NOTICE_SLOTS, slotted } from "../../install/subscription-slots.js";
import type { Deriver, EffectiveParam } from "../effective.js";

// The hub's topic subscriptions. From the effective `witness.channels` e-mail entries: each
// `alarm` address subscribes to the alarm topic (wardensec-pager), each `notice` address to the notice topic; `report`
// channels are the push step's, never a topic's. Only the hub's topics: the gate knows no Witness stack.
//
// An address is used only when it was proved against its channel's fingerprint (effective.ts); one e-mail channel the
// gate could not prove and the deriver derives nothing, because a list missing a channel would remove that channel's
// subscription, which is a quieting nobody signed. Addresses the topics carry by another parameter are left out:
// OwnerEmail (the launcher's, changed only by install.params, never derived), NoticeEmail and an e-mail pager. Two
// subscription resources on one endpoint share one subscription, so deleting the derived one would delete theirs. For
// the same reason an address never moves between slots once the live hub holds it (`slotted`).

/** How many subscriptions each topic has room for in wardensec-hub.yaml. */
export { slotted };

export const SUBSCRIPTIONS: Deriver = {
  // Not a policy row: witness.channels is its own kind (genesis or a witness.channels record).
  rows: ["witness.channels"],
  derive(_rows, ctx) {
    if (ctx.preserve_slots && ctx.hub_live !== null) {
      const live = ctx.hub_live;
      return ["AlertTopicSubscriptions", "NoticeTopicSubscriptions"].map((name) => ({
        stack: "hub" as const,
        name,
        value: live[name] ?? "",
        rows: [],
      }));
    }
    const invalid = ctx.unproved_channels.find((c) => c.opened);
    if (invalid !== undefined) {
      return {
        refusal: "GATE_PARAM_NOT_READ",
        detail: `The recipient change was not made because the opening for ${invalid.id} did not prove its address. Sign again.`,
      } as const;
    }
    const missing = ctx.unproved_channels[0];
    if (missing !== undefined) {
      return {
        refusal: "GATE_EXECUTE_PENDING",
        detail: `Waiting for the signed opening for channel ${missing.id}.`,
      } as const;
    }
    const pick = (role: "alarm" | "notice", fixed: readonly string[]) => {
      const out = new Set<string>();
      for (const c of ctx.channels) {
        const a = c.kind === "email" && c.role === role ? ctx.channel_addresses.get(c.channel_id) : undefined;
        if (a !== undefined && !fixed.includes(a)) out.add(a);
      }
      return [...out].sort();
    };
    if (ctx.hub_live === null) {
      return { refusal: "GATE_PARAM_NOT_READ", detail: "not read: the hub's live subscription slots" } as const;
    }
    // Unread, a derived slot could duplicate the gate's Pager subscription, and its later removal would delete it.
    if (ctx.fixed_addresses === null) {
      return {
        refusal: "GATE_PARAM_NOT_READ",
        detail: "The Pager address configured during setup could not be read.",
      } as const;
    }
    const live = ctx.hub_live;
    const alert = slotted(pick("alarm", ctx.fixed_addresses.alert), live.AlertTopicSubscriptions, ALERT_SLOTS);
    const notice = slotted(pick("notice", ctx.fixed_addresses.notice), live.NoticeTopicSubscriptions, NOTICE_SLOTS);
    if (alert === null || notice === null) {
      return {
        refusal: "GATE_TEMPLATE_SHAPE",
        detail: `the hub has room for ${ALERT_SLOTS} alarm and ${NOTICE_SLOTS} notice addresses`,
      } as const;
    }
    const out: EffectiveParam[] = [
      { stack: "hub", name: "AlertTopicSubscriptions", value: alert, rows: [] },
      { stack: "hub", name: "NoticeTopicSubscriptions", value: notice, rows: [] },
    ];
    return out;
  },
};
