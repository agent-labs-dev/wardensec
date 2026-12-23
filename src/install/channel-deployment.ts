import type { FoldState } from "../authority/kernel/fold.js";
import { channelFingerprint, normaliseAddress } from "../authority/kernel/genesis.js";
import type { Channel, ChannelDeployment } from "../authority/kernel/kinds/witness-channels.js";
import { ALERT_SLOTS, NOTICE_SLOTS, slotted } from "./subscription-slots.js";

export interface DeploymentChannelOpening {
  readonly channel_id: string;
  readonly nonce: string;
  readonly address: string;
}

export function currentChannelDecision(state: FoldState) {
  return state.decisions
    .filter(({ kind, status, notice_held }) => kind === "witness.channels" && status === "applied" && !notice_held)
    .sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm))
    .at(-1);
}

export function emailRoutes(channels: readonly Channel[]): readonly Channel[] {
  return channels.filter(({ kind, role }) => kind === "email" && role !== "report");
}

/** A slot in a previous signed plan can recover an unchanged address without storing the address in the ledger. */
export function channelSlotAddress(params: Readonly<Record<string, string>>, slot: string): string | null {
  if (slot === "owner") return normaliseAddress(params.OwnerEmail);
  if (slot === "notice") return normaliseAddress(params.NoticeEmail);
  if (slot === "pager") return params.PagerProtocol === "email" ? normaliseAddress(params.PagerEndpoint) : null;
  const match = /^(a|n)([0-7])$/.exec(slot);
  if (!match) return null;
  const name = match[1] === "a" ? "AlertTopicSubscriptions" : "NoticeTopicSubscriptions";
  return normaliseAddress(params[name]?.split(",")[Number(match[2])]);
}

/** Keep confirmed addresses in their old slots and never duplicate the stack's separate fixed subscriptions. */
export function channelSlots(
  channels: readonly Channel[],
  before: Readonly<Record<string, string>>,
  addresses: ReadonlyMap<string, string>,
  webhookHosts?: string,
): { values: Readonly<Record<string, string>>; placements: ChannelDeployment["placements"] } | null {
  const fixedNotice = [channelSlotAddress(before, "owner"), channelSlotAddress(before, "notice")];
  const fixedAlarm = channelSlotAddress(before, "pager");
  const routes = emailRoutes(channels);
  const alarm = new Set<string>();
  const notice = new Set<string>();
  for (const { channel_id, role } of routes) {
    const value = addresses.get(channel_id);
    if (value === undefined || normaliseAddress(value) !== value) return null;
    if (role === "alarm" ? value === fixedAlarm : fixedNotice.includes(value)) continue;
    (role === "alarm" ? alarm : notice).add(value);
  }
  const a = slotted([...alarm].sort(), before.AlertTopicSubscriptions, ALERT_SLOTS);
  const n = slotted([...notice].sort(), before.NoticeTopicSubscriptions, NOTICE_SLOTS);
  if (a === null || n === null) return null;
  const placements = routes.map(({ channel_id: id, role }) => {
    const value = addresses.get(id) as string;
    const slot =
      role === "alarm"
        ? value === fixedAlarm
          ? "pager"
          : `a${a.split(",").indexOf(value)}`
        : value === fixedNotice[0]
          ? "owner"
          : value === fixedNotice[1]
            ? "notice"
            : `n${n.split(",").indexOf(value)}`;
    return { id, slot };
  });
  return {
    placements,
    values: {
      AlertTopicSubscriptions: a,
      NoticeTopicSubscriptions: n,
      ...(webhookHosts === undefined ? {} : { WebhookHosts: webhookHosts }),
    },
  };
}

export function provedChannelOpenings(channels: readonly Channel[], openings: readonly DeploymentChannelOpening[]) {
  const routes = emailRoutes(channels);
  if (routes.length !== openings.length) return null;
  const addresses = new Map<string, string>();
  for (const { channel_id, nonce, address } of openings) {
    const channel = routes.find((row) => row.channel_id === channel_id);
    if (
      !channel ||
      addresses.has(channel_id) ||
      !/^[a-f0-9]{32}$/.test(nonce) ||
      normaliseAddress(address) !== address ||
      channelFingerprint(channel_id, nonce, address) !== channel.fp
    )
      return null;
    addresses.set(channel_id, address);
  }
  return addresses;
}

export function retainsChannelSlots(
  before: Readonly<Record<string, string>>,
  after: Readonly<Record<string, string>>,
): boolean {
  return ["AlertTopicSubscriptions", "NoticeTopicSubscriptions"].every((name) => {
    const next = (after[name] ?? "").split(",");
    return (before[name] ?? "").split(",").every((address, index) => address === "" || next[index] === address);
  });
}
