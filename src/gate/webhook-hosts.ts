import type { FoldState } from "../authority/kernel/fold.js";
import type { Channel } from "../authority/kernel/kinds/witness-channels.js";
import { isEgressHostName } from "../egress/config.js";

/** A review can read this public stack value, never the staged URL or its path. */
export const webhookHostKey = (stage: string) => `gate/derived/webhook-host/${stage}.json`;

/** Genesis already signed its host list. A later address stage cannot extend it for a carried channel. */
export function needsWebhookStage(state: FoldState, channel: Channel): boolean {
  return (
    channel.kind === "webhook" &&
    !state.genesis?.channels?.some(
      (c) => c.kind === "webhook" && c.channel_id === channel.channel_id && c.fp === channel.fp,
    )
  );
}

export function webhookHostList(
  channels: readonly Pick<Channel, "kind">[],
  carried: readonly string[],
  model: ReadonlySet<string>,
  opened: readonly string[],
) {
  if (!channels.some((c) => c.kind === "webhook")) return "";
  const hosts = [...new Set([...carried, ...opened].filter((host) => !model.has(host)))].sort();
  return hosts.length <= 32 && hosts.every(isEgressHostName) ? hosts.join(",") : null;
}

export function channelHostList(state: FoldState, channels: readonly Channel[], opened: readonly string[]) {
  const endpoint = state.genesis?.model?.planner_endpoint;
  return webhookHostList(
    channels,
    state.genesis?.egress ?? [],
    new Set(endpoint?.kind === "host" ? [endpoint.host] : []),
    opened,
  );
}
