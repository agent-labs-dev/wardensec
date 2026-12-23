import { readBody } from "../../authority/kernel/body.js";
import { parseCanonical } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { channelFingerprint, normaliseAddress } from "../../authority/kernel/genesis.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import {
  type ChannelDeployment,
  readChannelDeployment,
  readChannelList,
  readWitnessChannels,
} from "../../authority/kernel/kinds/witness-channels.js";
import type { CloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { isEgressHostName } from "../../egress/config.js";
import { channelHostList, needsWebhookStage, webhookHostKey } from "../../gate/webhook-hosts.js";
import {
  channelSlotAddress,
  channelSlots,
  type DeploymentChannelOpening,
  emailRoutes,
} from "../../install/channel-deployment.js";
import { STACK_NAMES } from "../../install/contract.js";
import { deploymentIntentSha256 } from "../../install/deployment-intent.js";
import type { VerifiedRelease } from "../../release/verify.js";
import type { DoorSealer } from "../door-seal.js";
import { ownerChannel } from "./channels.js";
import { planLiveDeployment } from "./deployment-setting.js";

/** Review exact subscriber slots from current stack evidence while keeping address openings out of the ledger. */
export async function reviewChannelDeployment(
  cfn: Pick<CloudFormationClient, "describeStacks">,
  scope: { readonly account: string; readonly region: string; readonly installId: string },
  state: FoldState,
  release: VerifiedRelease,
  template: Uint8Array,
  fields: string,
  openings: readonly DeploymentChannelOpening[],
  previous: string | null,
  sealer?: DoorSealer,
  readHost?: (key: string) => Promise<Uint8Array | null>,
): Promise<ChannelDeployment | null> {
  const draft = parseCanonical(fields);
  const channels = draft.ok && isObject(draft.value) ? readChannelList(draft.value.channels) : null;
  if (channels === null) return null;
  const previousBody = previous === null ? null : readBody(previous);
  const old = previousBody?.ok ? readWitnessChannels(previousBody.body) : null;
  const prior = previousBody?.ok && old ? readChannelDeployment(previousBody.body.channel_deployment, old) : null;
  const held = await cfn.describeStacks(STACK_NAMES.hub, null);
  const stack = held.items[0];
  if (held.next !== null || held.items.length !== 1 || !stack) return null;
  const before = Object.fromEntries(
    stack.parameters.flatMap(({ key, value }) => (value === null ? [] : [[key, value]])),
  );
  const addresses = new Map<string, string>();
  const owner = ownerChannel(state);
  const sealed: { id: string; token: string }[] = [];
  for (const { channel_id, fp } of emailRoutes(channels)) {
    const opening = openings.find((item) => item.channel_id === channel_id);
    const retained = old?.some((row) => row.channel_id === channel_id && row.fp === fp);
    const slot = retained ? prior?.placements.find(({ id }) => id === channel_id)?.slot : undefined;
    const token = retained ? prior?.sealed?.find(({ id }) => id === channel_id)?.token : undefined;
    if (opening && channelFingerprint(channel_id, opening.nonce, opening.address) !== fp) return null;
    const recovered = token === undefined ? null : sealer?.open(token, fp);
    if (
      opening === undefined &&
      token !== undefined &&
      (recovered == null || normaliseAddress(recovered) !== recovered)
    )
      return null;
    const address =
      opening?.address ??
      recovered ??
      channelSlotAddress(before, slot ?? (owner?.channel_id === channel_id ? "owner" : ""));
    if (address === null) return null;
    addresses.set(channel_id, address);
    // A refused deployment may leave its signed address absent from the live slots. A separate
    // encrypted copy lets the console review it again without placing the address in the ledger.
    if (opening !== undefined && sealer !== undefined) sealed.push({ id: channel_id, token: sealer.seal(address, fp) });
    else if (token !== undefined && recovered != null) sealed.push({ id: channel_id, token });
  }
  const stages = new Map(
    state.secret_records.stages.filter((s) => s.secret === "notify_address").map((s) => [s.fingerprint, s.by]),
  );
  const hosts: string[] = [];
  for (const c of channels) {
    if (!needsWebhookStage(state, c)) continue;
    const stage = stages.get(c.fp);
    if (!stage) return null;
    const bytes = await readHost?.(webhookHostKey(stage));
    if (!bytes || bytes.length > 255) return null;
    const host = parseCanonical(Buffer.from(bytes).toString("utf8"));
    if (!host.ok || typeof host.value !== "string" || !isEgressHostName(host.value)) return null;
    hosts.push(host.value);
  }
  const webhookHosts = channelHostList(state, channels, hosts);
  if (webhookHosts === null) return null;
  const plan = channelSlots(channels, before, addresses, webhookHosts);
  if (plan === null) return null;
  const intent = planLiveDeployment(stack, scope, release, "hub", template, (values) => {
    Object.assign(values, plan.values);
    return true;
  });
  return intent === null
    ? null
    : {
        v: 1,
        release_sha256: release.release_sha256,
        intent_sha256: deploymentIntentSha256(intent),
        before_sha256: intent.before_sha256,
        nonce: intent.nonce,
        placements: plan.placements,
        ...(sealed.length === 0 ? {} : { sealed }),
      };
}
