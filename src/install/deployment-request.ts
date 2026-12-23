import { MAX_REVIEW_INTENTS, MEMBER_REVIEW_PHASES } from "../authority/deployment-limits.js";
import { normaliseAddress } from "../authority/kernel/genesis.js";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import type { DeploymentChannelOpening } from "./channel-deployment.js";

export interface DeploymentRequest {
  readonly op: "apply";
  readonly intent: string;
  readonly approval_sha256: string;
  readonly intent_hashes: readonly string[];
  readonly scope_openings?: readonly (readonly string[])[];
  readonly channel_openings?: readonly DeploymentChannelOpening[];
}

export function deploymentRequest(request: unknown): DeploymentRequest | null {
  if (request === null || typeof request !== "object" || Array.isArray(request)) return null;
  const value = request as Record<string, unknown>;
  const { op, intent, approval_sha256, intent_hashes, channel_openings, scope_openings } = value;
  if (
    Object.keys(value).length !== 4 + Number(channel_openings !== undefined) + Number(scope_openings !== undefined) ||
    !["op", "intent", "approval_sha256", "intent_hashes"].every((key) => Object.hasOwn(value, key)) ||
    op !== "apply" ||
    typeof intent !== "string" ||
    intent.length > 256 * 1024 ||
    !isSha256(approval_sha256) ||
    !Array.isArray(intent_hashes) ||
    intent_hashes.length === 0 ||
    intent_hashes.length > MAX_REVIEW_INTENTS ||
    (scope_openings !== undefined &&
      (!Array.isArray(scope_openings) ||
        scope_openings.length > MEMBER_REVIEW_PHASES.length ||
        !scope_openings.every(
          (rows) => Array.isArray(rows) && rows.length > 0 && rows.length <= MAX_REVIEW_INTENTS && rows.every(isSha256),
        ))) ||
    !intent_hashes.every(isSha256)
  ) {
    return null;
  }
  const openings: DeploymentChannelOpening[] = [];
  if (channel_openings !== undefined) {
    if (!Array.isArray(channel_openings) || channel_openings.length > 32) return null;
    for (const row of channel_openings) {
      if (
        row === null ||
        typeof row !== "object" ||
        Array.isArray(row) ||
        Object.keys(row).length !== 3 ||
        typeof row.channel_id !== "string" ||
        !/^C-[0-9a-f]{8}$/.test(row.channel_id) ||
        typeof row.nonce !== "string" ||
        !/^[0-9a-f]{32}$/.test(row.nonce) ||
        typeof row.address !== "string" ||
        normaliseAddress(row.address) !== row.address
      )
        return null;
      openings.push({ channel_id: row.channel_id, nonce: row.nonce, address: row.address });
    }
    if (intent.length + JSON.stringify(openings).length > 256 * 1024) return null;
  }
  return {
    op,
    intent,
    approval_sha256,
    intent_hashes,
    ...(scope_openings === undefined ? {} : { scope_openings }),
    ...(channel_openings === undefined ? {} : { channel_openings: openings }),
  };
}
