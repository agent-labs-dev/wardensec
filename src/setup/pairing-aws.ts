import { z } from "zod";
import { pairingKey } from "../authority/genesis-pairing.js";
import type { GenesisDeployment } from "../authority/kernel/genesis-deployment.js";
import { MAX_GENESIS_RECORD_BYTES } from "../authority/kernel/record.js";
import type { Credentials } from "../awslite/sigv4.js";
import { AwsCallError } from "../install/aws-call.js";
import { invokeNotary } from "../notary/invoke.js";
import { genesisOpening } from "../notary/opening.js";
import type { SetupAws } from "./aws.js";
import { stockPairingOffer } from "./stock.js";

const SmallObject = z.object({ Body: z.unknown(), ContentLength: z.number().optional() });

export function submitFoundingRecord(region: string, credentials: () => Promise<Credentials>) {
  return async (
    record: string,
    body: string,
    owner: string,
    confirmed: string,
    sealed_address?: string,
  ): Promise<"landed" | "refused" | "unread"> => {
    const door = genesisOpening(body, owner, sealed_address === undefined ? undefined : { sealed_address });
    if (door === null) return "refused";
    const reply = await invokeNotary(region, await credentials())({ op: "submit", record, door, confirmed });
    const outcome = reply !== null && typeof reply === "object" && "outcome" in reply ? reply.outcome : null;
    return outcome === "landed" || outcome === "refused" ? outcome : "unread";
  };
}

export function setupPairingMailbox(aws: SetupAws, account: string, instance: string, commitment: string) {
  const stateBucket = `wardensec-state-${account}-${instance}`;
  const releaseBucket = `wardensec-release-${account}-${instance}`;
  return {
    async offer(expiresAt: number, license: string | null, deployment: GenesisDeployment | null): Promise<void> {
      const Body = Buffer.from(JSON.stringify({ expires_at: expiresAt, license, deployment }), "utf8");
      await stockPairingOffer({ aws, account, bucket: releaseBucket }, instance, commitment, Body);
    },
    async publishDraft(input: string, draft: import("../console/authority/genesis.js").GenesisDraft) {
      const body = Buffer.from(JSON.stringify({ input, draft }), "utf8");
      await stockPairingOffer({ aws, account, bucket: releaseBucket }, instance, commitment, body, "draft");
    },
    async candidate(file: "request" | "inputs" = "request"): Promise<Uint8Array | null> {
      try {
        const got = await aws.call(
          "s3",
          "GetObject",
          {
            Bucket: stateBucket,
            Key: pairingKey(instance, commitment, file),
            ExpectedBucketOwner: account,
          },
          SmallObject,
        );
        if (got.ContentLength === undefined || got.ContentLength > MAX_GENESIS_RECORD_BYTES) return null;
        const body = got.Body as { transformToByteArray?: () => Promise<Uint8Array> } | null;
        const bytes = await body?.transformToByteArray?.();
        return bytes !== undefined && bytes.length <= MAX_GENESIS_RECORD_BYTES ? bytes : null;
      } catch (e) {
        if (e instanceof AwsCallError && (e.code === "NoSuchKey" || e.code === "AccessDenied")) return null;
        throw e;
      }
    },
  };
}
