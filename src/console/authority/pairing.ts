import { setTimeout } from "node:timers/promises";
import { GetObjectCommand, PutObjectCommand, type S3Client } from "@aws-sdk/client-s3";
import { pairingKey } from "../../authority/genesis-pairing.js";
import { readGenesisDeployment } from "../../authority/kernel/genesis-deployment.js";
import { recordKey } from "../../authority/kernel/record.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { sha256Hex } from "../../model/primitives.js";
import { readStoredVersion, writeStoredVersion } from "../../state/stored-version.js";
import type { FirstSignaturePairing } from "../types.js";
import type { GenesisDraft } from "./genesis.js";

function absent(e: unknown): boolean {
  return e instanceof Error && (e.name === "NoSuchKey" || e.name === "NotFound");
}

export function consolePairing(
  s3: S3Client,
  bucket: string,
  ledger: string,
  account: string,
  instance: string,
): FirstSignaturePairing {
  const releaseBucket = `wardensec-release-${account}-${instance}`;
  const get = async (Bucket: string, Key: string) => {
    try {
      return await s3.send(new GetObjectCommand({ Bucket, Key, ExpectedBucketOwner: account }), {
        abortSignal: AbortSignal.timeout(5_000),
      });
    } catch (e) {
      if (absent(e)) return null;
      throw e;
    }
  };
  return {
    async offer(commitment, now) {
      const out = await get(releaseBucket, pairingKey(instance, commitment, "offer"));
      if (out?.Body === undefined || out.ContentLength === undefined || out.ContentLength > 24_000) return null;
      const text = await out.Body.transformToString("utf8");
      if (Buffer.byteLength(text) > 24_000) return null;
      const offer = parseStrict(text);
      if (!offer.ok || offer.value === null || typeof offer.value !== "object" || Array.isArray(offer.value))
        return null;
      const data = offer.value as Record<string, Json>;
      const { expires_at, license } = data;
      if (
        typeof expires_at !== "number" ||
        !Number.isSafeInteger(expires_at) ||
        now >= expires_at ||
        (license !== null && (typeof license !== "string" || !/^[A-Za-z0-9_.-]{16,16000}$/.test(license)))
      )
        return null;
      return {
        license,
        deployment: readGenesisDeployment(
          offer.value && "deployment" in offer.value ? offer.value.deployment : undefined,
        ),
      };
    },
    async prepare(commitment, input) {
      const { founderEmail, hubAccountId, hub, authorityBucket, generation, release, params, acceptedGaps } =
        input.install;
      const install = { founderEmail, hubAccountId, hub, authorityBucket, generation, release, params, acceptedGaps };
      const { policy, invite, defend } = input.carry ?? {};
      // The licence and readback are already held by setup. Only the selected choices cross this mailbox.
      const Body = Buffer.from(
        JSON.stringify({
          pairedCommitment: commitment,
          display: input.display,
          emailHmac: input.emailHmac,
          install,
          carry: { policy, invite, defend },
        }),
        "utf8",
      );
      if (Body.length > 64 * 1024) return null;
      const inputHash = sha256Hex(Body);
      const Key = pairingKey(instance, commitment, "inputs");
      try {
        await s3.send(
          new PutObjectCommand({
            Bucket: bucket,
            Key,
            ExpectedBucketOwner: account,
            Body,
            IfNoneMatch: "*",
            ChecksumSHA256: Buffer.from(inputHash, "hex").toString("base64"),
          }),
          { abortSignal: AbortSignal.timeout(5_000) },
        );
      } catch (e) {
        if (!(e instanceof Error) || e.name !== "PreconditionFailed") throw e;
      }
      for (let i = 0; i < 20; i++) {
        const out = await get(releaseBucket, pairingKey(instance, commitment, "draft")).catch((e: unknown) => {
          if (e instanceof Error && e.name === "AccessDenied") return null;
          throw e;
        });
        if (out?.Body && out.ContentLength !== undefined && out.ContentLength <= 128 * 1024) {
          const issued = JSON.parse(await out.Body.transformToString("utf8")) as { input: string; draft: GenesisDraft };
          return issued.input === inputHash ? issued.draft : null;
        }
        await setTimeout(500);
      }
      return null;
    },
    async stage(commitment, record) {
      const now = Date.now();
      if ((await this.offer(commitment, now)) === null) return false;
      const Key = pairingKey(instance, commitment, "request");
      const prior = await readStoredVersion(
        async () => {
          const object = await get(bucket, Key);
          (object?.Body as { destroy?: () => void } | undefined)?.destroy?.();
          if (object === null) return null;
          return { etag: object.ETag ?? "" };
        },
        ({ etag }) => etag.length > 0,
      );
      if (prior.value === false) return false;
      const Body = Buffer.from(record, "utf8");
      const cond = writeStoredVersion(
        prior.etag,
        () => ({ IfNoneMatch: "*" }),
        (IfMatch) => ({ IfMatch }),
      );
      await s3.send(
        new PutObjectCommand({
          Bucket: bucket,
          Key,
          ExpectedBucketOwner: account,
          Body,
          ContentType: "application/json",
          ChecksumSHA256: Buffer.from(sha256Hex(Body), "hex").toString("base64"),
          ...cond,
        }),
        { abortSignal: AbortSignal.timeout(5_000) },
      );
      // Keep the signer's check words visible during the existing page handoff.
      for (let tries = 0; tries < 12; tries += 1) {
        const landed = await get(ledger, recordKey(0));
        if (landed !== null) {
          (landed.Body as { destroy?: () => void } | undefined)?.destroy?.();
          break;
        }
        if (Date.now() - now >= 24_000) break;
        await setTimeout(1_500);
      }
      return true;
    },
  };
}
