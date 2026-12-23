import { GENESIS_CLAIM_KEY } from "../authority/kernel/genesis-claim.js";
import type { S3Client } from "../awslite/s3.js";

export { GENESIS_CLAIM_KEY };

type Choice = "genesis" | "stopped";

/** The first participant owns the choice for this authority generation. Retries of that choice can proceed. */
export async function claimGenesis(
  s3: Pick<S3Client, "putObjectIfAbsent" | "getObject">,
  bucket: string,
  choice: Choice,
): Promise<Choice | null> {
  const put = await s3.putObjectIfAbsent(bucket, GENESIS_CLAIM_KEY, Buffer.from(JSON.stringify(choice)));
  if (put.ok) return choice;
  if (put.reason === "conflict") return null;
  const old = (await s3.getObject(bucket, GENESIS_CLAIM_KEY, { maxBytes: 16 })).body.toString("utf8");
  if (old === '"genesis"') return "genesis";
  if (old === '"stopped"') return "stopped";
  return null;
}
