import { codeRecordKey, codeRecordText } from "../../release/stock.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { isCodeZip } from "../stock.js";
import { type RegionalSdkHandler, SdkError } from "./sdk.js";

export function defendSigning(
  release: VerifiedRelease,
  stock: (key: string) => Uint8Array | null,
  buckets: { release: string; signed: string; templates: string },
) {
  const versions = release.text.files
    .filter(({ name }) => isCodeZip(release, name))
    .map(({ name, sha256 }) => ({ zip: name, sha256, version: "source-version" }));
  const record = Buffer.from(codeRecordText(versions));
  const jobs = new Map<string, Record<string, unknown>>();
  const puts: string[] = [];
  const handlers: Record<string, RegionalSdkHandler> = {
    "signer:StartSigningJob": ({ source, destination, profileName }) => {
      const jobId = "01234567-0000-0000-0000-00000000000" + (jobs.size + 1);
      const { bucketName, prefix } = (destination as { s3: { bucketName: string; prefix: string } }).s3;
      jobs.set(jobId, {
        source,
        profileName,
        profileVersion: "abcdefghij",
        status: "Succeeded",
        signedObject: { s3: { bucketName, key: prefix + jobId + ".zip" } },
      });
      return { jobId };
    },
    "signer:DescribeSigningJob": ({ jobId }) => jobs.get(String(jobId)),
    "s3:PutObject": ({ Bucket, Key }) => {
      if (Bucket !== buckets.templates) throw new SdkError("AccessDenied", 403);
      puts.push(String(Key));
      return { VersionId: "protected-version" };
    },
  };
  return {
    handlers,
    puts,
    get(bucket: unknown, key: string) {
      if (bucket === buckets.signed) return Buffer.from("signed " + key);
      if (bucket !== buckets.release) return null;
      if (key === codeRecordKey(release.release_sha256)) return record;
      // The fixture manifest lists the digest of each zip's name.
      if (key.startsWith("releases/")) return stock(key) ?? Buffer.from(key.split("/").at(-1) ?? "");
      return stock(key);
    },
  };
}
